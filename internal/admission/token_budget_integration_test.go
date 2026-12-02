package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func tokenBudgetFixture(t *testing.T) (*redis.Client, *RedisCoordinator, *RedisCoordinator) {
	t.Helper()
	if os.Getenv("METERING_TEST_DURABILITY") != "1" {
		t.Skip("requires the routine durable Redis fixture")
	}
	client, peer := redisIntegrationClient(t), redisIntegrationClient(t)
	if err := CheckUsageDurability(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	config := RedisConfig{Namespace: fmt.Sprintf("test:tokens:%x", time.Now().UnixNano()),
		Metering: true, TokenLimits: true, GlobalCapacity: 100,
		LeaseDuration: 20 * time.Second, TombstoneTTL: 30 * time.Second}
	first, err := NewRedisCoordinator(client, config)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRedisCoordinator(peer, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		keys, err := client.Keys(ctx, config.Namespace+":*").Result()
		if err == nil && len(keys) > 0 {
			err = client.Del(ctx, keys...).Err()
		}
		if err != nil {
			t.Error(err)
		}
	})
	return client, first, second
}

func tokenBudgetRequest(id int, budget, charge int64, window time.Duration) Request {
	return Request{TenantID: "tenant-a", ReservationID: fmt.Sprintf("rsv_%032x", id), RequestID: fmt.Sprintf("req_%032x", id),
		Limits: Limits{RequestLimit: 100, RequestWindow: time.Hour, MaxConcurrent: 100,
			TokenBudget: budget, TokenWindow: window}, TokenCharge: charge}
}

func tokenAttempt(request Request) UsageAttempt {
	return UsageAttempt{TenantID: request.TenantID, RequestID: request.RequestID, ReservationID: request.ReservationID,
		OwnerEpoch: "owner_00000000000000000000000000000001"}
}

func tokenWindowKey(store *RedisCoordinator, tenant string, start int64) string {
	return fmt.Sprintf("%s%s:window:%d", store.tokenKeyPrefix(), tenant, start)
}

func requireGrant(t *testing.T, store *RedisCoordinator, request Request) {
	t.Helper()
	if result, err := store.Admit(context.Background(), request); err != nil || result.Decision != Allowed || result.Idempotent {
		t.Fatalf("grant mismatch: %+v, %v", result, err)
	}
}

func openTokenGrant(t *testing.T, client *redis.Client, store *RedisCoordinator, req Request) TokenSettlement {
	t.Helper()
	raw, err := client.HGet(context.Background(), store.tokenKeyPrefix()+"open", req.TenantID+":"+req.ReservationID).Bytes()
	var grant TokenSettlement
	if err != nil || json.Unmarshal(raw, &grant) != nil || grant.Reserved != req.TokenCharge || grant.Version != 0 {
		t.Fatalf("missing or invalid open grant: %s, %v", raw, err)
	}
	return grant
}

func TestTokenBudgetConcurrentGrantsAcrossCoordinators(t *testing.T) {
	client, first, second := tokenBudgetFixture(t)
	ctx := context.Background()
	stores := []*RedisCoordinator{first, second}
	var wg sync.WaitGroup
	results := make(chan Request, 40)
	for i := 0; i < cap(results); i++ {
		wg.Go(func() {
			req := tokenBudgetRequest(i+1, 1000, 100, 24*time.Hour)
			result, err := stores[i%2].Admit(ctx, req)
			switch {
			case err != nil:
				t.Errorf("admission failed: %v", err)
			case result.Decision == Allowed:
				results <- req
			case result.Decision != TenantTokenBudgetExceeded || result.RetryAfter != 0:
				t.Errorf("unexpected admission result: %+v", result)
			}
		})
	}
	wg.Wait()
	close(results)
	if len(results) != 10 {
		t.Fatalf("granted %d, want 10", len(results))
	}
	replay := <-results
	grant := openTokenGrant(t, client, first, replay)
	if result, err := second.Admit(ctx, replay); err != nil || result.Decision != Allowed || !result.Idempotent {
		t.Fatalf("peer replay: %+v, %v", result, err)
	}
	if count, err := client.Get(ctx, tokenWindowKey(first, replay.TenantID, grant.WindowStartMS)).Int64(); err != nil || count != 1000 {
		t.Fatalf("reserved %d, want 1000: %v", count, err)
	}
	replay.TokenCharge--
	if _, err := second.Admit(ctx, replay); !errors.Is(err, ErrConfigurationMismatch) {
		t.Fatalf("changed replay charge accepted: %v", err)
	}
	mismatch := tokenBudgetRequest(99, 1001, 1, 24*time.Hour)
	if _, err := second.Admit(ctx, mismatch); !errors.Is(err, ErrConfigurationMismatch) {
		t.Fatalf("different budget got %v", err)
	}
	mismatch.Limits.TokenBudget, mismatch.Limits.TokenWindow = 1000, time.Hour
	if _, err := second.Admit(ctx, mismatch); !errors.Is(err, ErrConfigurationMismatch) {
		t.Fatalf("different window got %v", err)
	}
	config := first.config
	config.TokenLimits = false
	off, err := NewRedisCoordinator(client, config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.Admit(ctx, tokenBudgetRequest(100, 1000, 1, 24*time.Hour)); !errors.Is(err, ErrConfigurationMismatch) {
		t.Fatalf("mixed enabled and disabled admission got %v", err)
	}
	if _, err := off.FinalizeUsage(ctx, tokenAttempt(replay), UsagePins{Model: "test-model"}, "rejected", false); err == nil {
		t.Fatal("a mode-off ledger writer entered the token-bound namespace")
	}
	if ttl, err := client.PTTL(ctx, first.keyPrefix+"tenant:tenant-a:config").Result(); err != nil || ttl != -1 {
		t.Fatalf("the bound token policy must persist across idle windows: %v, %v", ttl, err)
	}
}

func TestTokenBudgetBindsDynamicReporter(t *testing.T) {
	client, fixture, _ := tokenBudgetFixture(t)
	config := fixture.config
	config.DynamicCapacity = &DynamicCapacityConfig{Running: 1, Waiting: 1, ReportTTL: time.Second, HoldDown: 10 * time.Millisecond}
	store, err := NewRedisCoordinator(client, config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := store.ReportHealthy(ctx, "gateway-a", 2, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	requireGrant(t, store, tokenBudgetRequest(1, 50, 30, time.Hour))
	config.UsageExecutionWindow = time.Second
	mismatch, err := NewRedisCoordinator(client, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := mismatch.ReportHealthy(ctx, "gateway-b", 2, true); !errors.Is(err, ErrConfigurationMismatch) {
		t.Fatalf("reporter with mismatched ledger expiry got %v", err)
	}
}

func TestTokenBudgetSettlementAndCorrections(t *testing.T) {
	client, first, second := tokenBudgetFixture(t)
	ctx := context.Background()
	req := tokenBudgetRequest(1, 100, 70, 24*time.Hour)
	requireGrant(t, first, req)
	attempt, pins := tokenAttempt(req), UsagePins{Model: "test-model"}
	if err := first.BeginUsageDispatch(ctx, attempt, pins); err != nil {
		t.Fatal(err)
	}
	row, err := first.FinalizeUsage(ctx, attempt, pins, "client_cancelled", true)
	if err != nil || row.TokenBudget == nil || row.TokenBudget.Accounted != 70 || row.TokenBudget.Debt != 0 {
		t.Fatalf("unknown post-dispatch charge changed: %+v, %v", row.TokenBudget, err)
	}
	correction := UsageCorrection{UsageAttempt: attempt, ExpectedVersion: row.Version,
		Reason: "verified_engine_usage", EvidenceSHA256: strings.Repeat("a", 64),
		Checkpoint: UsageCheckpoint{Sequence: 1, Runtime: &UsageTokens{Prompt: 80, Completion: 30}}}
	for i, store := range []*RedisCoordinator{second, first} {
		row, err = store.CorrectUsage(ctx, correction)
		if err != nil || row.TokenBudget == nil || row.Version != 2 || row.TokenBudget.Version != 2 ||
			row.TokenBudget.Debt != 40 || row.TokenBudget.Accounted != 110 || len(row.History) != 1 ||
			row.History[0].TokenBudget.Version != 1 || row.History[0].TokenBudget.Accounted != 70 {
			t.Fatalf("correction/replay %d: %+v, %v", i, row, err)
		}
	}
	if count, err := client.Get(ctx, tokenWindowKey(first, req.TenantID, row.TokenBudget.WindowStartMS)).Int64(); err != nil || count != 110 {
		t.Fatalf("corrected counter %d, want 110: %v", count, err)
	}
	if result, err := second.Admit(ctx, tokenBudgetRequest(2, 100, 1, 24*time.Hour)); err != nil || result.Decision != TenantTokenBudgetExceeded {
		t.Fatalf("excess did not close subsequent admissions: %+v, %v", result, err)
	}
	conflict := correction
	conflict.Checkpoint.Runtime = &UsageTokens{Prompt: 1}
	if _, err := second.CorrectUsage(ctx, conflict); !errors.Is(err, ErrUsageConflict) {
		t.Fatalf("stale ledger revision accepted: %v", err)
	}
}

func TestTokenBudgetKeepsDebtOnPartialCompletion(t *testing.T) {
	for _, tc := range []struct {
		name            string
		promptOnlyGuard bool
		accounted, debt int64
	}{
		{"full_guard", false, 65, 15},
		{"prompt_only_guard_mutant", true, 50, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, first, second := tokenBudgetFixture(t)
			ctx := context.Background()
			req := tokenBudgetRequest(1, 100, 50, time.Hour)
			requireGrant(t, first, req)
			attempt, pins := tokenAttempt(req), UsagePins{Model: "test-model"}
			if err := first.BeginUsageDispatch(ctx, attempt, pins); err != nil {
				t.Fatal(err)
			}
			if err := first.CheckpointUsage(ctx, attempt, UsageCheckpoint{Sequence: 1, Runtime: &UsageTokens{Prompt: 60, Completion: 5}}); err != nil {
				t.Fatal(err)
			}
			row, err := first.FinalizeUsage(ctx, attempt, pins, "completed", true)
			if err != nil || row.Prompt.Classification != "exact" || row.Completion.Classification != "exact" ||
				row.TokenBudget == nil || row.TokenBudget.Accounted != 65 || row.TokenBudget.Debt != 15 {
				t.Fatalf("initial exact row did not establish debt: %+v, %v", row, err)
			}

			// Today's classifier labels both fields together. Inject the
			// reviewed mixed evidence immediately before real Redis settlement.
			source := usageWriteSource(usageLua)
			const site = "  local valid, adjustment = prepare_token_settlement(key, row, previous)"
			if strings.Count(source, site) != 1 {
				t.Fatal("mixed-evidence injection requires one correction site")
			}
			source = strings.Replace(source, site, "  row.completion.classification = 'observed_partial'\n"+site, 1)
			if tc.promptOnlyGuard {
				const both = "if previous and (row.prompt.classification ~= 'exact' or row.completion.classification ~= 'exact') then"
				if strings.Count(source, both) != 1 {
					t.Fatal("mutant must replace one debt-preservation guard")
				}
				source = strings.Replace(source, both, "if previous and row.prompt.classification ~= 'exact' then", 1)
			}
			second.usageScript = redis.NewScript(source)
			revised, err := second.CorrectUsage(ctx, UsageCorrection{
				UsageAttempt: attempt, ExpectedVersion: row.Version,
				Reason: "verified_engine_usage", EvidenceSHA256: strings.Repeat("a", 64),
				Checkpoint: UsageCheckpoint{Sequence: 2, Runtime: &UsageTokens{Prompt: 45, Completion: 5}},
			})
			if err != nil || revised.Version != 2 || revised.Prompt.Classification != "exact" ||
				revised.Prompt.Tokens == nil || *revised.Prompt.Tokens != 45 ||
				revised.Completion.Classification != "observed_partial" ||
				revised.Completion.Tokens == nil || *revised.Completion.Tokens != 5 || revised.TokenBudget == nil {
				t.Fatalf("did not settle the intended mixed correction: %+v, %v", revised, err)
			}
			budget := revised.TokenBudget
			counter, err := client.Get(ctx, tokenWindowKey(first, req.TenantID, budget.WindowStartMS)).Int64()
			if err != nil || budget.Accounted != tc.accounted || budget.Debt != tc.debt || counter != tc.accounted {
				t.Fatalf("mixed correction settled to %+v, counter=%d, err=%v", budget, counter, err)
			}
			if tc.promptOnlyGuard {
				t.Log("mutant detected: weaker completion refunded 15 debt tokens")
			}
		})
	}
}

func TestTokenBudgetRateLimitKeepsRedisTTL(t *testing.T) {
	_, first, second := tokenBudgetFixture(t)
	ctx := context.Background()
	req := tokenBudgetRequest(1, 50, 50, time.Hour)
	req.Limits.RequestLimit, req.Limits.RequestWindow = 1, 5*time.Second
	requireGrant(t, first, req)
	next := tokenBudgetRequest(2, 50, 50, time.Hour)
	next.Limits = req.Limits
	if result, err := second.Admit(ctx, next); err != nil || result.Decision != TenantRateLimited ||
		result.RetryAfter <= 0 || result.RetryAfter > 5*time.Second {
		t.Fatalf("rate denial lost Redis TTL: %+v, %v", result, err)
	}
}

func TestTokenBudgetDoubleSettlementAcrossCoordinators(t *testing.T) {
	client, first, second := tokenBudgetFixture(t)
	ctx := context.Background()
	req := tokenBudgetRequest(1, 100, 100, time.Hour)
	requireGrant(t, first, req)
	grant := openTokenGrant(t, client, first, req)
	attempt, pins := tokenAttempt(req), UsagePins{Model: "test-model"}
	if err := first.BeginUsageDispatch(ctx, attempt, pins); err != nil {
		t.Fatal(err)
	}
	if err := first.CheckpointUsage(ctx, attempt, UsageCheckpoint{Sequence: 1, Runtime: &UsageTokens{Prompt: 20, Completion: 10}}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, store := range []*RedisCoordinator{first, second} {
		wg.Go(func() {
			row, err := store.FinalizeUsage(ctx, attempt, pins, "completed", true)
			if err != nil || row.TokenBudget == nil || row.TokenBudget.Accounted != 30 || row.TokenBudget.Version != 1 {
				t.Errorf("exact refund/replay: %+v, %v", row.TokenBudget, err)
			}
		})
	}
	wg.Wait()
	if count, err := client.Get(ctx, tokenWindowKey(first, req.TenantID, grant.WindowStartMS)).Int64(); err != nil || count != 30 {
		t.Fatalf("settlement was not applied exactly once: %d, %v", count, err)
	}
	requireGrant(t, second, tokenBudgetRequest(2, 100, 70, time.Hour))
}

func TestTokenBudgetSettlementMutations(t *testing.T) {
	for _, tc := range []struct {
		name, before, after, refusal string
		check                        func(*testing.T, *redis.Client, *RedisCoordinator, *RedisCoordinator) error
	}{
		{"version fence", "not budget or budget.version ~= row.version - 1", "not budget", "invalid version settled", probeTokenFence},
		{"original window", "row.tenant_id, budget.window_start_ms", "row.tenant_id, budget.window_end_ms", "refund missed the original window", probeTokenRollover},
		{"debt record", "debt = math.max(0, accounted - budget.reserved)", "debt = 0", "excess debt missing", probeTokenDebt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mutate := range []bool{false, true} {
				client, first, second := tokenBudgetFixture(t)
				if mutate {
					source := usageWriteSource(usageLua)
					if strings.Count(source, tc.before) != 1 {
						t.Fatal("mutant must change exactly one production site")
					}
					second.usageScript = redis.NewScript(strings.Replace(source, tc.before, tc.after, 1))
				}
				err := tc.check(t, client, first, second)
				if !mutate && err != nil {
					t.Fatal(err)
				}
				if mutate {
					if err == nil || err.Error() != tc.refusal {
						t.Fatalf("wrong mutation outcome: %v", err)
					}
					t.Log("mutant detected:", err)
				}
			}
		})
	}
}

func probeTokenFence(t *testing.T, client *redis.Client, first, second *RedisCoordinator) error {
	ctx := context.Background()
	req := tokenBudgetRequest(1, 100, 40, time.Hour)
	requireGrant(t, first, req)
	grant := openTokenGrant(t, client, first, req)
	grant.Version = 1 // Simulate a stale or mismatched ledger disposition.
	encoded, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.HSet(ctx, first.tokenKeyPrefix()+"open", req.TenantID+":"+req.ReservationID, encoded).Err(); err != nil {
		t.Fatal(err)
	}
	_, err = second.FinalizeUsage(ctx, tokenAttempt(req), UsagePins{Model: "test-model"}, "rejected", false)
	if !errors.Is(err, ErrUsageConflict) {
		return errors.New("invalid version settled")
	}
	return nil
}

func probeTokenRollover(t *testing.T, client *redis.Client, first, second *RedisCoordinator) error {
	ctx := context.Background()
	const window = 2 * time.Second
	now, err := client.Time(ctx).Result()
	if err != nil {
		t.Fatal(err)
	}
	if remaining := window - time.Duration(now.UnixMilli()%window.Milliseconds())*time.Millisecond; remaining < 600*time.Millisecond {
		time.Sleep(remaining + 20*time.Millisecond)
	}
	req := tokenBudgetRequest(1, 100, 40, window)
	requireGrant(t, first, req)
	old := openTokenGrant(t, client, first, req)
	now, err = client.Time(ctx).Result()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.UnixMilli(old.WindowEndMS).Sub(now) + 20*time.Millisecond)
	next := tokenBudgetRequest(2, 100, 60, window)
	requireGrant(t, second, next)
	current := openTokenGrant(t, client, first, next)
	if old.WindowEndMS != current.WindowStartMS || old.WindowStartMS%window.Milliseconds() != 0 {
		t.Fatalf("not adjacent Redis windows: %+v, %+v", old, current)
	}
	row, err := second.FinalizeUsage(ctx, tokenAttempt(req), UsagePins{Model: "test-model"}, "rejected", false)
	if err != nil || row.TokenBudget == nil || row.TokenBudget.Accounted != 0 ||
		row.TokenBudget.WindowStartMS != old.WindowStartMS || row.TokenBudget.Version != 1 {
		t.Fatalf("terminal did not record original window: %+v, %v", row.TokenBudget, err)
	}
	keys := []string{tokenWindowKey(first, req.TenantID, old.WindowStartMS), tokenWindowKey(first, req.TenantID, current.WindowStartMS)}
	counts, err := client.MGet(ctx, keys...).Result()
	if err != nil {
		t.Fatal(err)
	}
	if counts[0] != "0" || counts[1] != "60" {
		return errors.New("refund missed the original window")
	}
	return nil
}

func probeTokenDebt(t *testing.T, client *redis.Client, first, second *RedisCoordinator) error {
	ctx := context.Background()
	req := tokenBudgetRequest(1, 100, 50, time.Hour)
	requireGrant(t, first, req)
	attempt, pins := tokenAttempt(req), UsagePins{Model: "test-model"}
	if err := first.BeginUsageDispatch(ctx, attempt, pins); err != nil {
		t.Fatal(err)
	}
	if err := first.CheckpointUsage(ctx, attempt, UsageCheckpoint{Sequence: 1, Runtime: &UsageTokens{Prompt: 60, Completion: 5}}); err != nil {
		t.Fatal(err)
	}
	row, err := second.FinalizeUsage(ctx, attempt, pins, "completed", true)
	if err != nil || row.TokenBudget == nil || row.TokenBudget.Accounted != 65 {
		t.Fatalf("exact excess did not settle: %+v, %v", row.TokenBudget, err)
	}
	if row.TokenBudget.Debt != 15 {
		return errors.New("excess debt missing")
	}
	if count, err := client.Get(ctx, tokenWindowKey(first, req.TenantID, row.TokenBudget.WindowStartMS)).Int64(); err != nil || count != 65 {
		t.Fatalf("exact cost counter: %d, %v", count, err)
	}
	return nil
}
