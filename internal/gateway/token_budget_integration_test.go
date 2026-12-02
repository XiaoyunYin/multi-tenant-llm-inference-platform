package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"multi-tenant-llm-inference-platform/internal/admission"
)

func TestGatewayTokenBudgetLostAdmissionReply(t *testing.T) {
	if os.Getenv("METERING_TEST_DURABILITY") != "1" {
		t.Skip("requires the routine durable Redis fixture")
	}
	client, config := gatewayRedis(t)
	ctx := context.Background()
	if err := admission.CheckUsageDurability(ctx, client); err != nil {
		t.Fatal(err)
	}
	config.Metering, config.TokenLimits = true, true
	first, second := meterStore(t, client, config), meterStore(t, client, config)
	tenantRegistry := testTenantRegistry(t)
	policy := tenantRegistry.byTenant["tenant-test"]
	policy.TokenWindow = 24 * time.Hour
	const cap = 32
	policy.MaxOutputTokens = cap
	policy.TokenBudget = 64 + 64 + 4 + 5 + cap
	const body = `{"model":"test-model","messages":[{"role":"user","content":"hello"}],"stream":true,"max_tokens":999}`
	var calls atomic.Int64
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			calls.Add(1)
			var request chatRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.MaxTokens == nil || *request.MaxTokens != cap {
				t.Error("gateway did not enforce the output cap before dispatch")
			}
		}
		streamHandler(contentEvent+finishEvent+usageEvent+doneEvent)(w, r)
	})
	lost := afterGrant{first, func(_ context.Context, req admission.Request) error {
		if req.TokenCharge != policy.TokenBudget {
			t.Errorf("reserved %d tokens, want the capped bound %d", req.TokenCharge, policy.TokenBudget)
		}
		return errors.New("fixture lost Redis reply after durable grant")
	}}
	_, a := newTestGatewayWithAdmission(t, DefaultConfig(), nil, tenantRegistry, lost, backend)
	_, b := newTestGatewayWithAdmission(t, DefaultConfig(), nil, tenantRegistry, second, backend)
	if status := managedRequest(t, a.URL, testCredential, body); status != http.StatusServiceUnavailable || calls.Load() != 0 {
		t.Fatalf("lost reply dispatched upstream: status=%d, upstream=%d", status, calls.Load())
	}
	obligations, err := second.ReconcileUsage(ctx, 10)
	if err != nil || len(obligations.Rows) != 1 || obligations.Rows[0].TokenBudget == nil ||
		obligations.Rows[0].TokenBudget.Accounted != 0 || obligations.Rows[0].DispatchIntent {
		t.Fatalf("lost-reply grant did not settle as exact zero: %+v, %v", obligations, err)
	}
	if status := managedRequest(t, b.URL, testCredential, body); status != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("peer could not reuse refunded budget: status=%d, upstream=%d", status, calls.Load())
	}
	request, err := http.NewRequest(http.MethodPost, b.URL+"/v1/chat/completions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+testCredential)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var denial struct {
		Error struct {
			Code      string `json:"code"`
			Retryable *bool  `json:"retryable"`
		} `json:"error"`
	}
	if err := json.NewDecoder(response.Body).Decode(&denial); err != nil ||
		response.StatusCode != http.StatusTooManyRequests || response.Header.Get("Retry-After") != "" ||
		denial.Error.Code != "tenant_token_budget_exceeded" || denial.Error.Retryable == nil || *denial.Error.Retryable || calls.Load() != 1 {
		t.Fatalf("wrong token refusal: status=%d denial=%+v upstream=%d err=%v", response.StatusCode, denial, calls.Load(), err)
	}
}

func TestGatewayTokenBudgetCrashReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	request := admission.Request{TenantID: "tenant-test",
		RequestID: "req_00000000000000000000000000000001", ReservationID: "rsv_00000000000000000000000000000001",
		Limits: admission.Limits{RequestLimit: 100, RequestWindow: time.Hour, MaxConcurrent: 10,
			TokenBudget: 200, TokenWindow: 24 * time.Hour}, TokenCharge: 200}
	config := admission.RedisConfig{Metering: true, TokenLimits: true, GlobalCapacity: 10,
		LeaseDuration: time.Minute, TombstoneTTL: time.Minute}
	if namespace := os.Getenv("INF067_CRASH_NAMESPACE"); namespace != "" {
		config.Namespace = namespace
		client := redis.NewClient(&redis.Options{Addr: os.Getenv("INF067_CRASH_REDIS"), Protocol: 2, MaxRetries: -1})
		store := meterStore(t, client, config)
		if result, err := store.Admit(ctx, request); err != nil || result.Decision != admission.Allowed || result.Idempotent {
			t.Fatalf("child could not durably grant: %+v, %v", result, err)
		}
		killUsageFixture()
	}
	r := newPersistedMeterRedis(t)
	config.Namespace = newID("token-recovery")
	child := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestGatewayTokenBudgetCrashReplay$")
	child.Env = append(os.Environ(), "INF067_CRASH_NAMESPACE="+config.Namespace, "INF067_CRASH_REDIS="+r.address)
	raw, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != -1 || ctx.Err() != nil {
		t.Fatalf("child did not reach its post-grant crash boundary: %v (%s)", err, raw)
	}
	r.restart(t)
	store := meterStore(t, r.client, config)
	if result, err := store.Admit(ctx, request); err != nil || result.Decision != admission.Allowed || !result.Idempotent {
		t.Fatalf("grant replay after Redis AOF restart: %+v, %v", result, err)
	}
	prefix := config.Namespace + ":{admission}:token:"
	key := request.TenantID + ":" + request.ReservationID
	open, err := r.client.HGet(ctx, prefix+"open", key).Bytes()
	var grant admission.TokenSettlement
	if err != nil || json.Unmarshal(open, &grant) != nil || grant.Reserved != 200 {
		t.Fatalf("persisted reservation missing: %s, %v", open, err)
	}
	counter := fmt.Sprintf("%s%s:window:%d", prefix, request.TenantID, grant.WindowStartMS)
	if count, err := r.client.Get(ctx, counter).Int64(); err != nil || count != 200 {
		t.Fatalf("replayed grant counter %d, want 200: %v", count, err)
	}
	shiftUsageDeadline(t, r.client, store, key, -61*time.Second, true)
	if swept, err := store.SweepUsage(ctx, 10); err != nil || swept != 1 {
		t.Fatalf("recover operation: swept=%d, err=%v", swept, err)
	}
	if swept, err := store.SweepUsage(ctx, 10); err != nil || swept != 0 {
		t.Fatalf("replay recovery: swept=%d, err=%v", swept, err)
	}
	if _, err := store.Admit(ctx, request); !errors.Is(err, admission.ErrReservationReleased) {
		t.Fatalf("recovered attempt could reopen: %v", err)
	}
	if count, err := r.client.Get(ctx, counter).Int64(); err != nil || count != 0 {
		t.Fatalf("recovery refund counter %d, want 0: %v", count, err)
	}
	report, err := store.ReconcileUsage(ctx, 10)
	if err != nil || report.Admitted != 1 || len(report.Rows) != 1 ||
		report.Rows[0].TokenBudget == nil || report.Rows[0].TokenBudget.Version != 1 ||
		report.Rows[0].Outcome != "owner_lost" || report.Rows[0].Prompt.Source != "no_dispatch" {
		t.Fatalf("recovered budget receipt: %+v, %v", report, err)
	}
}
