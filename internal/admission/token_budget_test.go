package admission

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestTokenLimitsOffUsesByteIdenticalAdmissionScript(t *testing.T) {
	// Both exact sources from Round 500's commit, before token limits.
	for _, tc := range []struct {
		metering bool
		hash     string
	}{
		{false, "8a07f5c4148548e773bd769a9611ea3f3fc3b930adb2669bf0cbfc1ab3c0d745"},
		{true, "e8dd1ff93827f7bc7024c9f7523caff9e964c0f5cdaf2e325216adda081fb27d"},
	} {
		source, err := admissionSourceForConfig(RedisConfig{Metering: tc.metering})
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(source))); got != tc.hash {
			t.Fatalf("token limits off, metering=%t: source changed to %s", tc.metering, got)
		}
	}
}

func TestTokenWindowNamespaceAndSource(t *testing.T) {
	store := &RedisCoordinator{keyPrefix: "test:{admission}:", config: RedisConfig{TokenLimits: true}}
	if got := store.tokenKeyPrefix(); got != "test:{admission}:token:" || store.usageKeys()[10] != got {
		t.Fatalf("grant and settlement prefixes do not resolve to the same Redis slot: %q", got)
	}
	source, err := admissionSourceForConfig(RedisConfig{Metering: true, TokenLimits: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, witness := range []string{
		"return prefix .. tenant .. ':window:' .. token_integer(start_ms)",
		"token_window_key(KEYS[17], tenant, start_ms)",
		"local start_ms = now_ms - now_ms % window",
		"global_config = global_config .. '|metered|token_budget_v1|' .. ARGV[23]",
		"tenant_config = tenant_config .. '|' .. ARGV[24] .. '|' .. ARGV[25]",
	} {
		if strings.Count(source, witness) != 1 {
			t.Fatalf("missing or duplicated token source binding %q", witness)
		}
	}
	if strings.Contains(source, "redis.call('PEXPIRE', KEYS[6]") ||
		strings.Index(source, "write_token_count(window_key, used + charge") > strings.Index(source, "local usage_deadline =") {
		t.Fatal("the token config must persist and the reservation must precede the grant journal")
	}
}

func TestTokenAdmissionCompositionRejectsAnchorDrift(t *testing.T) {
	baseline := admissionSource(true)
	const target = "  if not prior_usage then"
	for _, tc := range []struct {
		name, source, witness string
	}{
		{"missing", strings.Replace(baseline, target, "  if prior_usage == nil then", 1), "appears 0 times"},
		{"duplicate", baseline + "\n" + target, "appears 2 times"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, err := composeTokenAdmission(tc.source)
			if source != "" || err == nil || !strings.Contains(err.Error(), tc.witness) {
				t.Fatalf("expected an empty, refused composition: %v", err)
			}
		})
	}
}

func TestTokenEnabledAdmissionSourceHash(t *testing.T) {
	const baseline = "5494d796a42336662765807d1906578c454ad37c83ba872924cddae8fdc8c7bf"
	source, err := admissionSourceForConfig(RedisConfig{Metering: true, TokenLimits: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256([]byte(source))); got != baseline {
		t.Fatalf("token-enabled admission source changed to %s", got)
	}
}
