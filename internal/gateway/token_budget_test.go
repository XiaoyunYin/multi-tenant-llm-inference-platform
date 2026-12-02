package gateway

import (
	"math"
	"net/http"
	"testing"
	"time"

	"multi-tenant-llm-inference-platform/internal/admission"
)

func TestTokenChargeCountsUTF8AndEnforcedOutput(t *testing.T) {
	messages := []message{{Role: "system", Content: "a"}, {Role: "user", Content: "é🙂"}}
	if got, want := tokenCharge(messages, 32), int64(64+64+6+1+64+4+6+32); got != want {
		t.Fatalf("token charge %d, want %d", got, want)
	}
	if got := tokenCharge(messages, math.MaxInt); got != admission.MaxTokenBudget+1 {
		t.Fatalf("unaffordable bound must saturate: %d", got)
	}
}

func TestTokenBudgetAdmissionHTTPMapping(t *testing.T) {
	for _, tc := range []struct {
		decision  admission.Decision
		status    int
		retryable bool
	}{
		{admission.TenantTokenBudgetExceeded, http.StatusTooManyRequests, false},
		{admission.TenantRateLimited, http.StatusTooManyRequests, true},
		{admission.CapacityReportsExpired, http.StatusServiceUnavailable, true},
	} {
		status, retryable := admissionRejection(tc.decision)
		if status != tc.status || retryable != tc.retryable {
			t.Fatalf("%s: got HTTP %d, retryable=%t", tc.decision.Code(), status, retryable)
		}
	}
}

func TestTenantTokenBudgetConfiguration(t *testing.T) {
	spec := TenantSpec{TenantID: "tenant-test", CredentialSHA256: CredentialSHA256(testCredential),
		Models: []string{"test-model"}, MaxRequestBytes: 1024, MaxOutputTokens: 32,
		RequestRateLimit: 10, RateWindowMS: 1000, MaxConcurrent: 4}
	registry, err := NewTenantRegistry([]TenantSpec{spec}, CacheSaltSecret{})
	if err != nil || registry.validateTokenLimits() == nil {
		t.Fatalf("the absent fields must load but refuse enabled token limits: %v", err)
	}
	spec.TokenBudget = 1000
	if _, err := NewTenantRegistry([]TenantSpec{spec}, CacheSaltSecret{}); err == nil {
		t.Fatal("budget without a window was accepted")
	}
	spec.TokenWindowMS = 1200
	registry, err = NewTenantRegistry([]TenantSpec{spec}, CacheSaltSecret{})
	if err != nil || registry.validateTokenLimits() != nil ||
		registry.byTenant[spec.TenantID].TokenWindow != 1200*time.Millisecond {
		t.Fatalf("valid token config did not resolve: %v", err)
	}
}
