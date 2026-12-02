package gateway

import (
	"net/http"

	"multi-tenant-llm-inference-platform/internal/admission"
)

// Byte-fallback prompt bound for the supported text-message templates.
// Allow framing per message and for the fixed system/generation suffixes.
func tokenCharge(messages []message, maxTokens int) int64 {
	const ceiling = admission.MaxTokenBudget + 1
	charge := min(int64(maxTokens), ceiling) + 64
	for _, message := range messages {
		charge += min(int64(len(message.Content)), ceiling) + int64(len(message.Role)) + 64
		if charge >= ceiling {
			return ceiling
		}
	}
	return min(charge, ceiling)
}

func admissionRejection(decision admission.Decision) (status int, retryable bool) {
	if decision == admission.CapacityReportsExpired {
		return http.StatusServiceUnavailable, true
	}
	return http.StatusTooManyRequests, decision != admission.TenantTokenBudgetExceeded
}
