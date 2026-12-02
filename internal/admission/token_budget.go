package admission

import (
	_ "embed"
	"fmt"
	"strings"
	"time"
)

const MaxTokenBudget = 1<<31 - 1

func ValidTokenLimit(budget int64, window time.Duration) bool {
	return budget > 0 && budget <= MaxTokenBudget &&
		window >= time.Millisecond && window <= 24*time.Hour && window%time.Millisecond == 0
}

func (c *RedisCoordinator) TokenLimitsEnabled() bool { return c.config.TokenLimits }

func (c *RedisCoordinator) tokenKeyPrefix() string { return c.keyPrefix + "token:" }

//go:embed scripts/token_window.lua
var tokenWindowLua string

//go:embed scripts/token_reserve.lua
var tokenReserveLua string

func admissionSourceForConfig(config RedisConfig) (string, error) {
	if !config.TokenLimits {
		return admissionSource(config.Metering), nil
	}
	source, err := checkedAdmissionReplace(admitLua, meteringReplacements)
	if err != nil {
		return "", fmt.Errorf("compose metering for token limits: %w", err)
	}
	return composeTokenAdmission(source)
}

func composeTokenAdmission(source string) (string, error) {
	replacements := []string{
		"global_config = global_config .. '|metered'", "global_config = global_config .. '|metered|token_budget_v1|' .. ARGV[23]",
		"local reservation_state = redis.call('GET', KEYS[1])", "local reservation_state = redis.call('GET', KEYS[1])\nlocal budget_open = redis.call('HGET', KEYS[17] .. 'open', ARGV[2])",
		"redis.call('SETNX', KEYS[6], tenant_config)\nredis.call('PEXPIRE', KEYS[6], ARGV[9])", "tenant_config = tenant_config .. '|' .. ARGV[24] .. '|' .. ARGV[25]\nredis.call('SETNX', KEYS[6], tenant_config)",
		"redis.call('PEXPIRE', KEYS[6], ARGV[9])\nredis.call('PEXPIRE', KEYS[2], ARGV[9])", "redis.call('PEXPIRE', KEYS[2], ARGV[9])",
		"  if not prior_usage then", "  if not budget_open then return {'released', 0, 0} end\n  if cjson.decode(budget_open).reserved ~= tonumber(ARGV[26]) then return {'config_mismatch', 0, 0} end\n  if not prior_usage then",
		"local usage_deadline = ", tokenReserveLua + "\nlocal usage_deadline = ",
	}
	composed, err := checkedAdmissionReplace(source, replacements)
	if err != nil {
		return "", fmt.Errorf("compose token limits: %w", err)
	}
	return tokenWindowLua + "\n" + composed, nil
}

func checkedAdmissionReplace(source string, replacements []string) (string, error) {
	for i := 0; i < len(replacements); i += 2 {
		if count := strings.Count(source, replacements[i]); count != 1 {
			return "", fmt.Errorf("admission replacement target %q appears %d times, want 1", replacements[i], count)
		}
	}
	return strings.NewReplacer(replacements...).Replace(source), nil
}

// TokenSettlement is the budget disposition of a particular usage-ledger version.
type TokenSettlement struct {
	WindowStartMS   int64 `json:"window_start_ms"`
	WindowEndMS     int64 `json:"window_end_ms"`
	CounterExpiryMS int64 `json:"counter_expiry_ms"`
	Reserved        int64 `json:"reserved"`
	Accounted       int64 `json:"accounted"`
	Debt            int64 `json:"debt"`
	Version         int   `json:"version"`
}
