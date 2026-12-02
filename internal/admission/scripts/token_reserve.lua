if budget_open then return {'config_mismatch', 0, 0} end
local limit, window, charge = tonumber(ARGV[24]), tonumber(ARGV[25]), tonumber(ARGV[26])
local tenant = string.match(ARGV[2], '^([^:]+):')
local start_ms = now_ms - now_ms % window
local window_end = start_ms + window
local window_key = token_window_key(KEYS[17], tenant, start_ms)
local used = read_token_count(window_key) or 0
if charge > limit - used then return result('tenant_token_budget_exceeded', 0, 0) end
-- The last grant in this window can be corrected through its deadline plus
-- 24 hours. Include the owner-lost grace and keep the expiry fixed on writes.
local counter_expiry = window_end + tonumber(ARGV[7]) + 86460000
local grant = cjson.encode({
  window_start_ms = start_ms, window_end_ms = window_end, counter_expiry_ms = counter_expiry,
  reserved = charge, accounted = charge, debt = 0, version = 0
})
write_token_count(window_key, used + charge, counter_expiry)
redis.call('HSET', KEYS[17] .. 'open', ARGV[2], grant)
