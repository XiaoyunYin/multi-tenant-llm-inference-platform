-- KEYS[11] is present only when the coordinator enables token budgeting.
local function prepare_token_settlement(key, row, previous)
  local prefix = KEYS[11]
  if not prefix then return true end
  local budget
  if previous then
    budget = previous.token_budget
  else
    local grant = redis.call('HGET', prefix .. 'open', key)
    budget = grant and cjson.decode(grant)
  end
  if not budget or budget.version ~= row.version - 1 then return false end

  local accounted = budget.reserved
  local point = row.checkpoint
  if not row.dispatch_intent then
    accounted = 0
  elseif point and point.runtime then
    local observed = point.runtime.prompt + point.runtime.completion
    if row.prompt.classification == 'exact' and row.completion.classification == 'exact' then
      accounted = observed
    else
      accounted = math.max(budget.reserved, observed)
    end
  end
  -- A less conclusive correction must not refund a previously recorded excess.
  if previous and (row.prompt.classification ~= 'exact' or row.completion.classification ~= 'exact') then
    accounted = math.max(accounted, budget.accounted)
  end
  local counter = token_window_key(prefix, row.tenant_id, budget.window_start_ms)
  local current = read_token_count(counter)
  if not current and store_time_ms() < budget.counter_expiry_ms then
    error('missing original token window counter')
  end
  local delta = accounted - budget.accounted
  row.token_budget = {
    window_start_ms = budget.window_start_ms, window_end_ms = budget.window_end_ms,
    counter_expiry_ms = budget.counter_expiry_ms, reserved = budget.reserved,
    accounted = accounted, debt = math.max(0, accounted - budget.reserved), version = row.version
  }
  return true, current and {key = counter, count = current + delta, expiry = budget.counter_expiry_ms}
end

local function apply_token_settlement(key, row, adjustment, clear_open)
  if adjustment then write_token_count(adjustment.key, adjustment.count, adjustment.expiry) end
  redis.call('HSET', KEYS[4], key, row)
  if KEYS[11] and clear_open then redis.call('HDEL', KEYS[11] .. 'open', key) end
end
