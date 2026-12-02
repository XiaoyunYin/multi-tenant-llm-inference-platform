local function token_integer(value)
  return string.format('%.0f', value)
end

local function token_window_key(prefix, tenant, start_ms)
  return prefix .. tenant .. ':window:' .. token_integer(start_ms)
end

local function read_token_count(key)
  local raw = redis.call('GET', key)
  if not raw then return nil end
  local count = tonumber(raw)
  if not count or count < 0 or count > 9007199254740991 or count % 1 ~= 0 then
    error('invalid token window counter')
  end
  return count
end

local function write_token_count(key, count, expiry)
  if count < 0 or count > 9007199254740991 then error('token window counter overflow') end
  redis.call('SET', key, token_integer(count), 'PXAT', token_integer(expiry))
end
