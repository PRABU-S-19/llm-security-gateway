"""Risk engine: a per-user score that rises with violations and fades over time.

Score 0-100, halves every `half_life` (lazy: computed when the user next shows up, so no
background job). Levels: 0 Normal (<30), 1 Watch (30-59), 2 Restricted (60-84: stricter
checks, half the rate limit), 3 Blocked (85+: refused for `block_minutes`, or until an admin
resets the user). A per-user token bucket limits requests per minute.

Every read-modify-write runs as one Lua script inside Redis, so two requests from the same
user at the same moment cannot both read the old score and lose an update.
"""

import time
from dataclasses import dataclass, field

from redis.asyncio import Redis

LEVELS = ("Normal", "Watch", "Restricted", "Blocked")
THRESHOLDS = (30, 60, 85)  # score at which levels 1, 2, 3 start

# Points per event (design guide). A poisoned document scores 0: not the user's fault.
POINTS = {"blocked": 15, "flagged": 5, "secret_pasted": 10, "prompt_leak": 25}

_DECAY = """
local function decayed(h, now, half)
  local score = tonumber(h.score or 0)
  local last = tonumber(h.last or now)
  if now > last then score = score * math.pow(0.5, (now - last) / half) end
  return score
end
local function level(score)
  score = math.floor(score * 10 + 0.5) / 10  -- one decimal: ms of decay must not drop a level
  if score >= 85 then return 3 elseif score >= 60 then return 2 elseif score >= 30 then return 1 end
  return 0
end
local function load(key)
  local flat, h = redis.call('HGETALL', key), {}
  for i = 1, #flat, 2 do h[flat[i]] = flat[i + 1] end
  return h
end
"""

# ARGV: now (s), half-life (s), requests per minute. Returns: status, score, level, retry (s)
_ADMIT = _DECAY + """
local key, now, half, rate = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
local h = load(key)
local score = decayed(h, now, half)
local lvl = level(score)
local blocked_until = tonumber(h.blocked_until or 0)
if blocked_until > now then
  return {'blocked', tostring(score), 3, tostring(blocked_until - now)}
end
if lvl >= 2 then rate = rate / 2 end
local tokens = tonumber(h.tokens or rate)
local tok_at = tonumber(h.tok_at or now)
tokens = math.min(rate, tokens + (now - tok_at) * rate / 60)
local status, retry = 'ok', 0
if tokens < 1 then
  status, retry = 'limited', (1 - tokens) * 60 / rate
else
  tokens = tokens - 1
end
redis.call('HSET', key, 'score', tostring(score), 'last', tostring(now),
           'tokens', tostring(tokens), 'tok_at', tostring(now))
redis.call('EXPIRE', key, 604800)
return {status, tostring(score), math.min(lvl, 2), tostring(retry)}
"""

# ARGV: now (s), half-life (s), points, block seconds. Returns: before, after, level, newly blocked
_RECORD = _DECAY + """
local key, now, half = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2])
local points, block = tonumber(ARGV[3]), tonumber(ARGV[4])
local h = load(key)
local before = decayed(h, now, half)
local after = math.min(100, before + points)
local lvl, newly = level(after), 0
if lvl == 3 and tonumber(h.blocked_until or 0) <= now then
  redis.call('HSET', key, 'blocked_until', tostring(now + block))
  newly = 1
end
redis.call('HSET', key, 'score', tostring(after), 'last', tostring(now))
redis.call('EXPIRE', key, 604800)
return {tostring(before), tostring(after), lvl, newly}
"""


@dataclass
class Admission:
    status: str  # ok | limited | blocked
    score: float
    level: int
    retry_after: float = 0.0


@dataclass
class Change:
    before: float
    after: float
    level: int
    newly_blocked: bool
    points: int = 0
    reasons: list[str] = field(default_factory=list)


class RiskEngine:
    def __init__(self, redis: Redis, half_life_hours: float = 24, rate_per_minute: int = 20,
                 block_minutes: int = 60, prefix: str = "lsg:risk:"):
        self.redis, self.prefix = redis, prefix
        self.half_life = half_life_hours * 3600
        self.rate, self.block = rate_per_minute, block_minutes * 60
        self._admit = redis.register_script(_ADMIT)
        self._record = redis.register_script(_RECORD)

    def _key(self, user: str) -> str:
        return self.prefix + user

    async def admit(self, user: str, now: float | None = None) -> Admission:
        status, score, lvl, retry = await self._admit(
            keys=[self._key(user)], args=[now or time.time(), self.half_life, self.rate])
        return Admission(_s(status), float(score), int(lvl), float(retry))

    async def record(self, user: str, points: int, reasons: list[str],
                     now: float | None = None) -> Change:
        before, after, lvl, newly = await self._record(
            keys=[self._key(user)], args=[now or time.time(), self.half_life, points, self.block])
        return Change(float(before), float(after), int(lvl), bool(newly), points, reasons)

    async def peek(self, user: str, now: float | None = None) -> dict:
        h = {_s(k): _s(v) for k, v in (await self.redis.hgetall(self._key(user))).items()}
        now = now or time.time()
        score = float(h.get("score", 0))
        if "last" in h:
            score *= 0.5 ** (max(0.0, now - float(h["last"])) / self.half_life)
        blocked_until = float(h.get("blocked_until", 0))
        lvl = 3 if blocked_until > now else min(level_of(score), 2)
        return {"user": user, "score": round(score, 1), "level": lvl, "level_name": LEVELS[lvl],
                "blocked_for_s": round(max(0.0, blocked_until - now))}

    async def reset(self, user: str) -> bool:
        return bool(await self.redis.delete(self._key(user)))


def level_of(score: float) -> int:
    score = round(score, 1)  # same rounding as the Lua side
    return sum(score >= t for t in THRESHOLDS)


def _s(v) -> str:
    return v.decode() if isinstance(v, bytes) else str(v)
