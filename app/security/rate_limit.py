"""Rate limiting distribuido con ventana deslizante en Redis Sorted Sets (RNF-08)."""

from __future__ import annotations

import logging
import secrets

from app.auth.tokens import auth_clock
from app.core.redis_client import get_redis

logger = logging.getLogger("verinit.security.rate_limit")

_RL_PREFIX = "rl:"

# Script Lua atomico en Redis: poda ventana, valida limite, inserta evento y actualiza TTL.
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local window_start = now - window

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after = math.ceil(window)
    if oldest and #oldest >= 2 then
        retry_after = math.ceil((tonumber(oldest[2]) + window) - now)
        if retry_after < 1 then
            retry_after = 1
        end
    end
    return {0, retry_after}
end

redis.call('ZADD', key, now, member)
local ttl = math.ceil(window) + 5
if ttl < 1 then
    ttl = 1
end
redis.call('EXPIRE', key, ttl)
return {1, 0}
"""


def check_rate_limit(
    bucket: str,
    key: str,
    limit: int,
    window_seconds: int,
) -> tuple[bool, int]:
    """Aplica rate limiting por ventana deslizante en Redis y retorna `(allowed, retry_after_seconds)`."""
    safe_limit = max(0, int(limit))
    safe_window = max(1, int(window_seconds))
    if safe_limit == 0:
        return False, safe_window

    redis_key = f"{_RL_PREFIX}{bucket}:{key}"
    now = auth_clock.now().timestamp()
    member = f"{now:.6f}:{secrets.token_hex(6)}"

    try:
        result = get_redis().eval(
            _SLIDING_WINDOW_LUA,
            1,
            redis_key,
            f"{now:.6f}",
            str(safe_window),
            str(safe_limit),
            member,
        )
        allowed = bool(int(result[0]))
        retry_after = int(result[1])
        return allowed, max(0, retry_after)
    except Exception as exc:
        logger.error(
            "Error al evaluar rate limit en Redis (fail-secure): %s",
            exc.__class__.__name__,
        )
        return False, safe_window


def reset_rate_limits_for_testing() -> None:
    """Elimina todas las llaves `rl:*` en Redis para aislar casos de prueba."""
    try:
        r = get_redis()
        keys = list(r.scan_iter(match=f"{_RL_PREFIX}*"))
        if keys:
            r.delete(*keys)
    except Exception as exc:
        logger.warning("No se pudo limpiar llaves de rate limit en Redis: %s", exc.__class__.__name__)


class RateLimiter:
    """Fachada orientada a objetos sobre `check_rate_limit` y `reset_rate_limits_for_testing`."""

    def check(self, bucket: str, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        return check_rate_limit(bucket, key, limit, window_seconds)

    def reset(self) -> None:
        reset_rate_limits_for_testing()


rate_limiter = RateLimiter()
