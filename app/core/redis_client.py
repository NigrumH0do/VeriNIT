"""Cliente Redis 7 (cache por fuente, rate limiting, bloqueos, revocacion de tokens y circuit breaker)."""

from functools import lru_cache
import redis

from app.core.config import get_settings


@lru_cache
def get_redis() -> redis.Redis:
    settings = get_settings()
    return redis.Redis.from_url(
        settings.redis_url,
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=3,
        health_check_interval=30,
    )


def ping_redis() -> bool:
    try:
        return bool(get_redis().ping())
    except Exception:
        return False
