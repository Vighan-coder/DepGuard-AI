import time
from collections import defaultdict
from fastapi import HTTPException

_REQUEST_LOG: dict[str, list[float]] = defaultdict(list)


def enforce_rate_limit(client_ip: str, max_requests: int = 5, window_seconds: int = 60) -> None:
    now = time.monotonic()
    cutoff = now - window_seconds

    recent = [ts for ts in _REQUEST_LOG[client_ip] if ts > cutoff]
    if len(recent) >= max_requests:
        raise HTTPException(
            status_code=429,
            detail=f"AI rate limit exceeded ({max_requests} requests per {window_seconds}s). Please try again shortly.",
        )

    recent.append(now)
    _REQUEST_LOG[client_ip] = recent