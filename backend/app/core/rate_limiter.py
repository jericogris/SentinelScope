"""
Rate Limiter for SentinelScope Authentication Endpoints
Implements an in-memory sliding window rate limiter to protect against brute-force attacks and credential stuffing.
"""
import time
from typing import Dict, List
from collections import defaultdict
from fastapi import HTTPException, status
import threading


class SlidingWindowRateLimiter:
    """Thread-safe sliding window rate limiter."""

    def __init__(self):
        self._attempts: Dict[str, List[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def is_rate_limited(self, key: str, max_attempts: int = 5, window_seconds: int = 60) -> bool:
        """Checks if key has exceeded max attempts in the sliding window."""
        now = time.time()
        with self._lock:
            # Filter attempts older than the window
            attempts = [t for t in self._attempts[key] if now - t < window_seconds]
            self._attempts[key] = attempts
            return len(attempts) >= max_attempts

    def record_attempt(self, key: str, window_seconds: int = 60) -> int:
        """Records an attempt and returns total count in the current window."""
        now = time.time()
        with self._lock:
            attempts = [t for t in self._attempts[key] if now - t < window_seconds]
            attempts.append(now)
            self._attempts[key] = attempts
            return len(attempts)

    def reset(self, key: str) -> None:
        """Clears all recorded attempts for key upon successful authentication."""
        with self._lock:
            if key in self._attempts:
                del self._attempts[key]


# Global rate limiter instance
login_rate_limiter = SlidingWindowRateLimiter()


def check_login_rate_limit(identifier: str, max_attempts: int = 5, window_seconds: int = 60) -> None:
    """
    Checks if login rate limit is exceeded for the identifier (IP address or email).
    Raises HTTP 429 Too Many Requests if limit is breached.
    """
    if login_rate_limiter.is_rate_limited(identifier, max_attempts=max_attempts, window_seconds=window_seconds):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": str(window_seconds)},
        )
