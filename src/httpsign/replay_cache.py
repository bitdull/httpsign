from hashlib import sha256
from heapq import heappop, heappush
from threading import Lock
from time import time
from typing import Protocol


class ReplayCacheExpiredError(ValueError):
    """The nonce claim's acceptance deadline has passed."""


class ReplayCacheFullError(RuntimeError):
    """The cache has no capacity for a new nonce."""


class ReplayCache(Protocol):
    """Backend-independent interface for detecting nonce reuse."""

    def claim(self, key_id: str, nonce: str, *, expires_at: int) -> bool:
        """Atomically register a nonce for a trusted signing identity.

        Return True if the nonce was registered and False if it has already
        been registered and has not expired. The key ID must uniquely and
        consistently identify the trusted signing identity within the cache.

        expires_at is an inclusive UNIX timestamp in seconds: the final second
        during which the signature may be accepted, including clock tolerance.
        The cache must retain the claim at least until that second has elapsed;
        it may retain it longer according to trusted local configuration.
        Raise ReplayCacheExpiredError if the deadline has passed when the
        claim is attempted, without registering the nonce.

        Raise ReplayCacheFullError if capacity is reached and no expired
        entries can be reclaimed. Raise an exception for other failures;
        failure must never be reported as a successful claim.
        """
        ...


# --- Implementations ---


def _cache_key(key_id: str, nonce: str) -> bytes:
    """Return a fixed-size digest of an unambiguously encoded key and nonce."""
    key = key_id.encode("utf-8")
    value = nonce.encode("utf-8")

    return sha256(len(key).to_bytes(8, "big") + key + value).digest()


class InMemoryReplayCache(ReplayCache):
    """Thread-safe replay cache for use within a single process.

    Expired entries are removed on subsequent claims. Instances do not share
    state with one another, with other processes, or across restarts.
    Unexpired entries are never evicted to make room for new claims.
    min_retention specifies an optional minimum retention period in seconds
    from the initial claim, without shortening the supplied expiration.
    The default is 60 seconds; zero disables the minimum.
    """

    def __init__(self, *, max_entries: int = 100_000, min_retention: int = 60) -> None:
        if type(max_entries) is not int:
            raise TypeError("max_entries must be an integer")
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")

        if type(min_retention) is not int:
            raise TypeError("min_retention must be an integer")
        if min_retention < 0:
            raise ValueError("min_retention must be non-negative")

        self._max_entries = max_entries
        self._min_retention = min_retention
        self._lock = Lock()
        self._claimed: set[bytes] = set()
        self._expirations: list[tuple[int, bytes]] = []

    def claim(self, key_id: str, nonce: str, *, expires_at: int) -> bool:
        if not isinstance(key_id, str) or not isinstance(nonce, str):
            raise TypeError("key_id and nonce must be strings")
        if type(expires_at) is not int:
            raise TypeError("expires_at must be an integer")

        key = _cache_key(key_id, nonce)

        with self._lock:
            now = int(time())

            if expires_at < now:
                raise ReplayCacheExpiredError("expires_at must not be in the past")

            # An entry remains valid throughout its final acceptance second.
            while self._expirations and self._expirations[0][0] < now:
                _, expired_key = heappop(self._expirations)
                self._claimed.remove(expired_key)

            if key in self._claimed:
                return False

            if len(self._claimed) >= self._max_entries:
                raise ReplayCacheFullError("Replay cache capacity reached")

            expires_at = max(expires_at, now + self._min_retention)
            self._claimed.add(key)
            heappush(self._expirations, (expires_at, key))
            return True
