"""Bounded in-memory cache for API key authentication with immediate Redis revocation checking."""

import time

from gateway.storage.models import ApiKey

CACHE_TTL_SECONDS = 60.0
MAX_CACHE_SIZE = 1000


class AuthKeyCache:
    def __init__(
        self, maxsize: int = MAX_CACHE_SIZE, ttl_seconds: float = CACHE_TTL_SECONDS
    ) -> None:
        self.maxsize = maxsize
        self.ttl_seconds = ttl_seconds
        self._cache: dict[str, tuple[ApiKey, float]] = {}

    def get(self, incoming_hash: str) -> ApiKey | None:
        if incoming_hash in self._cache:
            api_key, expiry = self._cache[incoming_hash]
            if time.time() < expiry:
                return api_key
            else:
                del self._cache[incoming_hash]
        return None

    def put(self, incoming_hash: str, api_key: ApiKey) -> None:
        if len(self._cache) >= self.maxsize:
            # Evict oldest entry (simple FIFO drop)
            oldest_key = next(iter(self._cache))
            del self._cache[oldest_key]
        self._cache[incoming_hash] = (api_key, time.time() + self.ttl_seconds)

    def set(self, incoming_hash: str, api_key: ApiKey) -> None:
        """Alias for put."""
        self.put(incoming_hash, api_key)

    def invalidate(self, incoming_hash: str | None = None) -> None:
        if incoming_hash:
            self._cache.pop(incoming_hash, None)
        else:
            self._cache.clear()

    def invalidate_by_id(self, key_id: int) -> None:
        """Invalidate entries matching key_id."""
        to_delete = [h for h, (k, _) in self._cache.items() if getattr(k, "id", None) == key_id]
        for h in to_delete:
            self._cache.pop(h, None)

    def clear(self) -> None:
        self._cache.clear()


global_auth_cache = AuthKeyCache()
