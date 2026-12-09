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
        self._cache: dict[str, tuple[ApiKey, float, str | None, int | None]] = {}

    def get(self, incoming_hash: str) -> ApiKey | None:
        entry = self.get_with_version(incoming_hash)
        return entry[0] if entry is not None else None

    def get_with_version(self, incoming_hash: str) -> tuple[ApiKey, str | None] | None:
        if incoming_hash in self._cache:
            api_key, expiry, version, _ = self._cache[incoming_hash]
            if time.time() < expiry:
                return api_key, version
            else:
                del self._cache[incoming_hash]
        return None

    def put(self, incoming_hash: str, api_key: ApiKey, version: str | None = None) -> None:
        if len(self._cache) >= self.maxsize:
            # Evict oldest entry (simple FIFO drop)
            oldest_key = next(iter(self._cache))
            del self._cache[oldest_key]
        key_id = getattr(api_key, "id", None)
        self._cache[incoming_hash] = (api_key, time.time() + self.ttl_seconds, version, key_id)

    def set(self, incoming_hash: str, api_key: ApiKey, version: str | None = None) -> None:
        """Alias for put."""
        self.put(incoming_hash, api_key, version=version)

    def invalidate(self, incoming_hash: str | None = None) -> None:
        if incoming_hash:
            self._cache.pop(incoming_hash, None)
        else:
            self._cache.clear()

    def invalidate_by_id(self, key_id: int) -> None:
        """Invalidate entries matching key_id without touching ORM descriptors."""
        to_delete = [h for h, (_, _, _, cached_id) in self._cache.items() if cached_id == key_id]
        for h in to_delete:
            self._cache.pop(h, None)

    def clear(self) -> None:
        self._cache.clear()


global_auth_cache = AuthKeyCache()
