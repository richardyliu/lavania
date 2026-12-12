"""In-memory SecretStoreAdapter implementation for offline tests and ephemeral runs."""

from __future__ import annotations

import threading
from collections.abc import Callable


class MemorySecretStore:
    """Thread-safe in-memory secret store satisfying :class:`SecretStoreAdapter`.

    Intended for offline unit tests and ephemeral in-memory privacy vault runs.
    Secret values are never persisted to disk and never exposed in ``repr()``.
    """

    def __init__(self, initial: dict[str, bytes] | None = None) -> None:
        self._lock = threading.RLock()
        self._secrets: dict[str, bytes] = {}
        if initial:
            for key, value in initial.items():
                self.set_secret(key, value)

    @staticmethod
    def _validate_key(key: str) -> str:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("Secret key must be a non-empty string")
        return key

    @staticmethod
    def _validate_value(value: bytes) -> bytes:
        if not isinstance(value, (bytes, bytearray)):
            raise TypeError("Secret value must be bytes")
        return bytes(value)

    def get_secret(self, key: str) -> bytes | None:
        validated = self._validate_key(key)
        with self._lock:
            return self._secrets.get(validated)

    def set_secret(self, key: str, value: bytes) -> None:
        validated = self._validate_key(key)
        payload = self._validate_value(value)
        with self._lock:
            self._secrets[validated] = payload

    def delete_secret(self, key: str) -> bool:
        validated = self._validate_key(key)
        with self._lock:
            return self._secrets.pop(validated, None) is not None

    def get_or_create_secret(self, key: str, generator: Callable[[], bytes]) -> bytes:
        validated = self._validate_key(key)
        with self._lock:
            existing = self._secrets.get(validated)
            if existing is not None:
                return existing
            created = self._validate_value(generator())
            self._secrets[validated] = created
            return created

    def clear(self) -> None:
        """Remove all secrets stored in memory."""
        with self._lock:
            self._secrets.clear()

    def keys(self) -> list[str]:
        """Return stored secret key names (never secret values)."""
        with self._lock:
            return sorted(self._secrets.keys())

    def __repr__(self) -> str:
        with self._lock:
            count = len(self._secrets)
        return f"MemorySecretStore(count={count})"
