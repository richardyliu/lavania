"""macOS Keychain secret store backed by ``/usr/bin/security``.

Secret payloads are base64-encoded before writing to the login Keychain so
arbitrary binary keys (Fernet, HMAC-SHA256) round-trip cleanly without UTF-8 or
NUL-byte truncation. Secret values are never logged or embedded in exceptions.
"""

from __future__ import annotations

import base64
import binascii
import subprocess
import threading
from collections.abc import Callable

from ...paths import KEYCHAIN_SERVICE
from ..errors import PlatformNotSupportedError

_SECURITY_BIN = "/usr/bin/security"
_ERR_SEC_ITEM_NOT_FOUND = 44
_KEYCHAIN_TIMEOUT_SECONDS = 15.0


class MacKeychainSecretStore:
    """macOS Keychain implementation of :class:`SecretStoreAdapter`."""

    def __init__(self, service: str = KEYCHAIN_SERVICE) -> None:
        if not isinstance(service, str) or not service.strip():
            raise ValueError("Keychain service name must be a non-empty string")
        self._service = service
        self._lock = threading.RLock()

    @property
    def service(self) -> str:
        """Keychain service identifier (default ``com.lavania.vault``)."""
        return self._service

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

    def _run_security(
        self, args: list[str], *, action: str, key: str
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [_SECURITY_BIN, *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=_KEYCHAIN_TIMEOUT_SECONDS,
            )
        except FileNotFoundError as exc:
            raise PlatformNotSupportedError(
                "macOS Keychain (/usr/bin/security) is only available on macOS."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"macOS Keychain {action} timed out for key {key!r} under service {self._service!r}"
            ) from exc
        except OSError as exc:
            raise RuntimeError(
                f"macOS Keychain {action} failed to execute for key {key!r}: {exc}"
            ) from exc

    def get_secret(self, key: str) -> bytes | None:
        """Retrieve secret bytes for ``key`` from macOS Keychain, or None if absent."""
        validated = self._validate_key(key)
        result = self._run_security(
            ["find-generic-password", "-s", self._service, "-a", validated, "-w"],
            action="lookup",
            key=validated,
        )
        if result.returncode == _ERR_SEC_ITEM_NOT_FOUND:
            return None
        if result.returncode != 0:
            raise RuntimeError(
                f"macOS Keychain lookup failed for key {validated!r} "
                f"(exit code {result.returncode})"
            )
        raw = result.stdout.strip()
        if not raw:
            return b""
        try:
            return base64.b64decode(raw.encode("ascii"), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise RuntimeError(
                f"macOS Keychain entry for key {validated!r} is not valid base64 secret data"
            ) from exc

    def set_secret(self, key: str, value: bytes) -> None:
        """Store or update secret bytes for ``key`` in macOS Keychain."""
        validated = self._validate_key(key)
        payload = self._validate_value(value)
        encoded = base64.b64encode(payload).decode("ascii")
        result = self._run_security(
            ["add-generic-password", "-U", "-s", self._service, "-a", validated, "-w", encoded],
            action="store",
            key=validated,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"macOS Keychain store failed for key {validated!r} (exit code {result.returncode})"
            )

    def delete_secret(self, key: str) -> bool:
        """Delete ``key`` from macOS Keychain. Return True if removed, False if absent."""
        validated = self._validate_key(key)
        result = self._run_security(
            ["delete-generic-password", "-s", self._service, "-a", validated],
            action="delete",
            key=validated,
        )
        if result.returncode == 0:
            return True
        if result.returncode == _ERR_SEC_ITEM_NOT_FOUND:
            return False
        raise RuntimeError(
            f"macOS Keychain delete failed for key {validated!r} (exit code {result.returncode})"
        )

    def get_or_create_secret(self, key: str, generator: Callable[[], bytes]) -> bytes:
        """Return existing Keychain secret for ``key``, or generate, store, and return it."""
        validated = self._validate_key(key)
        with self._lock:
            existing = self.get_secret(validated)
            if existing is not None:
                return existing
            created = self._validate_value(generator())
            self.set_secret(validated, created)
            return created

    def __repr__(self) -> str:
        return f"MacKeychainSecretStore(service={self._service!r})"
