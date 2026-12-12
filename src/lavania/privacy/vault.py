"""Layer 2 (L2) Keychain-Encrypted Reversible Pseudonymization Vault.

Stores deterministic cross-session pseudonym tokens (e.g., ``[PERSON_0001]``)
backed by SQLite and Fernet + HMAC-SHA256 keys held exclusively in an OS
secret store (macOS Keychain ``com.lavania.vault`` in production, or an
ephemeral in-memory store for isolated unit tests).

Security invariants:
- Encryption (Fernet) and deduplication (HMAC-SHA256) keys NEVER touch disk
  and are NEVER logged.
- L0 hard secrets (API keys, JWTs, Bearer tokens, passwords, OS home paths,
  13-19 digit card numbers, private keys, >=32-char high-entropy blobs) and
  ``[SECRET_REDACTED]`` tokens MUST NEVER enter ``pseudonym_vault``.
- Selective rehydration restores ``medium``-sensitivity entities locally while
  keeping ``high``-sensitivity entities protected by default.
- Irreversible redaction replaces all vault tokens with ``[REDACTED]`` for
  MCP projections and external exports.
- ``raw_text``, ``ciphertext``, and ``local_map`` are NEVER logged.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol, runtime_checkable

from cryptography.fernet import Fernet, InvalidToken

from ..logger import get
from .lfm_pii import (
    DEFAULT_CATEGORY_SENSITIVITY,
    PII_CATEGORIES,
    SENSITIVITY_LEVELS,
    ExtractedEntity,
)

logger = get("lavania.privacy.vault")

SECRET_REDACTED_MASK = "[SECRET_REDACTED]"
IRREVERSIBLE_REDACTED_MASK = "[REDACTED]"

VAULT_FERNET_KEY_NAME = "lavania.vault.fernet_key"
VAULT_HMAC_KEY_NAME = "lavania.vault.hmac_key"

#: Canonical SQLite DDL matching Lavania Master Engineering Spec Section 8.2.
PSEUDONYM_VAULT_DDL = """
CREATE TABLE IF NOT EXISTS pseudonym_vault (
    token TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    sensitivity TEXT NOT NULL,
    text_hmac TEXT NOT NULL UNIQUE,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL
);
""".strip()


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create ``pseudonym_vault`` when runtime schema ownership permits."""
    from ..store import fts

    if fts.is_client_process():
        return
    conn.execute(PSEUDONYM_VAULT_DDL)


_VAULT_TOKEN_RE = re.compile(r"\[(?:PERSON|ORG|PROJECT|ADDRESS|FINANCIAL|CONTACT)_\d{4,}\]")
_PROTECTED_TOKEN_RE = re.compile(
    r"\[(?:SECRET_REDACTED|REDACTED|(?:PERSON|ORG|PROJECT|ADDRESS|FINANCIAL|CONTACT)_\d{4,})\]"
)

# L0 hard-secret defense-in-depth patterns: matches MUST NEVER be stored in pseudonym_vault.
_L0_HARD_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("api_key", re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{16,}")),
    ("api_key", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("api_key", re.compile(r"\bAKIA[0-9A-Z]{12,}")),
    ("api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("api_key", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("token", re.compile(r"(?i)\b(?:bearer|authorization)\s*[:=]?\s+[A-Za-z0-9._\-+/=]{16,}")),
    ("token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    (
        "password",
        re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_\-]?key)\b\s*[:=]\s*\S+"),
    ),
    (
        "password",
        re.compile(r"(?:\u5bc6\u7801|\u53e3\u4ee4|\u5bc6\u94a5)\s*[:\uff1a=]\s*\S+"),
    ),
    # 13-19 digit card or long numeric secret runs (optionally space/dash grouped).
    ("card_or_id", re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")),
    # POSIX and Windows home paths (leaks OS username + local directory layout).
    ("home_path", re.compile(r"/(?:Users|home)/[^/\s]+")),
    ("home_path", re.compile(r"[A-Za-z]:\\Users\\[^\\\s]+")),
    ("home_path", re.compile(r"[A-Za-z]:/Users/[^/\s]+")),
    # High-entropy >=32-char contiguous alphanumeric/base64 blobs mixing letters and digits.
    (
        "high_entropy",
        re.compile(r"\b(?=[A-Za-z0-9+/]*[A-Za-z])(?=[A-Za-z0-9+/]*\d)[A-Za-z0-9+/]{32,}={0,2}"),
    ),
)


class VaultError(RuntimeError):
    """Raised when the pseudonym vault or its underlying secret store fails."""


class VaultKeyError(VaultError):
    """Raised when vault encryption or HMAC keys cannot be loaded or validated."""


@runtime_checkable
class SecretStoreLike(Protocol):
    """Duck-typed protocol compatible with ``platform.protocols.SecretStoreAdapter``."""

    def get_secret(self, key: str) -> bytes | None: ...

    def set_secret(self, key: str, value: bytes) -> None: ...

    def delete_secret(self, key: str) -> bool: ...

    def get_or_create_secret(self, key: str, generator: Callable[[], bytes]) -> bytes: ...


class EphemeralMemorySecretStore:
    """Thread-safe in-memory secret store fallback for standalone unit tests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._store: dict[str, bytes] = {}

    def get_secret(self, key: str) -> bytes | None:
        with self._lock:
            value = self._store.get(key)
            return bytes(value) if value is not None else None

    def set_secret(self, key: str, value: bytes) -> None:
        with self._lock:
            self._store[key] = bytes(value)

    def delete_secret(self, key: str) -> bool:
        with self._lock:
            return self._store.pop(key, None) is not None

    def get_or_create_secret(self, key: str, generator: Callable[[], bytes]) -> bytes:
        with self._lock:
            existing = self._store.get(key)
            if existing is not None:
                return bytes(existing)
            created = bytes(generator())
            self._store[key] = created
            return bytes(created)


def is_l0_hard_secret(value: str) -> bool:
    """Return True if ``value`` matches any irreversible L0 hard-secret shape."""
    if not value:
        return False
    if SECRET_REDACTED_MASK in value:
        return True
    return any(rx.search(value) is not None for _, rx in _L0_HARD_SECRET_PATTERNS)


def normalize_entity_text(text: str) -> str:
    """Normalize entity text for deterministic cross-session HMAC deduplication."""
    return " ".join(text.strip().split()).casefold()


@dataclass(frozen=True)
class PseudonymizeResult:
    """Outcome of an L2 vault pseudonymization pass (never carries raw PII map)."""

    pseudonymized_text: str
    token_count: int
    rejected_secret_count: int
    tokens_used: tuple[str, ...]


@dataclass(frozen=True)
class VaultStats:
    """Aggregate, zero-PII metrics describing ``pseudonym_vault`` contents."""

    total_entries: int
    by_category: dict[str, int]
    by_sensitivity: dict[str, int]


class PseudonymVault:
    """Keychain-encrypted reversible pseudonymization vault backed by SQLite."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        secret_store: SecretStoreLike | None = None,
        *,
        auto_create_table: bool = True,
    ) -> None:
        self._conn = conn
        self._secret_store: SecretStoreLike = (
            secret_store if secret_store is not None else EphemeralMemorySecretStore()
        )
        self._lock = threading.RLock()
        self._fernet: Fernet | None = None
        self._hmac_key: bytes | None = None
        if auto_create_table:
            self.ensure_schema()

    def ensure_schema(self) -> None:
        """Create ``pseudonym_vault`` if it does not yet exist."""
        with self._lock:
            try:
                self._conn.execute(PSEUDONYM_VAULT_DDL)
                self._conn.commit()
            except sqlite3.Error as exc:
                raise VaultError("Failed to initialize pseudonym_vault schema.") from exc

    def _load_keys(self) -> tuple[Fernet, bytes]:
        """Load or provision Fernet and HMAC keys strictly via ``secret_store``."""
        with self._lock:
            if self._fernet is not None and self._hmac_key is not None:
                return self._fernet, self._hmac_key
            try:
                fernet_raw = self._secret_store.get_or_create_secret(
                    VAULT_FERNET_KEY_NAME, Fernet.generate_key
                )
                hmac_raw = self._secret_store.get_or_create_secret(
                    VAULT_HMAC_KEY_NAME, lambda: secrets.token_bytes(32)
                )
            except Exception as exc:
                raise VaultKeyError(
                    "Unable to access vault encryption keys from secret store."
                ) from exc

            if not isinstance(fernet_raw, (bytes, bytearray)) or not fernet_raw:
                raise VaultKeyError("Secret store returned invalid Fernet key material.")
            if not isinstance(hmac_raw, (bytes, bytearray)) or len(hmac_raw) < 16:
                raise VaultKeyError("Secret store returned invalid HMAC key material.")
            try:
                fernet = Fernet(bytes(fernet_raw))
            except Exception as exc:
                raise VaultKeyError("Invalid Fernet key format in secret store.") from exc

            self._fernet = fernet
            self._hmac_key = bytes(hmac_raw)
            return self._fernet, self._hmac_key

    def _compute_hmac(self, category: str, raw_text: str, hmac_key: bytes) -> str:
        normalized = normalize_entity_text(raw_text)
        payload = f"{category}:{normalized}".encode()
        return hmac.new(hmac_key, payload, hashlib.sha256).hexdigest()

    def _next_token_for_category(self, category: str) -> str:
        prefix = f"[{category}_"
        rows = self._conn.execute(
            "SELECT token FROM pseudonym_vault WHERE category = ?",
            (category,),
        ).fetchall()
        max_num = 0
        for (token,) in rows:
            if isinstance(token, str) and token.startswith(prefix) and token.endswith("]"):
                suffix = token[len(prefix) : -1]
                if suffix.isdigit():
                    max_num = max(max_num, int(suffix))
        return f"[{category}_{max_num + 1:04d}]"

    def _get_or_create_token(
        self,
        *,
        raw_text: str,
        category: str,
        sensitivity: str,
        fernet: Fernet,
        hmac_key: bytes,
    ) -> str:
        text_hmac = self._compute_hmac(category, raw_text, hmac_key)
        row = self._conn.execute(
            "SELECT token, sensitivity FROM pseudonym_vault WHERE text_hmac = ?",
            (text_hmac,),
        ).fetchone()
        if row is not None:
            existing_token, existing_sensitivity = str(row[0]), str(row[1])
            if sensitivity == "high" and existing_sensitivity != "high":
                self._conn.execute(
                    "UPDATE pseudonym_vault SET sensitivity = ? WHERE token = ?",
                    ("high", existing_token),
                )
            return existing_token

        token = self._next_token_for_category(category)
        ciphertext = fernet.encrypt(raw_text.encode("utf-8"))
        created_at = datetime.now(UTC).isoformat()
        self._conn.execute(
            """
            INSERT INTO pseudonym_vault (
                token, category, sensitivity, text_hmac, ciphertext, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (token, category, sensitivity, text_hmac, sqlite3.Binary(ciphertext), created_at),
        )
        return token

    def pseudonymize(
        self,
        text: str,
        entities: Sequence[ExtractedEntity | Mapping[str, Any]],
    ) -> PseudonymizeResult:
        """Deterministically replace verified PII spans with stable vault tokens.

        - Spans are replaced in descending length order inside a single pass so
          shorter spans or token names can never corrupt longer replacements.
        - L0 hard secrets and ``[SECRET_REDACTED]`` are strictly rejected from
          vault insertion and masked as ``[SECRET_REDACTED]``.
        """
        if not text:
            return PseudonymizeResult(
                pseudonymized_text=text or "",
                token_count=0,
                rejected_secret_count=0,
                tokens_used=(),
            )

        with self._lock:
            fernet, hmac_key = self._load_keys()
            # Map exact verbatim span -> replacement token (or [SECRET_REDACTED] for L0 secrets).
            replacements: dict[str, str] = {}
            rejected_secrets = 0
            tokens_used: list[str] = []

            # Normalize and sort entities by descending span length for deterministic allocation.
            normalized_items: list[tuple[str, str, str]] = []
            for item in entities:
                if isinstance(item, ExtractedEntity):
                    span_text = item.text
                    category = item.category
                    sensitivity = item.sensitivity
                elif isinstance(item, Mapping):
                    span_text = str(item.get("text") or "")
                    category = str(item.get("category") or "")
                    sensitivity = str(item.get("sensitivity") or "")
                else:
                    continue
                normalized_items.append((span_text, category, sensitivity))

            normalized_items.sort(key=lambda entry: (-len(entry[0]), entry[0], entry[1]))

            try:
                for span_text, category, sensitivity in normalized_items:
                    if not span_text or span_text not in text:
                        continue
                    if _PROTECTED_TOKEN_RE.fullmatch(span_text.strip()):
                        continue
                    if category not in PII_CATEGORIES:
                        continue
                    if sensitivity not in SENSITIVITY_LEVELS:
                        sensitivity = DEFAULT_CATEGORY_SENSITIVITY[category]

                    # Hard invariant: L0 secrets MUST NEVER enter pseudonym_vault.
                    if is_l0_hard_secret(span_text):
                        rejected_secrets += 1
                        replacements[span_text] = SECRET_REDACTED_MASK
                        continue

                    if span_text in replacements:
                        continue

                    token = self._get_or_create_token(
                        raw_text=span_text,
                        category=category,
                        sensitivity=sensitivity,
                        fernet=fernet,
                        hmac_key=hmac_key,
                    )
                    replacements[span_text] = token
                    if token not in tokens_used:
                        tokens_used.append(token)

                self._conn.commit()
            except VaultError:
                self._conn.rollback()
                raise
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise VaultError("Failed to persist pseudonym mappings to SQLite.") from exc

        if not replacements:
            return PseudonymizeResult(
                pseudonymized_text=text,
                token_count=0,
                rejected_secret_count=rejected_secrets,
                tokens_used=(),
            )

        # Single-pass replacement sorted by descending length, while keeping existing
        # [SECRET_REDACTED] / [CATEGORY_NNNN] tokens untouched.
        ordered_spans = sorted(replacements.keys(), key=lambda s: (-len(s), s))
        pattern = re.compile(
            _PROTECTED_TOKEN_RE.pattern + "|" + "|".join(re.escape(span) for span in ordered_spans)
        )

        def _replace(match: re.Match[str]) -> str:
            matched = match.group(0)
            if _PROTECTED_TOKEN_RE.fullmatch(matched):
                return matched
            return replacements[matched]

        pseudonymized = pattern.sub(_replace, text)
        logger.debug(
            "Pseudonymization pass completed",
            extra={
                "token_count": len(tokens_used),
                "rejected_secret_count": rejected_secrets,
            },
        )
        return PseudonymizeResult(
            pseudonymized_text=pseudonymized,
            token_count=len(tokens_used),
            rejected_secret_count=rejected_secrets,
            tokens_used=tuple(tokens_used),
        )

    def rehydrate(
        self,
        text: str,
        *,
        restore_high_sensitivity: bool = False,
    ) -> str:
        """Selectively restore pseudonymized tokens locally.

        Restores ``medium``-sensitivity entities by default and keeps
        ``high``-sensitivity tokens protected unless ``restore_high_sensitivity=True``.
        """
        if not text:
            return text or ""

        found_tokens = sorted(set(_VAULT_TOKEN_RE.findall(text)))
        if not found_tokens:
            return text

        with self._lock:
            fernet, _ = self._load_keys()
            placeholders = ",".join("?" for _ in found_tokens)
            try:
                rows = self._conn.execute(
                    f"SELECT token, sensitivity, ciphertext FROM pseudonym_vault "  # noqa: S608
                    f"WHERE token IN ({placeholders})",
                    found_tokens,
                ).fetchall()
            except sqlite3.Error as exc:
                raise VaultError("Failed to read pseudonym_vault during rehydration.") from exc

            resolved: dict[str, str] = {}
            for token, sensitivity, ciphertext in rows:
                if str(sensitivity) == "high" and not restore_high_sensitivity:
                    continue
                try:
                    raw_bytes = bytes(ciphertext)
                    resolved[str(token)] = fernet.decrypt(raw_bytes).decode("utf-8")
                except (InvalidToken, ValueError, TypeError) as exc:
                    raise VaultKeyError(
                        "Failed to decrypt pseudonym_vault entry with current secret store key."
                    ) from exc

        if not resolved:
            return text

        return _VAULT_TOKEN_RE.sub(lambda m: resolved.get(m.group(0), m.group(0)), text)

    @staticmethod
    def redact_irreversible(text: str) -> str:
        """Replace all vault pseudonym tokens with ``[REDACTED]`` for MCP/export paths."""
        if not text:
            return text or ""
        return _VAULT_TOKEN_RE.sub(IRREVERSIBLE_REDACTED_MASK, text)

    def purge(self) -> int:
        """Delete all rows from ``pseudonym_vault`` and rotate Fernet + HMAC keys."""
        with self._lock:
            try:
                cur = self._conn.execute("DELETE FROM pseudonym_vault")
                deleted = int(cur.rowcount if cur.rowcount is not None else 0)
                self._conn.commit()
            except sqlite3.Error as exc:
                self._conn.rollback()
                raise VaultError("Failed to purge pseudonym_vault rows.") from exc

            try:
                self._secret_store.delete_secret(VAULT_FERNET_KEY_NAME)
                self._secret_store.delete_secret(VAULT_HMAC_KEY_NAME)
                new_fernet_key = Fernet.generate_key()
                new_hmac_key = secrets.token_bytes(32)
                self._secret_store.set_secret(VAULT_FERNET_KEY_NAME, new_fernet_key)
                self._secret_store.set_secret(VAULT_HMAC_KEY_NAME, new_hmac_key)
                self._fernet = Fernet(new_fernet_key)
                self._hmac_key = new_hmac_key
            except Exception as exc:
                self._fernet = None
                self._hmac_key = None
                raise VaultKeyError("Failed to rotate vault keys in secret store.") from exc

            logger.info("Purged pseudonym vault and rotated keys", extra={"deleted_rows": deleted})
            return deleted

    def stats(self) -> VaultStats:
        """Return zero-PII aggregate statistics about ``pseudonym_vault``."""
        with self._lock:
            try:
                total = int(
                    self._conn.execute("SELECT COUNT(*) FROM pseudonym_vault").fetchone()[0]
                )
                cat_rows = self._conn.execute(
                    "SELECT category, COUNT(*) FROM pseudonym_vault GROUP BY category"
                ).fetchall()
                sens_rows = self._conn.execute(
                    "SELECT sensitivity, COUNT(*) FROM pseudonym_vault GROUP BY sensitivity"
                ).fetchall()
            except sqlite3.Error as exc:
                raise VaultError("Failed to query pseudonym_vault statistics.") from exc

        return VaultStats(
            total_entries=total,
            by_category={str(cat): int(count) for cat, count in cat_rows},
            by_sensitivity={str(sens): int(count) for sens, count in sens_rows},
        )
