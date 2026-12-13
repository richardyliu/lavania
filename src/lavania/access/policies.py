"""Scoped MCP agent access policies and token authentication (WP-9 Pillar 1).

Stores revocable per-agent access policies in SQLite. Scoped bearer tokens
use the ``lv_agt_`` prefix and are persisted strictly as SHA-256 hex digests;
plaintext tokens are returned once at issuance and are never logged or stored.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ..logger import get
from ..store import fts

logger = get("lavania.access.policies")

VALID_DOMAINS: tuple[str, ...] = (
    "work",
    "personal",
    "calendar",
    "health",
    "playbooks",
    "raw_captures",
)
VALID_STATUSES: tuple[str, ...] = ("active", "paused", "revoked")
VALID_KNOCK_POLICIES: tuple[str, ...] = ("knock", "auto_deny", "auto_allow")
TOKEN_PREFIX: str = "lv_agt_"

_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_UNSET: Any = object()

_ACCESS_CONTROL_DDL_STATEMENTS: tuple[str, ...] = (
    """
CREATE TABLE IF NOT EXISTS agent_access_policies (
    agent_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    token_hash TEXT UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    allowed_domains_json TEXT NOT NULL,
    allow_receipts INTEGER NOT NULL DEFAULT 1,
    allow_writes INTEGER NOT NULL DEFAULT 0,
    max_lookback_days INTEGER,
    knock_policy TEXT NOT NULL DEFAULT 'knock',
    expires_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
""".strip(),
    """
CREATE TABLE IF NOT EXISTS knock_requests (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    requested_domain TEXT NOT NULL,
    query_preview TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT
)
""".strip(),
    """
CREATE TABLE IF NOT EXISTS agent_access_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    domain TEXT NOT NULL,
    decision TEXT NOT NULL,
    knock_id TEXT,
    detail TEXT
)
""".strip(),
    """
CREATE INDEX IF NOT EXISTS idx_agent_access_audit_ts ON agent_access_audit(timestamp DESC)
""".strip(),
)

#: Canonical SQLite DDL for WP-9 scoped MCP access control, knocks, and audit trail.
ACCESS_CONTROL_DDL: str = ";\n\n".join(_ACCESS_CONTROL_DDL_STATEMENTS) + ";"

DEFAULT_POLICY_PRESETS: dict[str, dict[str, Any]] = {
    "claude-code": {
        "display_name": "Claude Code",
        "allowed_domains": ["work", "playbooks", "raw_captures"],
        "allow_receipts": True,
        "allow_writes": True,
        "max_lookback_days": 30,
        "knock_policy": "knock",
        "status": "active",
    },
    "codex": {
        "display_name": "Codex",
        "allowed_domains": ["work", "playbooks", "raw_captures"],
        "allow_receipts": True,
        "allow_writes": True,
        "max_lookback_days": 30,
        "knock_policy": "knock",
        "status": "active",
    },
    "cursor-agent": {
        "display_name": "Cursor Agent",
        "allowed_domains": ["work", "playbooks"],
        "allow_receipts": True,
        "allow_writes": False,
        "max_lookback_days": 14,
        "knock_policy": "knock",
        "status": "active",
    },
    "claude-desktop": {
        "display_name": "Claude Desktop",
        "allowed_domains": ["work", "personal", "calendar", "playbooks"],
        "allow_receipts": True,
        "allow_writes": False,
        "max_lookback_days": 90,
        "knock_policy": "knock",
        "status": "active",
    },
    "opencode": {
        "display_name": "OpenCode",
        "allowed_domains": ["work", "playbooks"],
        "allow_receipts": True,
        "allow_writes": False,
        "max_lookback_days": 30,
        "knock_policy": "knock",
        "status": "active",
    },
}

_POLICY_SELECT_COLUMNS = (
    "agent_id, display_name, token_hash, status, allowed_domains_json, "
    "allow_receipts, allow_writes, max_lookback_days, knock_policy, "
    "expires_at, last_used_at, created_at, updated_at"
)


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601."""
    return utc_now().isoformat()


def parse_iso_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp into an aware UTC datetime, or None if invalid."""
    if not value:
        return None
    normalized = value.strip()
    if not normalized:
        return None
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create access policy, knock request, and audit tables when running as DB owner."""
    if fts.is_client_process():
        return
    for statement in _ACCESS_CONTROL_DDL_STATEMENTS:
        conn.execute(statement)


def _validate_agent_id(agent_id: str) -> str:
    if not isinstance(agent_id, str):
        raise ValueError("agent_id must be a string")
    cleaned = agent_id.strip()
    if not cleaned or not _AGENT_ID_RE.match(cleaned):
        raise ValueError("agent_id must be 1-64 characters using letters, digits, '.', '_' or '-'")
    return cleaned


def _validate_domains(domains: Iterable[str]) -> list[str]:
    if isinstance(domains, str):
        raise ValueError("allowed_domains must be a list of domain names")
    seen: set[str] = set()
    normalized: list[str] = []
    for raw in domains:
        if not isinstance(raw, str):
            raise ValueError(f"invalid domain value: {raw!r}")
        domain = raw.strip()
        if domain not in VALID_DOMAINS:
            raise ValueError(
                f"unknown domain {domain!r}; expected one of {', '.join(VALID_DOMAINS)}"
            )
        if domain not in seen:
            seen.add(domain)
            normalized.append(domain)
    return normalized


def _validate_status(status: str) -> str:
    if not isinstance(status, str) or status.strip() not in VALID_STATUSES:
        raise ValueError(f"invalid status {status!r}; expected one of {', '.join(VALID_STATUSES)}")
    return status.strip()


def _validate_knock_policy(knock_policy: str) -> str:
    if not isinstance(knock_policy, str) or knock_policy.strip() not in VALID_KNOCK_POLICIES:
        raise ValueError(
            f"invalid knock_policy {knock_policy!r}; expected one of {', '.join(VALID_KNOCK_POLICIES)}"
        )
    return knock_policy.strip()


def _validate_lookback_days(value: int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("max_lookback_days must be a positive integer or null")
    return value


def _validate_expires_at(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("expires_at must be an ISO-8601 string or null")
    cleaned = value.strip()
    if not cleaned:
        return None
    parsed = parse_iso_timestamp(cleaned)
    if parsed is None:
        raise ValueError(f"expires_at must be a valid ISO-8601 timestamp: {value!r}")
    return parsed.isoformat()


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass
class AgentPolicy:
    """In-memory view of a scoped agent access policy (never holds token material)."""

    agent_id: str
    display_name: str
    has_token: bool
    status: str
    allowed_domains: list[str]
    allow_receipts: bool
    allow_writes: bool
    max_lookback_days: int | None
    knock_policy: str
    expires_at: str | None
    last_used_at: str | None
    created_at: str
    updated_at: str

    def is_expired(self, *, now: datetime | None = None) -> bool:
        """Return True if ``expires_at`` is set and not in the future."""
        if not self.expires_at:
            return False
        expiry = parse_iso_timestamp(self.expires_at)
        if expiry is None:
            return True
        current = now.astimezone(UTC) if now is not None else utc_now()
        return expiry <= current

    def is_active(self, *, now: datetime | None = None) -> bool:
        """Return True iff the policy status is ``active`` and not expired."""
        return self.status == "active" and not self.is_expired(now=now)

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy for REST API / CLI output without token material."""
        return {
            "agent_id": self.agent_id,
            "display_name": self.display_name,
            "has_token": self.has_token,
            "status": self.status,
            "allowed_domains": list(self.allowed_domains),
            "allow_receipts": self.allow_receipts,
            "allow_writes": self.allow_writes,
            "max_lookback_days": self.max_lookback_days,
            "knock_policy": self.knock_policy,
            "expires_at": self.expires_at,
            "last_used_at": self.last_used_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


def _row_to_policy(row: Any) -> AgentPolicy:
    raw_domains = row[4]
    try:
        parsed_domains = json.loads(raw_domains) if raw_domains else []
    except (TypeError, ValueError):
        parsed_domains = []
    domains = [d for d in parsed_domains if isinstance(d, str) and d in VALID_DOMAINS]
    return AgentPolicy(
        agent_id=str(row[0]),
        display_name=str(row[1]),
        has_token=bool(row[2]),
        status=str(row[3]),
        allowed_domains=domains,
        allow_receipts=bool(row[5]),
        allow_writes=bool(row[6]),
        max_lookback_days=int(row[7]) if row[7] is not None else None,
        knock_policy=str(row[8]),
        expires_at=str(row[9]) if row[9] is not None else None,
        last_used_at=str(row[10]) if row[10] is not None else None,
        created_at=str(row[11]),
        updated_at=str(row[12]),
    )


def get_default_preset_policy(agent_id: str) -> AgentPolicy | None:
    """Return an unsaved default ``AgentPolicy`` if ``agent_id`` is a known preset."""
    preset = DEFAULT_POLICY_PRESETS.get(agent_id)
    if preset is None:
        return None
    now_iso = utc_now_iso()
    return AgentPolicy(
        agent_id=agent_id,
        display_name=str(preset["display_name"]),
        has_token=False,
        status=str(preset["status"]),
        allowed_domains=list(preset["allowed_domains"]),
        allow_receipts=bool(preset["allow_receipts"]),
        allow_writes=bool(preset["allow_writes"]),
        max_lookback_days=preset["max_lookback_days"],
        knock_policy=str(preset["knock_policy"]),
        expires_at=None,
        last_used_at=None,
        created_at=now_iso,
        updated_at=now_iso,
    )


def seed_default_policies(conn: sqlite3.Connection) -> int:
    """Idempotently seed default access policies for known MCP clients."""
    ensure_schema(conn)
    now_iso = utc_now_iso()
    inserted = 0
    for agent_id, preset in DEFAULT_POLICY_PRESETS.items():
        cursor = conn.execute(
            """
            INSERT OR IGNORE INTO agent_access_policies (
                agent_id,
                display_name,
                token_hash,
                status,
                allowed_domains_json,
                allow_receipts,
                allow_writes,
                max_lookback_days,
                knock_policy,
                expires_at,
                last_used_at,
                created_at,
                updated_at
            ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
            """,
            (
                agent_id,
                preset["display_name"],
                preset["status"],
                json.dumps(preset["allowed_domains"]),
                1 if preset["allow_receipts"] else 0,
                1 if preset["allow_writes"] else 0,
                preset["max_lookback_days"],
                preset["knock_policy"],
                now_iso,
                now_iso,
            ),
        )
        if cursor.rowcount and cursor.rowcount > 0:
            inserted += cursor.rowcount
    conn.commit()
    return inserted


def get_policy(conn: sqlite3.Connection, agent_id: str) -> AgentPolicy | None:
    """Fetch one agent policy by ``agent_id``, or return None if absent."""
    ensure_schema(conn)
    cleaned = _validate_agent_id(agent_id)
    try:
        row = conn.execute(
            f"SELECT {_POLICY_SELECT_COLUMNS} FROM agent_access_policies WHERE agent_id = ?",
            (cleaned,),
        ).fetchone()
    except sqlite3.OperationalError:
        return None
    if row is None:
        return None
    return _row_to_policy(row)


def list_policies(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all configured agent access policies ordered by agent_id."""
    ensure_schema(conn)
    try:
        rows = conn.execute(
            f"SELECT {_POLICY_SELECT_COLUMNS} FROM agent_access_policies ORDER BY agent_id ASC"
        ).fetchall()
    except sqlite3.OperationalError:
        return []
    return [_row_to_policy(row).to_dict() for row in rows]


def upsert_policy(
    conn: sqlite3.Connection,
    agent_id: str,
    *,
    display_name: str | None = None,
    allowed_domains: Iterable[str] | None = None,
    allow_receipts: bool | None = None,
    allow_writes: bool | None = None,
    max_lookback_days: int | None = _UNSET,
    knock_policy: str | None = None,
    status: str | None = None,
    expires_at: str | None = _UNSET,
) -> dict[str, Any]:
    """Create or update an agent access policy and return its serialized representation."""
    ensure_schema(conn)
    cleaned_id = _validate_agent_id(agent_id)
    existing = get_policy(conn, cleaned_id)
    now_iso = utc_now_iso()

    if existing is None:
        preset = DEFAULT_POLICY_PRESETS.get(cleaned_id)
        resolved_name = (
            display_name.strip()
            if isinstance(display_name, str) and display_name.strip()
            else (str(preset["display_name"]) if preset else cleaned_id)
        )
        resolved_domains = (
            _validate_domains(allowed_domains)
            if allowed_domains is not None
            else (list(preset["allowed_domains"]) if preset else ["work"])
        )
        resolved_receipts = (
            bool(allow_receipts)
            if allow_receipts is not None
            else (bool(preset["allow_receipts"]) if preset else True)
        )
        resolved_writes = (
            bool(allow_writes)
            if allow_writes is not None
            else (bool(preset["allow_writes"]) if preset else False)
        )
        resolved_lookback = (
            _validate_lookback_days(max_lookback_days)
            if max_lookback_days is not _UNSET
            else (preset["max_lookback_days"] if preset else None)
        )
        resolved_knock = (
            _validate_knock_policy(knock_policy)
            if knock_policy is not None
            else (str(preset["knock_policy"]) if preset else "knock")
        )
        resolved_status = (
            _validate_status(status)
            if status is not None
            else (str(preset["status"]) if preset else "active")
        )
        resolved_expires = _validate_expires_at(expires_at) if expires_at is not _UNSET else None

        conn.execute(
            """
            INSERT INTO agent_access_policies (
                agent_id,
                display_name,
                token_hash,
                status,
                allowed_domains_json,
                allow_receipts,
                allow_writes,
                max_lookback_days,
                knock_policy,
                expires_at,
                last_used_at,
                created_at,
                updated_at
            ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (
                cleaned_id,
                resolved_name,
                resolved_status,
                json.dumps(resolved_domains),
                1 if resolved_receipts else 0,
                1 if resolved_writes else 0,
                resolved_lookback,
                resolved_knock,
                resolved_expires,
                now_iso,
                now_iso,
            ),
        )
    else:
        resolved_name = (
            display_name.strip()
            if isinstance(display_name, str) and display_name.strip()
            else existing.display_name
        )
        resolved_domains = (
            _validate_domains(allowed_domains)
            if allowed_domains is not None
            else existing.allowed_domains
        )
        resolved_receipts = (
            bool(allow_receipts) if allow_receipts is not None else existing.allow_receipts
        )
        resolved_writes = bool(allow_writes) if allow_writes is not None else existing.allow_writes
        resolved_lookback = (
            _validate_lookback_days(max_lookback_days)
            if max_lookback_days is not _UNSET
            else existing.max_lookback_days
        )
        resolved_knock = (
            _validate_knock_policy(knock_policy)
            if knock_policy is not None
            else existing.knock_policy
        )
        resolved_status = _validate_status(status) if status is not None else existing.status
        resolved_expires = (
            _validate_expires_at(expires_at) if expires_at is not _UNSET else existing.expires_at
        )

        conn.execute(
            """
            UPDATE agent_access_policies
               SET display_name = ?,
                   status = ?,
                   allowed_domains_json = ?,
                   allow_receipts = ?,
                   allow_writes = ?,
                   max_lookback_days = ?,
                   knock_policy = ?,
                   expires_at = ?,
                   updated_at = ?
             WHERE agent_id = ?
            """,
            (
                resolved_name,
                resolved_status,
                json.dumps(resolved_domains),
                1 if resolved_receipts else 0,
                1 if resolved_writes else 0,
                resolved_lookback,
                resolved_knock,
                resolved_expires,
                now_iso,
                cleaned_id,
            ),
        )
    conn.commit()
    updated = get_policy(conn, cleaned_id)
    assert updated is not None
    return updated.to_dict()


def issue_scoped_token(conn: sqlite3.Connection, agent_id: str) -> tuple[str, dict[str, Any]]:
    """Issue or rotate a scoped ``lv_agt_*`` token, storing only its SHA-256 digest.

    Returns ``(plaintext_token_once, policy_dict)``. The plaintext token is never
    logged and never written to SQLite.
    """
    ensure_schema(conn)
    cleaned_id = _validate_agent_id(agent_id)
    if get_policy(conn, cleaned_id) is None:
        upsert_policy(conn, cleaned_id)

    token = f"{TOKEN_PREFIX}{secrets.token_hex(32)}"
    token_hash = _hash_token(token)
    now_iso = utc_now_iso()
    conn.execute(
        """
        UPDATE agent_access_policies
           SET token_hash = ?,
               status = 'active',
               updated_at = ?
         WHERE agent_id = ?
        """,
        (token_hash, now_iso, cleaned_id),
    )
    conn.commit()
    logger.info("Issued scoped MCP token for agent '%s'", cleaned_id)
    updated = get_policy(conn, cleaned_id)
    assert updated is not None
    return token, updated.to_dict()


def revoke_policy(conn: sqlite3.Connection, agent_id: str) -> dict[str, Any] | None:
    """Clear the agent's token hash and mark the policy revoked."""
    ensure_schema(conn)
    cleaned_id = _validate_agent_id(agent_id)
    if get_policy(conn, cleaned_id) is None:
        return None
    now_iso = utc_now_iso()
    conn.execute(
        """
        UPDATE agent_access_policies
           SET token_hash = NULL,
               status = 'revoked',
               updated_at = ?
         WHERE agent_id = ?
        """,
        (now_iso, cleaned_id),
    )
    conn.commit()
    logger.info("Revoked scoped MCP policy for agent '%s'", cleaned_id)
    updated = get_policy(conn, cleaned_id)
    return updated.to_dict() if updated is not None else None


def authenticate_scoped_token(
    conn: sqlite3.Connection,
    token: str,
    *,
    now: datetime | None = None,
) -> AgentPolicy | None:
    """Validate a ``lv_agt_*`` bearer token in constant time and update ``last_used_at``.

    Rejects malformed tokens, unknown digests, and ``paused``, ``revoked``, or
    expired policies.
    """
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX):
        return None
    body = token[len(TOKEN_PREFIX) :]
    if len(body) < 32 or len(body) > 256 or any(ch.isspace() for ch in body):
        return None

    supplied_hash = _hash_token(token).encode("ascii")
    try:
        rows = conn.execute(
            f"SELECT {_POLICY_SELECT_COLUMNS} FROM agent_access_policies "
            "WHERE token_hash IS NOT NULL"
        ).fetchall()
    except sqlite3.OperationalError:
        return None

    matched_row: Any = None
    for row in rows:
        candidate = str(row[2] or "").encode("ascii")
        if hmac.compare_digest(candidate, supplied_hash):
            matched_row = row

    if matched_row is None:
        return None

    policy = _row_to_policy(matched_row)
    current = now.astimezone(UTC) if now is not None else utc_now()
    if not policy.is_active(now=current):
        return None

    now_iso = current.isoformat()
    if not fts.is_client_process():
        conn.execute(
            "UPDATE agent_access_policies SET last_used_at = ? WHERE agent_id = ?",
            (now_iso, policy.agent_id),
        )
        conn.commit()
    policy.last_used_at = now_iso
    return policy
