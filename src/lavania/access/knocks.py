"""Live Knock-to-Ask approval broker and access audit trail (WP-9 Pillar 1).

Coordinates blocking approval requests when a scoped MCP visitor requests an
out-of-scope domain. Waiters block on per-knock ``threading.Event`` objects
so ``resolve_knock()`` wakes them in under 50ms. All query previews and audit
details pass through deterministic L0 secret/PII scrubbing before persistence.
"""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ..logger import get
from ..privacy import scrub
from .policies import (
    DEFAULT_POLICY_PRESETS,
    TOKEN_PREFIX,
    VALID_DOMAINS,
    AgentPolicy,
    ensure_schema,
    get_policy,
    parse_iso_timestamp,
    utc_now,
    utc_now_iso,
)

logger = get("lavania.access.knocks")

VALID_KNOCK_DECISIONS: frozenset[str] = frozenset({"approved_once", "approved_domain", "denied"})
MAX_QUERY_PREVIEW_CHARS: int = 200
MAX_AUDIT_DETAIL_CHARS: int = 400
_DB_POLL_INTERVAL_SECONDS: float = 0.25
_SCOPED_TOKEN_RE = re.compile(rf"{re.escape(TOKEN_PREFIX)}[A-Za-z0-9._\-]{{16,}}")

_KNOCK_SELECT_COLUMNS = (
    "id, agent_id, agent_name, tool_name, requested_domain, "
    "query_preview, status, created_at, expires_at, decided_at"
)


@dataclass(frozen=True)
class KnockResult:
    """Outcome of a Knock-to-Ask approval request."""

    knock_id: str
    decision: str
    allowed: bool
    domain: str
    timed_out: bool = False


#: Alias matching Spec Section 2.1 naming.
KnockDecision = KnockResult


@dataclass
class _KnockWaiter:
    event: threading.Event
    decision: str | None = None


def scrub_preview(text: str | None, *, max_chars: int = MAX_QUERY_PREVIEW_CHARS) -> str:
    """Scrub secrets/PII via L0 ``scrub.scan()`` and bound length."""
    raw = str(text or "")
    redacted = _SCOPED_TOKEN_RE.sub(scrub.SECRET_MASK, raw)
    redacted = scrub.scan(redacted, mask=scrub.SECRET_MASK).redacted
    collapsed = " ".join(redacted.split())
    if len(collapsed) <= max_chars:
        return collapsed
    if max_chars <= 3:
        return collapsed[:max_chars]
    return collapsed[: max_chars - 3].rstrip() + "..."


def _knock_row_to_dict(row: Any, *, now: datetime) -> dict[str, Any]:
    status = str(row[6])
    expires_at = str(row[8])
    remaining = 0.0
    if status == "pending":
        expires_dt = parse_iso_timestamp(expires_at)
        if expires_dt is not None:
            remaining = round(max(0.0, (expires_dt - now).total_seconds()), 1)
    return {
        "id": str(row[0]),
        "agent_id": str(row[1]),
        "agent_name": str(row[2]),
        "tool_name": str(row[3]),
        "requested_domain": str(row[4]),
        "query_preview": str(row[5]),
        "status": status,
        "created_at": str(row[7]),
        "expires_at": expires_at,
        "decided_at": str(row[9]) if row[9] is not None else None,
        "remaining_seconds": remaining,
    }


def _validate_domain(domain: str) -> str:
    if not isinstance(domain, str) or domain.strip() not in VALID_DOMAINS:
        raise ValueError(f"unknown domain {domain!r}; expected one of {', '.join(VALID_DOMAINS)}")
    return domain.strip()


class KnockBroker:
    """Thread-safe coordinator for live Knock-to-Ask approvals."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._waiters: dict[str, _KnockWaiter] = {}

    def _register_waiter(self, knock_id: str) -> _KnockWaiter:
        waiter = _KnockWaiter(event=threading.Event())
        with self._lock:
            self._waiters[knock_id] = waiter
        return waiter

    def _pop_waiter(self, knock_id: str) -> None:
        with self._lock:
            self._waiters.pop(knock_id, None)

    def _signal_waiter(self, knock_id: str, decision: str) -> None:
        with self._lock:
            waiter = self._waiters.get(knock_id)
            if waiter is not None:
                waiter.decision = decision
                waiter.event.set()

    def request_knock(
        self,
        conn: sqlite3.Connection,
        policy: AgentPolicy,
        tool_name: str,
        domain: str,
        query_preview: str,
        *,
        timeout_s: float = 60.0,
    ) -> KnockResult:
        """Persist a pending knock request and wait for user approval or timeout.

        Fails closed (``decision="expired"``, ``allowed=False``) on timeout.
        """
        ensure_schema(conn)
        resolved_domain = _validate_domain(domain)
        if timeout_s <= 0:
            raise ValueError("timeout_s must be positive")

        knock_id = f"knk_{secrets.token_hex(12)}"
        safe_preview = scrub_preview(query_preview, max_chars=MAX_QUERY_PREVIEW_CHARS)
        created_dt = utc_now()
        expires_dt = created_dt + timedelta(seconds=float(timeout_s))
        created_iso = created_dt.isoformat()
        expires_iso = expires_dt.isoformat()

        waiter = self._register_waiter(knock_id)
        try:
            conn.execute(
                """
                INSERT INTO knock_requests (
                    id,
                    agent_id,
                    agent_name,
                    tool_name,
                    requested_domain,
                    query_preview,
                    status,
                    created_at,
                    expires_at,
                    decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL)
                """,
                (
                    knock_id,
                    policy.agent_id,
                    policy.display_name,
                    str(tool_name),
                    resolved_domain,
                    safe_preview,
                    created_iso,
                    expires_iso,
                ),
            )
            # Release the SQLite write lock before waiting so another thread or
            # process can read and resolve the knock immediately.
            conn.commit()

            deadline = time.monotonic() + float(timeout_s)
            decision: str | None = None
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                step = min(remaining, _DB_POLL_INTERVAL_SECONDS)
                if waiter.event.wait(timeout=step):
                    decision = waiter.decision
                    break
                # Support cross-process resolution (e.g. stdio MCP waiting on
                # the daemon REST API) without slowing in-process wakeups.
                row = conn.execute(
                    "SELECT status FROM knock_requests WHERE id = ?",
                    (knock_id,),
                ).fetchone()
                if row is not None and str(row[0]) != "pending":
                    decision = str(row[0])
                    break

            if decision is None:
                now_iso = utc_now_iso()
                conn.execute(
                    """
                    UPDATE knock_requests
                       SET status = 'expired',
                           decided_at = ?
                     WHERE id = ? AND status = 'pending'
                    """,
                    (now_iso, knock_id),
                )
                conn.commit()
                row = conn.execute(
                    "SELECT status FROM knock_requests WHERE id = ?",
                    (knock_id,),
                ).fetchone()
                final_status = str(row[0]) if row is not None else "expired"
                if final_status in {"approved_once", "approved_domain", "denied"}:
                    return KnockResult(
                        knock_id=knock_id,
                        decision=final_status,
                        allowed=final_status in {"approved_once", "approved_domain"},
                        domain=resolved_domain,
                        timed_out=False,
                    )
                return KnockResult(
                    knock_id=knock_id,
                    decision="expired",
                    allowed=False,
                    domain=resolved_domain,
                    timed_out=True,
                )

            return KnockResult(
                knock_id=knock_id,
                decision=decision,
                allowed=decision in {"approved_once", "approved_domain"},
                domain=resolved_domain,
                timed_out=(decision == "expired"),
            )
        finally:
            self._pop_waiter(knock_id)

    def resolve_knock(
        self,
        conn: sqlite3.Connection,
        knock_id: str,
        decision: str,
    ) -> dict[str, Any] | None:
        """Resolve a pending knock request and wake any waiting caller immediately."""
        if not isinstance(decision, str) or decision not in VALID_KNOCK_DECISIONS:
            raise ValueError(
                f"invalid knock decision {decision!r}; expected one of "
                f"{', '.join(sorted(VALID_KNOCK_DECISIONS))}"
            )
        ensure_schema(conn)
        row = conn.execute(
            f"SELECT {_KNOCK_SELECT_COLUMNS} FROM knock_requests WHERE id = ?",
            (knock_id,),
        ).fetchone()
        if row is None:
            return None

        now = utc_now()
        now_iso = now.isoformat()
        current_status = str(row[6])
        if current_status != "pending":
            return _knock_row_to_dict(row, now=now)

        expires_dt = parse_iso_timestamp(str(row[8]))
        if expires_dt is not None and expires_dt <= now:
            conn.execute(
                """
                UPDATE knock_requests
                   SET status = 'expired',
                       decided_at = ?
                 WHERE id = ? AND status = 'pending'
                """,
                (now_iso, knock_id),
            )
            conn.commit()
            self._signal_waiter(knock_id, "expired")
            expired_row = conn.execute(
                f"SELECT {_KNOCK_SELECT_COLUMNS} FROM knock_requests WHERE id = ?",
                (knock_id,),
            ).fetchone()
            return _knock_row_to_dict(expired_row, now=now) if expired_row is not None else None

        agent_id = str(row[1])
        requested_domain = str(row[4])

        conn.execute(
            """
            UPDATE knock_requests
               SET status = ?,
                   decided_at = ?
             WHERE id = ? AND status = 'pending'
            """,
            (decision, now_iso, knock_id),
        )

        if decision == "approved_domain" and requested_domain in VALID_DOMAINS:
            policy_row = conn.execute(
                "SELECT allowed_domains_json FROM agent_access_policies WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if policy_row is not None:
                try:
                    domains = json.loads(policy_row[0] or "[]")
                except (TypeError, ValueError):
                    domains = []
                if not isinstance(domains, list):
                    domains = []
                if requested_domain not in domains:
                    domains.append(requested_domain)
                conn.execute(
                    """
                    UPDATE agent_access_policies
                       SET allowed_domains_json = ?,
                           updated_at = ?
                     WHERE agent_id = ?
                    """,
                    (json.dumps(domains), now_iso, agent_id),
                )

        conn.commit()
        self._signal_waiter(knock_id, decision)

        updated = conn.execute(
            f"SELECT {_KNOCK_SELECT_COLUMNS} FROM knock_requests WHERE id = ?",
            (knock_id,),
        ).fetchone()
        return _knock_row_to_dict(updated, now=now) if updated is not None else None

    def create_demo_knock(
        self,
        conn: sqlite3.Connection,
        *,
        agent_id: str = "cursor-agent",
        requested_domain: str = "health",
        tool_name: str = "search",
        query_preview: str = "Check sleep quality and travel calendar correlation",
        ttl_seconds: float = 60.0,
    ) -> dict[str, Any]:
        """Insert a non-blocking synthetic pending knock for live UI demos."""
        ensure_schema(conn)
        domain = _validate_domain(requested_domain)
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")

        policy = get_policy(conn, agent_id)
        if policy is not None:
            agent_name = policy.display_name
        elif agent_id in DEFAULT_POLICY_PRESETS:
            agent_name = str(DEFAULT_POLICY_PRESETS[agent_id]["display_name"])
        else:
            agent_name = agent_id

        knock_id = f"knk_{secrets.token_hex(12)}"
        safe_preview = scrub_preview(query_preview, max_chars=MAX_QUERY_PREVIEW_CHARS)
        now = utc_now()
        expires_at = now + timedelta(seconds=float(ttl_seconds))
        conn.execute(
            """
            INSERT INTO knock_requests (
                id,
                agent_id,
                agent_name,
                tool_name,
                requested_domain,
                query_preview,
                status,
                created_at,
                expires_at,
                decided_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL)
            """,
            (
                knock_id,
                agent_id,
                agent_name,
                str(tool_name),
                domain,
                safe_preview,
                now.isoformat(),
                expires_at.isoformat(),
            ),
        )
        conn.commit()
        row = conn.execute(
            f"SELECT {_KNOCK_SELECT_COLUMNS} FROM knock_requests WHERE id = ?",
            (knock_id,),
        ).fetchone()
        assert row is not None
        return _knock_row_to_dict(row, now=now)

    def list_knocks(
        self,
        conn: sqlite3.Connection,
        *,
        include_resolved: bool = True,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List active pending knocks and recent resolved knocks, expiring overdue rows."""
        ensure_schema(conn)
        bounded_limit = max(1, min(int(limit), 500))
        now = utc_now()
        now_iso = now.isoformat()

        try:
            pending_candidates = conn.execute(
                f"SELECT {_KNOCK_SELECT_COLUMNS} FROM knock_requests "
                "WHERE status = 'pending' ORDER BY created_at DESC"
            ).fetchall()
        except sqlite3.OperationalError:
            return {"pending": [], "recent": []}

        expired_ids: list[str] = []
        active_pending: list[dict[str, Any]] = []
        for row in pending_candidates:
            expires_dt = parse_iso_timestamp(str(row[8]))
            if expires_dt is not None and expires_dt <= now:
                expired_ids.append(str(row[0]))
            else:
                active_pending.append(_knock_row_to_dict(row, now=now))

        if expired_ids:
            for knock_id in expired_ids:
                conn.execute(
                    """
                    UPDATE knock_requests
                       SET status = 'expired',
                           decided_at = ?
                     WHERE id = ? AND status = 'pending'
                    """,
                    (now_iso, knock_id),
                )
            conn.commit()
            for knock_id in expired_ids:
                self._signal_waiter(knock_id, "expired")

        recent: list[dict[str, Any]] = []
        if include_resolved:
            resolved_rows = conn.execute(
                f"""
                SELECT {_KNOCK_SELECT_COLUMNS}
                  FROM knock_requests
                 WHERE status != 'pending'
                 ORDER BY COALESCE(decided_at, created_at) DESC
                 LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()
            recent = [_knock_row_to_dict(row, now=now) for row in resolved_rows]

        return {
            "pending": active_pending[:bounded_limit],
            "recent": recent,
        }


_BROKER_LOCK = threading.Lock()
_BROKER_SINGLETON: KnockBroker | None = None


def get_knock_broker() -> KnockBroker:
    """Return the process-wide thread-safe ``KnockBroker`` singleton."""
    global _BROKER_SINGLETON
    if _BROKER_SINGLETON is None:
        with _BROKER_LOCK:
            if _BROKER_SINGLETON is None:
                _BROKER_SINGLETON = KnockBroker()
    return _BROKER_SINGLETON


def request_knock(
    conn: sqlite3.Connection,
    policy: AgentPolicy,
    tool_name: str,
    domain: str,
    query_preview: str,
    *,
    timeout_s: float = 60.0,
) -> KnockResult:
    """Module-level wrapper for ``get_knock_broker().request_knock(...)``."""
    return get_knock_broker().request_knock(
        conn,
        policy,
        tool_name,
        domain,
        query_preview,
        timeout_s=timeout_s,
    )


def resolve_knock(
    conn: sqlite3.Connection,
    knock_id: str,
    decision: str,
) -> dict[str, Any] | None:
    """Module-level wrapper for ``get_knock_broker().resolve_knock(...)``."""
    return get_knock_broker().resolve_knock(conn, knock_id, decision)


def create_demo_knock(
    conn: sqlite3.Connection,
    *,
    agent_id: str = "cursor-agent",
    requested_domain: str = "health",
    tool_name: str = "search",
    query_preview: str = "Check sleep quality and travel calendar correlation",
    ttl_seconds: float = 60.0,
) -> dict[str, Any]:
    """Module-level wrapper for ``get_knock_broker().create_demo_knock(...)``."""
    return get_knock_broker().create_demo_knock(
        conn,
        agent_id=agent_id,
        requested_domain=requested_domain,
        tool_name=tool_name,
        query_preview=query_preview,
        ttl_seconds=ttl_seconds,
    )


def list_knocks(
    conn: sqlite3.Connection,
    *,
    include_resolved: bool = True,
    limit: int = 50,
) -> dict[str, Any]:
    """Module-level wrapper for ``get_knock_broker().list_knocks(...)``."""
    return get_knock_broker().list_knocks(conn, include_resolved=include_resolved, limit=limit)


def record_audit(
    conn: sqlite3.Connection,
    *,
    agent_id: str,
    tool_name: str,
    domain: str,
    decision: str,
    knock_id: str | None = None,
    detail: str | None = None,
) -> int:
    """Append one scrubbed access control decision to ``agent_access_audit``."""
    ensure_schema(conn)
    safe_detail = (
        scrub_preview(detail, max_chars=MAX_AUDIT_DETAIL_CHARS) if detail is not None else None
    )
    cursor = conn.execute(
        """
        INSERT INTO agent_access_audit (
            timestamp,
            agent_id,
            tool_name,
            domain,
            decision,
            knock_id,
            detail
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            utc_now_iso(),
            str(agent_id),
            str(tool_name),
            str(domain),
            str(decision),
            knock_id,
            safe_detail,
        ),
    )
    conn.commit()
    return int(cursor.lastrowid or 0)


def list_audit_entries(
    conn: sqlite3.Connection,
    *,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Return recent access audit trail rows, newest first."""
    ensure_schema(conn)
    bounded_limit = max(1, min(int(limit), 500))
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, agent_id, tool_name, domain, decision, knock_id, detail
              FROM agent_access_audit
             ORDER BY timestamp DESC, id DESC
             LIMIT ?
            """,
            (bounded_limit,),
        ).fetchall()
    except sqlite3.OperationalError:
        return []
    return [
        {
            "id": int(row[0]),
            "timestamp": str(row[1]),
            "agent_id": str(row[2]),
            "tool_name": str(row[3]),
            "domain": str(row[4]),
            "decision": str(row[5]),
            "knock_id": str(row[6]) if row[6] is not None else None,
            "detail": str(row[7]) if row[7] is not None else None,
        }
        for row in rows
    ]
