"""MCP scoped access enforcer and active policy context binding (WP-9 Pillar 1).

Enforces per-agent domain allowlists, receipt and write permissions, temporal
lookback clamping, and live Knock-to-Ask approvals. When no agent policy is
bound (``None``), the caller is treated as the local owner token with full
access, preserving 100% backward compatibility.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
from collections.abc import Iterable, Iterator
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ..logger import get
from ..store import fts
from .knocks import get_knock_broker, record_audit
from .policies import VALID_DOMAINS, AgentPolicy, ensure_schema, get_policy

logger = get("lavania.access.enforcer")

_ACTIVE_AGENT_POLICY: ContextVar[AgentPolicy | None] = ContextVar(
    "_ACTIVE_AGENT_POLICY",
    default=None,
)
_UNSET_POLICY: Any = object()

_TOOL_FIXED_DOMAINS: dict[str, str] = {
    "query_health_metrics": "health",
    "behavior_patterns": "playbooks",
    "search_captures": "raw_captures",
    "read_recent_capture": "raw_captures",
    "current_context": "raw_captures",
    "related_events": "raw_captures",
}

_PATH_DOMAIN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("health", re.compile(r"(?i)(?:^|[/._-])(?:health|sleep|workout|heart|medical|biometric)")),
    ("calendar", re.compile(r"(?i)(?:^|[/._-])(?:calendar|schedule|meeting|appointment)")),
    ("playbooks", re.compile(r"(?i)(?:^|[/._-])(?:skill|skills|playbook|playbooks)")),
    (
        "personal",
        re.compile(
            r"(?i)(?:^|[/._-])(?:user-profile|user-preferences|personal|family|diary|journal|person-)"
        ),
    ),
)

_QUERY_DOMAIN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "health",
        re.compile(
            r"(?i)\b(?:health|sleep|heart\s+rate|hrv|workout|workouts|steps|calories|"
            r"medical|doctor|symptom|blood\s+pressure|medication|weight|apple\s+health|wearable)\b"
        ),
    ),
    (
        "calendar",
        re.compile(
            r"(?i)\b(?:calendar|schedule|meeting|meetings|appointment|appointments|"
            r"flight|itinerary|standup|invite|availability)\b"
        ),
    ),
    (
        "playbooks",
        re.compile(r"(?i)\b(?:playbook|playbooks|workflow|workflows|routine|habits)\b"),
    ),
    (
        "personal",
        re.compile(
            r"(?i)\b(?:personal|family|home|vacation|hobby|hobbies|birthday|"
            r"relationship|preference|preferences|diet|finance|finances|bank|rent)\b"
        ),
    ),
)


class AccessDeniedError(PermissionError):
    """Raised when a scoped agent policy denies an MCP tool invocation."""

    def __init__(
        self,
        message: str,
        *,
        agent_id: str | None = None,
        tool_name: str = "",
        domain: str = "",
        reason: str = "denied",
        knock_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.agent_id = agent_id
        self.tool_name = tool_name
        self.domain = domain
        self.reason = reason
        self.knock_id = knock_id


@dataclass(frozen=True)
class EnforcementResult:
    """Result returned when ``AccessEnforcer.check()`` permits a tool call."""

    allowed: bool
    decision: str
    domain: str
    effective_lookback_days: int | None
    effective_since: str | None
    knock_id: str | None = None
    policy: AgentPolicy | None = None


def _policy_from_mcp_request_ctx() -> tuple[bool, AgentPolicy | None]:
    """Read per-request policy attached to the ASGI scope by HTTP MCP middleware."""
    try:
        from mcp.server.lowlevel.server import request_ctx
    except ImportError:
        return False, None
    ctx = request_ctx.get(None)
    if ctx is None:
        return False, None
    req = getattr(ctx, "request", None)
    scope = getattr(req, "scope", None)
    if isinstance(scope, dict) and "lavania.agent_policy" in scope:
        return True, scope["lavania.agent_policy"]
    return False, None


def get_active_agent_policy() -> AgentPolicy | None:
    """Return the active scoped agent policy, or ``None`` for owner-level access."""
    from_request, request_policy = _policy_from_mcp_request_ctx()
    if from_request:
        return request_policy
    return _ACTIVE_AGENT_POLICY.get()


@contextlib.contextmanager
def bind_agent_policy(policy: AgentPolicy | None) -> Iterator[AgentPolicy | None]:
    """Bind ``policy`` to the active execution context for the duration of a call."""
    token = _ACTIVE_AGENT_POLICY.set(policy)
    try:
        yield policy
    finally:
        _ACTIVE_AGENT_POLICY.reset(token)


def infer_domain(
    tool_name: str,
    *,
    path: str | None = None,
    paths: Iterable[str] | None = None,
    query_preview: str = "",
) -> str:
    """Infer the access-control domain for an MCP tool invocation."""
    fixed = _TOOL_FIXED_DOMAINS.get(tool_name)
    if fixed is not None:
        return fixed

    candidate_paths: list[str] = []
    if path:
        candidate_paths.append(path)
    if paths:
        candidate_paths.extend(str(item) for item in paths if item)

    for candidate in candidate_paths:
        for domain, pattern in _PATH_DOMAIN_PATTERNS:
            if pattern.search(candidate):
                return domain

    if query_preview:
        for domain, pattern in _QUERY_DOMAIN_PATTERNS:
            if pattern.search(query_preview):
                return domain

    return "work"


def _parse_local_iso(value: str | None) -> datetime | None:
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
        return parsed.astimezone()
    return parsed


def clamp_since(
    since: str | None,
    max_lookback_days: int | None,
    *,
    now: datetime | None = None,
) -> str | None:
    """Clamp an optional ISO ``since`` bound to ``now - max_lookback_days``."""
    if max_lookback_days is None:
        return since
    current = now if now is not None else datetime.now().astimezone()
    cutoff = current - timedelta(days=int(max_lookback_days))
    parsed = _parse_local_iso(since)
    if parsed is None or parsed < cutoff:
        return cutoff.isoformat()
    return since


def clamp_lookback_days(
    lookback_days: int | None,
    max_lookback_days: int | None,
) -> int | None:
    """Clamp an optional requested lookback window to ``max_lookback_days``."""
    if max_lookback_days is None:
        return lookback_days
    if lookback_days is None:
        return int(max_lookback_days)
    return min(int(lookback_days), int(max_lookback_days))


@contextlib.contextmanager
def _db_connection(conn: sqlite3.Connection | None) -> Iterator[sqlite3.Connection]:
    if conn is not None:
        yield conn
        return
    with fts.cursor() as managed_conn:
        yield managed_conn


class AccessEnforcer:
    """Policy enforcement point for every MCP tool invocation."""

    @classmethod
    def check(
        cls,
        tool_name: str,
        *,
        domain: str | None = None,
        requires_receipts: bool = False,
        requires_write: bool = False,
        query_preview: str = "",
        lookback_days: int | None = None,
        since: str | None = None,
        timeout_s: float = 60.0,
        conn: sqlite3.Connection | None = None,
        policy: AgentPolicy | None = _UNSET_POLICY,
    ) -> EnforcementResult:
        """Validate the active agent policy for ``tool_name`` and audit the decision.

        Raises :class:`AccessDeniedError` when the active scoped policy denies
        the call or a Knock-to-Ask approval is denied or times out.
        """
        resolved_domain = domain or infer_domain(tool_name, query_preview=query_preview)
        if resolved_domain not in VALID_DOMAINS:
            raise ValueError(
                f"unknown domain {resolved_domain!r}; expected one of {', '.join(VALID_DOMAINS)}"
            )

        active_policy = get_active_agent_policy() if policy is _UNSET_POLICY else policy
        if active_policy is None:
            return EnforcementResult(
                allowed=True,
                decision="allowed",
                domain=resolved_domain,
                effective_lookback_days=lookback_days,
                effective_since=since,
                knock_id=None,
                policy=None,
            )

        with _db_connection(conn) as db_conn:
            ensure_schema(db_conn)
            live_policy = get_policy(db_conn, active_policy.agent_id)
            effective_policy = live_policy if live_policy is not None else active_policy

            if not effective_policy.is_active():
                detail = f"policy status is '{effective_policy.status}' or expired"
                record_audit(
                    db_conn,
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    decision="denied",
                    detail=detail,
                )
                raise AccessDeniedError(
                    f"Access denied for agent '{effective_policy.agent_id}': "
                    f"policy is {effective_policy.status} or expired.",
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    reason="inactive_policy",
                )

            if requires_write and not effective_policy.allow_writes:
                record_audit(
                    db_conn,
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    decision="denied",
                    detail="write access is disabled for this agent",
                )
                raise AccessDeniedError(
                    f"Access denied for agent '{effective_policy.agent_id}': "
                    f"write operations via '{tool_name}' are not permitted.",
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    reason="writes_disabled",
                )

            if requires_receipts and not effective_policy.allow_receipts:
                record_audit(
                    db_conn,
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    decision="denied",
                    detail="receipt and raw-snippet access is disabled for this agent",
                )
                raise AccessDeniedError(
                    f"Access denied for agent '{effective_policy.agent_id}': "
                    f"receipt and raw-evidence access via '{tool_name}' is not permitted.",
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    reason="receipts_disabled",
                )

            clamped_days = clamp_lookback_days(lookback_days, effective_policy.max_lookback_days)
            clamped_since = clamp_since(since, effective_policy.max_lookback_days)

            if resolved_domain in effective_policy.allowed_domains:
                record_audit(
                    db_conn,
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    decision="allowed",
                    detail=query_preview or None,
                )
                return EnforcementResult(
                    allowed=True,
                    decision="allowed",
                    domain=resolved_domain,
                    effective_lookback_days=clamped_days,
                    effective_since=clamped_since,
                    knock_id=None,
                    policy=effective_policy,
                )

            if effective_policy.knock_policy == "auto_allow":
                record_audit(
                    db_conn,
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    decision="allowed",
                    detail="allowed by auto_allow knock policy",
                )
                return EnforcementResult(
                    allowed=True,
                    decision="allowed",
                    domain=resolved_domain,
                    effective_lookback_days=clamped_days,
                    effective_since=clamped_since,
                    knock_id=None,
                    policy=effective_policy,
                )

            if effective_policy.knock_policy == "auto_deny":
                record_audit(
                    db_conn,
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    decision="denied",
                    detail=f"domain '{resolved_domain}' is outside allowed scope (auto_deny)",
                )
                raise AccessDeniedError(
                    f"Access denied for agent '{effective_policy.agent_id}': "
                    f"domain '{resolved_domain}' is outside allowed scopes.",
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    reason="domain_not_allowed",
                )

            knock_result = get_knock_broker().request_knock(
                db_conn,
                effective_policy,
                tool_name,
                resolved_domain,
                query_preview,
                timeout_s=timeout_s,
            )
            audit_decision = f"knock_{knock_result.decision}"
            record_audit(
                db_conn,
                agent_id=effective_policy.agent_id,
                tool_name=tool_name,
                domain=resolved_domain,
                decision=audit_decision,
                knock_id=knock_result.knock_id,
                detail=query_preview or None,
            )

            if knock_result.allowed:
                if knock_result.decision == "approved_domain":
                    refreshed = get_policy(db_conn, effective_policy.agent_id)
                    if refreshed is not None:
                        effective_policy = refreshed
                return EnforcementResult(
                    allowed=True,
                    decision=audit_decision,
                    domain=resolved_domain,
                    effective_lookback_days=clamped_days,
                    effective_since=clamped_since,
                    knock_id=knock_result.knock_id,
                    policy=effective_policy,
                )

            if knock_result.timed_out or knock_result.decision == "expired":
                raise AccessDeniedError(
                    f"Access denied for agent '{effective_policy.agent_id}': "
                    f"approval request for domain '{resolved_domain}' timed out.",
                    agent_id=effective_policy.agent_id,
                    tool_name=tool_name,
                    domain=resolved_domain,
                    reason="knock_expired",
                    knock_id=knock_result.knock_id,
                )

            raise AccessDeniedError(
                f"Access denied for agent '{effective_policy.agent_id}': "
                f"the owner denied access to domain '{resolved_domain}'.",
                agent_id=effective_policy.agent_id,
                tool_name=tool_name,
                domain=resolved_domain,
                reason="knock_denied",
                knock_id=knock_result.knock_id,
            )
