"""Agent-First CLI commands (`query`, `timeline`, `evidence`, `agent-cli install-shim`).

Designed for terminal coding agents (Claude Code, Cursor, Codex, OpenClaw) and
Raycast while preserving Lavania's scoped ``lv_agt_*`` access policies, live
Knock-to-Ask approvals, audit logging, and deterministic L0 secret/PII scrubbing.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import sys
import time
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

import typer
from rich.console import Console
from rich.table import Table

from .. import config as config_mod
from .. import paths as paths_mod
from .. import prompts as prompts_mod
from ..access.enforcer import (
    AccessDeniedError,
    AccessEnforcer,
    EnforcementResult,
    infer_domain,
)
from ..access.knocks import record_audit
from ..access.policies import (
    TOKEN_PREFIX,
    AgentPolicy,
    authenticate_scoped_token,
    ensure_schema,
    get_default_preset_policy,
    get_policy,
    parse_iso_timestamp,
)
from ..assistant import ask as ask_mod
from ..logger import get
from ..privacy import scrub
from ..store import fts as fts_store
from ..writer import llm as llm_mod
from .templates import install_shim

logger = get("lavania.agent_cli")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY_DENIED = 2
EXIT_KNOCK_TIMEOUT = 3

AGENT_TOKEN_ENV = "LAVANIA_AGENT_TOKEN"
KNOCK_TIMEOUT_ENV = "LAVANIA_KNOCK_TIMEOUT_SECONDS"
_DEFAULT_KNOCK_TIMEOUT_SECONDS = 60.0

_DURATION_RE = re.compile(r"^(?P<value>\d+(?:\.\d+)?)\s*(?P<unit>[smhdw])$", re.IGNORECASE)
_SCOPED_TOKEN_RE = re.compile(rf"{re.escape(TOKEN_PREFIX)}[A-Za-z0-9._\-]{{16,}}")

_TIMELINE_SOURCE_ALIASES: dict[str, str] = {
    "all": "all",
    "capture": "capture",
    "captures": "capture",
    "block": "block",
    "blocks": "block",
    "timeline": "block",
    "calendar": "calendar",
    "audio": "audio",
}

_QUERY_SOURCE_ALIASES: dict[str, str] = {
    "capture": "captures",
    "captures": "captures",
    "screen": "captures",
    "memory": "memory",
    "evomem": "memory",
    "notes": "memory",
    "documents": "memory",
    "document": "memory",
    "notion": "memory",
    "obsidian": "memory",
    "calendar": "calendar",
    "calendar_events": "calendar",
    "audio": "audio",
    "audio_transcripts": "audio",
    "health": "health",
    "health_events": "health",
    "block": "timeline",
    "blocks": "timeline",
    "timeline": "timeline",
    "timeline_blocks": "timeline",
}

_SOURCE_TO_DOMAIN: dict[str, str] = {
    "captures": "raw_captures",
    "capture": "raw_captures",
    "calendar": "calendar",
    "health": "health",
    "playbooks": "playbooks",
}

_POLICY_REDACTED_EXCERPT = "[REDACTED: receipts disabled by agent policy]"

agent_cli_app = typer.Typer(
    name="agent-cli",
    help="Install the Agent-First CLI shim and integration snippets for Claude Code, Cursor, and Raycast.",
    no_args_is_help=True,
)


def _stderr_console() -> Console:
    return Console(stderr=True)


def _stdout_console() -> Console:
    return Console(stderr=False)


@contextlib.contextmanager
def _guard_stdout(enabled: bool) -> Iterator[None]:
    """Redirect any accidental stdout noise to stderr when ``--json`` is active."""
    if not enabled:
        yield
        return
    with contextlib.redirect_stdout(sys.stderr):
        yield


def _emit_json(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps(payload, ensure_ascii=True))


def _emit_error(
    message: str,
    *,
    json_output: bool,
    exit_code: int,
    reason: str = "error",
    agent_id: str | None = None,
    domain: str | None = None,
    knock_id: str | None = None,
) -> None:
    if json_output:
        err_payload: dict[str, Any] = {
            "ok": False,
            "error": message,
            "reason": reason,
            "exit_code": exit_code,
        }
        if agent_id:
            err_payload["agent_id"] = agent_id
        if domain:
            err_payload["domain"] = domain
        if knock_id:
            err_payload["knock_id"] = knock_id
        typer.echo(json.dumps(err_payload, ensure_ascii=True), err=True)
    else:
        typer.echo(f"Error: {message}", err=True)


def _resolve_knock_timeout(timeout_s: float | None = None) -> float:
    if timeout_s is not None:
        return max(0.05, float(timeout_s))
    raw = os.environ.get(KNOCK_TIMEOUT_ENV, "").strip()
    if raw:
        try:
            parsed = float(raw)
            if parsed > 0:
                return parsed
        except ValueError:
            pass
    return _DEFAULT_KNOCK_TIMEOUT_SECONDS


def _scrub_text(text: str | None) -> str:
    """Deterministically scrub secrets, tokens, and PII through L0 ``scrub.scan()``."""
    if not text:
        return ""
    masked = _SCOPED_TOKEN_RE.sub("[REDACTED]", str(text))
    return scrub.scan(masked).redacted


def _extract_url_domain(url: str | None) -> str | None:
    if not url:
        return None
    raw = str(url).strip()
    if not raw:
        return None
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower()
    return host or None


def _parse_timestamp_utc(value: str | None) -> datetime | None:
    """Parse an ISO-8601 datetime or YYYY-MM-DD date string to aware UTC."""
    if not value:
        return None
    cleaned = str(value).strip()
    if not cleaned:
        return None
    parsed = parse_iso_timestamp(cleaned)
    if parsed is not None:
        return parsed
    if len(cleaned) >= 10:
        try:
            d = date.fromisoformat(cleaned[:10])
            return datetime(d.year, d.month, d.day, tzinfo=UTC)
        except ValueError:
            return None
    return None


def parse_since(value: str | None, *, now: datetime | None = None) -> datetime | None:
    """Parse ``--since`` duration (``30m``, ``2h``, ``7d``) or ISO date/timestamp to aware UTC."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None

    current = now.astimezone(UTC) if now is not None else datetime.now(UTC)
    match = _DURATION_RE.match(cleaned)
    if match:
        amount = float(match.group("value"))
        if amount <= 0:
            raise ValueError(f"duration must be positive: {value!r}")
        unit = match.group("unit").lower()
        unit_seconds = {
            "s": 1.0,
            "m": 60.0,
            "h": 3600.0,
            "d": 86400.0,
            "w": 604800.0,
        }[unit]
        return current - timedelta(seconds=amount * unit_seconds)

    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", cleaned):
        try:
            parsed_date = date.fromisoformat(cleaned)
        except ValueError as exc:
            raise ValueError(f"invalid ISO date for --since: {value!r}") from exc
        return datetime(parsed_date.year, parsed_date.month, parsed_date.day, tzinfo=UTC)

    parsed_dt = parse_iso_timestamp(cleaned)
    if parsed_dt is not None:
        return parsed_dt

    raise ValueError(
        f"invalid --since value {value!r}; expected a duration (e.g. 30m, 2h, 7d) "
        "or ISO date/timestamp (e.g. 2026-12-14)"
    )


def _parse_sources_csv(sources: str | list[str] | None) -> list[str] | None:
    if sources is None:
        return None
    if isinstance(sources, str):
        raw_items = [part.strip().lower() for part in sources.split(",") if part.strip()]
    else:
        raw_items = [str(part).strip().lower() for part in sources if str(part).strip()]
    if not raw_items:
        return None
    normalized: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        mapped = _QUERY_SOURCE_ALIASES.get(item)
        if mapped is None:
            valid = "captures, memory, calendar, audio, health, timeline"
            raise ValueError(f"unknown source {item!r}; expected one of: {valid}")
        if mapped not in seen:
            seen.add(mapped)
            normalized.append(mapped)
    return normalized


def _normalize_timeline_source(source: str) -> str:
    cleaned = (source or "all").strip().lower()
    mapped = _TIMELINE_SOURCE_ALIASES.get(cleaned)
    if mapped is None:
        raise ValueError(
            f"unknown --source value {source!r}; expected one of: all, capture, block, calendar, audio"
        )
    return mapped


def resolve_cli_policy(
    conn: sqlite3.Connection,
    *,
    tool_name: str,
    domain: str,
    agent_id: str | None = None,
    token: str | None = None,
) -> AgentPolicy | None:
    """Resolve and authenticate scoped CLI credentials (fail-closed on bad tokens)."""
    ensure_schema(conn)
    raw_token = token if token is not None else os.environ.get(AGENT_TOKEN_ENV)
    cleaned_token = raw_token.strip() if isinstance(raw_token, str) else ""
    cleaned_agent_id = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None

    if cleaned_token:
        if not cleaned_token.startswith(TOKEN_PREFIX):
            record_audit(
                conn,
                agent_id=cleaned_agent_id or "unknown",
                tool_name=tool_name,
                domain=domain,
                decision="denied",
                detail="scoped token must start with lv_agt_",
            )
            raise AccessDeniedError(
                "Access denied: invalid scoped agent token format.",
                agent_id=cleaned_agent_id,
                tool_name=tool_name,
                domain=domain,
                reason="invalid_token",
            )
        authed = authenticate_scoped_token(conn, cleaned_token)
        if authed is None:
            record_audit(
                conn,
                agent_id=cleaned_agent_id or "unknown",
                tool_name=tool_name,
                domain=domain,
                decision="denied",
                detail="invalid, expired, paused, or revoked scoped token",
            )
            raise AccessDeniedError(
                "Access denied: scoped token is invalid, paused, revoked, or expired.",
                agent_id=cleaned_agent_id,
                tool_name=tool_name,
                domain=domain,
                reason="invalid_token",
            )
        if cleaned_agent_id and cleaned_agent_id != authed.agent_id:
            record_audit(
                conn,
                agent_id=authed.agent_id,
                tool_name=tool_name,
                domain=domain,
                decision="denied",
                detail=f"requested --agent-id '{cleaned_agent_id}' does not match token agent",
            )
            raise AccessDeniedError(
                f"Access denied: --agent-id '{cleaned_agent_id}' does not match token owner '{authed.agent_id}'.",
                agent_id=authed.agent_id,
                tool_name=tool_name,
                domain=domain,
                reason="agent_id_mismatch",
            )
        return authed

    if cleaned_agent_id:
        try:
            policy = get_policy(conn, cleaned_agent_id)
        except ValueError as exc:
            record_audit(
                conn,
                agent_id=cleaned_agent_id[:64],
                tool_name=tool_name,
                domain=domain,
                decision="denied",
                detail=str(exc),
            )
            raise AccessDeniedError(
                f"Access denied: invalid agent_id {cleaned_agent_id!r}.",
                agent_id=cleaned_agent_id,
                tool_name=tool_name,
                domain=domain,
                reason="invalid_agent_id",
            ) from exc
        if policy is not None:
            return policy
        return get_default_preset_policy(cleaned_agent_id)

    return None


def _enforce_domains(
    conn: sqlite3.Connection,
    *,
    tool_name: str,
    domains: list[str],
    policy: AgentPolicy | None,
    requires_receipts: bool = False,
    query_preview: str = "",
    since_dt: datetime | None = None,
    knock_timeout: float | None = None,
) -> tuple[AgentPolicy | None, datetime | None, str]:
    """Run ``AccessEnforcer.check()`` for each required domain and return clamped state."""
    since_iso = since_dt.isoformat() if since_dt is not None else None
    timeout = _resolve_knock_timeout(knock_timeout)
    if policy is None:
        return None, since_dt, "owner"

    effective_policy: AgentPolicy | None = policy
    effective_since_dt = since_dt
    last_decision = "allowed"

    ordered_domains: list[str] = []
    for d in domains:
        if d not in ordered_domains:
            ordered_domains.append(d)

    for dom in ordered_domains:
        res: EnforcementResult = AccessEnforcer.check(
            tool_name,
            domain=dom,
            requires_receipts=requires_receipts,
            query_preview=query_preview,
            since=since_iso,
            timeout_s=timeout,
            conn=conn,
            policy=effective_policy,
        )
        effective_policy = res.policy or effective_policy
        last_decision = res.decision
        clamped_dt = _parse_timestamp_utc(res.effective_since)
        if clamped_dt is not None and (
            effective_since_dt is None or clamped_dt > effective_since_dt
        ):
            effective_since_dt = clamped_dt

    return effective_policy, effective_since_dt, last_decision


def _domain_allowed_for_policy(policy: AgentPolicy | None, domain: str) -> bool:
    if policy is None:
        return True
    return domain in policy.allowed_domains or policy.knock_policy == "auto_allow"


def _within_since_dt(ts: str | None, since_dt: datetime | None) -> bool:
    if since_dt is None:
        return True
    parsed = _parse_timestamp_utc(ts)
    if parsed is None:
        return False
    return parsed >= since_dt


def _search_audio_transcripts(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_dt: datetime | None,
    limit: int,
) -> list[dict[str, Any]]:
    """Gracefully search ``audio_transcripts`` when the table exists in SQLite."""
    if not ask_mod._table_exists(conn, "audio_transcripts"):
        return []

    cur = conn.execute(
        """
        SELECT id, session_id, started_at, ended_at, source_kind, title,
               speaker, language, transcript_text, engine, confidence, duration_seconds
        FROM audio_transcripts
        ORDER BY started_at DESC
        LIMIT 300
        """
    )
    rows = ask_mod._rows_as_dicts(cur)
    results: list[dict[str, Any]] = []
    for row in rows:
        ts = str(row.get("started_at") or "") or None
        if not _within_since_dt(ts, since_dt):
            continue
        title = str(row.get("title") or "Audio Transcript")
        speaker = str(row.get("speaker") or "Speaker 1")
        transcript = str(row.get("transcript_text") or "")
        source_kind = str(row.get("source_kind") or "audio")
        combined = f"{title} {speaker} {source_kind} {transcript}"
        matched, ratio = ask_mod._keyword_score(combined, keywords)
        if keywords and matched == 0:
            continue
        excerpt = ask_mod._best_excerpt(transcript, keywords) if transcript else title
        score = 2.7 + ratio + (0.25 * min(matched, 5))
        results.append(
            {
                "id": f"audio:{row.get('id')}",
                "evidence_id": f"audio:{row.get('id')}",
                "source_type": "audio",
                "timestamp": ts,
                "app_name": "Audio",
                "window_title": title,
                "url_domain": None,
                "speaker": speaker,
                "title": ask_mod._clip(title, 90),
                "excerpt": excerpt,
                "quote": excerpt,
                "score": round(score, 3),
                "is_direct_evidence": True,
                "_raw_text": combined,
            }
        )
    results.sort(key=lambda item: (item["score"], item.get("timestamp") or ""), reverse=True)
    return results[:limit]


def _search_captures_cli(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_dt: datetime | None,
    limit: int,
) -> list[dict[str, Any]]:
    if not ask_mod._table_exists(conn, "captures"):
        return []
    cur = conn.execute(
        """
        SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
        FROM captures
        ORDER BY timestamp DESC
        LIMIT 400
        """
    )
    rows = ask_mod._rows_as_dicts(cur)
    results: list[dict[str, Any]] = []
    for row in rows:
        ts = str(row.get("timestamp") or "") or None
        if not _within_since_dt(ts, since_dt):
            continue
        app_name = str(row.get("app_name") or "") or None
        window_title = str(row.get("window_title") or "") or None
        focused = str(row.get("focused_value") or "")
        visible = str(row.get("visible_text") or "")
        url = str(row.get("url") or "")
        url_domain = _extract_url_domain(url)
        combined = f"{app_name or ''} {window_title or ''} {focused} {visible} {url}"
        matched, ratio = ask_mod._keyword_score(combined, keywords)
        if keywords and matched == 0:
            continue
        quote_src = focused or visible or window_title or (app_name or "")
        excerpt = ask_mod._best_excerpt(quote_src, keywords)
        score = 2.2 + ratio + (0.25 * min(matched, 5))
        cap_id = f"capture:{row.get('id')}"
        results.append(
            {
                "id": cap_id,
                "evidence_id": cap_id,
                "source_type": "capture",
                "timestamp": ts,
                "app_name": app_name,
                "window_title": window_title,
                "url_domain": url_domain,
                "speaker": None,
                "title": ask_mod._clip(window_title or (app_name or "Screen Capture"), 90),
                "excerpt": excerpt,
                "quote": excerpt,
                "score": round(score, 3),
                "is_direct_evidence": True,
                "_raw_text": combined,
            }
        )
    results.sort(key=lambda item: (item["score"], item.get("timestamp") or ""), reverse=True)
    return results[:limit]


def _search_blocks_cli(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_dt: datetime | None,
    limit: int,
) -> list[dict[str, Any]]:
    if not ask_mod._table_exists(conn, "timeline_blocks"):
        return []
    cur = conn.execute(
        """
        SELECT id, start_time, end_time, entries, apps_used, focus_excerpt,
               focus_structured, attention_surface, normalization_status
        FROM timeline_blocks
        ORDER BY start_time DESC
        LIMIT 300
        """
    )
    rows = ask_mod._rows_as_dicts(cur)
    results: list[dict[str, Any]] = []
    for row in rows:
        ts = str(row.get("start_time") or "") or None
        if not _within_since_dt(ts, since_dt):
            continue
        try:
            entries_list = json.loads(row.get("entries") or "[]")
            if not isinstance(entries_list, list):
                entries_list = [str(entries_list)]
        except (TypeError, ValueError):
            entries_list = [str(row.get("entries") or "")]
        try:
            apps_list = json.loads(row.get("apps_used") or "[]")
            if not isinstance(apps_list, list):
                apps_list = [str(apps_list)]
        except (TypeError, ValueError):
            apps_list = []

        focus_excerpt = str(row.get("focus_excerpt") or "")
        focus_structured = str(row.get("focus_structured") or "")
        attention_surface = str(row.get("attention_surface") or "")
        app_name = str(apps_list[0]) if apps_list else None
        summary = attention_surface or (
            str(entries_list[0]) if entries_list else "Timeline Activity"
        )
        quote_src = focus_structured or " ".join(str(e) for e in entries_list) or focus_excerpt
        combined = f"{summary} {' '.join(str(a) for a in apps_list)} {quote_src} {focus_excerpt}"
        matched, ratio = ask_mod._keyword_score(combined, keywords)
        if keywords and matched == 0:
            continue
        excerpt = ask_mod._best_excerpt(quote_src, keywords)
        block_id = f"block:{row.get('id')}"
        score = 2.3 + ratio + (0.25 * min(matched, 5))
        results.append(
            {
                "id": block_id,
                "evidence_id": block_id,
                "source_type": "block",
                "timestamp": ts,
                "app_name": app_name,
                "window_title": attention_surface or None,
                "url_domain": None,
                "speaker": None,
                "title": ask_mod._clip(summary, 90),
                "excerpt": excerpt,
                "quote": excerpt,
                "score": round(score, 3),
                "is_direct_evidence": True,
                "_raw_text": combined,
            }
        )
    results.sort(key=lambda item: (item["score"], item.get("timestamp") or ""), reverse=True)
    return results[:limit]


def _search_memory_cli(
    conn: sqlite3.Connection,
    *,
    question: str,
    keywords: list[str],
    since_dt: datetime | None,
    policy: AgentPolicy | None,
    limit: int,
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    since_iso = since_dt.isoformat() if since_dt is not None else None

    if ask_mod._table_exists(conn, "entries"):
        try:
            hits = fts_store.search(conn, query=question, since=since_iso, top_k=max(limit, 12))
        except Exception:  # noqa: BLE001
            hits = []
        for idx, hit in enumerate(hits):
            if (
                since_dt is not None
                and hit.timestamp
                and not _within_since_dt(hit.timestamp, since_dt)
            ):
                continue
            item_domain = infer_domain(
                "read_memory", path=hit.path, query_preview=hit.content[:120]
            )
            if not _domain_allowed_for_policy(policy, item_domain):
                continue
            src_type, app_name = ask_mod._infer_memory_source(hit.path, content=hit.content)
            matched, ratio = ask_mod._keyword_score(f"{hit.path} {hit.content}", keywords)
            ev_id = f"memory:{hit.path}" if hit.path else f"entry:{hit.id}"
            seen_ids.add(f"entry:{hit.id}")
            seen_ids.add(ev_id)
            excerpt = ask_mod._best_excerpt(hit.content, keywords)
            score = 3.0 - (idx * 0.1) + ratio + (0.2 if matched else 0.0)
            results.append(
                {
                    "id": f"entry:{hit.id}",
                    "evidence_id": ev_id,
                    "source_type": src_type,
                    "timestamp": hit.timestamp or None,
                    "app_name": app_name,
                    "window_title": hit.path or None,
                    "url_domain": None,
                    "speaker": None,
                    "title": ask_mod._title_from_memory(hit.path, hit.content),
                    "excerpt": excerpt,
                    "quote": excerpt,
                    "score": round(score, 3),
                    "is_direct_evidence": True,
                    "_raw_text": f"{hit.path} {hit.content}",
                }
            )

    if ask_mod._table_exists(conn, "evo_nodes"):
        cur = conn.execute(
            """
            SELECT node_id, content, memory_at, gmt_created, file_name, tags,
                   occurred_at, schema_summary
            FROM evo_nodes
            WHERE is_latest = 1 AND status = 'active'
            ORDER BY COALESCE(occurred_at, memory_at, gmt_created, '') DESC
            LIMIT 300
            """
        )
        for row in ask_mod._rows_as_dicts(cur):
            node_id = str(row.get("node_id") or "")
            if f"entry:{node_id}" in seen_ids or f"evo:{node_id}" in seen_ids:
                continue
            ts = (
                str(row.get("occurred_at") or row.get("memory_at") or row.get("gmt_created") or "")
                or None
            )
            if since_dt is not None and not _within_since_dt(ts, since_dt):
                continue
            file_name = str(row.get("file_name") or "")
            content = str(row.get("content") or "")
            tags = str(row.get("tags") or "")
            summary = str(row.get("schema_summary") or "")
            item_domain = infer_domain("read_memory", path=file_name, query_preview=content[:120])
            if not _domain_allowed_for_policy(policy, item_domain):
                continue
            combined = f"{file_name} {tags} {summary} {content}"
            matched, ratio = ask_mod._keyword_score(combined, keywords)
            if keywords and matched == 0:
                continue
            src_type, app_name = ask_mod._infer_memory_source(file_name, tags=tags, content=content)
            ev_id = f"memory:{file_name}" if file_name else f"evo:{node_id}"
            excerpt = ask_mod._best_excerpt(content or summary, keywords)
            score = 2.5 + ratio + (0.2 * min(matched, 5))
            results.append(
                {
                    "id": f"evo:{node_id}",
                    "evidence_id": ev_id,
                    "source_type": src_type,
                    "timestamp": ts,
                    "app_name": app_name,
                    "window_title": file_name or None,
                    "url_domain": None,
                    "speaker": None,
                    "title": ask_mod._title_from_memory(file_name, content or summary),
                    "excerpt": excerpt,
                    "quote": excerpt,
                    "score": round(score, 3),
                    "is_direct_evidence": True,
                    "_raw_text": combined,
                }
            )

    results.sort(key=lambda item: (item["score"], item.get("timestamp") or ""), reverse=True)
    return results[:limit]


def _search_calendar_cli(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_dt: datetime | None,
    calendar_intent: bool,
    limit: int,
) -> list[dict[str, Any]]:
    if not ask_mod._table_exists(conn, "calendar_events"):
        return []
    cur = conn.execute(
        """
        SELECT id, calendar_name, title, start_at, end_at, is_all_day,
               location, notes, attendees_count
        FROM calendar_events
        ORDER BY start_at DESC
        LIMIT 300
        """
    )
    rows = ask_mod._rows_as_dicts(cur)
    results: list[dict[str, Any]] = []
    for row in rows:
        start_at = str(row.get("start_at") or "")
        end_at = str(row.get("end_at") or "")
        if not _within_since_dt(start_at or end_at, since_dt):
            continue
        title = str(row.get("title") or "Calendar Event")
        location = str(row.get("location") or "")
        notes = str(row.get("notes") or "")
        cal_name = str(row.get("calendar_name") or "Calendar")
        combined = f"{cal_name} {title} {location} {notes} {start_at}"
        matched, ratio = ask_mod._keyword_score(combined, keywords)
        if keywords and matched == 0 and not calendar_intent:
            continue
        parts = [title]
        if start_at:
            window = f"{start_at} to {end_at}" if end_at and end_at != start_at else start_at
            parts.append(f"({window})")
        if location:
            parts.append(f"at {location}")
        if notes:
            parts.append(f"- {notes}")
        excerpt = ask_mod._clip(" ".join(parts))
        cal_id = f"calendar:{row.get('id')}"
        score = (2.8 if matched > 0 else 1.7) + ratio + (0.25 * min(matched, 5))
        results.append(
            {
                "id": cal_id,
                "evidence_id": cal_id,
                "source_type": "calendar",
                "timestamp": start_at or None,
                "app_name": "Calendar",
                "window_title": cal_name,
                "url_domain": None,
                "speaker": None,
                "title": ask_mod._clip(title, 90),
                "excerpt": excerpt,
                "quote": excerpt,
                "score": round(score, 3),
                "is_direct_evidence": matched > 0 or calendar_intent,
                "_raw_text": combined,
            }
        )
    results.sort(key=lambda item: (item["score"], item.get("timestamp") or ""), reverse=True)
    return results[:limit]


def _search_health_cli(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_dt: datetime | None,
    health_intent: bool,
    limit: int,
) -> list[dict[str, Any]]:
    if not ask_mod._table_exists(conn, "health_events"):
        return []
    cur = conn.execute(
        """
        SELECT id, provider, external_id, metric, value_json, unit,
               started_at, ended_at, device, metadata_json
        FROM health_events
        ORDER BY started_at DESC
        LIMIT 300
        """
    )
    rows = ask_mod._rows_as_dicts(cur)
    results: list[dict[str, Any]] = []
    for row in rows:
        started_at = str(row.get("started_at") or "")
        if not _within_since_dt(started_at, since_dt):
            continue
        metric = str(row.get("metric") or "")
        provider = str(row.get("provider") or "health")
        unit = str(row.get("unit") or "")
        value_json = str(row.get("value_json") or "")
        metadata_json = str(row.get("metadata_json") or "{}")
        metric_label = ask_mod._format_metric_label(metric)
        value_str = ask_mod._format_health_value(value_json, unit)
        combined = f"{provider} {metric} {metric_label} {value_str} {metadata_json} {started_at}"
        matched, ratio = ask_mod._keyword_score(combined, keywords)
        if keywords and matched == 0 and not health_intent:
            continue
        app_name = ask_mod._format_provider_app(provider)
        title = f"{metric_label}: {value_str}"
        excerpt = ask_mod._clip(f"{metric_label} recorded as {value_str} on {started_at[:10]}")
        ev_id = f"health:{row.get('external_id') or row.get('id')}"
        score = (2.8 if matched > 0 else 2.0) + ratio + (0.25 * min(matched, 5))
        results.append(
            {
                "id": ev_id,
                "evidence_id": ev_id,
                "source_type": "health",
                "timestamp": started_at or None,
                "app_name": app_name,
                "window_title": None,
                "url_domain": None,
                "speaker": None,
                "title": ask_mod._clip(title, 90),
                "excerpt": excerpt,
                "quote": excerpt,
                "score": round(score, 3),
                "is_direct_evidence": matched > 0 or health_intent,
                "_raw_text": combined,
            }
        )
    results.sort(key=lambda item: (item["score"], item.get("timestamp") or ""), reverse=True)
    return results[:limit]


def _sanitize_result_item(
    item: dict[str, Any],
    *,
    policy: AgentPolicy | None,
) -> dict[str, Any]:
    """Scrub all text fields via L0 ``scrub.scan()`` and enforce ``allow_receipts``."""
    receipts_restricted = policy is not None and not policy.allow_receipts
    title = _scrub_text(item.get("title"))
    window_title = _scrub_text(item.get("window_title")) if item.get("window_title") else None
    raw_excerpt = _scrub_text(item.get("excerpt") or item.get("quote"))
    excerpt = _POLICY_REDACTED_EXCERPT if receipts_restricted else raw_excerpt

    return {
        "id": str(item.get("id") or item.get("evidence_id") or ""),
        "evidence_id": str(item.get("evidence_id") or item.get("id") or ""),
        "source_type": str(item.get("source_type") or "memory"),
        "timestamp": item.get("timestamp"),
        "app_name": item.get("app_name"),
        "window_title": window_title,
        "url_domain": item.get("url_domain"),
        "speaker": _scrub_text(item.get("speaker")) if item.get("speaker") else None,
        "title": title,
        "excerpt": excerpt,
        "score": float(item.get("score") or 0.0),
    }


def _sanitize_timeline_item(
    item: dict[str, Any],
    *,
    policy: AgentPolicy | None,
) -> dict[str, Any]:
    receipts_restricted = policy is not None and not policy.allow_receipts
    summary = _scrub_text(item.get("summary"))
    window_title = _scrub_text(item.get("window_title")) if item.get("window_title") else None
    excerpt = _POLICY_REDACTED_EXCERPT if receipts_restricted else _scrub_text(item.get("excerpt"))
    return {
        "id": str(item.get("id") or ""),
        "evidence_id": str(item.get("evidence_id") or item.get("id") or ""),
        "timestamp": item.get("timestamp"),
        "source_type": str(item.get("source_type") or ""),
        "app_name": item.get("app_name"),
        "window_title": window_title,
        "url_domain": item.get("url_domain"),
        "summary": summary,
        "excerpt": excerpt,
    }


def run_query(
    question: str,
    *,
    since: str | None = None,
    sources: str | list[str] | None = None,
    limit: int = 10,
    agent_id: str | None = None,
    token: str | None = None,
    synthesize: bool = False,
    knock_timeout: float | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Programmatic entry point for ``lavania query``."""
    started = time.perf_counter()
    clean_q = (question or "").strip()
    if not clean_q:
        raise ValueError("query must be a non-empty string")
    bounded_limit = max(1, min(int(limit), 50))
    requested_since_dt = parse_since(since)
    requested_sources = _parse_sources_csv(sources)

    inferred_domain = infer_domain("search", query_preview=clean_q)
    required_domains: list[str] = [inferred_domain]
    if requested_sources:
        for src in requested_sources:
            mapped = _SOURCE_TO_DOMAIN.get(src)
            if mapped and mapped not in required_domains:
                required_domains.append(mapped)

    with contextlib.nullcontext(conn) if conn is not None else fts_store.cursor() as db_conn:
        policy = resolve_cli_policy(
            db_conn,
            tool_name="agent_cli.query",
            domain=required_domains[0],
            agent_id=agent_id,
            token=token,
        )
        effective_policy, effective_since_dt, decision = _enforce_domains(
            db_conn,
            tool_name="agent_cli.query",
            domains=required_domains,
            policy=policy,
            requires_receipts=False,
            query_preview=clean_q,
            since_dt=requested_since_dt,
            knock_timeout=knock_timeout,
        )

        # Determine active sources after enforcing policy scopes.
        default_sources = ["captures", "memory", "calendar", "audio", "timeline", "health"]
        active_sources = list(requested_sources) if requested_sources else default_sources

        keywords = ask_mod._extract_keywords(clean_q)
        kw_set = set(keywords)
        calendar_intent = bool(kw_set & ask_mod._CALENDAR_INTENT_KEYWORDS)
        health_intent = bool(kw_set & ask_mod._HEALTH_INTENT_KEYWORDS)

        candidates: list[dict[str, Any]] = []
        searched_sources: list[str] = []

        if "captures" in active_sources and _domain_allowed_for_policy(
            effective_policy, "raw_captures"
        ):
            searched_sources.append("captures")
            candidates.extend(
                _search_captures_cli(
                    db_conn,
                    keywords=keywords,
                    since_dt=effective_since_dt,
                    limit=bounded_limit,
                )
            )
        if "memory" in active_sources and (
            _domain_allowed_for_policy(effective_policy, "work")
            or _domain_allowed_for_policy(effective_policy, "personal")
            or _domain_allowed_for_policy(effective_policy, "playbooks")
        ):
            searched_sources.append("memory")
            candidates.extend(
                _search_memory_cli(
                    db_conn,
                    question=clean_q,
                    keywords=keywords,
                    since_dt=effective_since_dt,
                    policy=effective_policy,
                    limit=bounded_limit,
                )
            )
        if "timeline" in active_sources and (
            _domain_allowed_for_policy(effective_policy, "work")
            or _domain_allowed_for_policy(effective_policy, "raw_captures")
        ):
            searched_sources.append("timeline")
            candidates.extend(
                _search_blocks_cli(
                    db_conn,
                    keywords=keywords,
                    since_dt=effective_since_dt,
                    limit=bounded_limit,
                )
            )
        if "calendar" in active_sources and _domain_allowed_for_policy(
            effective_policy, "calendar"
        ):
            searched_sources.append("calendar")
            candidates.extend(
                _search_calendar_cli(
                    db_conn,
                    keywords=keywords,
                    since_dt=effective_since_dt,
                    calendar_intent=calendar_intent,
                    limit=bounded_limit,
                )
            )
        if "audio" in active_sources and (
            _domain_allowed_for_policy(effective_policy, "work")
            or _domain_allowed_for_policy(effective_policy, "personal")
        ):
            searched_sources.append("audio")
            candidates.extend(
                _search_audio_transcripts(
                    db_conn,
                    keywords=keywords,
                    since_dt=effective_since_dt,
                    limit=bounded_limit,
                )
            )
        if "health" in active_sources and _domain_allowed_for_policy(effective_policy, "health"):
            searched_sources.append("health")
            candidates.extend(
                _search_health_cli(
                    db_conn,
                    keywords=keywords,
                    since_dt=effective_since_dt,
                    health_intent=health_intent,
                    limit=bounded_limit,
                )
            )

    # Deduplicate and rank deterministically.
    candidates.sort(
        key=lambda c: (
            1 if c.get("is_direct_evidence") else 0,
            float(c.get("score") or 0.0),
            str(c.get("timestamp") or ""),
        ),
        reverse=True,
    )
    seen_ids: set[str] = set()
    ranked: list[dict[str, Any]] = []
    for cand in candidates:
        cid = str(cand.get("evidence_id") or cand.get("id") or "")
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        ranked.append(_sanitize_result_item(cand, policy=effective_policy))
        if len(ranked) >= bounded_limit:
            break

    citations_for_answer = [
        {
            "id": item["evidence_id"],
            "source_type": item["source_type"],
            "app_name": item["app_name"],
            "timestamp": item["timestamp"],
            "title": item["title"],
            "quote": item["excerpt"],
            "is_direct_evidence": True,
        }
        for item in ranked
    ]

    mode = "retrieval_only"
    answer = ""
    if synthesize and citations_for_answer:
        try:
            cfg = config_mod.load(paths_mod.config_file())
            if ask_mod._should_attempt_llm(cfg, "assistant"):
                system_prompt = prompts_mod.load("ask_lavania.md")
                user_prompt = ask_mod._format_evidence_for_llm(
                    clean_q, citations_for_answer, [], ""
                )
                resp = llm_mod.call_llm(
                    cfg,
                    "assistant",
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                )
                text = llm_mod.extract_text(resp).strip()
                if text:
                    answer = _scrub_text(text)
                    mode = "llm"
        except Exception as exc:  # noqa: BLE001
            logger.debug("agent_cli query LLM synthesis skipped (%s)", type(exc).__name__)

    if not answer:
        answer = _scrub_text(ask_mod._deterministic_answer(clean_q, citations_for_answer, [], ""))
        mode = "retrieval_only"

    return {
        "ok": True,
        "query": clean_q,
        "mode": mode,
        "answer": answer,
        "results": ranked,
        "count": len(ranked),
        "sources": searched_sources,
        "since": requested_since_dt.isoformat() if requested_since_dt is not None else None,
        "effective_since": (
            effective_since_dt.isoformat() if effective_since_dt is not None else None
        ),
        "agent_id": effective_policy.agent_id if effective_policy is not None else None,
        "policy_decision": decision,
        "receipts_restricted": bool(
            effective_policy is not None and not effective_policy.allow_receipts
        ),
        "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def _collect_timeline_items(
    conn: sqlite3.Connection,
    *,
    since_dt: datetime | None,
    until_dt: datetime | None = None,
    source: str = "all",
    app_filter: str | None = None,
    policy: AgentPolicy | None = None,
    limit: int = 30,
    exclude_evidence_id: str | None = None,
) -> list[dict[str, Any]]:
    app_needle = app_filter.strip().lower() if app_filter and app_filter.strip() else None
    raw_items: list[tuple[datetime, dict[str, Any]]] = []

    def _in_window(ts: str | None) -> datetime | None:
        parsed = _parse_timestamp_utc(ts)
        if parsed is None:
            return None
        if since_dt is not None and parsed < since_dt:
            return None
        if until_dt is not None and parsed > until_dt:
            return None
        return parsed

    if (
        source in {"all", "capture"}
        and ask_mod._table_exists(conn, "captures")
        and _domain_allowed_for_policy(policy, "raw_captures")
    ):
        cur = conn.execute(
            """
            SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
            FROM captures
            ORDER BY timestamp DESC
            LIMIT 500
            """
        )
        for row in ask_mod._rows_as_dicts(cur):
            ev_id = f"capture:{row.get('id')}"
            if exclude_evidence_id and ev_id == exclude_evidence_id:
                continue
            ts = str(row.get("timestamp") or "")
            parsed_ts = _in_window(ts)
            if parsed_ts is None:
                continue
            app_name = str(row.get("app_name") or "") or None
            if app_needle and app_needle not in (app_name or "").lower():
                continue
            window_title = str(row.get("window_title") or "") or None
            focused = str(row.get("focused_value") or "")
            visible = str(row.get("visible_text") or "")
            url_domain = _extract_url_domain(row.get("url"))
            summary = window_title or (app_name or "Screen Capture")
            excerpt = ask_mod._clip(focused or visible or summary)
            raw_items.append(
                (
                    parsed_ts,
                    _sanitize_timeline_item(
                        {
                            "id": str(row.get("id")),
                            "evidence_id": ev_id,
                            "timestamp": ts,
                            "source_type": "capture",
                            "app_name": app_name,
                            "window_title": window_title,
                            "url_domain": url_domain,
                            "summary": ask_mod._clip(summary, 120),
                            "excerpt": excerpt,
                        },
                        policy=policy,
                    ),
                )
            )

    if (
        source in {"all", "block"}
        and ask_mod._table_exists(conn, "timeline_blocks")
        and (
            _domain_allowed_for_policy(policy, "work")
            or _domain_allowed_for_policy(policy, "raw_captures")
        )
    ):
        cur = conn.execute(
            """
            SELECT id, start_time, end_time, entries, apps_used,
                   focus_excerpt, focus_structured, attention_surface
            FROM timeline_blocks
            ORDER BY start_time DESC
            LIMIT 400
            """
        )
        for row in ask_mod._rows_as_dicts(cur):
            ev_id = f"block:{row.get('id')}"
            if exclude_evidence_id and ev_id == exclude_evidence_id:
                continue
            ts = str(row.get("start_time") or "")
            parsed_ts = _in_window(ts)
            if parsed_ts is None:
                continue
            try:
                apps_list = json.loads(row.get("apps_used") or "[]")
                if not isinstance(apps_list, list):
                    apps_list = [str(apps_list)]
            except (TypeError, ValueError):
                apps_list = []
            try:
                entries_list = json.loads(row.get("entries") or "[]")
                if not isinstance(entries_list, list):
                    entries_list = [str(entries_list)]
            except (TypeError, ValueError):
                entries_list = [str(row.get("entries") or "")]
            app_name = str(apps_list[0]) if apps_list else None
            if app_needle and not any(app_needle in str(a).lower() for a in apps_list):
                continue
            surface = str(row.get("attention_surface") or "") or None
            summary = surface or (str(entries_list[0]) if entries_list else "Timeline Block")
            excerpt = ask_mod._clip(
                str(row.get("focus_structured") or "")
                or " ".join(str(e) for e in entries_list)
                or str(row.get("focus_excerpt") or "")
            )
            raw_items.append(
                (
                    parsed_ts,
                    _sanitize_timeline_item(
                        {
                            "id": str(row.get("id")),
                            "evidence_id": ev_id,
                            "timestamp": ts,
                            "source_type": "block",
                            "app_name": app_name,
                            "window_title": surface,
                            "url_domain": None,
                            "summary": ask_mod._clip(summary, 120),
                            "excerpt": excerpt,
                        },
                        policy=policy,
                    ),
                )
            )

    if (
        source in {"all", "calendar"}
        and ask_mod._table_exists(conn, "calendar_events")
        and _domain_allowed_for_policy(policy, "calendar")
    ):
        cur = conn.execute(
            """
            SELECT id, calendar_name, title, start_at, end_at, location, notes
            FROM calendar_events
            ORDER BY start_at DESC
            LIMIT 300
            """
        )
        for row in ask_mod._rows_as_dicts(cur):
            ev_id = f"calendar:{row.get('id')}"
            if exclude_evidence_id and ev_id == exclude_evidence_id:
                continue
            ts = str(row.get("start_at") or "")
            parsed_ts = _in_window(ts)
            if parsed_ts is None:
                continue
            app_name = "Calendar"
            if app_needle and app_needle not in app_name.lower():
                continue
            title = str(row.get("title") or "Calendar Event")
            cal_name = str(row.get("calendar_name") or "Calendar")
            location = str(row.get("location") or "")
            notes = str(row.get("notes") or "")
            parts = [title]
            if location:
                parts.append(f"at {location}")
            if notes:
                parts.append(f"- {notes}")
            raw_items.append(
                (
                    parsed_ts,
                    _sanitize_timeline_item(
                        {
                            "id": str(row.get("id")),
                            "evidence_id": ev_id,
                            "timestamp": ts,
                            "source_type": "calendar",
                            "app_name": app_name,
                            "window_title": cal_name,
                            "url_domain": None,
                            "summary": ask_mod._clip(title, 120),
                            "excerpt": ask_mod._clip(" ".join(parts)),
                        },
                        policy=policy,
                    ),
                )
            )

    if (
        source in {"all", "audio"}
        and ask_mod._table_exists(conn, "audio_transcripts")
        and (
            _domain_allowed_for_policy(policy, "work")
            or _domain_allowed_for_policy(policy, "personal")
        )
    ):
        cur = conn.execute(
            """
            SELECT id, started_at, ended_at, source_kind, title, speaker, transcript_text
            FROM audio_transcripts
            ORDER BY started_at DESC
            LIMIT 300
            """
        )
        for row in ask_mod._rows_as_dicts(cur):
            ev_id = f"audio:{row.get('id')}"
            if exclude_evidence_id and ev_id == exclude_evidence_id:
                continue
            ts = str(row.get("started_at") or "")
            parsed_ts = _in_window(ts)
            if parsed_ts is None:
                continue
            app_name = "Audio"
            if app_needle and app_needle not in app_name.lower():
                continue
            title = str(row.get("title") or "Audio Transcript")
            speaker = str(row.get("speaker") or "Speaker 1")
            transcript = str(row.get("transcript_text") or "")
            summary = f"{title} ({speaker})" if speaker else title
            raw_items.append(
                (
                    parsed_ts,
                    _sanitize_timeline_item(
                        {
                            "id": str(row.get("id")),
                            "evidence_id": ev_id,
                            "timestamp": ts,
                            "source_type": "audio",
                            "app_name": app_name,
                            "window_title": title,
                            "url_domain": None,
                            "summary": ask_mod._clip(summary, 120),
                            "excerpt": ask_mod._clip(transcript),
                        },
                        policy=policy,
                    ),
                )
            )

    # Keep the most recent `limit` events, then return them in chronological order (oldest -> newest).
    raw_items.sort(key=lambda pair: pair[0], reverse=True)
    selected = raw_items[:limit]
    selected.sort(key=lambda pair: pair[0])
    return [item for _, item in selected]


def run_timeline(
    *,
    since: str = "4h",
    limit: int = 30,
    app: str | None = None,
    source: str = "all",
    agent_id: str | None = None,
    token: str | None = None,
    knock_timeout: float | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Programmatic entry point for ``lavania timeline``."""
    bounded_limit = max(1, min(int(limit), 200))
    normalized_source = _normalize_timeline_source(source)
    requested_since_dt = parse_since(since)

    with contextlib.nullcontext(conn) if conn is not None else fts_store.cursor() as db_conn:
        initial_domain = _SOURCE_TO_DOMAIN.get(normalized_source, "work")
        policy = resolve_cli_policy(
            db_conn,
            tool_name="agent_cli.timeline",
            domain=initial_domain,
            agent_id=agent_id,
            token=token,
        )
        if normalized_source == "all" and policy is not None:
            if "raw_captures" in policy.allowed_domains:
                check_domain = "raw_captures"
            elif "work" in policy.allowed_domains:
                check_domain = "work"
            elif "calendar" in policy.allowed_domains:
                check_domain = "calendar"
            else:
                check_domain = "raw_captures"
        else:
            check_domain = initial_domain

        effective_policy, effective_since_dt, decision = _enforce_domains(
            db_conn,
            tool_name="agent_cli.timeline",
            domains=[check_domain],
            policy=policy,
            requires_receipts=False,
            query_preview=f"timeline source={normalized_source} app={app or '*'}",
            since_dt=requested_since_dt,
            knock_timeout=knock_timeout,
        )
        items = _collect_timeline_items(
            db_conn,
            since_dt=effective_since_dt,
            source=normalized_source,
            app_filter=app,
            policy=effective_policy,
            limit=bounded_limit,
        )

    return {
        "ok": True,
        "since": requested_since_dt.isoformat() if requested_since_dt is not None else None,
        "effective_since": (
            effective_since_dt.isoformat() if effective_since_dt is not None else None
        ),
        "source": normalized_source,
        "app": app,
        "agent_id": effective_policy.agent_id if effective_policy is not None else None,
        "policy_decision": decision,
        "receipts_restricted": bool(
            effective_policy is not None and not effective_policy.allow_receipts
        ),
        "count": len(items),
        "items": items,
    }


def _infer_evidence_domain(evidence_id: str) -> tuple[str, str, str]:
    """Parse ``<prefix>:<identifier>`` and return ``(prefix, target_id, access_domain)``."""
    cleaned = (evidence_id or "").strip()
    if ":" not in cleaned:
        raise ValueError(
            f"invalid evidence_id {evidence_id!r}; expected format <type>:<id> "
            "(e.g. capture:cap-1, block:blk-1, calendar:evt-1, audio:aud-1, memory:notes.md)"
        )
    prefix, target_id = cleaned.split(":", 1)
    prefix = prefix.strip().lower()
    target_id = target_id.strip()
    if not prefix or not target_id:
        raise ValueError(f"invalid evidence_id {evidence_id!r}; both type and id are required")

    if prefix in {"capture", "captures"}:
        return "capture", target_id, "raw_captures"
    if prefix in {"block", "blocks", "timeline"}:
        return "block", target_id, "work"
    if prefix in {"calendar", "calendar_event"}:
        return "calendar", target_id, "calendar"
    if prefix in {"audio", "audio_transcript"}:
        return "audio", target_id, "work"
    if prefix in {"health", "health_event"}:
        return "health", target_id, "health"
    if prefix in {"memory", "entry", "evo", "document", "notion", "obsidian"}:
        domain = infer_domain("read_memory", path=target_id, query_preview=target_id)
        return prefix, target_id, domain
    raise ValueError(
        f"unsupported evidence type {prefix!r}; expected capture, block, calendar, audio, memory, entry, evo, or health"
    )


def _lookup_evidence_local(
    conn: sqlite3.Connection,
    prefix: str,
    target_id: str,
) -> dict[str, Any] | None:
    if prefix == "capture" and ask_mod._table_exists(conn, "captures"):
        row = conn.execute(
            """
            SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
            FROM captures
            WHERE id = ?
            """,
            (target_id,),
        ).fetchone()
        if row is None and target_id.isdigit():
            row = conn.execute(
                """
                SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
                FROM captures
                WHERE rowid = ?
                """,
                (int(target_id),),
            ).fetchone()
        if row is None:
            return None
        rec = dict(
            zip(
                (
                    "id",
                    "timestamp",
                    "app_name",
                    "window_title",
                    "focused_value",
                    "visible_text",
                    "url",
                ),
                row,
                strict=False,
            )
        )
        title = str(rec.get("window_title") or rec.get("app_name") or "Screen Capture")
        body = str(rec.get("focused_value") or rec.get("visible_text") or title)
        return {
            "id": str(rec["id"]),
            "evidence_id": f"capture:{rec['id']}",
            "source_type": "capture",
            "timestamp": str(rec.get("timestamp") or "") or None,
            "app_name": str(rec.get("app_name") or "") or None,
            "window_title": str(rec.get("window_title") or "") or None,
            "url_domain": _extract_url_domain(rec.get("url")),
            "speaker": None,
            "summary": ask_mod._clip(title, 120),
            "excerpt": body,
        }

    if prefix == "block" and ask_mod._table_exists(conn, "timeline_blocks"):
        row = conn.execute(
            """
            SELECT id, start_time, end_time, entries, apps_used,
                   focus_excerpt, focus_structured, attention_surface
            FROM timeline_blocks
            WHERE id = ?
            """,
            (target_id,),
        ).fetchone()
        if row is None:
            return None
        rec = dict(
            zip(
                (
                    "id",
                    "start_time",
                    "end_time",
                    "entries",
                    "apps_used",
                    "focus_excerpt",
                    "focus_structured",
                    "attention_surface",
                ),
                row,
                strict=False,
            )
        )
        try:
            apps_list = json.loads(rec.get("apps_used") or "[]")
            if not isinstance(apps_list, list):
                apps_list = [str(apps_list)]
        except (TypeError, ValueError):
            apps_list = []
        try:
            entries_list = json.loads(rec.get("entries") or "[]")
            if not isinstance(entries_list, list):
                entries_list = [str(entries_list)]
        except (TypeError, ValueError):
            entries_list = [str(rec.get("entries") or "")]
        surface = str(rec.get("attention_surface") or "") or None
        summary = surface or (str(entries_list[0]) if entries_list else "Timeline Block")
        body = (
            str(rec.get("focus_structured") or "")
            or " ".join(str(e) for e in entries_list)
            or str(rec.get("focus_excerpt") or "")
        )
        return {
            "id": str(rec["id"]),
            "evidence_id": f"block:{rec['id']}",
            "source_type": "block",
            "timestamp": str(rec.get("start_time") or "") or None,
            "app_name": str(apps_list[0]) if apps_list else None,
            "window_title": surface,
            "url_domain": None,
            "speaker": None,
            "summary": ask_mod._clip(summary, 120),
            "excerpt": body,
        }

    if prefix == "calendar" and ask_mod._table_exists(conn, "calendar_events"):
        row = conn.execute(
            """
            SELECT id, calendar_name, title, start_at, end_at, location, notes
            FROM calendar_events
            WHERE id = ?
            """,
            (target_id,),
        ).fetchone()
        if row is None:
            return None
        rec = dict(
            zip(
                ("id", "calendar_name", "title", "start_at", "end_at", "location", "notes"),
                row,
                strict=False,
            )
        )
        title = str(rec.get("title") or "Calendar Event")
        parts = [title]
        if rec.get("start_at"):
            end_at = rec.get("end_at")
            window = (
                f"{rec['start_at']} to {end_at}"
                if end_at and end_at != rec["start_at"]
                else str(rec["start_at"])
            )
            parts.append(f"({window})")
        if rec.get("location"):
            parts.append(f"at {rec['location']}")
        if rec.get("notes"):
            parts.append(f"- {rec['notes']}")
        return {
            "id": str(rec["id"]),
            "evidence_id": f"calendar:{rec['id']}",
            "source_type": "calendar",
            "timestamp": str(rec.get("start_at") or "") or None,
            "app_name": "Calendar",
            "window_title": str(rec.get("calendar_name") or "Calendar"),
            "url_domain": None,
            "speaker": None,
            "summary": ask_mod._clip(title, 120),
            "excerpt": " ".join(parts),
        }

    if prefix == "audio" and ask_mod._table_exists(conn, "audio_transcripts"):
        row = conn.execute(
            """
            SELECT id, started_at, ended_at, source_kind, title, speaker,
                   transcript_text, engine, duration_seconds
            FROM audio_transcripts
            WHERE id = ?
            """,
            (target_id,),
        ).fetchone()
        if row is None:
            return None
        rec = dict(
            zip(
                (
                    "id",
                    "started_at",
                    "ended_at",
                    "source_kind",
                    "title",
                    "speaker",
                    "transcript_text",
                    "engine",
                    "duration_seconds",
                ),
                row,
                strict=False,
            )
        )
        title = str(rec.get("title") or "Audio Transcript")
        speaker = str(rec.get("speaker") or "Speaker 1")
        return {
            "id": str(rec["id"]),
            "evidence_id": f"audio:{rec['id']}",
            "source_type": "audio",
            "timestamp": str(rec.get("started_at") or "") or None,
            "app_name": "Audio",
            "window_title": title,
            "url_domain": None,
            "speaker": speaker,
            "summary": ask_mod._clip(f"{title} ({speaker})", 120),
            "excerpt": str(rec.get("transcript_text") or ""),
        }

    if prefix == "health" and ask_mod._table_exists(conn, "health_events"):
        row = conn.execute(
            """
            SELECT id, provider, external_id, metric, value_json, unit, started_at
            FROM health_events
            WHERE external_id = ? OR CAST(id AS TEXT) = ?
            LIMIT 1
            """,
            (target_id, target_id),
        ).fetchone()
        if row is None:
            return None
        rec = dict(
            zip(
                ("id", "provider", "external_id", "metric", "value_json", "unit", "started_at"),
                row,
                strict=False,
            )
        )
        metric_label = ask_mod._format_metric_label(str(rec.get("metric") or ""))
        value_str = ask_mod._format_health_value(
            str(rec.get("value_json") or ""), str(rec.get("unit") or "")
        )
        return {
            "id": str(rec.get("external_id") or rec.get("id")),
            "evidence_id": f"health:{rec.get('external_id') or rec.get('id')}",
            "source_type": "health",
            "timestamp": str(rec.get("started_at") or "") or None,
            "app_name": ask_mod._format_provider_app(str(rec.get("provider") or "health")),
            "window_title": None,
            "url_domain": None,
            "speaker": None,
            "summary": f"{metric_label}: {value_str}",
            "excerpt": f"{metric_label} recorded as {value_str}",
        }

    if prefix in {"memory", "entry", "evo", "document", "notion", "obsidian"}:
        if ask_mod._table_exists(conn, "entries"):
            row = conn.execute(
                """
                SELECT id, path, timestamp, content
                FROM entries
                WHERE id = ? OR path = ?
                LIMIT 1
                """,
                (target_id, target_id),
            ).fetchone()
            if row is not None:
                ent_id, ent_path, ent_ts, ent_content = row
                return {
                    "id": str(ent_id),
                    "evidence_id": f"memory:{ent_path}" if ent_path else f"entry:{ent_id}",
                    "source_type": "memory",
                    "timestamp": str(ent_ts or "") or None,
                    "app_name": None,
                    "window_title": str(ent_path or "") or None,
                    "url_domain": None,
                    "speaker": None,
                    "summary": ask_mod._title_from_memory(
                        str(ent_path or ""), str(ent_content or "")
                    ),
                    "excerpt": str(ent_content or ""),
                }

        if ask_mod._table_exists(conn, "evo_nodes"):
            row = conn.execute(
                """
                SELECT node_id, file_name, COALESCE(occurred_at, memory_at, gmt_created), content
                FROM evo_nodes
                WHERE (node_id = ? OR file_name = ?) AND is_latest = 1
                LIMIT 1
                """,
                (target_id, target_id),
            ).fetchone()
            if row is not None:
                node_id, file_name, ts, content = row
                return {
                    "id": str(node_id),
                    "evidence_id": f"memory:{file_name}" if file_name else f"evo:{node_id}",
                    "source_type": "memory",
                    "timestamp": str(ts or "") or None,
                    "app_name": None,
                    "window_title": str(file_name or "") or None,
                    "url_domain": None,
                    "speaker": None,
                    "summary": ask_mod._title_from_memory(str(file_name or ""), str(content or "")),
                    "excerpt": str(content or ""),
                }

        # Safe on-disk fallback inside ~/.lavania/memory/ (strict path-traversal guard).
        memory_root = paths_mod.memory_dir().resolve()
        candidate = (memory_root / target_id.lstrip("/")).resolve()
        try:
            candidate.relative_to(memory_root)
        except ValueError:
            return None
        if candidate.is_file():
            content = candidate.read_text(encoding="utf-8", errors="replace")
            rel = str(candidate.relative_to(memory_root))
            mtime = datetime.fromtimestamp(candidate.stat().st_mtime, tz=UTC).isoformat()
            return {
                "id": rel,
                "evidence_id": f"memory:{rel}",
                "source_type": "memory",
                "timestamp": mtime,
                "app_name": None,
                "window_title": rel,
                "url_domain": None,
                "speaker": None,
                "summary": ask_mod._title_from_memory(rel, content),
                "excerpt": content[:2000],
            }

    return None


def _sanitize_evidence_record(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(record.get("id") or record.get("evidence_id") or ""),
        "evidence_id": str(record.get("evidence_id") or record.get("id") or ""),
        "source_type": str(record.get("source_type") or "memory"),
        "timestamp": record.get("timestamp"),
        "app_name": record.get("app_name"),
        "window_title": _scrub_text(record.get("window_title"))
        if record.get("window_title")
        else None,
        "url_domain": record.get("url_domain"),
        "speaker": _scrub_text(record.get("speaker")) if record.get("speaker") else None,
        "summary": _scrub_text(record.get("summary") or record.get("title")),
        "excerpt": _scrub_text(record.get("excerpt") or record.get("quote")),
    }


def run_evidence(
    evidence_id: str,
    *,
    window_minutes: int = 5,
    agent_id: str | None = None,
    token: str | None = None,
    knock_timeout: float | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Programmatic entry point for ``lavania evidence <evidence_id>``."""
    bounded_window = max(0, min(int(window_minutes), 120))
    prefix, target_id, domain = _infer_evidence_domain(evidence_id)

    with contextlib.nullcontext(conn) if conn is not None else fts_store.cursor() as db_conn:
        policy = resolve_cli_policy(
            db_conn,
            tool_name="agent_cli.evidence",
            domain=domain,
            agent_id=agent_id,
            token=token,
        )
        effective_policy, effective_since_dt, decision = _enforce_domains(
            db_conn,
            tool_name="agent_cli.evidence",
            domains=[domain],
            policy=policy,
            requires_receipts=True,
            query_preview=evidence_id,
            since_dt=None,
            knock_timeout=knock_timeout,
        )

        # Delegate to assistant.ask.get_evidence_context when present; fall back locally.
        record: dict[str, Any] | None = None
        delegated_surrounding: list[dict[str, Any]] | None = None
        helper = getattr(ask_mod, "get_evidence_context", None)
        if callable(helper):
            try:
                delegated = helper(
                    evidence_id,
                    window_minutes=bounded_window,
                    conn=db_conn,
                )
                if isinstance(delegated, dict):
                    candidate = delegated.get("evidence") or delegated.get("item") or delegated
                    if isinstance(candidate, dict) and candidate.get("evidence_id"):
                        record = candidate
                        raw_surr = delegated.get("surrounding_events")
                        if isinstance(raw_surr, list):
                            delegated_surrounding = raw_surr
            except Exception:  # noqa: BLE001
                logger.debug("get_evidence_context delegation failed; using local fallback")

        if record is None:
            record = _lookup_evidence_local(db_conn, prefix, target_id)
        if record is None:
            raise LookupError(f"evidence record not found: {evidence_id}")

        target_dt = _parse_timestamp_utc(record.get("timestamp"))
        if (
            effective_since_dt is not None
            and target_dt is not None
            and target_dt < effective_since_dt
        ):
            if effective_policy is not None:
                record_audit(
                    db_conn,
                    agent_id=effective_policy.agent_id,
                    tool_name="agent_cli.evidence",
                    domain=domain,
                    decision="denied",
                    detail="evidence timestamp is outside max_lookback_days window",
                )
            raise AccessDeniedError(
                f"Access denied: evidence '{evidence_id}' is older than policy max_lookback_days.",
                agent_id=effective_policy.agent_id if effective_policy else None,
                tool_name="agent_cli.evidence",
                domain=domain,
                reason="lookback_exceeded",
            )

        sanitized_record = _sanitize_evidence_record(record)

        if delegated_surrounding is not None:
            surrounding_events: list[dict[str, Any]] = []
            for item in delegated_surrounding:
                if not isinstance(item, dict):
                    continue
                src_type = str(item.get("source_type") or "")
                item_domain = _SOURCE_TO_DOMAIN.get(src_type, "work")
                if not _domain_allowed_for_policy(effective_policy, item_domain):
                    continue
                if effective_since_dt is not None and not _within_since_dt(
                    item.get("timestamp"), effective_since_dt
                ):
                    continue
                surrounding_events.append(_sanitize_timeline_item(item, policy=effective_policy))
        elif target_dt is not None and bounded_window > 0:
            win_start = target_dt - timedelta(minutes=bounded_window)
            if effective_since_dt is not None and win_start < effective_since_dt:
                win_start = effective_since_dt
            win_end = target_dt + timedelta(minutes=bounded_window)
            surrounding_events = _collect_timeline_items(
                db_conn,
                since_dt=win_start,
                until_dt=win_end,
                source="all",
                policy=effective_policy,
                limit=20,
                exclude_evidence_id=sanitized_record["evidence_id"],
            )
        else:
            surrounding_events = []

    return {
        "ok": True,
        "evidence_id": sanitized_record["evidence_id"],
        "window_minutes": bounded_window,
        "agent_id": effective_policy.agent_id if effective_policy is not None else None,
        "policy_decision": decision,
        "evidence": sanitized_record,
        "surrounding_events": surrounding_events,
    }


def _handle_access_denied(exc: AccessDeniedError, *, json_output: bool) -> None:
    exit_code = EXIT_KNOCK_TIMEOUT if exc.reason == "knock_expired" else EXIT_POLICY_DENIED
    _emit_error(
        str(exc),
        json_output=json_output,
        exit_code=exit_code,
        reason=exc.reason,
        agent_id=exc.agent_id,
        domain=exc.domain,
        knock_id=exc.knock_id,
    )
    raise typer.Exit(exit_code) from exc


def query(
    question: Annotated[
        str,
        typer.Argument(
            help="Question or keywords to search across Lavania local memory and captures."
        ),
    ],
    since: Annotated[
        str | None,
        typer.Option(
            "--since",
            help="Time window: relative duration (30m, 2h, 7d) or ISO date/timestamp (2026-12-14).",
        ),
    ] = None,
    sources: Annotated[
        str | None,
        typer.Option(
            "--sources",
            help="Comma-separated sources: captures,memory,calendar,audio,health,timeline.",
        ),
    ] = None,
    limit: Annotated[
        int,
        typer.Option(
            "--limit",
            min=1,
            max=50,
            help="Maximum number of results to return (default 10, max 50).",
        ),
    ] = 10,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit strict machine-readable JSON on stdout; diagnostics go to stderr only.",
        ),
    ] = False,
    agent_id: Annotated[
        str | None,
        typer.Option(
            "--agent-id",
            help="Agent policy identifier to enforce in local CLI mode (fail-closed if revoked/paused).",
        ),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            help="Scoped lv_agt_* bearer token (also reads LAVANIA_AGENT_TOKEN env var).",
        ),
    ] = None,
    no_llm: Annotated[
        bool,
        typer.Option(
            "--no-llm",
            help="Use fast deterministic retrieval without LLM synthesis (default when --json is set).",
        ),
    ] = False,
    synthesize: Annotated[
        bool,
        typer.Option(
            "--synthesize",
            help="Enable LLM answer synthesis even when --json is set.",
        ),
    ] = False,
) -> None:
    """Search Lavania local memory, captures, calendar, and audio transcripts.

    \b
    Examples (LLM tool-use):
      lavania query "deployment checklist" --since 2h --json
      lavania query "design review" --sources captures,memory,audio --limit 5 --json
      LAVANIA_AGENT_TOKEN=lv_agt_... lavania query "sprint plan" --since 7d --json

    \b
    Exit codes:
      0 = ok
      1 = invalid arguments or lookup error
      2 = policy denied
      3 = knock timeout
    """
    use_llm = False if no_llm else (True if synthesize else (not json_output))
    try:
        with _guard_stdout(json_output):
            result = run_query(
                question,
                since=since,
                sources=sources,
                limit=limit,
                agent_id=agent_id,
                token=token,
                synthesize=use_llm,
            )
    except AccessDeniedError as exc:
        _handle_access_denied(exc, json_output=json_output)
    except ValueError as exc:
        _emit_error(str(exc), json_output=json_output, exit_code=EXIT_ERROR, reason="invalid_input")
        raise typer.Exit(EXIT_ERROR) from exc

    if json_output:
        _emit_json(result)
        return

    out = _stdout_console()
    out.print(result["answer"])
    if result["results"]:
        table = Table(title=f"Matches ({result['count']})")
        table.add_column("Evidence ID", style="cyan")
        table.add_column("Source")
        table.add_column("Time")
        table.add_column("Excerpt")
        for item in result["results"]:
            table.add_row(
                item["evidence_id"],
                item["source_type"],
                str(item["timestamp"] or ""),
                ask_mod._clip(item["excerpt"], 100),
            )
        out.print(table)


def timeline(
    since: Annotated[
        str,
        typer.Option(
            "--since",
            help="Lookback duration (e.g. 30m, 2h, 4h, 7d) or ISO date/timestamp.",
        ),
    ] = "4h",
    limit: Annotated[
        int,
        typer.Option(
            "--limit",
            min=1,
            max=200,
            help="Maximum number of chronological items (default 30, max 200).",
        ),
    ] = 30,
    app: Annotated[
        str | None,
        typer.Option(
            "--app",
            help="Filter items by application name (case-insensitive substring match).",
        ),
    ] = None,
    source: Annotated[
        str,
        typer.Option(
            "--source",
            help="Filter by source: all, capture, block, calendar, or audio.",
        ),
    ] = "all",
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit strict machine-readable JSON on stdout; diagnostics go to stderr only.",
        ),
    ] = False,
    agent_id: Annotated[
        str | None,
        typer.Option(
            "--agent-id",
            help="Agent policy identifier to enforce in local CLI mode (fail-closed if revoked/paused).",
        ),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            help="Scoped lv_agt_* bearer token (also reads LAVANIA_AGENT_TOKEN env var).",
        ),
    ] = None,
) -> None:
    """List chronological local activity across captures, timeline blocks, calendar, and audio.

    \b
    Examples (LLM tool-use):
      lavania timeline --since 2h --json
      lavania timeline --since 4h --app "VS Code" --source capture --json
      LAVANIA_AGENT_TOKEN=lv_agt_... lavania timeline --since 24h --limit 20 --json

    \b
    Exit codes:
      0 = ok
      1 = invalid arguments or error
      2 = policy denied
      3 = knock timeout
    """
    try:
        with _guard_stdout(json_output):
            result = run_timeline(
                since=since,
                limit=limit,
                app=app,
                source=source,
                agent_id=agent_id,
                token=token,
            )
    except AccessDeniedError as exc:
        _handle_access_denied(exc, json_output=json_output)
    except ValueError as exc:
        _emit_error(str(exc), json_output=json_output, exit_code=EXIT_ERROR, reason="invalid_input")
        raise typer.Exit(EXIT_ERROR) from exc

    if json_output:
        _emit_json(result)
        return

    out = _stdout_console()
    table = Table(title=f"Lavania Timeline ({result['count']} items since {since})")
    table.add_column("Timestamp", style="cyan")
    table.add_column("Source")
    table.add_column("App")
    table.add_column("Summary")
    table.add_column("Evidence ID")
    for item in result["items"]:
        table.add_row(
            str(item["timestamp"] or ""),
            item["source_type"],
            str(item["app_name"] or ""),
            ask_mod._clip(item["summary"], 60),
            item["evidence_id"],
        )
    out.print(table)


def evidence(
    evidence_id: Annotated[
        str,
        typer.Argument(
            help="Evidence reference: capture:<id>, block:<id>, calendar:<id>, audio:<id>, or memory:<path>."
        ),
    ],
    window_minutes: Annotated[
        int,
        typer.Option(
            "--window-minutes",
            min=0,
            max=120,
            help="Surrounding timeline context window in minutes (+/- default 5).",
        ),
    ] = 5,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit strict machine-readable JSON on stdout; diagnostics go to stderr only.",
        ),
    ] = False,
    agent_id: Annotated[
        str | None,
        typer.Option(
            "--agent-id",
            help="Agent policy identifier to enforce in local CLI mode (fail-closed if revoked/paused).",
        ),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            help="Scoped lv_agt_* bearer token (also reads LAVANIA_AGENT_TOKEN env var).",
        ),
    ] = None,
) -> None:
    """Inspect a scrubbed evidence record and surrounding +/-5m timeline context.

    \b
    Examples (LLM tool-use):
      lavania evidence capture:cap-123 --window-minutes 5 --json
      lavania evidence audio:aud-42 --json

    \b
    Exit codes:
      0 = ok
      1 = evidence not found or invalid arguments
      2 = policy denied
      3 = knock timeout
    """
    try:
        with _guard_stdout(json_output):
            result = run_evidence(
                evidence_id,
                window_minutes=window_minutes,
                agent_id=agent_id,
                token=token,
            )
    except AccessDeniedError as exc:
        _handle_access_denied(exc, json_output=json_output)
    except LookupError as exc:
        _emit_error(str(exc), json_output=json_output, exit_code=EXIT_ERROR, reason="not_found")
        raise typer.Exit(EXIT_ERROR) from exc
    except ValueError as exc:
        _emit_error(str(exc), json_output=json_output, exit_code=EXIT_ERROR, reason="invalid_input")
        raise typer.Exit(EXIT_ERROR) from exc

    if json_output:
        _emit_json(result)
        return

    out = _stdout_console()
    rec = result["evidence"]
    out.print(
        f"[bold]{rec['evidence_id']}[/bold] ({rec['source_type']}) @ {rec['timestamp'] or 'n/a'}"
    )
    if rec.get("app_name") or rec.get("window_title"):
        out.print(f"Context: {rec.get('app_name') or ''} — {rec.get('window_title') or ''}")
    if rec.get("speaker"):
        out.print(f"Speaker: {rec['speaker']}")
    out.print(rec["excerpt"])
    surrounding = result["surrounding_events"]
    if surrounding:
        table = Table(title=f"Surrounding Events (+/-{window_minutes}m)")
        table.add_column("Timestamp", style="cyan")
        table.add_column("Source")
        table.add_column("Summary")
        for item in surrounding:
            table.add_row(str(item["timestamp"] or ""), item["source_type"], item["summary"])
        out.print(table)


@agent_cli_app.command("install-shim")
def install_shim_command(
    target_dir: Annotated[
        Path | None,
        typer.Option(
            "--target-dir",
            help="Directory where the lavania shim will be installed (default: ~/.local/bin).",
        ),
    ] = None,
    executable: Annotated[
        str | None,
        typer.Option(
            "--executable",
            help="Optional target lavania executable path written into the shim.",
        ),
    ] = None,
    print_rules: Annotated[
        bool,
        typer.Option(
            "--print-rules",
            help="Print copy-ready CLAUDE.md, .cursorrules, and Raycast script templates.",
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit strict machine-readable JSON on stdout; diagnostics go to stderr only.",
        ),
    ] = False,
) -> None:
    """Install an executable `~/.local/bin/lavania` shim for Claude Code, Cursor, and Raycast.

    \b
    Examples:
      lavania agent-cli install-shim
      lavania agent-cli install-shim --print-rules
      lavania agent-cli install-shim --target-dir /tmp/bin --json
    """
    try:
        with _guard_stdout(json_output):
            result = install_shim(target_dir=target_dir, executable=executable)
    except OSError as exc:
        _emit_error(str(exc), json_output=json_output, exit_code=EXIT_ERROR, reason="io_error")
        raise typer.Exit(EXIT_ERROR) from exc

    if json_output:
        _emit_json(result)
        return

    out = _stdout_console()
    out.print(f"Installed Lavania CLI shim at: {result['shim_path']}")
    out.print(f"Target executable: {result['target_executable']}")
    if print_rules:
        out.print("\n--- CLAUDE.md ---")
        out.print(result["claude_md_snippet"])
        out.print("\n--- .cursorrules ---")
        out.print(result["cursor_rules_snippet"])
        out.print("\n--- Raycast Script Command (lavania-query.sh) ---")
        out.print(result["raycast_script"])


def register_agent_cli_commands(app: typer.Typer) -> None:
    """Mount ``query``, ``timeline``, ``evidence``, and ``agent-cli`` on a root Typer CLI."""
    app.command("query")(query)
    app.command("timeline")(timeline)
    app.command("evidence")(evidence)
    app.add_typer(agent_cli_app, name="agent-cli")
