"""Daily & Weekly Brief generator and Auto-List open-loop manager (WP-8 Pillar 2)."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import UTC, date, datetime, timedelta
from typing import Any

from .. import config as config_mod
from .. import paths as paths_mod
from .. import prompts as prompts_mod
from ..logger import get
from ..store import fts as fts_store
from ..writer import llm as llm_mod
from .ask import (
    _clip,
    _parse_date,
    _parse_imported_excerpt,
    _rows_as_dicts,
    _should_attempt_llm,
    _table_exists,
)

logger = get("lavania.assistant.brief")

VALID_PERIOD_KINDS = frozenset({"daily", "weekly"})
VALID_AUTOLIST_STATUSES = frozenset({"open", "done", "dismissed"})
VALID_PRIORITIES = frozenset({"high", "medium", "low"})

_WEEK_KEY_RE = re.compile(r"^(\d{4})-[Ww](\d{2})$")
_DATE_KEY_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_DUE_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_WORD_RE = re.compile(r"[a-z0-9]+")

_ACCOMPLISHMENT_CUES = (
    "shipped",
    "completed",
    "finished",
    "merged",
    "fixed",
    "implemented",
    "deployed",
    "published",
    "built",
    "resolved",
    "passed",
    "wrote",
    "created",
    "updated",
    "refactored",
    "added",
    "closed",
    "delivered",
    "landed",
    "verified",
)

_DECISION_CUES = (
    "decided",
    "decision",
    "agreed",
    "approved",
    "chose",
    "chosen",
    "selected",
    "switched to",
    "adopted",
    "confirmed",
    "prioritized",
    "aligned on",
    "signed off",
    "committed to",
    "plan to",
)

_BLOCKER_CUES = (
    "blocked",
    "blocker",
    "waiting",
    "pending",
    "failed",
    "failing",
    "error",
    "bug",
    "issue",
    "stuck",
    "unresolved",
    "timeout",
    "crash",
    "broken",
    "regression",
    "needs review",
    "waiting on",
)

_ACTIONABLE_CUES = (
    "todo",
    "fixme",
    "follow up",
    "follow-up",
    "followup",
    "blocked",
    "blocker",
    "waiting",
    "pending",
    "need to",
    "needs to",
    "must ",
    "action item",
    "open loop",
    "unresolved",
    "investigate",
    "failing",
    "failed",
    "fix ",
    "review ",
    "prepare ",
    "send ",
    "finish ",
    "deploy ",
    "deadline",
    "overdue",
    "regression",
)

_HIGH_PRIORITY_CUES = (
    "urgent",
    "asap",
    "blocker",
    "blocked",
    "critical",
    "failed",
    "failing",
    "crash",
    "outage",
    "deadline",
    "today",
    "tomorrow",
    "production",
    "security",
)

BRIEF_AND_AUTOLIST_DDL = """
CREATE TABLE IF NOT EXISTS daily_briefs (
    id TEXT PRIMARY KEY,
    period_kind TEXT NOT NULL,         -- 'daily' | 'weekly'
    period_key TEXT NOT NULL UNIQUE,   -- '2026-12-12' or '2026-W50'
    summary TEXT NOT NULL,
    accomplishments_json TEXT NOT NULL,
    decisions_json TEXT NOT NULL,
    blockers_json TEXT NOT NULL,
    time_breakdown_json TEXT NOT NULL,
    citations_json TEXT NOT NULL,
    generated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS autolist_items (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    context TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'medium', -- 'high' | 'medium' | 'low'
    source_app TEXT,
    receipt_quote TEXT,
    suggested_agent_prompt TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',     -- 'open' | 'done' | 'dismissed'
    due_hint TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create the daily_briefs and autolist_items tables when running as owner."""
    if fts_store.is_client_process():
        return
    conn.executescript(BRIEF_AND_AUTOLIST_DDL)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        d = _parse_date(raw)
        if d is None:
            return None
        return datetime(d.year, d.month, d.day, tzinfo=UTC)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _resolve_period(period_kind: str, period_key: str | None) -> tuple[str, str, date, date]:
    kind = (period_kind or "").strip().lower()
    if kind not in VALID_PERIOD_KINDS:
        raise ValueError(f"Unsupported period_kind {period_kind!r}; expected 'daily' or 'weekly'.")

    today = datetime.now().astimezone().date()
    if kind == "daily":
        if period_key is None or not period_key.strip():
            target = today
            return kind, target.isoformat(), target, target
        key = period_key.strip()
        if not _DATE_KEY_RE.fullmatch(key):
            raise ValueError(f"Invalid daily period_key {period_key!r}; expected 'YYYY-MM-DD'.")
        try:
            target = date.fromisoformat(key)
        except ValueError as exc:
            raise ValueError(f"Invalid daily period_key {period_key!r}: {exc}") from exc
        return kind, target.isoformat(), target, target

    # weekly
    if period_key is None or not period_key.strip():
        iso = today.isocalendar()
        start = date.fromisocalendar(iso.year, iso.week, 1)
        end = date.fromisocalendar(iso.year, iso.week, 7)
        return kind, f"{iso.year}-W{iso.week:02d}", start, end

    key = period_key.strip()
    m = _WEEK_KEY_RE.fullmatch(key)
    if not m:
        raise ValueError(f"Invalid weekly period_key {period_key!r}; expected 'YYYY-Www'.")
    year = int(m.group(1))
    week = int(m.group(2))
    try:
        start = date.fromisocalendar(year, week, 1)
        end = date.fromisocalendar(year, week, 7)
    except ValueError as exc:
        raise ValueError(f"Invalid weekly period_key {period_key!r}: {exc}") from exc
    return kind, f"{year:04d}-W{week:02d}", start, end


def _date_in_range(ts: str | None, start: date, end: date) -> bool:
    parsed = _parse_date(ts)
    if parsed is None:
        return False
    return start <= parsed <= end


def _json_loads_list(raw: Any) -> list[Any]:
    if isinstance(raw, list):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _render_brief_markdown(brief: dict[str, Any]) -> str:
    heading_kind = "Daily Brief" if brief["period_kind"] == "daily" else "Weekly Brief"
    lines: list[str] = [f"# {heading_kind} — {brief['period_key']}", ""]
    lines.append(brief["summary"])

    sections: list[tuple[str, list[str]]] = [
        ("Accomplishments", brief["accomplishments"]),
        ("Decisions", brief["decisions"]),
        ("Blockers & Open Risks", brief["blockers"]),
    ]
    for title, items in sections:
        lines.extend(["", f"## {title}"])
        if items:
            for item in items:
                lines.append(f"- {item}")
        else:
            lines.append("- None recorded for this period.")

    lines.extend(["", "## Time Breakdown"])
    breakdown = brief["time_breakdown"]
    if breakdown:
        for row in breakdown:
            lines.append(
                f"- **{row['app_name']}**: {row['minutes']:.1f} min ({row['share_pct']:.1f}%)"
            )
    else:
        lines.append("- No application time recorded for this period.")

    citations = brief["citations"]
    if citations:
        lines.extend(["", "## Receipts & Sources"])
        for idx, cite in enumerate(citations[:10], start=1):
            src = cite.get("app_name") or cite.get("source_type", "source").title()
            lines.append(f"- [{idx}] **{cite['title']}** ({src}): {cite['quote']}")

    return "\n".join(lines).strip() + "\n"


def _row_to_brief(row: dict[str, Any]) -> dict[str, Any]:
    brief: dict[str, Any] = {
        "id": str(row["id"]),
        "period_kind": str(row["period_kind"]),
        "period_key": str(row["period_key"]),
        "summary": str(row["summary"]),
        "accomplishments": [str(x) for x in _json_loads_list(row["accomplishments_json"])],
        "decisions": [str(x) for x in _json_loads_list(row["decisions_json"])],
        "blockers": [str(x) for x in _json_loads_list(row["blockers_json"])],
        "time_breakdown": [
            {
                "app_name": str(item.get("app_name", "Unknown")),
                "minutes": float(item.get("minutes", 0.0)),
                "share_pct": float(item.get("share_pct", 0.0)),
            }
            for item in _json_loads_list(row["time_breakdown_json"])
            if isinstance(item, dict)
        ],
        "citations": [
            dict(item) for item in _json_loads_list(row["citations_json"]) if isinstance(item, dict)
        ],
        "generated_at": str(row["generated_at"]),
    }
    brief["markdown"] = _render_brief_markdown(brief)
    return brief


def _get_brief_conn(
    conn: sqlite3.Connection,
    period_kind: str,
    period_key: str | None,
) -> dict[str, Any] | None:
    kind, norm_key, _, _ = _resolve_period(period_kind, period_key)
    if not _table_exists(conn, "daily_briefs"):
        return None
    cur = conn.execute(
        """
        SELECT id, period_kind, period_key, summary,
               accomplishments_json, decisions_json, blockers_json,
               time_breakdown_json, citations_json, generated_at
        FROM daily_briefs
        WHERE period_kind = ? AND period_key = ?
        LIMIT 1
        """,
        (kind, norm_key),
    )
    rows = _rows_as_dicts(cur)
    if not rows:
        return None
    return _row_to_brief(rows[0])


def get_brief(
    period_kind: str = "daily",
    period_key: str | None = None,
    *,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any] | None:
    """Return a previously generated daily or weekly brief, or None if absent."""
    if conn is not None:
        return _get_brief_conn(conn, period_kind, period_key)
    with fts_store.cursor() as owned_conn:
        return _get_brief_conn(owned_conn, period_kind, period_key)


def _compute_time_breakdown(blocks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    minutes_by_app: dict[str, float] = {}
    for block in blocks:
        if str(block.get("normalization_status") or "") == "imported":
            continue
        apps = [str(a).strip() for a in _json_loads_list(block.get("apps_used")) if str(a).strip()]
        if not apps:
            continue
        unique_apps = list(dict.fromkeys(apps))
        start_dt = _parse_iso_dt(str(block.get("start_time") or ""))
        end_dt = _parse_iso_dt(str(block.get("end_time") or ""))
        if start_dt and end_dt and end_dt > start_dt:
            mins = min(240.0, max(1.0, (end_dt - start_dt).total_seconds() / 60.0))
        else:
            mins = 1.0
        share = mins / len(unique_apps)
        for app in unique_apps:
            minutes_by_app[app] = minutes_by_app.get(app, 0.0) + share

    total = sum(minutes_by_app.values())
    if total <= 0.0:
        return []
    ranked = sorted(minutes_by_app.items(), key=lambda kv: (-kv[1], kv[0].lower()))
    return [
        {
            "app_name": app,
            "minutes": round(mins, 1),
            "share_pct": round((mins / total) * 100.0, 1),
        }
        for app, mins in ranked
    ]


def _collect_period_evidence(
    conn: sqlite3.Connection,
    start_date: date,
    end_date: date,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    sessions: list[dict[str, Any]] = []
    if _table_exists(conn, "sessions"):
        cur = conn.execute(
            """
            SELECT id, start_time, end_time, status, last_error, created_at
            FROM sessions
            ORDER BY start_time ASC
            """
        )
        for row in _rows_as_dicts(cur):
            if _date_in_range(row.get("start_time"), start_date, end_date) or _date_in_range(
                row.get("end_time"), start_date, end_date
            ):
                sessions.append(row)

    blocks: list[dict[str, Any]] = []
    if _table_exists(conn, "timeline_blocks"):
        cur = conn.execute(
            """
            SELECT id, start_time, end_time, entries, apps_used, capture_count,
                   focus_excerpt, focus_structured, attention_surface, normalization_status
            FROM timeline_blocks
            ORDER BY start_time ASC
            """
        )
        for row in _rows_as_dicts(cur):
            if _date_in_range(row.get("start_time"), start_date, end_date):
                blocks.append(row)

    nodes: list[dict[str, Any]] = []
    if _table_exists(conn, "evo_nodes"):
        cur = conn.execute(
            """
            SELECT node_id, content, layer, memory_at, gmt_created, file_name, tags, occurred_at
            FROM evo_nodes
            WHERE is_latest = 1 AND status = 'active'
            ORDER BY COALESCE(occurred_at, memory_at, gmt_created, '') ASC
            """
        )
        for row in _rows_as_dicts(cur):
            ts = row.get("occurred_at") or row.get("memory_at") or row.get("gmt_created")
            if _date_in_range(ts, start_date, end_date):
                nodes.append(row)

    cal_events: list[dict[str, Any]] = []
    if _table_exists(conn, "calendar_events"):
        cur = conn.execute(
            """
            SELECT id, calendar_name, title, start_at, end_at, is_all_day,
                   location, notes, attendees_count
            FROM calendar_events
            ORDER BY start_at ASC
            """
        )
        for row in _rows_as_dicts(cur):
            if _date_in_range(row.get("start_at"), start_date, end_date) or _date_in_range(
                row.get("end_at"), start_date, end_date
            ):
                cal_events.append(row)

    citations: list[dict[str, Any]] = []
    for block in blocks[:12]:
        entries = [str(e).strip() for e in _json_loads_list(block.get("entries")) if str(e).strip()]
        apps = [str(a).strip() for a in _json_loads_list(block.get("apps_used")) if str(a).strip()]
        raw_excerpt = str(block.get("focus_excerpt") or "")
        imp_src, imp_path, clean_body = _parse_imported_excerpt(raw_excerpt)
        if str(block.get("normalization_status") or "") == "imported" or imp_src:
            src_type = imp_src or "document"
            title = imp_path or (entries[0] if entries else "Imported Note")
            quote = _clip(clean_body or "; ".join(entries), 220)
        else:
            src_type = "timeline"
            title = str(block.get("attention_surface") or "") or (
                entries[0] if entries else f"Activity in {apps[0] if apps else 'Workspace'}"
            )
            quote = _clip(
                "; ".join(entries) or str(block.get("focus_structured") or raw_excerpt), 220
            )
        if quote:
            citations.append(
                {
                    "id": f"{src_type}:{block['id']}",
                    "source_type": src_type,
                    "app_name": apps[0] if apps else None,
                    "timestamp": str(block.get("start_time") or "") or None,
                    "title": _clip(title, 90),
                    "quote": quote,
                    "is_direct_evidence": True,
                }
            )

    for node in nodes[:8]:
        content = str(node.get("content") or "").strip()
        if not content:
            continue
        file_name = str(node.get("file_name") or "").strip()
        ts = str(node.get("occurred_at") or node.get("memory_at") or node.get("gmt_created") or "")
        citations.append(
            {
                "id": f"evo:{node['node_id']}",
                "source_type": "memory",
                "app_name": None,
                "timestamp": ts or None,
                "title": _clip(file_name or content.splitlines()[0], 90),
                "quote": _clip(content, 220),
                "is_direct_evidence": True,
            }
        )

    for ev in cal_events[:8]:
        title = str(ev.get("title") or "Calendar Event").strip()
        parts = [title]
        if ev.get("start_at"):
            parts.append(f"at {ev['start_at']}")
        if ev.get("location"):
            parts.append(f"({ev['location']})")
        if ev.get("notes"):
            parts.append(f"- {ev['notes']}")
        citations.append(
            {
                "id": f"calendar:{ev['id']}",
                "source_type": "calendar",
                "app_name": "Calendar",
                "timestamp": str(ev.get("start_at") or "") or None,
                "title": _clip(title, 90),
                "quote": _clip(" ".join(parts), 220),
                "is_direct_evidence": True,
            }
        )

    return sessions, blocks, nodes, cal_events, citations[:20]


def _deterministic_brief_sections(
    period_kind: str,
    period_key: str,
    sessions: list[dict[str, Any]],
    time_breakdown: list[dict[str, Any]],
    citations: list[dict[str, Any]],
    cal_events: list[dict[str, Any]],
) -> tuple[str, list[str], list[str], list[str]]:
    accomplishments: list[str] = []
    decisions: list[str] = []
    blockers: list[str] = []
    fallback_work: list[str] = []

    for idx, cite in enumerate(citations, start=1):
        text = cite["quote"]
        lower = text.lower()
        ref = f"[{idx}]"
        entry = f"{_clip(text, 180)} {ref}"
        matched_any = False
        if any(cue in lower for cue in _BLOCKER_CUES):
            if entry not in blockers:
                blockers.append(entry)
            matched_any = True
        if any(cue in lower for cue in _DECISION_CUES):
            if entry not in decisions:
                decisions.append(entry)
            matched_any = True
        if any(cue in lower for cue in _ACCOMPLISHMENT_CUES):
            if entry not in accomplishments:
                accomplishments.append(entry)
            matched_any = True
        if not matched_any and cite["source_type"] in {"timeline", "memory", "calendar"}:
            fallback_work.append(entry)

    for sess in sessions:
        if str(sess.get("status") or "") == "failed":
            err = str(sess.get("last_error") or "session processing failed").strip()
            msg = f"Session {sess['id']} failed: {_clip(err, 140)}"
            if msg not in blockers:
                blockers.append(msg)

    if not accomplishments and fallback_work:
        accomplishments.extend(fallback_work[:4])

    accomplishments = accomplishments[:6]
    decisions = decisions[:5]
    blockers = blockers[:5]

    period_label = f"{'day' if period_kind == 'daily' else 'week'} {period_key}"
    if not sessions and not citations and not cal_events:
        summary = f"No work sessions, timeline activity, memories, or calendar events were recorded for {period_label}."
        return summary, accomplishments, decisions, blockers

    total_minutes = sum(item["minutes"] for item in time_breakdown)
    parts: list[str] = []
    activity_bits: list[str] = []
    if sessions:
        activity_bits.append(f"{len(sessions)} work session{'s' if len(sessions) != 1 else ''}")
    if total_minutes > 0:
        activity_bits.append(f"{total_minutes:.0f} tracked minutes")
    if cal_events:
        activity_bits.append(
            f"{len(cal_events)} calendar event{'s' if len(cal_events) != 1 else ''}"
        )
    if activity_bits:
        parts.append(f"For {period_label}, Lavania recorded {', '.join(activity_bits)}.")
    else:
        parts.append(f"For {period_label}, Lavania captured {len(citations)} memory records.")

    if time_breakdown:
        top_apps = ", ".join(
            f"{item['app_name']} ({item['minutes']:.0f}m, {item['share_pct']:.0f}%)"
            for item in time_breakdown[:3]
        )
        parts.append(f"Primary focus time went to {top_apps}.")
    if accomplishments:
        parts.append(f"Key highlight: {accomplishments[0]}")
    if blockers:
        parts.append(f"Open risk to address: {blockers[0]}")

    return " ".join(parts), accomplishments, decisions, blockers


def _parse_json_object(raw: str) -> dict[str, Any] | None:
    if not raw or not raw.strip():
        return None
    text = llm_mod._unfence_json(raw)
    try:
        parsed = json.loads(text)
    except ValueError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end <= start:
            return None
        try:
            parsed = json.loads(text[start : end + 1])
        except ValueError:
            return None
    return parsed if isinstance(parsed, dict) else None


def _synthesize_brief_with_llm(
    cfg: config_mod.Config,
    period_kind: str,
    period_key: str,
    time_breakdown: list[dict[str, Any]],
    citations: list[dict[str, Any]],
) -> tuple[str, list[str], list[str], list[str]] | None:
    if not citations or not _should_attempt_llm(cfg, "assistant"):
        return None
    lines = [
        f"Period kind: {period_kind}",
        f"Period key: {period_key}",
        "",
        "Time breakdown:",
    ]
    if time_breakdown:
        for row in time_breakdown[:8]:
            lines.append(f"- {row['app_name']}: {row['minutes']} min ({row['share_pct']}%)")
    else:
        lines.append("- None")
    lines.extend(["", "Numbered evidence:"])
    for idx, cite in enumerate(citations, start=1):
        lines.append(
            f"[{idx}] ({cite['source_type']}, {cite.get('app_name') or 'n/a'}, "
            f"{cite.get('timestamp') or 'n/a'}) {cite['title']}: {cite['quote']}"
        )
    try:
        system_prompt = prompts_mod.load("daily_brief.md")
        resp = llm_mod.call_llm(
            cfg,
            "assistant",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": "\n".join(lines)},
            ],
            json_mode=True,
        )
        parsed = _parse_json_object(llm_mod.extract_text(resp))
        if not parsed:
            return None
        summary = str(parsed.get("summary") or "").strip()
        if not summary:
            return None
        accomplishments = [
            str(item).strip() for item in (parsed.get("accomplishments") or []) if str(item).strip()
        ]
        decisions = [
            str(item).strip() for item in (parsed.get("decisions") or []) if str(item).strip()
        ]
        blockers = [
            str(item).strip() for item in (parsed.get("blockers") or []) if str(item).strip()
        ]
        return summary, accomplishments, decisions, blockers
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "generate_brief LLM synthesis unavailable (%s); using deterministic brief",
            type(exc).__name__,
        )
        return None


def _generate_brief_conn(
    conn: sqlite3.Connection,
    period_kind: str,
    period_key: str | None,
) -> dict[str, Any]:
    ensure_schema(conn)
    kind, norm_key, start_date, end_date = _resolve_period(period_kind, period_key)
    sessions, blocks, _nodes, cal_events, citations = _collect_period_evidence(
        conn, start_date, end_date
    )
    time_breakdown = _compute_time_breakdown(blocks)

    cfg = config_mod.load(paths_mod.config_file())
    llm_result = _synthesize_brief_with_llm(cfg, kind, norm_key, time_breakdown, citations)
    if llm_result is not None:
        summary, accomplishments, decisions, blockers = llm_result
    else:
        summary, accomplishments, decisions, blockers = _deterministic_brief_sections(
            kind, norm_key, sessions, time_breakdown, citations, cal_events
        )

    brief_id = f"brief-{kind}-{norm_key}"
    generated_at = _now_iso()
    conn.execute(
        """
        INSERT INTO daily_briefs (
            id, period_kind, period_key, summary,
            accomplishments_json, decisions_json, blockers_json,
            time_breakdown_json, citations_json, generated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(period_key) DO UPDATE SET
            period_kind = excluded.period_kind,
            summary = excluded.summary,
            accomplishments_json = excluded.accomplishments_json,
            decisions_json = excluded.decisions_json,
            blockers_json = excluded.blockers_json,
            time_breakdown_json = excluded.time_breakdown_json,
            citations_json = excluded.citations_json,
            generated_at = excluded.generated_at
        """,
        (
            brief_id,
            kind,
            norm_key,
            summary,
            json.dumps(accomplishments, ensure_ascii=False),
            json.dumps(decisions, ensure_ascii=False),
            json.dumps(blockers, ensure_ascii=False),
            json.dumps(time_breakdown, ensure_ascii=False),
            json.dumps(citations, ensure_ascii=False),
            generated_at,
        ),
    )
    conn.commit()

    # Read back persisted row so id stays authoritative when updating an existing period_key.
    stored = _get_brief_conn(conn, kind, norm_key)
    assert stored is not None
    return stored


def generate_brief(
    period_kind: str = "daily",
    period_key: str | None = None,
    *,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Generate, persist (UPSERT by period_key), and return a Daily or Weekly Brief."""
    if conn is not None:
        return _generate_brief_conn(conn, period_kind, period_key)
    with fts_store.cursor() as owned_conn:
        return _generate_brief_conn(owned_conn, period_kind, period_key)


# ─── Auto-List (Open-Loop Extraction & Management) ──────────────────────────


def _normalize_dedupe_key(text: str) -> str:
    cleaned = (text or "").lower().strip()
    cleaned = re.sub(
        r"^(?:todo|fixme|blocker|blocked|action item|follow[- ]?up|prepare for)\s*[:\-]?\s*",
        "",
        cleaned,
    )
    cleaned = re.sub(r"\[\d+\]", "", cleaned)
    tokens = _WORD_RE.findall(cleaned)
    return " ".join(tokens)


def _token_set(text: str) -> set[str]:
    return set(_normalize_dedupe_key(text).split())


def _is_duplicate_candidate(
    title: str,
    quote: str,
    existing_keys: set[str],
    existing_token_sets: list[set[str]],
    existing_quotes: set[str],
) -> bool:
    norm_title = _normalize_dedupe_key(title)
    if not norm_title or norm_title in existing_keys:
        return True
    norm_quote = _normalize_dedupe_key(quote)
    if norm_quote and len(norm_quote) >= 24 and norm_quote in existing_quotes:
        return True
    cand_tokens = set(norm_title.split())
    if len(cand_tokens) >= 3:
        for prev_tokens in existing_token_sets:
            if not prev_tokens:
                continue
            union = cand_tokens | prev_tokens
            if union and (len(cand_tokens & prev_tokens) / len(union)) >= 0.72:
                return True
    return False


def _extract_due_hint(text: str) -> str | None:
    m = _DUE_DATE_RE.search(text or "")
    if m:
        return m.group(1)
    lower = (text or "").lower()
    if "today" in lower:
        return datetime.now().astimezone().date().isoformat()
    if "tomorrow" in lower:
        return (datetime.now().astimezone().date() + timedelta(days=1)).isoformat()
    return None


def _clean_task_title(raw: str, prefix: str = "") -> str:
    cleaned = re.sub(r"^\[[^\]]+\]\s*", "", (raw or "").strip())
    cleaned = re.sub(r"^(?:TODO|FIXME|ACTION ITEM|BLOCKER)\s*[:\-]\s*", "", cleaned, flags=re.I)
    cleaned = re.sub(r"\s*\[\d+\]\s*$", "", cleaned)
    cleaned = " ".join(cleaned.split()).rstrip(".")
    if prefix and not cleaned.lower().startswith(prefix.lower()):
        cleaned = f"{prefix} {cleaned}".strip()
    return _clip(cleaned, 110)


def _build_agent_prompt(
    *,
    title: str,
    context: str,
    source_app: str | None,
    receipt_quote: str | None,
    due_hint: str | None,
    kind: str,
) -> str:
    app_part = f" (origin: {source_app})" if source_app else ""
    due_part = f" Target deadline: {due_hint}." if due_hint else ""
    quote_part = f' Supporting evidence: "{_clip(receipt_quote, 180)}".' if receipt_quote else ""

    if kind == "calendar":
        return (
            f"Help me prepare for '{title}'{app_part}.{due_part} "
            f"Context: {context}{quote_part} "
            "Draft a crisp 5-bullet agenda, key talking points, open questions to confirm, "
            "and any follow-up actions I should bring into the session."
        )
    if kind == "session_failure":
        return (
            f"Diagnose and resolve '{title}'{app_part}. "
            f"Context: {context}{quote_part} "
            "Identify the root cause, propose a minimal fix with tests, and verify the failure no longer reproduces."
        )
    return (
        f"Help me complete this open loop: '{title}'{app_part}.{due_part} "
        f"Context: {context}{quote_part} "
        "Break down the exact next steps, inspect the relevant files or notes, "
        "draft the concrete change or response, and list verification checks before marking it done."
    )


def _classify_priority(text: str, *, default: str = "medium") -> str:
    lower = (text or "").lower()
    if any(cue in lower for cue in _HIGH_PRIORITY_CUES):
        return "high"
    return default


def _collect_autolist_candidates(
    conn: sqlite3.Connection,
    *,
    days: int,
) -> tuple[list[dict[str, Any]], list[str]]:
    now = datetime.now(UTC)
    lookback_start = now - timedelta(days=max(1, int(days)))
    upcoming_start = now - timedelta(hours=12)
    upcoming_end = now + timedelta(days=max(7, int(days)))

    candidates: list[dict[str, Any]] = []
    evidence_lines: list[str] = []

    # 1. Failed sessions in lookback window
    if _table_exists(conn, "sessions"):
        cur = conn.execute(
            "SELECT id, start_time, end_time, status, last_error, updated_at FROM sessions ORDER BY start_time DESC LIMIT 100"
        )
        for row in _rows_as_dicts(cur):
            ts = _parse_iso_dt(row.get("updated_at") or row.get("start_time"))
            if ts is not None and ts < lookback_start:
                continue
            if str(row.get("status") or "") == "failed":
                err = str(row.get("last_error") or "session processing failed").strip()
                title = _clean_task_title(f"Resolve failed session {row['id']}: {err}")
                quote = _clip(f"Session {row['id']} failed: {err}", 220)
                context = f"Work session {row['id']} ended in failed status and needs investigation or retry."
                candidates.append(
                    {
                        "title": title,
                        "context": context,
                        "priority": "high",
                        "source_app": "Lavania",
                        "receipt_quote": quote,
                        "suggested_agent_prompt": _build_agent_prompt(
                            title=title,
                            context=context,
                            source_app="Lavania",
                            receipt_quote=quote,
                            due_hint=None,
                            kind="session_failure",
                        ),
                        "due_hint": None,
                    }
                )
                evidence_lines.append(f"[session:{row['id']}] {quote}")

    # 2. Recent timeline blocks with actionable open loops / blockers
    if _table_exists(conn, "timeline_blocks"):
        cur = conn.execute(
            """
            SELECT id, start_time, entries, apps_used, focus_excerpt, attention_surface
            FROM timeline_blocks
            ORDER BY start_time DESC
            LIMIT 200
            """
        )
        for row in _rows_as_dicts(cur):
            ts = _parse_iso_dt(row.get("start_time"))
            if ts is not None and ts < lookback_start:
                continue
            entries = [
                str(e).strip() for e in _json_loads_list(row.get("entries")) if str(e).strip()
            ]
            apps = [
                str(a).strip() for a in _json_loads_list(row.get("apps_used")) if str(a).strip()
            ]
            source_app = apps[0] if apps else None
            focus_excerpt = str(row.get("focus_excerpt") or "").strip()
            _, _, clean_body = _parse_imported_excerpt(focus_excerpt)
            snippets = list(entries)
            if clean_body:
                for line in clean_body.splitlines():
                    stripped = line.strip(" -*\t")
                    if stripped and any(cue in stripped.lower() for cue in _ACTIONABLE_CUES):
                        snippets.append(stripped)
            for snippet in snippets:
                lower = snippet.lower()
                if not any(cue in lower for cue in _ACTIONABLE_CUES):
                    continue
                title = _clean_task_title(snippet)
                due_hint = _extract_due_hint(snippet)
                priority = _classify_priority(snippet, default="medium")
                surface = str(row.get("attention_surface") or "").strip()
                context = (
                    f"Captured in {source_app or 'recent activity'}"
                    + (f" ({surface})" if surface else "")
                    + f" on {str(row.get('start_time') or '')[:10]}."
                )
                quote = _clip(snippet, 220)
                candidates.append(
                    {
                        "title": title,
                        "context": context,
                        "priority": priority,
                        "source_app": source_app,
                        "receipt_quote": quote,
                        "suggested_agent_prompt": _build_agent_prompt(
                            title=title,
                            context=context,
                            source_app=source_app,
                            receipt_quote=quote,
                            due_hint=due_hint,
                            kind="open_loop",
                        ),
                        "due_hint": due_hint,
                    }
                )
                evidence_lines.append(f"[timeline:{row['id']}, app={source_app or 'n/a'}] {quote}")

    # 3. Recent evo_nodes with actionable open loops
    if _table_exists(conn, "evo_nodes"):
        cur = conn.execute(
            """
            SELECT node_id, content, file_name, occurred_at, memory_at, gmt_created
            FROM evo_nodes
            WHERE is_latest = 1 AND status = 'active'
            ORDER BY COALESCE(occurred_at, memory_at, gmt_created, '') DESC
            LIMIT 150
            """
        )
        for row in _rows_as_dicts(cur):
            raw_ts = row.get("occurred_at") or row.get("memory_at") or row.get("gmt_created")
            ts = _parse_iso_dt(raw_ts)
            if ts is not None and ts < lookback_start:
                continue
            content = str(row.get("content") or "").strip()
            if not content or not any(cue in content.lower() for cue in _ACTIONABLE_CUES):
                continue
            title = _clean_task_title(content.splitlines()[0])
            due_hint = _extract_due_hint(content)
            priority = _classify_priority(content, default="medium")
            file_name = str(row.get("file_name") or "memory").strip()
            context = f"Flagged in personal memory ({file_name}) as an open loop or blocker."
            quote = _clip(content, 220)
            candidates.append(
                {
                    "title": title,
                    "context": context,
                    "priority": priority,
                    "source_app": "Memory",
                    "receipt_quote": quote,
                    "suggested_agent_prompt": _build_agent_prompt(
                        title=title,
                        context=context,
                        source_app="Memory",
                        receipt_quote=quote,
                        due_hint=due_hint,
                        kind="open_loop",
                    ),
                    "due_hint": due_hint,
                }
            )
            evidence_lines.append(f"[evo:{row['node_id']}] {quote}")

    # 4. Blockers recorded in recent daily_briefs
    if _table_exists(conn, "daily_briefs"):
        cur = conn.execute(
            "SELECT period_key, blockers_json, generated_at FROM daily_briefs ORDER BY generated_at DESC LIMIT 5"
        )
        for row in _rows_as_dicts(cur):
            ts = _parse_iso_dt(row.get("generated_at"))
            if ts is not None and ts < lookback_start:
                continue
            for blocker in _json_loads_list(row.get("blockers_json")):
                text = str(blocker).strip()
                if not text:
                    continue
                title = _clean_task_title(text)
                due_hint = _extract_due_hint(text)
                context = f"Unresolved blocker surfaced in brief {row['period_key']}."
                quote = _clip(text, 220)
                candidates.append(
                    {
                        "title": title,
                        "context": context,
                        "priority": "high",
                        "source_app": "Daily Brief",
                        "receipt_quote": quote,
                        "suggested_agent_prompt": _build_agent_prompt(
                            title=title,
                            context=context,
                            source_app="Daily Brief",
                            receipt_quote=quote,
                            due_hint=due_hint,
                            kind="open_loop",
                        ),
                        "due_hint": due_hint,
                    }
                )
                evidence_lines.append(f"[brief:{row['period_key']}] {quote}")

    # 5. Upcoming calendar events (next 7+ days)
    if _table_exists(conn, "calendar_events"):
        cur = conn.execute(
            """
            SELECT id, calendar_name, title, start_at, end_at, location, notes
            FROM calendar_events
            ORDER BY start_at ASC
            LIMIT 150
            """
        )
        for row in _rows_as_dicts(cur):
            start_dt = _parse_iso_dt(row.get("start_at"))
            if start_dt is None or start_dt < upcoming_start or start_dt > upcoming_end:
                continue
            ev_title = str(row.get("title") or "Upcoming Event").strip()
            start_at = str(row.get("start_at") or "")
            location = str(row.get("location") or "").strip()
            notes = str(row.get("notes") or "").strip()
            title = _clean_task_title(ev_title, prefix="Prepare for:")
            due_hint = start_at[:10] if len(start_at) >= 10 else None
            hours_away = (start_dt - now).total_seconds() / 3600.0
            priority = "high" if hours_away <= 24.0 else "medium"
            ctx_parts = [f"Upcoming calendar event '{ev_title}' scheduled for {start_at}."]
            if location:
                ctx_parts.append(f"Location: {location}.")
            if notes:
                ctx_parts.append(f"Notes: {_clip(notes, 120)}")
            context = " ".join(ctx_parts)
            quote = _clip(f"{ev_title} ({start_at})" + (f" - {notes}" if notes else ""), 220)
            candidates.append(
                {
                    "title": title,
                    "context": context,
                    "priority": priority,
                    "source_app": "Calendar",
                    "receipt_quote": quote,
                    "suggested_agent_prompt": _build_agent_prompt(
                        title=ev_title,
                        context=context,
                        source_app="Calendar",
                        receipt_quote=quote,
                        due_hint=due_hint,
                        kind="calendar",
                    ),
                    "due_hint": due_hint,
                }
            )
            evidence_lines.append(f"[calendar:{row['id']}] {quote}")

    return candidates, evidence_lines


def _extract_autolist_with_llm(
    cfg: config_mod.Config,
    evidence_lines: list[str],
) -> list[dict[str, Any]] | None:
    if not evidence_lines or not _should_attempt_llm(cfg, "assistant"):
        return None
    try:
        system_prompt = prompts_mod.load("autolist.md")
        user_prompt = "Recent evidence & upcoming calendar events:\n" + "\n".join(
            f"- {line}" for line in evidence_lines[:40]
        )
        resp = llm_mod.call_llm(
            cfg,
            "assistant",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            json_mode=True,
        )
        parsed = _parse_json_object(llm_mod.extract_text(resp))
        if not parsed or not isinstance(parsed.get("items"), list):
            return None
        cleaned: list[dict[str, Any]] = []
        for raw in parsed["items"]:
            if not isinstance(raw, dict):
                continue
            title = str(raw.get("title") or "").strip()
            context = str(raw.get("context") or "").strip()
            prompt = str(raw.get("suggested_agent_prompt") or "").strip()
            if not title or not context or not prompt:
                continue
            priority = str(raw.get("priority") or "medium").strip().lower()
            if priority not in VALID_PRIORITIES:
                priority = "medium"
            source_app = str(raw.get("source_app") or "").strip() or None
            receipt_quote = str(raw.get("receipt_quote") or "").strip() or None
            due_hint = str(raw.get("due_hint") or "").strip() or None
            cleaned.append(
                {
                    "title": _clip(title, 120),
                    "context": _clip(context, 300),
                    "priority": priority,
                    "source_app": source_app,
                    "receipt_quote": _clip(receipt_quote, 240) if receipt_quote else None,
                    "suggested_agent_prompt": prompt,
                    "due_hint": due_hint,
                }
            )
        return cleaned or None
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "refresh_autolist LLM extraction unavailable (%s); using deterministic extractor",
            type(exc).__name__,
        )
        return None


def _row_to_autolist_item(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "title": str(row["title"]),
        "context": str(row["context"]),
        "priority": str(row["priority"]),
        "source_app": row["source_app"],
        "receipt_quote": row["receipt_quote"],
        "suggested_agent_prompt": str(row["suggested_agent_prompt"]),
        "status": str(row["status"]),
        "due_hint": row["due_hint"],
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }


def _list_autolist_conn(
    conn: sqlite3.Connection,
    status: str | None = None,
) -> list[dict[str, Any]]:
    if status is not None and status not in VALID_AUTOLIST_STATUSES:
        raise ValueError(
            f"Invalid autolist status {status!r}; expected one of {sorted(VALID_AUTOLIST_STATUSES)}."
        )
    if not _table_exists(conn, "autolist_items"):
        return []
    clauses: list[str] = []
    args: list[Any] = []
    if status is not None:
        clauses.append("status = ?")
        args.append(status)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    cur = conn.execute(
        f"""
        SELECT id, title, context, priority, source_app, receipt_quote,
               suggested_agent_prompt, status, due_hint, created_at, updated_at
        FROM autolist_items
        {where}
        ORDER BY
            CASE priority WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END ASC,
            updated_at DESC,
            created_at DESC
        """,  # noqa: S608
        args,
    )
    return [_row_to_autolist_item(row) for row in _rows_as_dicts(cur)]


def list_autolist(
    status: str | None = None,
    *,
    conn: sqlite3.Connection | None = None,
) -> list[dict[str, Any]]:
    """List persisted Auto-List items, optionally filtered by status."""
    if conn is not None:
        return _list_autolist_conn(conn, status=status)
    with fts_store.cursor() as owned_conn:
        return _list_autolist_conn(owned_conn, status=status)


def _refresh_autolist_conn(conn: sqlite3.Connection, *, days: int) -> dict[str, Any]:
    ensure_schema(conn)
    existing_all = _list_autolist_conn(conn, status=None)
    existing_keys = {_normalize_dedupe_key(item["title"]) for item in existing_all}
    existing_token_sets = [_token_set(item["title"]) for item in existing_all]
    existing_quotes = {
        _normalize_dedupe_key(item["receipt_quote"] or "")
        for item in existing_all
        if item.get("receipt_quote")
    }
    existing_ids = {item["id"] for item in existing_all}

    det_candidates, evidence_lines = _collect_autolist_candidates(conn, days=days)
    cfg = config_mod.load(paths_mod.config_file())
    llm_candidates = _extract_autolist_with_llm(cfg, evidence_lines)
    candidates = llm_candidates if llm_candidates is not None else det_candidates

    now_iso = _now_iso()
    added = 0
    for cand in candidates[:15]:
        title = str(cand["title"]).strip()
        quote = str(cand.get("receipt_quote") or "").strip()
        if _is_duplicate_candidate(
            title, quote, existing_keys, existing_token_sets, existing_quotes
        ):
            continue
        norm_title = _normalize_dedupe_key(title)
        digest = hashlib.blake2s(norm_title.encode("utf-8"), digest_size=6).hexdigest()
        item_id = f"auto-{digest}"
        suffix = 1
        while item_id in existing_ids:
            item_id = f"auto-{digest}-{suffix}"
            suffix += 1
        conn.execute(
            """
            INSERT INTO autolist_items (
                id, title, context, priority, source_app, receipt_quote,
                suggested_agent_prompt, status, due_hint, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
            """,
            (
                item_id,
                title,
                str(cand["context"]),
                str(cand.get("priority") or "medium"),
                cand.get("source_app"),
                quote or None,
                str(cand["suggested_agent_prompt"]),
                cand.get("due_hint"),
                now_iso,
                now_iso,
            ),
        )
        existing_ids.add(item_id)
        existing_keys.add(norm_title)
        existing_token_sets.append(set(norm_title.split()))
        if quote:
            existing_quotes.add(_normalize_dedupe_key(quote))
        added += 1

    if added > 0:
        conn.commit()

    open_items = _list_autolist_conn(conn, status="open")
    return {
        "added": added,
        "total_open": len(open_items),
        "items": open_items,
    }


def refresh_autolist(
    *,
    days: int = 3,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Scan recent activity, blockers, and upcoming calendar events to refresh Auto-List."""
    if days < 1:
        raise ValueError("days must be >= 1.")
    if conn is not None:
        return _refresh_autolist_conn(conn, days=days)
    with fts_store.cursor() as owned_conn:
        return _refresh_autolist_conn(owned_conn, days=days)


def _update_autolist_item_conn(
    conn: sqlite3.Connection,
    item_id: str,
    status: str,
) -> dict[str, Any] | None:
    if status not in VALID_AUTOLIST_STATUSES:
        raise ValueError(
            f"Invalid autolist status {status!r}; expected one of {sorted(VALID_AUTOLIST_STATUSES)}."
        )
    ensure_schema(conn)
    existing = conn.execute(
        "SELECT id FROM autolist_items WHERE id = ? LIMIT 1",
        (item_id,),
    ).fetchone()
    if existing is None:
        return None
    updated_at = _now_iso()
    conn.execute(
        "UPDATE autolist_items SET status = ?, updated_at = ? WHERE id = ?",
        (status, updated_at, item_id),
    )
    conn.commit()
    cur = conn.execute(
        """
        SELECT id, title, context, priority, source_app, receipt_quote,
               suggested_agent_prompt, status, due_hint, created_at, updated_at
        FROM autolist_items
        WHERE id = ?
        LIMIT 1
        """,
        (item_id,),
    )
    rows = _rows_as_dicts(cur)
    return _row_to_autolist_item(rows[0]) if rows else None


def update_autolist_item(
    item_id: str,
    status: str,
    *,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any] | None:
    """Transition an Auto-List item's status ('open' | 'done' | 'dismissed')."""
    if conn is not None:
        return _update_autolist_item_conn(conn, item_id, status)
    with fts_store.cursor() as owned_conn:
        return _update_autolist_item_conn(owned_conn, item_id, status)
