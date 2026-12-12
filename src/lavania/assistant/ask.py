"""Grounded personal memory Q&A with receipts and cross-domain correlation (WP-8 Pillar 1)."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from .. import config as config_mod
from .. import paths as paths_mod
from .. import prompts as prompts_mod
from ..evomem import identity as identity_mod
from ..logger import get
from ..providers import resolve_profile
from ..retrieval import associative as associative_mod
from ..retrieval import chains as chains_mod
from ..store import fts as fts_store
from ..writer import llm as llm_mod

logger = get("lavania.assistant.ask")

_MAX_CITATIONS = 12
_MAX_QUOTE_CHARS = 260

_STOPWORDS = frozenset(
    {
        "a",
        "about",
        "after",
        "all",
        "an",
        "and",
        "any",
        "are",
        "as",
        "at",
        "be",
        "been",
        "before",
        "between",
        "but",
        "by",
        "can",
        "could",
        "did",
        "do",
        "does",
        "during",
        "for",
        "from",
        "get",
        "had",
        "has",
        "have",
        "how",
        "i",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "last",
        "me",
        "my",
        "of",
        "on",
        "or",
        "our",
        "out",
        "over",
        "past",
        "recent",
        "recently",
        "said",
        "say",
        "should",
        "show",
        "so",
        "some",
        "tell",
        "that",
        "the",
        "their",
        "them",
        "there",
        "these",
        "they",
        "this",
        "those",
        "to",
        "up",
        "us",
        "was",
        "we",
        "were",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "will",
        "with",
        "would",
        "you",
        "your",
    }
)

_HEALTH_INTENT_KEYWORDS = frozenset(
    {
        "health",
        "sleep",
        "slept",
        "weight",
        "body",
        "mass",
        "steps",
        "heart",
        "hrv",
        "bpm",
        "resting",
        "workout",
        "exercise",
        "run",
        "running",
        "walk",
        "walking",
        "stress",
        "recovery",
        "fatigue",
        "tired",
        "energy",
        "calories",
        "oxygen",
        "spo2",
        "respiratory",
        "blood",
        "glucose",
        "wellness",
        "jetlag",
        "jet",
        "lag",
        "healthkit",
    }
)

_CALENDAR_INTENT_KEYWORDS = frozenset(
    {
        "calendar",
        "schedule",
        "meeting",
        "meetings",
        "event",
        "events",
        "trip",
        "trips",
        "travel",
        "flight",
        "flights",
        "conference",
        "summit",
        "offsite",
        "dinner",
        "call",
        "sync",
        "standup",
        "review",
        "deadline",
        "appointment",
        "itinerary",
        "agenda",
    }
)

_TRAVEL_KEYWORDS = frozenset(
    {
        "trip",
        "travel",
        "flight",
        "airport",
        "hotel",
        "conference",
        "summit",
        "offsite",
        "business",
        "visit",
        "berlin",
        "tokyo",
        "london",
        "paris",
        "nyc",
        "san francisco",
    }
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_DATE_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})")


@dataclass
class _CandidateCitation:
    id: str
    source_type: str
    app_name: str | None
    timestamp: str | None
    title: str
    quote: str
    is_direct_evidence: bool
    score: float = 1.0
    full_text: str = ""

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source_type": self.source_type,
            "app_name": self.app_name,
            "timestamp": self.timestamp,
            "title": self.title,
            "quote": self.quote,
            "is_direct_evidence": self.is_direct_evidence,
        }


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _table_columns(conn: sqlite3.Connection, name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({name})").fetchall()
    cols: set[str] = set()
    for row in rows:
        cols.add(str(row[1]))
    return cols


def _rows_as_dicts(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
    col_names = [desc[0] for desc in (cursor.description or [])]
    return [dict(zip(col_names, row, strict=False)) for row in cursor.fetchall()]


def _extract_keywords(text: str) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in _TOKEN_RE.findall(text.lower()):
        tok = raw.strip("._-")
        if len(tok) < 2 or tok in _STOPWORDS or tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
    return out


def _keyword_score(text: str, keywords: list[str]) -> tuple[int, float]:
    if not text or not keywords:
        return 0, 0.0
    lower = text.lower()
    matched = 0
    for kw in keywords:
        if kw in lower:
            matched += 1
    if matched == 0:
        return 0, 0.0
    return matched, matched / max(len(keywords), 1)


def _clip(text: str, limit: int = _MAX_QUOTE_CHARS) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1].rstrip() + "..."


def _best_excerpt(text: str, keywords: list[str], limit: int = _MAX_QUOTE_CHARS) -> str:
    cleaned = " ".join((text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    lower = cleaned.lower()
    first_pos: int | None = None
    for kw in keywords:
        idx = lower.find(kw)
        if idx >= 0 and (first_pos is None or idx < first_pos):
            first_pos = idx
    if first_pos is None or first_pos < limit // 2:
        return cleaned[: limit - 1].rstrip() + "..."
    start = max(0, first_pos - limit // 3)
    end = min(len(cleaned), start + limit)
    snippet = cleaned[start:end].strip()
    if start > 0:
        snippet = "..." + snippet
    if end < len(cleaned):
        snippet = snippet + "..."
    return snippet


def _parse_date(ts: str | None) -> date | None:
    if not ts:
        return None
    m = _DATE_PREFIX_RE.match(ts.strip())
    if not m:
        return None
    try:
        return date.fromisoformat(m.group(1))
    except ValueError:
        return None


def _within_since(ts: str | None, since_date: date | None) -> bool:
    if since_date is None:
        return True
    parsed = _parse_date(ts)
    if parsed is None:
        return True
    return parsed >= since_date


def _normalize_source_filters(sources: list[str] | None) -> set[str] | None:
    if not sources:
        return None
    cleaned = {s.strip().lower() for s in sources if isinstance(s, str) and s.strip()}
    return cleaned or None


def _source_enabled(filters: set[str] | None, *aliases: str) -> bool:
    if filters is None:
        return True
    return bool(filters.intersection(aliases))


def _infer_memory_source(
    path_or_file: str, tags: str = "", content: str = ""
) -> tuple[str, str | None]:
    joined = f"{path_or_file} {tags} {content[:120]}".lower()
    if "notion" in joined:
        return "notion", "Notion"
    if "obsidian" in joined:
        return "obsidian", "Obsidian"
    if "calendar" in joined:
        return "calendar", "Calendar"
    if "health" in joined:
        return "health", "Apple Health"
    app_match = re.search(r"\[([A-Za-z][A-Za-z0-9 _.-]{1,28})\]", content)
    if app_match:
        return "memory", app_match.group(1).strip()
    return "memory", None


def _title_from_memory(path_or_file: str, content: str) -> str:
    base = (path_or_file or "").strip()
    if base:
        name = base.rsplit("/", 1)[-1]
        if name.endswith(".md"):
            name = name[:-3]
        if name:
            return name.replace("-", " ").replace("_", " ").strip().title()
    first_line = (content or "").strip().splitlines()[0] if content else "Memory Note"
    return _clip(first_line, 80) or "Memory Note"


def _parse_imported_excerpt(excerpt: str) -> tuple[str | None, str | None, str]:
    """Parse source_import's focus_excerpt header into (source_type, rel_path, body)."""
    if not excerpt or not excerpt.startswith("Source: "):
        return None, None, excerpt
    lines = excerpt.splitlines()
    src: str | None = None
    rel_path: str | None = None
    body_start = 0
    for idx, line in enumerate(lines[:6]):
        if line.startswith("Source:"):
            src = line.split(":", 1)[1].strip().lower()
            body_start = idx + 1
        elif line.startswith("Path:"):
            rel_path = line.split(":", 1)[1].strip()
            body_start = idx + 1
        elif line.startswith("Content SHA-256:"):
            body_start = idx + 1
        elif not line.strip() and idx >= 1:
            body_start = idx + 1
            break
    body = "\n".join(lines[body_start:]).strip()
    return src, rel_path, body or excerpt


def _format_health_value(value_json: str, unit: str) -> str:
    try:
        parsed = json.loads(value_json)
    except (TypeError, ValueError):
        parsed = value_json
    if isinstance(parsed, dict):
        parts = [f"{k}={v}" for k, v in parsed.items()]
        rendered = ", ".join(parts)
    elif isinstance(parsed, float):
        rendered = f"{parsed:.2f}".rstrip("0").rstrip(".")
    else:
        rendered = str(parsed)
    return f"{rendered} {unit}".strip() if unit else rendered


def _format_provider_app(provider: str) -> str:
    cleaned = (provider or "").strip()
    low = cleaned.lower()
    if low in {"apple_health", "healthkit", "apple-health"}:
        return "Apple Health"
    if not cleaned:
        return "Health"
    return cleaned.replace("_", " ").replace("-", " ").title()


def _format_metric_label(metric: str) -> str:
    return (metric or "health_metric").replace("_", " ").replace("-", " ").strip().title()


def _search_entries_and_chains(
    conn: sqlite3.Connection,
    *,
    question: str,
    keywords: list[str],
    since_iso: str | None,
    include_chains: bool,
    filters: set[str] | None,
) -> tuple[list[_CandidateCitation], str, list[dict[str, Any]]]:
    if not _table_exists(conn, "entries"):
        return [], "", []
    if not _source_enabled(
        filters, "memory", "evomem", "fts", "entry", "entries", "notes", "notion", "obsidian"
    ):
        return [], "", []

    hits: list[fts_store.EntryHit] = []
    try:
        hits = associative_mod.associative_read(
            conn,
            query=question,
            top_k=8,
            since=since_iso,
            with_chains=False,
        )
    except Exception:  # noqa: BLE001
        logger.debug("associative_read failed; attempting direct BM25 fallback", exc_info=True)
        try:
            hits = fts_store.search(conn, query=question, since=since_iso, top_k=8)
        except Exception:  # noqa: BLE001
            hits = []

    chains_text = ""
    chain_links: list[dict[str, Any]] = []
    if include_chains and hits:
        try:
            cfg = config_mod.load(paths_mod.config_file())
            roster = identity_mod.load_roster(cfg)
            delivery = chains_mod.pull_chains(conn, hits, roster)
            if delivery.lines or delivery.orphan_anchors:
                chains_text = chains_mod.render_delivery(delivery, budget_chars=1600)
            if delivery.chained_anchors and len(delivery.lines) > 1:
                anchors_str = ", ".join(delivery.chained_anchors[:5])
                chain_links.append(
                    {
                        "kind": "relation_chain",
                        "summary": f"Entity relation chain links USER to {anchors_str}.",
                        "sources": ["memory", "relation_graph"],
                    }
                )
        except Exception:  # noqa: BLE001
            logger.debug("pull_chains failed; continuing without relation chains", exc_info=True)

    candidates: list[_CandidateCitation] = []
    for idx, hit in enumerate(hits):
        src_type, app_name = _infer_memory_source(hit.path, content=hit.content)
        if filters is not None and not _source_enabled(
            filters, src_type, "memory", "evomem", "fts", "notes"
        ):
            continue
        matched, ratio = _keyword_score(f"{hit.path} {hit.content}", keywords)
        base_score = 3.0 - (idx * 0.15) + ratio
        candidates.append(
            _CandidateCitation(
                id=f"entry:{hit.id}",
                source_type=src_type,
                app_name=app_name,
                timestamp=hit.timestamp or None,
                title=_title_from_memory(hit.path, hit.content),
                quote=_best_excerpt(hit.content, keywords),
                is_direct_evidence=True,
                score=base_score + (0.2 if matched else 0.0),
                full_text=f"{hit.path} {hit.content}",
            )
        )
    return candidates, chains_text, chain_links


def _search_evo_nodes(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_date: date | None,
    filters: set[str] | None,
    seen_ids: set[str],
    seen_quotes: set[str],
) -> list[_CandidateCitation]:
    if not _table_exists(conn, "evo_nodes"):
        return []
    if not _source_enabled(
        filters, "memory", "evomem", "notes", "notion", "obsidian", "document", "documents"
    ):
        return []

    cur = conn.execute(
        """
        SELECT node_id, content, layer, memory_at, gmt_created, file_name, tags,
               occurred_at, schema_summary
        FROM evo_nodes
        WHERE is_latest = 1 AND status = 'active'
        ORDER BY COALESCE(occurred_at, memory_at, gmt_created, '') DESC
        LIMIT 300
        """
    )
    rows = _rows_as_dicts(cur)
    results: list[_CandidateCitation] = []
    for row in rows:
        node_id = str(row.get("node_id") or "")
        if f"entry:{node_id}" in seen_ids or f"evo:{node_id}" in seen_ids:
            continue
        ts = (
            str(row.get("occurred_at") or row.get("memory_at") or row.get("gmt_created") or "")
            or None
        )
        if not _within_since(ts, since_date):
            continue
        content = str(row.get("content") or "")
        file_name = str(row.get("file_name") or "")
        tags = str(row.get("tags") or "")
        summary = str(row.get("schema_summary") or "")
        combined = f"{file_name} {tags} {summary} {content}"
        matched, ratio = _keyword_score(combined, keywords)
        if matched == 0:
            continue
        src_type, app_name = _infer_memory_source(file_name, tags=tags, content=content)
        if filters is not None and not _source_enabled(
            filters, src_type, "memory", "evomem", "notes"
        ):
            continue
        quote = _best_excerpt(content or summary, keywords)
        norm_quote = quote.lower()
        if norm_quote in seen_quotes:
            continue
        results.append(
            _CandidateCitation(
                id=f"evo:{node_id}",
                source_type=src_type,
                app_name=app_name,
                timestamp=ts,
                title=_title_from_memory(file_name, content or summary),
                quote=quote,
                is_direct_evidence=True,
                score=2.4 + ratio + (0.2 * min(matched, 5)),
                full_text=combined,
            )
        )
    results.sort(key=lambda c: c.score, reverse=True)
    return results[:6]


def _search_documents_table(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_date: date | None,
    filters: set[str] | None,
) -> list[_CandidateCitation]:
    if not _table_exists(conn, "documents"):
        return []
    if not _source_enabled(
        filters, "notes", "documents", "document", "notion", "obsidian", "folder", "imported"
    ):
        return []

    cols = _table_columns(conn, "documents")
    content_col = next((c for c in ("content", "body", "text", "markdown") if c in cols), None)
    if content_col is None:
        return []
    id_col = next((c for c in ("id", "doc_id", "path") if c in cols), "rowid")
    title_col = next((c for c in ("title", "name", "path") if c in cols), None)
    src_col = next((c for c in ("source_type", "source", "kind") if c in cols), None)
    ts_col = next(
        (c for c in ("updated_at", "created_at", "timestamp", "imported_at") if c in cols), None
    )
    path_col = "path" if "path" in cols else None

    select_cols = [f"{id_col} AS _id", f"{content_col} AS _content"]
    if title_col:
        select_cols.append(f"{title_col} AS _title")
    if src_col:
        select_cols.append(f"{src_col} AS _src")
    if ts_col:
        select_cols.append(f"{ts_col} AS _ts")
    if path_col:
        select_cols.append(f"{path_col} AS _path")

    cur = conn.execute(f"SELECT {', '.join(select_cols)} FROM documents LIMIT 300")  # noqa: S608
    rows = _rows_as_dicts(cur)
    results: list[_CandidateCitation] = []
    for row in rows:
        ts = str(row.get("_ts") or "") or None
        if not _within_since(ts, since_date):
            continue
        content = str(row.get("_content") or "")
        title = str(row.get("_title") or row.get("_path") or "Document")
        raw_src = str(row.get("_src") or "document").strip().lower()
        path_val = str(row.get("_path") or "")
        if "notion" in raw_src or "notion" in path_val.lower():
            src_type, app_name = "notion", "Notion"
        elif "obsidian" in raw_src or "obsidian" in path_val.lower():
            src_type, app_name = "obsidian", "Obsidian"
        else:
            src_type = raw_src or "document"
            app_name = src_type.title() if src_type not in {"document", "folder"} else "Notes"
        if filters is not None and not _source_enabled(
            filters, src_type, "notes", "documents", "document", "imported"
        ):
            continue
        combined = f"{title} {path_val} {content}"
        matched, ratio = _keyword_score(combined, keywords)
        if matched == 0:
            continue
        results.append(
            _CandidateCitation(
                id=f"{src_type}:{row.get('_id')}",
                source_type=src_type,
                app_name=app_name,
                timestamp=ts,
                title=_clip(title, 90),
                quote=_best_excerpt(content, keywords),
                is_direct_evidence=True,
                score=2.6 + ratio + (0.25 * min(matched, 5)),
                full_text=combined,
            )
        )
    results.sort(key=lambda c: c.score, reverse=True)
    return results[:6]


def _search_timeline_blocks(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_date: date | None,
    filters: set[str] | None,
) -> list[_CandidateCitation]:
    if not _table_exists(conn, "timeline_blocks"):
        return []
    if not _source_enabled(
        filters,
        "timeline",
        "timeline_blocks",
        "notes",
        "documents",
        "notion",
        "obsidian",
        "folder",
        "imported",
    ):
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
    rows = _rows_as_dicts(cur)
    results: list[_CandidateCitation] = []
    for row in rows:
        ts = str(row.get("start_time") or "") or None
        if not _within_since(ts, since_date):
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
        norm_status = str(row.get("normalization_status") or "")

        imported_src, imported_path, clean_body = _parse_imported_excerpt(focus_excerpt)
        is_imported = norm_status == "imported" or imported_src is not None
        if is_imported:
            src_type = imported_src or (
                "notion"
                if any("notion" in str(a).lower() for a in apps_list)
                else (
                    "obsidian"
                    if any("obsidian" in str(a).lower() for a in apps_list)
                    else "document"
                )
            )
            app_name = (
                "Notion"
                if src_type == "notion"
                else (
                    "Obsidian"
                    if src_type == "obsidian"
                    else (str(apps_list[0]) if apps_list else "Notes")
                )
            )
            title = imported_path or (
                str(entries_list[0]) if entries_list else f"Imported {src_type} note"
            )
            searchable = f"{title} {' '.join(str(e) for e in entries_list)} {clean_body}"
            quote_src = clean_body or " ".join(str(e) for e in entries_list)
            if filters is not None and not _source_enabled(
                filters, src_type, "notes", "documents", "document", "imported", "timeline"
            ):
                continue
        else:
            src_type = "timeline"
            app_name = str(apps_list[0]) if apps_list else None
            title = attention_surface or (
                str(entries_list[0]) if entries_list else "Timeline Activity"
            )
            searchable = (
                f"{title} {' '.join(str(a) for a in apps_list)} "
                f"{' '.join(str(e) for e in entries_list)} {focus_structured} {focus_excerpt}"
            )
            quote_src = focus_structured or " ".join(str(e) for e in entries_list) or focus_excerpt
            if filters is not None and not _source_enabled(filters, "timeline", "timeline_blocks"):
                continue

        matched, ratio = _keyword_score(searchable, keywords)
        if matched == 0:
            continue
        results.append(
            _CandidateCitation(
                id=f"{src_type}:{row.get('id')}",
                source_type=src_type,
                app_name=app_name,
                timestamp=ts,
                title=_clip(title, 90),
                quote=_best_excerpt(quote_src, keywords),
                is_direct_evidence=True,
                score=(2.7 if is_imported else 2.1) + ratio + (0.25 * min(matched, 5)),
                full_text=searchable,
            )
        )
    results.sort(key=lambda c: c.score, reverse=True)
    return results[:6]


def _search_captures(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_date: date | None,
    filters: set[str] | None,
) -> list[_CandidateCitation]:
    if not _table_exists(conn, "captures"):
        return []
    if not _source_enabled(filters, "captures", "capture", "screen"):
        return []

    cur = conn.execute(
        """
        SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
        FROM captures
        ORDER BY timestamp DESC
        LIMIT 200
        """
    )
    rows = _rows_as_dicts(cur)
    results: list[_CandidateCitation] = []
    for row in rows:
        ts = str(row.get("timestamp") or "") or None
        if not _within_since(ts, since_date):
            continue
        app_name = str(row.get("app_name") or "") or None
        window_title = str(row.get("window_title") or "")
        focused = str(row.get("focused_value") or "")
        visible = str(row.get("visible_text") or "")
        url = str(row.get("url") or "")
        combined = f"{app_name or ''} {window_title} {focused} {visible} {url}"
        matched, ratio = _keyword_score(combined, keywords)
        if matched == 0:
            continue
        quote_src = focused or visible or window_title
        results.append(
            _CandidateCitation(
                id=f"capture:{row.get('id')}",
                source_type="capture",
                app_name=app_name,
                timestamp=ts,
                title=_clip(window_title or (app_name or "Screen Capture"), 90),
                quote=_best_excerpt(quote_src, keywords),
                is_direct_evidence=True,
                score=1.8 + ratio + (0.2 * min(matched, 5)),
                full_text=combined,
            )
        )
    results.sort(key=lambda c: c.score, reverse=True)
    return results[:4]


def _search_calendar_events(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_date: date | None,
    filters: set[str] | None,
    anchor_dates: set[date],
    calendar_intent: bool,
) -> list[_CandidateCitation]:
    if not _table_exists(conn, "calendar_events"):
        return []
    if not _source_enabled(filters, "calendar", "calendar_events"):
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
    rows = _rows_as_dicts(cur)
    results: list[_CandidateCitation] = []
    for row in rows:
        start_at = str(row.get("start_at") or "")
        end_at = str(row.get("end_at") or "")
        if not _within_since(start_at or end_at, since_date):
            continue
        title = str(row.get("title") or "Calendar Event")
        location = str(row.get("location") or "")
        notes = str(row.get("notes") or "")
        cal_name = str(row.get("calendar_name") or "Calendar")
        combined = f"{cal_name} {title} {location} {notes} {start_at}"
        matched, ratio = _keyword_score(combined, keywords)

        ev_start_date = _parse_date(start_at)
        ev_end_date = _parse_date(end_at) or ev_start_date
        overlaps_anchor = False
        if ev_start_date is not None and anchor_dates:
            lo = ev_start_date - timedelta(days=1)
            hi = (ev_end_date or ev_start_date) + timedelta(days=1)
            overlaps_anchor = any(lo <= d <= hi for d in anchor_dates)

        if matched == 0 and not overlaps_anchor and not calendar_intent:
            continue

        is_direct = matched > 0 or (calendar_intent and not overlaps_anchor)
        parts = [title]
        if start_at:
            window = f"{start_at} to {end_at}" if end_at and end_at != start_at else start_at
            parts.append(f"({window})")
        if location:
            parts.append(f"at {location}")
        if notes:
            parts.append(f"- {notes}")
        quote = _clip(" ".join(parts))

        score = (
            (2.8 if matched > 0 else (2.0 if overlaps_anchor else 1.5))
            + ratio
            + (0.25 * min(matched, 5))
        )
        results.append(
            _CandidateCitation(
                id=f"calendar:{row.get('id')}",
                source_type="calendar",
                app_name="Calendar",
                timestamp=start_at or None,
                title=_clip(title, 90),
                quote=quote,
                is_direct_evidence=is_direct,
                score=score,
                full_text=combined,
            )
        )
    results.sort(key=lambda c: (c.is_direct_evidence, c.score), reverse=True)
    return results[:5]


def _search_health_events(
    conn: sqlite3.Connection,
    *,
    keywords: list[str],
    since_date: date | None,
    filters: set[str] | None,
    anchor_dates: set[date],
    health_intent: bool,
) -> list[_CandidateCitation]:
    if not _table_exists(conn, "health_events"):
        return []
    if not _source_enabled(filters, "health", "health_events"):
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
    rows = _rows_as_dicts(cur)
    results: list[_CandidateCitation] = []
    for row in rows:
        started_at = str(row.get("started_at") or "")
        if not _within_since(started_at, since_date):
            continue
        metric = str(row.get("metric") or "")
        provider = str(row.get("provider") or "health")
        unit = str(row.get("unit") or "")
        value_json = str(row.get("value_json") or "")
        metadata_json = str(row.get("metadata_json") or "{}")
        metric_label = _format_metric_label(metric)
        value_str = _format_health_value(value_json, unit)

        combined = f"{provider} {metric} {metric_label} {value_str} {metadata_json} {started_at}"
        matched, ratio = _keyword_score(combined, keywords)

        ev_date = _parse_date(started_at)
        overlaps_anchor = False
        if ev_date is not None and anchor_dates:
            overlaps_anchor = any(abs((ev_date - d).days) <= 1 for d in anchor_dates)

        if matched == 0 and not health_intent and not overlaps_anchor:
            continue

        is_direct = matched > 0 or health_intent
        app_name = _format_provider_app(provider)
        title = f"{metric_label}: {value_str}"
        quote_parts = [f"{metric_label} recorded as {value_str}"]
        if started_at:
            quote_parts.append(f"on {started_at[:10]}")
        try:
            meta = json.loads(metadata_json)
            if isinstance(meta, dict) and meta:
                meta_preview = ", ".join(f"{k}={v}" for k, v in list(meta.items())[:3])
                quote_parts.append(f"({meta_preview})")
        except (TypeError, ValueError):
            pass
        quote = _clip(" ".join(quote_parts))
        score = (
            (2.8 if matched > 0 else (2.2 if health_intent else 1.9))
            + ratio
            + (0.25 * min(matched, 5))
        )
        results.append(
            _CandidateCitation(
                id=f"health:{row.get('external_id') or row.get('id')}",
                source_type="health",
                app_name=app_name,
                timestamp=started_at or None,
                title=_clip(title, 90),
                quote=quote,
                is_direct_evidence=is_direct,
                score=score,
                full_text=combined,
            )
        )
    results.sort(key=lambda c: (c.is_direct_evidence, c.score), reverse=True)
    return results[:5]


def _build_cross_domain_links(
    citations: list[_CandidateCitation],
    initial_links: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    links: list[dict[str, Any]] = list(initial_links)
    seen_keys: set[tuple[str, str]] = {(ln["kind"], ln["summary"]) for ln in links}

    def add_link(kind: str, summary: str, sources: list[str]) -> None:
        key = (kind, summary)
        if key in seen_keys:
            return
        seen_keys.add(key)
        links.append(
            {
                "kind": kind,
                "summary": summary,
                "sources": sorted(set(sources)),
            }
        )

    indexed = list(enumerate(citations, start=1))
    cal_items = [(i, c) for i, c in indexed if c.source_type == "calendar"]
    health_items = [(i, c) for i, c in indexed if c.source_type == "health"]
    note_items = [
        (i, c)
        for i, c in indexed
        if c.source_type in {"notion", "obsidian", "document", "memory", "timeline", "capture"}
    ]

    # 1. Calendar <-> Health temporal correlation (e.g., business travel vs sleep/weight)
    for ci, cal in cal_items:
        cal_date = _parse_date(cal.timestamp)
        if cal_date is None:
            continue
        is_travel = bool(_TRAVEL_KEYWORDS.intersection(_extract_keywords(cal.full_text)))
        for hi, health in health_items:
            h_date = _parse_date(health.timestamp)
            if h_date is None or abs((h_date - cal_date).days) > 1:
                continue
            context_label = "travel/event" if is_travel else "calendar event"
            summary = (
                f"Health metric '{health.title}' ({health.timestamp[:10] if health.timestamp else ''}) "
                f"overlaps with {context_label} '{cal.title}' [{hi}][{ci}]."
            )
            add_link("calendar_health_overlap", summary, ["calendar", "health"])

    # 2. Notes/Memories <-> Calendar correlation (shared topic or date proximity)
    for ni, note in note_items:
        note_kw = set(_extract_keywords(note.full_text))
        note_date = _parse_date(note.timestamp)
        for ci, cal in cal_items:
            cal_kw = set(_extract_keywords(cal.full_text))
            shared = sorted(note_kw & cal_kw)
            cal_date = _parse_date(cal.timestamp)
            date_close = (
                note_date is not None
                and cal_date is not None
                and abs((note_date - cal_date).days) <= 2
            )
            if not shared and not date_close:
                continue
            reason = (
                f"shared topics ({', '.join(shared[:3])})"
                if shared
                else f"matching dates ({cal.timestamp[:10] if cal.timestamp else ''})"
            )
            summary = (
                f"Note '{note.title}' ({note.source_type}) correlates with calendar event "
                f"'{cal.title}' via {reason} [{ni}][{ci}]."
            )
            add_link("note_calendar_link", summary, [note.source_type, "calendar"])

    # 3. Notes/Memories <-> Health correlation (shared topic or date proximity)
    for ni, note in note_items:
        note_kw = set(_extract_keywords(note.full_text))
        note_date = _parse_date(note.timestamp)
        for hi, health in health_items:
            h_kw = set(_extract_keywords(health.full_text))
            shared = sorted(note_kw & h_kw)
            h_date = _parse_date(health.timestamp)
            date_close = (
                note_date is not None and h_date is not None and abs((note_date - h_date).days) <= 2
            )
            if not shared and not date_close:
                continue
            reason = (
                f"shared topics ({', '.join(shared[:3])})"
                if shared
                else f"matching dates ({health.timestamp[:10] if health.timestamp else ''})"
            )
            summary = (
                f"Note '{note.title}' ({note.source_type}) correlates with health observation "
                f"'{health.title}' via {reason} [{ni}][{hi}]."
            )
            add_link("note_health_link", summary, [note.source_type, "health"])

    # 4. Cross-source corroboration among distinct note/memory/capture sources
    for idx_a in range(len(note_items)):
        ia, ca = note_items[idx_a]
        kw_a = set(_extract_keywords(ca.full_text))
        for idx_b in range(idx_a + 1, len(note_items)):
            ib, cb = note_items[idx_b]
            if ca.source_type == cb.source_type:
                continue
            shared = sorted(kw_a & set(_extract_keywords(cb.full_text)))
            if len(shared) < 2:
                continue
            summary = (
                f"{ca.source_type.title()} '{ca.title}' and {cb.source_type.title()} '{cb.title}' "
                f"both reference {', '.join(shared[:3])} [{ia}][{ib}]."
            )
            add_link("cross_source_topic", summary, [ca.source_type, cb.source_type])
            if len(links) >= 8:
                return links[:8]

    return links[:8]


def _should_attempt_llm(cfg: config_mod.Config, stage: str) -> bool:
    """Return True when LLM synthesis should be invoked (including test monkeypatches)."""
    if getattr(llm_mod.call_llm, "__module__", "") != "lavania.writer.llm":
        return True
    if os.environ.get("LAVANIA_LLM_MOCK") == "1":
        return bool(os.environ.get("LAVANIA_LLM_MOCK_JSON"))
    try:
        from ..writer.agent_funded import active_bridge

        if active_bridge() is not None:
            return True
    except Exception:  # noqa: BLE001
        pass
    if cfg.agent_funding.enabled:
        return True
    try:
        profile = resolve_profile(cfg.model_for(stage))
    except Exception:  # noqa: BLE001
        return False
    return bool(profile.credential_ready)


def _format_evidence_for_llm(
    question: str,
    citations: list[dict[str, Any]],
    cross_domain_links: list[dict[str, Any]],
    chains_text: str,
) -> str:
    lines = [f"Question: {question}", "", "Evidence:"]
    for idx, cite in enumerate(citations, start=1):
        meta_parts = [f"source={cite['source_type']}"]
        if cite.get("app_name"):
            meta_parts.append(f"app={cite['app_name']}")
        if cite.get("timestamp"):
            meta_parts.append(f"time={cite['timestamp']}")
        meta_parts.append(
            "evidence=direct" if cite.get("is_direct_evidence") else "evidence=correlated"
        )
        lines.append(f"[{idx}] {cite['title']} ({', '.join(meta_parts)})")
        lines.append(f"    Quote: {cite['quote']}")
    if cross_domain_links:
        lines.append("")
        lines.append("Cross-Domain Correlations:")
        for link in cross_domain_links:
            lines.append(f"- [{link['kind']}] {link['summary']}")
    if chains_text:
        lines.append("")
        lines.append("Relation Chains:")
        lines.append(chains_text)
    return "\n".join(lines)


def _deterministic_answer(
    question: str,
    citations: list[dict[str, Any]],
    cross_domain_links: list[dict[str, Any]],
    chains_text: str,
) -> str:
    if not citations:
        return (
            f'No grounded records matched "{question}" in your local Lavania database. '
            "Try broadening the time window, removing source filters, or importing additional notes and calendar events."
        )

    lines: list[str] = [
        f"Based on {len(citations)} grounded local record{'s' if len(citations) != 1 else ''}, "
        "here is what Lavania found:"
    ]
    for idx, cite in enumerate(citations[:6], start=1):
        when = f" ({cite['timestamp'][:10]})" if cite.get("timestamp") else ""
        src_label = cite.get("app_name") or cite["source_type"].title()
        lines.append(f"- **{cite['title']}** ({src_label}{when}): {cite['quote']} [{idx}]")

    if cross_domain_links:
        lines.append("")
        lines.append("**Cross-domain correlations:**")
        for link in cross_domain_links[:4]:
            lines.append(f"- {link['summary']}")

    if chains_text:
        chain_preview = " | ".join(ln.strip() for ln in chains_text.splitlines()[:4] if ln.strip())
        if chain_preview:
            lines.append("")
            lines.append(f"**Relation context:** {_clip(chain_preview, 220)}")

    return "\n".join(lines)


def _dedupe_and_rank(candidates: list[_CandidateCitation]) -> list[_CandidateCitation]:
    seen_ids: set[str] = set()
    seen_quotes: set[str] = set()
    unique: list[_CandidateCitation] = []
    # Sort highest-scoring direct evidence first, then correlated evidence
    ordered = sorted(
        candidates,
        key=lambda c: (1 if c.is_direct_evidence else 0, c.score, c.timestamp or ""),
        reverse=True,
    )
    for cand in ordered:
        quote_key = cand.quote.strip().lower()[:140]
        if cand.id in seen_ids or (quote_key and quote_key in seen_quotes):
            continue
        seen_ids.add(cand.id)
        if quote_key:
            seen_quotes.add(quote_key)
        unique.append(cand)
        if len(unique) >= _MAX_CITATIONS:
            break
    return unique


def _run_ask(
    conn: sqlite3.Connection,
    *,
    question: str,
    days: int | None,
    sources: list[str] | None,
    include_chains: bool,
) -> dict[str, Any]:
    started = time.perf_counter()
    clean_q = (question or "").strip()
    if not clean_q:
        return {
            "answer": "Please provide a question to search your Lavania memory.",
            "citations": [],
            "cross_domain_links": [],
            "mode": "retrieval_only",
            "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

    now = datetime.now(UTC)
    since_iso: str | None = None
    since_date: date | None = None
    if days is not None and days > 0:
        since_dt = now - timedelta(days=int(days))
        since_iso = since_dt.isoformat(timespec="seconds")
        since_date = since_dt.date()

    filters = _normalize_source_filters(sources)
    keywords = _extract_keywords(clean_q)
    kw_set = set(keywords)
    health_intent = bool(kw_set & _HEALTH_INTENT_KEYWORDS)
    calendar_intent = bool(kw_set & _CALENDAR_INTENT_KEYWORDS)

    # Phase 1: Retrieve from memory entries (+ relation chains), evo_nodes, documents, timeline, captures.
    entry_cands, chains_text, chain_links = _search_entries_and_chains(
        conn,
        question=clean_q,
        keywords=keywords,
        since_iso=since_iso,
        include_chains=include_chains,
        filters=filters,
    )
    seen_ids = {c.id for c in entry_cands}
    seen_quotes = {c.quote.lower() for c in entry_cands}

    evo_cands = _search_evo_nodes(
        conn,
        keywords=keywords,
        since_date=since_date,
        filters=filters,
        seen_ids=seen_ids,
        seen_quotes=seen_quotes,
    )
    doc_cands = _search_documents_table(
        conn,
        keywords=keywords,
        since_date=since_date,
        filters=filters,
    )
    tl_cands = _search_timeline_blocks(
        conn,
        keywords=keywords,
        since_date=since_date,
        filters=filters,
    )
    cap_cands = _search_captures(
        conn,
        keywords=keywords,
        since_date=since_date,
        filters=filters,
    )

    # Collect anchor dates from notes/memories for temporal cross-domain correlation.
    anchor_dates: set[date] = set()
    for c in (*entry_cands, *evo_cands, *doc_cands, *tl_cands, *cap_cands):
        d = _parse_date(c.timestamp)
        if d is not None:
            anchor_dates.add(d)

    # Phase 2: Retrieve calendar_events & health_events with mutual date-overlap expansion.
    cal_cands = _search_calendar_events(
        conn,
        keywords=keywords,
        since_date=since_date,
        filters=filters,
        anchor_dates=anchor_dates,
        calendar_intent=calendar_intent,
    )
    for c in cal_cands:
        d = _parse_date(c.timestamp)
        if d is not None:
            anchor_dates.add(d)

    health_cands = _search_health_events(
        conn,
        keywords=keywords,
        since_date=since_date,
        filters=filters,
        anchor_dates=anchor_dates,
        health_intent=health_intent,
    )

    # If health events surfaced dates that were not yet anchored, run a calendar overlap pass.
    health_dates = {d for c in health_cands if (d := _parse_date(c.timestamp)) is not None}
    if health_dates - anchor_dates:
        extra_cal = _search_calendar_events(
            conn,
            keywords=keywords,
            since_date=since_date,
            filters=filters,
            anchor_dates=health_dates,
            calendar_intent=False,
        )
        cal_cands.extend(extra_cal)

    all_candidates = [
        *entry_cands,
        *evo_cands,
        *doc_cands,
        *tl_cands,
        *cap_cands,
        *cal_cands,
        *health_cands,
    ]
    ranked = _dedupe_and_rank(all_candidates)
    public_citations = [c.to_public_dict() for c in ranked]
    cross_domain_links = _build_cross_domain_links(ranked, chain_links)

    mode = "retrieval_only"
    answer = ""
    cfg = config_mod.load(paths_mod.config_file())
    if public_citations and _should_attempt_llm(cfg, "assistant"):
        try:
            system_prompt = prompts_mod.load("ask_lavania.md")
            user_prompt = _format_evidence_for_llm(
                clean_q, public_citations, cross_domain_links, chains_text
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
                answer = text
                mode = "llm"
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "ask_lavania LLM synthesis unavailable (%s); falling back to retrieval_only",
                type(exc).__name__,
            )

    if not answer:
        answer = _deterministic_answer(clean_q, public_citations, cross_domain_links, chains_text)
        mode = "retrieval_only"

    return {
        "answer": answer,
        "citations": public_citations,
        "cross_domain_links": cross_domain_links,
        "mode": mode,
        "latency_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def ask_lavania(
    question: str,
    *,
    days: int | None = None,
    sources: list[str] | None = None,
    include_chains: bool = True,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Answer a natural-language question grounded in Lavania's local memory & connectors."""
    if conn is not None:
        return _run_ask(
            conn,
            question=question,
            days=days,
            sources=sources,
            include_chains=include_chains,
        )
    with fts_store.cursor() as owned_conn:
        return _run_ask(
            owned_conn,
            question=question,
            days=days,
            sources=sources,
            include_chains=include_chains,
        )
