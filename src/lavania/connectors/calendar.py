"""Read-only Apple Calendar connector and unified local Data Sources summary.

Persists read-only calendar events into SQLite (``calendar_events``) and an
external-content FTS5 index (``calendar_events_fts``), running deterministic
L0 secret scrubbing on ``notes`` and ``location`` prior to indexing.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import source_import
from ..logger import get
from ..privacy import scrub
from ..store import fts

logger = get("lavania.connectors.calendar")

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

_CALENDAR_DDL_STATEMENTS: tuple[str, ...] = (
    """
CREATE TABLE IF NOT EXISTS calendar_events (
    id TEXT PRIMARY KEY,
    calendar_name TEXT NOT NULL,
    title TEXT NOT NULL,
    start_at TEXT NOT NULL,
    end_at TEXT NOT NULL,
    is_all_day INTEGER NOT NULL DEFAULT 0,
    location TEXT,
    notes TEXT,
    attendees_count INTEGER NOT NULL DEFAULT 0,
    synced_at TEXT NOT NULL
)
""".strip(),
    """
CREATE INDEX IF NOT EXISTS idx_calendar_events_start_at
    ON calendar_events(start_at DESC)
""".strip(),
    """
CREATE VIRTUAL TABLE IF NOT EXISTS calendar_events_fts USING fts5(
    title,
    location,
    notes,
    calendar_name,
    content='calendar_events',
    content_rowid='rowid',
    tokenize='unicode61 remove_diacritics 2'
)
""".strip(),
    """
CREATE TRIGGER IF NOT EXISTS calendar_events_ai AFTER INSERT ON calendar_events BEGIN
    INSERT INTO calendar_events_fts(rowid, title, location, notes, calendar_name)
    VALUES (new.rowid, new.title, new.location, new.notes, new.calendar_name);
END
""".strip(),
    """
CREATE TRIGGER IF NOT EXISTS calendar_events_ad AFTER DELETE ON calendar_events BEGIN
    INSERT INTO calendar_events_fts(
        calendar_events_fts, rowid, title, location, notes, calendar_name
    )
    VALUES ('delete', old.rowid, old.title, old.location, old.notes, old.calendar_name);
END
""".strip(),
    """
CREATE TRIGGER IF NOT EXISTS calendar_events_au AFTER UPDATE ON calendar_events BEGIN
    INSERT INTO calendar_events_fts(
        calendar_events_fts, rowid, title, location, notes, calendar_name
    )
    VALUES ('delete', old.rowid, old.title, old.location, old.notes, old.calendar_name);
    INSERT INTO calendar_events_fts(rowid, title, location, notes, calendar_name)
    VALUES (new.rowid, new.title, new.location, new.notes, new.calendar_name);
END
""".strip(),
)

#: Canonical SQLite + FTS5 DDL for Apple Calendar events (Spec Section 2.4).
CALENDAR_EVENTS_DDL: str = ";\n\n".join(_CALENDAR_DDL_STATEMENTS) + ";"


def ensure_schema(conn: sqlite3.Connection) -> None:
    """Create ``calendar_events``, ``calendar_events_fts``, and sync triggers."""
    if fts.is_client_process():
        return
    for statement in _CALENDAR_DDL_STATEMENTS:
        conn.execute(statement)


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


@contextlib.contextmanager
def _connection_scope(conn: sqlite3.Connection | None) -> Iterator[sqlite3.Connection]:
    if conn is not None:
        yield conn
        return
    with fts.cursor() as managed_conn:
        yield managed_conn


class _UnavailableCalendarAdapter:
    """Safe cross-platform fallback when no OS calendar adapter is registered."""

    def permission_status(self) -> str:
        return "not_determined"

    def fetch_events(self, start_iso: str, end_iso: str) -> list[dict[str, Any]]:
        return []


def _default_calendar_adapter() -> Any:
    try:
        from ..platform import registry

        getter = getattr(registry, "get_calendar_adapter", None)
        if callable(getter):
            return getter()
    except Exception as exc:  # noqa: BLE001 — degrade cleanly on unsupported platforms
        logger.debug("Calendar adapter lookup via platform registry unavailable: %s", exc)

    if sys.platform == "darwin":
        from ..platform.macos.calendar import MacCalendarAdapter

        return MacCalendarAdapter()
    return _UnavailableCalendarAdapter()


def _scrub_l0_text(text: str | None) -> tuple[str | None, bool]:
    """Run L0 scrub.scan() + private-key masking on a calendar text field."""
    if text is None or not isinstance(text, str):
        return None, False
    if not text:
        return "", False

    changed = False
    cleaned = text

    if _PRIVATE_KEY_BLOCK_RE.search(cleaned):
        cleaned = _PRIVATE_KEY_BLOCK_RE.sub(scrub.SECRET_MASK, cleaned)
        changed = True
    if _PRIVATE_KEY_HEADER_RE.search(cleaned):
        cleaned = _PRIVATE_KEY_HEADER_RE.sub(scrub.SECRET_MASK, cleaned)
        changed = True

    res = scrub.scan(cleaned, mask=scrub.SECRET_MASK)
    if not res.clean:
        cleaned = res.redacted
        changed = True

    return cleaned, changed


def sync_calendar_events(
    *,
    days_back: int = 30,
    days_forward: int = 14,
    adapter: Any = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Sync read-only calendar events into SQLite + FTS5 with L0 scrubbing."""
    if days_back < 0 or days_forward < 0:
        raise ValueError("days_back and days_forward must be non-negative integers.")
    if days_back > 3650 or days_forward > 3650:
        raise ValueError("days_back and days_forward must not exceed 3650 days.")

    resolved_adapter = adapter if adapter is not None else _default_calendar_adapter()
    now = datetime.now(UTC)
    synced_at = now.isoformat(timespec="seconds")
    start_iso = (now - timedelta(days=days_back)).isoformat(timespec="seconds")
    end_iso = (now + timedelta(days=days_forward)).isoformat(timespec="seconds")

    try:
        permission_status = str(resolved_adapter.permission_status())
    except Exception as exc:  # noqa: BLE001 — never crash on OS adapter failure
        logger.warning("Calendar permission check failed: %s", exc)
        permission_status = "denied"

    synced_count = 0
    redacted_notes_count = 0

    with _connection_scope(conn) as db:
        ensure_schema(db)

        if permission_status == "authorized":
            try:
                raw_events = resolved_adapter.fetch_events(start_iso, end_iso)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Calendar event fetch failed: %s", exc)
                raw_events = []

            for raw in raw_events:
                if not isinstance(raw, dict):
                    continue
                event_id = str(raw.get("id") or "").strip()
                start_at = str(raw.get("start_at") or "").strip()
                end_at = str(raw.get("end_at") or "").strip()
                if not event_id or not start_at or not end_at:
                    continue

                calendar_name = str(raw.get("calendar_name") or "Calendar").strip() or "Calendar"
                raw_title = (
                    str(raw.get("title") or "(Untitled Event)").strip() or "(Untitled Event)"
                )
                title_clean, _ = _scrub_l0_text(raw_title)

                location_clean, loc_redacted = _scrub_l0_text(
                    raw.get("location") if isinstance(raw.get("location"), str) else None
                )
                notes_clean, notes_redacted = _scrub_l0_text(
                    raw.get("notes") if isinstance(raw.get("notes"), str) else None
                )
                if loc_redacted or notes_redacted:
                    redacted_notes_count += 1

                is_all_day = 1 if raw.get("is_all_day") else 0
                try:
                    attendees_count = max(0, int(raw.get("attendees_count") or 0))
                except (TypeError, ValueError):
                    attendees_count = 0

                db.execute(
                    """
                    INSERT INTO calendar_events (
                        id, calendar_name, title, start_at, end_at,
                        is_all_day, location, notes, attendees_count, synced_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        calendar_name = excluded.calendar_name,
                        title = excluded.title,
                        start_at = excluded.start_at,
                        end_at = excluded.end_at,
                        is_all_day = excluded.is_all_day,
                        location = excluded.location,
                        notes = excluded.notes,
                        attendees_count = excluded.attendees_count,
                        synced_at = excluded.synced_at
                    """,
                    (
                        event_id,
                        calendar_name,
                        title_clean or "(Untitled Event)",
                        start_at,
                        end_at,
                        is_all_day,
                        location_clean,
                        notes_clean,
                        attendees_count,
                        synced_at,
                    ),
                )
                synced_count += 1

            if conn is not None:
                db.commit()

        total_events = int(db.execute("SELECT COUNT(*) FROM calendar_events").fetchone()[0])

    return {
        "synced_count": synced_count,
        "total_events": total_events,
        "permission_status": permission_status,
        "redacted_notes_count": redacted_notes_count,
        "synced_at": synced_at,
    }


def search_calendar_events(
    query: str,
    *,
    limit: int = 20,
    conn: sqlite3.Connection | None = None,
) -> list[dict[str, Any]]:
    """Search indexed calendar events using ``calendar_events_fts``."""
    cleaned = query.strip()
    if not cleaned:
        return []

    with _connection_scope(conn) as db:
        if not _table_exists(db, "calendar_events") or not _table_exists(db, "calendar_events_fts"):
            return []
        rows = db.execute(
            """
            SELECT c.id, c.calendar_name, c.title, c.start_at, c.end_at,
                   c.is_all_day, c.location, c.notes, c.attendees_count, c.synced_at
            FROM calendar_events_fts AS f
            JOIN calendar_events AS c ON c.rowid = f.rowid
            WHERE calendar_events_fts MATCH ?
            ORDER BY bm25(calendar_events_fts), c.start_at DESC
            LIMIT ?
            """,
            (cleaned, max(1, int(limit))),
        ).fetchall()

    return [
        {
            "id": str(row[0]),
            "calendar_name": str(row[1]),
            "title": str(row[2]),
            "start_at": str(row[3]),
            "end_at": str(row[4]),
            "is_all_day": bool(row[5]),
            "location": row[6],
            "notes": row[7],
            "attendees_count": int(row[8]),
            "synced_at": str(row[9]),
        }
        for row in rows
    ]


def get_data_sources_summary(
    *,
    conn: sqlite3.Connection | None = None,
    adapter: Any = None,
) -> dict[str, Any]:
    """Return unified discovery, permission, and import metrics across all data sources."""
    resolved_adapter = adapter if adapter is not None else _default_calendar_adapter()
    try:
        calendar_permission = str(resolved_adapter.permission_status())
    except Exception as exc:  # noqa: BLE001
        logger.debug("Calendar permission probe unavailable: %s", exc)
        calendar_permission = "not_determined"

    discovered_vaults = source_import.discover_obsidian_vaults()
    notion_detected = bool(source_import.notion_is_installed())

    notion_import_count = 0
    total_imported_docs = 0
    imported_obsidian_paths: list[str] = []
    calendar_events_count = 0
    calendar_last_synced_at: str | None = None
    health_events_count = 0
    ios_companion_events_count = 0
    ios_companion_connected = False

    with _connection_scope(conn) as db:
        if _table_exists(db, "source_imports"):
            total_imported_docs = int(
                db.execute("SELECT COUNT(*) FROM source_imports").fetchone()[0]
            )
            notion_import_count = int(
                db.execute(
                    "SELECT COUNT(*) FROM source_imports WHERE source_type = 'notion'"
                ).fetchone()[0]
            )
            imported_obsidian_paths = [
                str(row[0])
                for row in db.execute(
                    "SELECT source_path FROM source_imports WHERE source_type = 'obsidian'"
                ).fetchall()
            ]

        if _table_exists(db, "calendar_events"):
            row = db.execute("SELECT COUNT(*), MAX(synced_at) FROM calendar_events").fetchone()
            calendar_events_count = int(row[0]) if row else 0
            calendar_last_synced_at = str(row[1]) if row and row[1] is not None else None

        if _table_exists(db, "health_events"):
            health_events_count = int(
                db.execute("SELECT COUNT(*) FROM health_events").fetchone()[0]
            )

        if _table_exists(db, "mobile_event_receipts"):
            total_mobile = int(
                db.execute("SELECT COUNT(*) FROM mobile_event_receipts").fetchone()[0]
            )
            ios_companion_events_count = int(
                db.execute(
                    "SELECT COUNT(*) FROM mobile_event_receipts WHERE status = 'accepted'"
                ).fetchone()[0]
            )
            ios_companion_connected = total_mobile > 0

    obsidian_vaults: list[dict[str, Any]] = []
    for vault_path in discovered_vaults:
        vault_str = str(vault_path)
        try:
            doc_count = int(source_import.count_documents(vault_path))
        except (OSError, ValueError):
            doc_count = 0
        was_imported = any(
            imported_path == vault_str or imported_path.startswith(vault_str + "/")
            for imported_path in imported_obsidian_paths
        )
        obsidian_vaults.append(
            {
                "name": vault_path.name,
                "path": vault_str,
                "markdown_files": doc_count,
                "imported": was_imported,
            }
        )

    return {
        "obsidian_vaults": obsidian_vaults,
        "notion_detected": notion_detected,
        "notion_import_count": notion_import_count,
        "total_imported_docs": total_imported_docs,
        "calendar_permission": calendar_permission,
        "calendar_events_count": calendar_events_count,
        "calendar_last_synced_at": calendar_last_synced_at,
        "health_events_count": health_events_count,
        "ios_companion_connected": ios_companion_connected,
        "ios_companion_events_count": ios_companion_events_count,
    }


def import_source_folder(path: str, source_kind: str = "folder") -> dict[str, Any]:
    """Import an Obsidian vault, Notion export, or local folder via ``source_import``."""
    raw_path = (path or "").strip()
    if not raw_path:
        raise ValueError("Import folder path must not be empty.")

    target = Path(raw_path).expanduser()
    if not target.exists():
        raise ValueError(f"Import folder does not exist: {raw_path}")
    if not target.is_dir():
        raise ValueError(f"Import path is not a directory: {raw_path}")

    normalized_kind = (source_kind or "folder").strip().lower() or "folder"
    result = source_import.import_folder(target, source_type=normalized_kind)
    skipped_total = result.skipped + result.unchanged

    return {
        "source_kind": result.source_type,
        "path": str(result.root),
        "imported_files": result.imported,
        "skipped_files": skipped_total,
        "message": (
            f"Imported {result.imported} new or updated files from {result.root.name} "
            f"({result.unchanged} unchanged, {result.skipped} skipped)."
        ),
    }
