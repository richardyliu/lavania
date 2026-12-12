"""External local data source connectors (Apple Calendar, folders, Obsidian, Notion)."""

from __future__ import annotations

from .calendar import (
    CALENDAR_EVENTS_DDL,
    ensure_schema,
    get_data_sources_summary,
    import_source_folder,
    search_calendar_events,
    sync_calendar_events,
)

__all__ = [
    "CALENDAR_EVENTS_DDL",
    "ensure_schema",
    "get_data_sources_summary",
    "import_source_folder",
    "search_calendar_events",
    "sync_calendar_events",
]
