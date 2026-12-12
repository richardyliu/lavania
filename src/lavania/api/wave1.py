"""Authenticated Wave 1 desktop productivity REST API routes.

Exposes the loopback-only Wave 1 productivity endpoints consumed by the native
Lavania macOS desktop application:

- ``POST /desktop/ask`` — grounded memory Q&A with receipts & cross-domain links
- ``GET /desktop/brief`` & ``POST /desktop/brief/generate`` — daily/weekly briefs
- ``GET /desktop/autolist``, ``POST /desktop/autolist/refresh``,
  ``PATCH /desktop/autolist/{item_id}`` — actionable Auto-List management
- ``GET /desktop/playbooks``, ``GET /desktop/playbooks/{playbook_id}``,
  ``PUT /desktop/playbooks/{playbook_id}``,
  ``POST /desktop/playbooks/{playbook_id}/toggle``,
  ``POST /desktop/playbooks/{playbook_id}/export``,
  ``POST /desktop/playbooks/import`` — Playbook Hub & zero-leak shareable export/import
- ``GET /desktop/sources``, ``POST /desktop/sources/import``,
  ``POST /desktop/sources/calendar/sync`` — Data Sources & Apple Calendar sync

All routes inherit the owner Bearer authentication and loopback Origin/Host
guards when mounted on :func:`lavania.api.build_api_app`.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, field_validator

from .models import ApiResponse

wave1_router = APIRouter(tags=["desktop-wave1"])

_VALID_PERIOD_KINDS = frozenset({"daily", "weekly"})
_VALID_AUTOLIST_STATUSES = frozenset({"open", "done", "dismissed"})
_VALID_PLAYBOOK_SOURCE_KINDS = frozenset({"observed", "imported", "case", "custom"})
_VALID_IMPORT_SOURCE_KINDS = frozenset({"folder", "obsidian", "notion", "markdown", "local"})
_SAFE_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,160}$")


# ── Request models ──────────────────────────────────────────────────────────


class AskLavaniaRequest(BaseModel):
    """Request body for grounded memory Q&A."""

    question: str = Field(
        ...,
        min_length=1,
        max_length=4000,
        description="Natural-language question grounded in local memory and connected sources.",
    )
    days: int | None = Field(
        default=None,
        ge=1,
        le=3650,
        description="Optional lookback window in days; omit to search all history.",
    )
    sources: list[str] | None = Field(
        default=None,
        max_length=32,
        description="Optional subset of source identifiers to filter retrieval.",
    )
    include_chains: bool = Field(
        default=True,
        description="Whether to include associative evolution chains in retrieval.",
    )

    @field_validator("question")
    @classmethod
    def _validate_question(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("Question must not be empty.")
        return trimmed


class BriefGenerateRequest(BaseModel):
    """Request body for generating a daily or weekly work review brief."""

    period_kind: Literal["daily", "weekly"] = Field(
        default="daily",
        description="Brief granularity: 'daily' or 'weekly'.",
    )
    period_key: str | None = Field(
        default=None,
        max_length=32,
        description="Optional period identifier such as '2026-12-12' or '2026-W50'.",
    )


class AutoListRefreshRequest(BaseModel):
    """Request body for scanning recent memory to refresh Auto-List items."""

    days: int = Field(
        default=3,
        ge=1,
        le=90,
        description="Number of recent days to scan for open loops and blockers.",
    )


class AutoListUpdateRequest(BaseModel):
    """Request body for updating the lifecycle status of an Auto-List item."""

    status: Literal["open", "done", "dismissed"] = Field(
        ...,
        description="Target status: 'open', 'done', or 'dismissed'.",
    )


class PlaybookUpdateRequest(BaseModel):
    """Request body for updating editable fields on a local playbook."""

    title: str | None = Field(default=None, max_length=256)
    description: str | None = Field(default=None, max_length=4000)
    triggers: list[str] | None = Field(default=None, max_length=64)
    tools: list[str] | None = Field(default=None, max_length=64)
    steps: list[str] | None = Field(default=None, max_length=128)
    expected_output: str | None = Field(default=None, max_length=4000)
    troubleshooting: list[str] | None = Field(default=None, max_length=64)
    enabled: bool | None = None


class PlaybookToggleRequest(BaseModel):
    """Request body for enabling or disabling a playbook for MCP agents."""

    enabled: bool = Field(..., description="Whether connected agents may load this playbook.")


class SourceImportRequest(BaseModel):
    """Request body for importing a local folder, Obsidian vault, or Notion export."""

    path: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="Absolute local filesystem path to import read-only.",
    )
    source_kind: str = Field(
        default="folder",
        max_length=32,
        description="Source category: 'folder', 'obsidian', or 'notion'.",
    )

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("Import path must not be empty.")
        return trimmed

    @field_validator("source_kind")
    @classmethod
    def _validate_source_kind(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in _VALID_IMPORT_SOURCE_KINDS:
            allowed = ", ".join(sorted(_VALID_IMPORT_SOURCE_KINDS))
            raise ValueError(f"Unsupported source_kind {value!r}; expected one of: {allowed}.")
        return normalized


class CalendarSyncRequest(BaseModel):
    """Request body for triggering a read-only Apple Calendar sync."""

    days_back: int = Field(
        default=30,
        ge=0,
        le=365,
        description="Number of past days of calendar events to include.",
    )
    days_forward: int = Field(
        default=14,
        ge=0,
        le=365,
        description="Number of upcoming days of calendar events to include.",
    )


# ── Internal validation helpers ─────────────────────────────────────────────


def _validate_resource_id(value: str, label: str) -> str:
    candidate = value.strip()
    if (
        not candidate
        or ".." in candidate
        or "/" in candidate
        or "\\" in candidate
        or not _SAFE_RESOURCE_ID_RE.match(candidate)
    ):
        raise HTTPException(status_code=400, detail=f"Invalid {label} identifier.")
    return candidate


# ── Pillar 1: Ask Lavania ───────────────────────────────────────────────────


@wave1_router.post(
    "/desktop/ask",
    response_model=ApiResponse,
    summary="Ask Lavania a grounded question across local memory and connected sources",
)
def desktop_ask(body: AskLavaniaRequest) -> ApiResponse:
    """Retrieve grounded citations and synthesize an English answer via the privacy firewall."""
    from ..assistant.ask import ask_lavania

    try:
        result = ask_lavania(
            body.question,
            days=body.days,
            sources=body.sources,
            include_chains=body.include_chains,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data=result)


# ── Pillar 2: Daily Brief & Auto-List ───────────────────────────────────────


@wave1_router.get(
    "/desktop/brief",
    response_model=ApiResponse,
    summary="Fetch a stored daily or weekly work review brief",
)
def desktop_get_brief(
    period_kind: str = Query(
        default="daily",
        description="Brief granularity: 'daily' or 'weekly'.",
    ),
    period_key: str | None = Query(
        default=None,
        max_length=32,
        description="Optional period identifier (YYYY-MM-DD or YYYY-Www).",
    ),
    auto_generate: bool = Query(
        default=False,
        description="When true, generate a brief on demand if none exists for the period.",
    ),
) -> ApiResponse:
    """Return an existing brief for the requested period, or 404 when not yet generated."""
    normalized_kind = period_kind.strip().lower()
    if normalized_kind not in _VALID_PERIOD_KINDS:
        raise HTTPException(
            status_code=400,
            detail="Invalid period_kind; expected 'daily' or 'weekly'.",
        )

    from ..assistant.brief import generate_brief, get_brief

    try:
        brief = get_brief(period_kind=normalized_kind, period_key=period_key)
        if brief is None:
            if auto_generate:
                brief = generate_brief(period_kind=normalized_kind, period_key=period_key)
            else:
                raise HTTPException(
                    status_code=404,
                    detail="No brief generated yet for this period.",
                )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data=brief)


@wave1_router.post(
    "/desktop/brief/generate",
    response_model=ApiResponse,
    summary="Generate and persist a daily or weekly work review brief",
)
def desktop_generate_brief(body: BriefGenerateRequest | None = None) -> ApiResponse:
    """Aggregate recent sessions, timeline blocks, and calendar events into a stored brief."""
    req = body or BriefGenerateRequest()
    from ..assistant.brief import generate_brief

    try:
        brief = generate_brief(period_kind=req.period_kind, period_key=req.period_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data=brief)


@wave1_router.get(
    "/desktop/autolist",
    response_model=ApiResponse,
    summary="List Auto-List actionable tasks with open and done counts",
)
def desktop_get_autolist(
    status: str | None = Query(
        default=None,
        description="Optional status filter: 'open', 'done', or 'dismissed'.",
    ),
) -> ApiResponse:
    """Return stored Auto-List tasks and aggregate open/done counts."""
    normalized_status: str | None = None
    if status is not None and status.strip():
        normalized_status = status.strip().lower()
        if normalized_status not in _VALID_AUTOLIST_STATUSES:
            raise HTTPException(
                status_code=400,
                detail="Invalid status filter; expected 'open', 'done', or 'dismissed'.",
            )

    from ..assistant.brief import list_autolist

    try:
        items = list_autolist(status=normalized_status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    open_count = sum(1 for item in items if item.get("status") == "open")
    done_count = sum(1 for item in items if item.get("status") == "done")
    return ApiResponse(
        success=True,
        data={
            "items": items,
            "open_count": open_count,
            "done_count": done_count,
        },
    )


@wave1_router.post(
    "/desktop/autolist/refresh",
    response_model=ApiResponse,
    summary="Extract and deduplicate actionable Auto-List items from recent memory",
)
def desktop_refresh_autolist(body: AutoListRefreshRequest | None = None) -> ApiResponse:
    """Scan recent sessions, blockers, and upcoming calendar events for open tasks."""
    req = body or AutoListRefreshRequest()
    from ..assistant.brief import refresh_autolist

    try:
        result = refresh_autolist(days=req.days)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data=result)


@wave1_router.patch(
    "/desktop/autolist/{item_id}",
    response_model=ApiResponse,
    summary="Update the status of an Auto-List item",
)
def desktop_update_autolist_item(item_id: str, body: AutoListUpdateRequest) -> ApiResponse:
    """Transition an Auto-List item to 'open', 'done', or 'dismissed'."""
    safe_id = _validate_resource_id(item_id, "autolist item")
    from ..assistant.brief import update_autolist_item

    try:
        updated = update_autolist_item(safe_id, body.status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Auto-list item '{safe_id}' not found.")
    return ApiResponse(success=True, data=updated)


# ── Pillar 3: Playbook Hub & Zero-Leak Export/Import ────────────────────────


@wave1_router.get(
    "/desktop/playbooks",
    response_model=ApiResponse,
    summary="List local observed, imported, and reusable troubleshooting playbooks",
)
def desktop_list_playbooks(
    source_kind: str | None = Query(
        default=None,
        description="Optional filter: 'observed', 'imported', 'case', or 'custom'.",
    ),
) -> ApiResponse:
    """Return unified playbooks available to Lavania Desktop and MCP agents."""
    normalized_kind: str | None = None
    if source_kind is not None and source_kind.strip():
        normalized_kind = source_kind.strip().lower()
        if normalized_kind not in _VALID_PLAYBOOK_SOURCE_KINDS:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Invalid source_kind filter; expected 'observed', 'imported', "
                    "'case', or 'custom'."
                ),
            )

    from ..playbooks.store import list_playbooks

    try:
        playbooks = list_playbooks(source_kind=normalized_kind)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(
        success=True,
        data={"playbooks": playbooks, "total": len(playbooks)},
    )


@wave1_router.post(
    "/desktop/playbooks/import",
    response_model=ApiResponse,
    summary="Validate and import a shareable .lavania-playbook.json document",
)
def desktop_import_playbook(body: dict[str, Any]) -> ApiResponse:
    """Import a schema-v1 playbook after L0 secret scanning, rejecting raw credentials."""
    if not isinstance(body, dict) or not body:
        raise HTTPException(status_code=400, detail="Playbook import body must be a JSON object.")

    payload: dict[str, Any]
    if "schema_version" not in body and isinstance(body.get("playbook"), dict):
        payload = body["playbook"]
    else:
        payload = body

    from ..playbooks.store import import_shareable_playbook

    try:
        imported = import_shareable_playbook(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data=imported)


@wave1_router.get(
    "/desktop/playbooks/{playbook_id}",
    response_model=ApiResponse,
    summary="Fetch a single playbook by identifier",
)
def desktop_get_playbook(playbook_id: str) -> ApiResponse:
    """Return detailed playbook metadata and steps."""
    safe_id = _validate_resource_id(playbook_id, "playbook")
    from ..playbooks.store import get_playbook

    playbook = get_playbook(safe_id)
    if playbook is None:
        raise HTTPException(status_code=404, detail=f"Playbook '{safe_id}' not found.")
    return ApiResponse(success=True, data=playbook)


@wave1_router.put(
    "/desktop/playbooks/{playbook_id}",
    response_model=ApiResponse,
    summary="Update editable fields on a local playbook",
)
def desktop_update_playbook(playbook_id: str, body: PlaybookUpdateRequest) -> ApiResponse:
    """Persist edits to a playbook's title, description, triggers, tools, or steps."""
    safe_id = _validate_resource_id(playbook_id, "playbook")
    from ..playbooks.store import update_playbook

    try:
        updated = update_playbook(
            safe_id,
            title=body.title,
            description=body.description,
            triggers=body.triggers,
            tools=body.tools,
            steps=body.steps,
            expected_output=body.expected_output,
            troubleshooting=body.troubleshooting,
            enabled=body.enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Playbook '{safe_id}' not found.")
    return ApiResponse(success=True, data=updated)


@wave1_router.post(
    "/desktop/playbooks/{playbook_id}/toggle",
    response_model=ApiResponse,
    summary="Enable or disable a playbook for connected MCP agents",
)
def desktop_toggle_playbook(playbook_id: str, body: PlaybookToggleRequest) -> ApiResponse:
    """Toggle whether a playbook is active for MCP agent consumption."""
    safe_id = _validate_resource_id(playbook_id, "playbook")
    from ..playbooks.store import toggle_playbook

    updated = toggle_playbook(safe_id, body.enabled)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Playbook '{safe_id}' not found.")
    return ApiResponse(success=True, data=updated)


@wave1_router.post(
    "/desktop/playbooks/{playbook_id}/export",
    response_model=ApiResponse,
    summary="Export a privacy-redacted shareable .lavania-playbook.json document",
)
def desktop_export_playbook(playbook_id: str) -> ApiResponse:
    """Export a playbook after stripping personal data and secrets via L0 + L2 redaction."""
    safe_id = _validate_resource_id(playbook_id, "playbook")
    from ..playbooks.store import export_shareable_playbook

    exported = export_shareable_playbook(safe_id)
    if exported is None:
        raise HTTPException(status_code=404, detail=f"Playbook '{safe_id}' not found.")
    return ApiResponse(success=True, data=exported)


# ── Pillar 4: Data Sources & Apple Calendar ─────────────────────────────────


@wave1_router.get(
    "/desktop/sources",
    response_model=ApiResponse,
    summary="Fetch status summary for all local data sources and connectors",
)
def desktop_get_sources() -> ApiResponse:
    """Return Obsidian vaults, Notion/folder imports, Apple Calendar, Health, and iOS status."""
    from ..connectors.calendar import get_data_sources_summary

    summary = get_data_sources_summary()
    return ApiResponse(success=True, data=summary)


@wave1_router.post(
    "/desktop/sources/import",
    response_model=ApiResponse,
    summary="Import a local Obsidian vault, Notion export, or Markdown folder",
)
def desktop_import_source(body: SourceImportRequest) -> ApiResponse:
    """Run a read-only local folder import and incremental index update."""
    from ..connectors.calendar import import_source_folder

    try:
        result = import_source_folder(body.path, body.source_kind)
    except (ValueError, FileNotFoundError, NotADirectoryError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data=result)


@wave1_router.post(
    "/desktop/sources/calendar/sync",
    response_model=ApiResponse,
    summary="Run a read-only Apple Calendar sync into the local index",
)
def desktop_sync_calendar(body: CalendarSyncRequest | None = None) -> ApiResponse:
    """Fetch read-only calendar events, scrub secrets from notes/locations, and index locally."""
    req = body or CalendarSyncRequest()
    from ..connectors.calendar import sync_calendar_events

    try:
        result = sync_calendar_events(
            days_back=req.days_back,
            days_forward=req.days_forward,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data=result)
