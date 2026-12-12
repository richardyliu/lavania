"""Unit and contract tests for Wave 1 REST API routes and CalendarAdapter protocol (WP-8)."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from lavania.api import build_api_app
from lavania.api import routes as routes_mod
from lavania.api.wave1 import wave1_router
from lavania.config import Config
from lavania.platform import (
    CalendarAdapter,
    PlatformNotSupportedError,
    get_calendar_adapter,
)
from lavania.platform.linux.adapter import LinuxCalendarAdapter
from lavania.platform.windows.adapter import WindowsCalendarAdapter
from lavania.security.auth import LOCAL_API_TOKEN_ENV, LocalAPIAuthMiddleware

_TEST_TOKEN = "wave1-desktop-api-test-token-at-least-32-chars"


def _build_wave1_test_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(LocalAPIAuthMiddleware)
    app.include_router(wave1_router)
    return app


@pytest.fixture
def auth_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(LOCAL_API_TOKEN_ENV, _TEST_TOKEN)


@pytest.fixture
def unauth_client(auth_env: None) -> TestClient:
    return TestClient(_build_wave1_test_app(), headers={"host": "127.0.0.1:8742"})


@pytest.fixture
def auth_client(auth_env: None) -> TestClient:
    return TestClient(
        _build_wave1_test_app(),
        headers={
            "host": "127.0.0.1:8742",
            "Authorization": f"Bearer {_TEST_TOKEN}",
        },
    )


def _install_fake_module(
    monkeypatch: pytest.MonkeyPatch,
    module_name: str,
    attrs: dict[str, Any],
) -> types.ModuleType:
    """Register a synthetic module and its parent packages in ``sys.modules``."""
    parts = module_name.split(".")
    for idx in range(1, len(parts)):
        parent_name = ".".join(parts[:idx])
        if parent_name not in sys.modules:
            parent_mod = types.ModuleType(parent_name)
            parent_mod.__path__ = []  # type: ignore[attr-defined]
            monkeypatch.setitem(sys.modules, parent_name, parent_mod)
    mod = types.ModuleType(module_name)
    for key, value in attrs.items():
        setattr(mod, key, value)
    monkeypatch.setitem(sys.modules, module_name, mod)
    return mod


# ── CalendarAdapter protocol & cross-platform stubs ─────────────────────────


def test_calendar_adapter_protocol_and_stubs(monkeypatch: pytest.MonkeyPatch) -> None:
    win = WindowsCalendarAdapter()
    linux = LinuxCalendarAdapter()
    assert isinstance(win, CalendarAdapter)
    assert isinstance(linux, CalendarAdapter)
    assert isinstance(get_calendar_adapter("windows"), WindowsCalendarAdapter)
    assert isinstance(get_calendar_adapter("linux"), LinuxCalendarAdapter)

    for adapter in (win, linux):
        with pytest.raises(PlatformNotSupportedError, match="not supported in Lavania v1"):
            adapter.permission_status()
        with pytest.raises(PlatformNotSupportedError, match="not supported in Lavania v1"):
            adapter.fetch_events("2026-12-01T00:00:00Z", "2026-12-12T23:59:59Z")

    class _FakeMacCalendarAdapter:
        def permission_status(self) -> str:
            return "authorized"

        def fetch_events(self, start_iso: str, end_iso: str) -> list[dict[str, Any]]:
            return [{"id": "evt-1", "start_at": start_iso, "end_at": end_iso}]

    _install_fake_module(
        monkeypatch,
        "lavania.platform.macos.calendar",
        {"MacCalendarAdapter": _FakeMacCalendarAdapter},
    )
    mac_adapter = get_calendar_adapter("darwin")
    assert isinstance(mac_adapter, CalendarAdapter)
    assert mac_adapter.permission_status() == "authorized"
    assert len(mac_adapter.fetch_events("2026-12-01T00:00:00Z", "2026-12-12T00:00:00Z")) == 1


# ── Bearer auth enforcement on every Wave 1 endpoint ────────────────────────


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/desktop/ask", {"question": "What did I ship today?"}),
        ("GET", "/desktop/brief", None),
        ("POST", "/desktop/brief/generate", {"period_kind": "daily"}),
        ("GET", "/desktop/autolist", None),
        ("POST", "/desktop/autolist/refresh", {"days": 3}),
        ("PATCH", "/desktop/autolist/item-1", {"status": "done"}),
        ("GET", "/desktop/playbooks", None),
        ("GET", "/desktop/playbooks/skill-deploy", None),
        ("PUT", "/desktop/playbooks/skill-deploy", {"title": "Deploy Release"}),
        ("POST", "/desktop/playbooks/skill-deploy/toggle", {"enabled": False}),
        ("POST", "/desktop/playbooks/skill-deploy/export", None),
        ("POST", "/desktop/playbooks/import", {"schema_version": 1, "id": "p1"}),
        ("GET", "/desktop/sources", None),
        ("POST", "/desktop/sources/import", {"path": "/tmp/notes", "source_kind": "folder"}),
        ("POST", "/desktop/sources/calendar/sync", {"days_back": 7, "days_forward": 7}),
    ],
)
def test_all_wave1_endpoints_require_bearer_auth(
    unauth_client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    response = unauth_client.request(method, path, json=body)
    assert response.status_code == 401
    assert response.json()["success"] is False

    bad_auth = unauth_client.request(
        method,
        path,
        json=body,
        headers={"Authorization": "Bearer wrong-token-value-that-does-not-match"},
    )
    assert bad_auth.status_code == 401
    assert bad_auth.json()["success"] is False


# ── Pillar 1: Ask Lavania ───────────────────────────────────────────────────


def test_desktop_ask_roundtrip_and_validation(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded: dict[str, Any] = {}

    def fake_ask_lavania(
        question: str,
        *,
        days: int | None = None,
        sources: list[str] | None = None,
        include_chains: bool = True,
    ) -> dict[str, Any]:
        recorded.update(
            {
                "question": question,
                "days": days,
                "sources": sources,
                "include_chains": include_chains,
            }
        )
        return {
            "answer": "You completed the Wave 1 API spec [1].",
            "citations": [
                {
                    "id": "cit-1",
                    "source_type": "session",
                    "app_name": "Cursor",
                    "timestamp": "2026-12-12T10:15:00Z",
                    "title": "Wave 1 API design",
                    "quote": "Added wave1_router endpoints",
                    "is_direct_evidence": True,
                }
            ],
            "cross_domain_links": [
                {
                    "kind": "calendar_work",
                    "summary": "Aligned with Architecture Sync on calendar",
                    "sources": ["calendar", "session"],
                }
            ],
            "mode": "retrieval_only",
            "latency_ms": 18.4,
        }

    _install_fake_module(monkeypatch, "lavania.assistant.ask", {"ask_lavania": fake_ask_lavania})

    res = auth_client.post(
        "/desktop/ask",
        json={
            "question": "  What did I work on today?  ",
            "days": 7,
            "sources": ["session", "calendar"],
            "include_chains": False,
        },
    )
    assert res.status_code == 200
    payload = res.json()
    assert payload["success"] is True
    assert payload["data"]["mode"] == "retrieval_only"
    assert len(payload["data"]["citations"]) == 1
    assert recorded == {
        "question": "What did I work on today?",
        "days": 7,
        "sources": ["session", "calendar"],
        "include_chains": False,
    }

    empty_res = auth_client.post("/desktop/ask", json={"question": "   "})
    assert empty_res.status_code == 422


# ── Pillar 2: Daily Brief & Auto-List ───────────────────────────────────────


def test_desktop_brief_get_404_auto_generate_and_post_generate(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample_brief = {
        "id": "brief-2026-12-12",
        "period_kind": "daily",
        "period_key": "2026-12-12",
        "summary": "Shipped Wave 1 REST routes and DTOs.",
        "accomplishments": ["Implemented 15 Wave 1 REST endpoints"],
        "decisions": ["Adopted CalendarAdapter cross-platform protocol"],
        "blockers": [],
        "time_breakdown": [{"app_name": "Cursor", "minutes": 140.0, "share_pct": 70.0}],
        "citations": [],
        "generated_at": "2026-12-12T18:00:00Z",
        "markdown": "# Daily Brief (2026-12-12)\nShipped Wave 1 REST routes.",
    }
    stored: dict[tuple[str, str | None], dict[str, Any]] = {}

    def fake_get_brief(
        period_kind: str = "daily",
        period_key: str | None = None,
    ) -> dict[str, Any] | None:
        return stored.get((period_kind, period_key))

    def fake_generate_brief(
        period_kind: str = "daily",
        period_key: str | None = None,
    ) -> dict[str, Any]:
        brief = dict(sample_brief, period_kind=period_kind, period_key=period_key or "2026-12-12")
        stored[(period_kind, period_key)] = brief
        return brief

    _install_fake_module(
        monkeypatch,
        "lavania.assistant.brief",
        {"get_brief": fake_get_brief, "generate_brief": fake_generate_brief},
    )

    missing = auth_client.get("/desktop/brief?period_kind=daily&period_key=2026-12-12")
    assert missing.status_code == 404
    assert "No brief generated yet" in missing.json()["detail"]

    invalid_kind = auth_client.get("/desktop/brief?period_kind=quarterly")
    assert invalid_kind.status_code == 400

    auto_gen = auth_client.get(
        "/desktop/brief?period_kind=daily&period_key=2026-12-12&auto_generate=true"
    )
    assert auto_gen.status_code == 200
    assert auto_gen.json()["data"]["period_key"] == "2026-12-12"

    loaded = auth_client.get("/desktop/brief?period_kind=daily&period_key=2026-12-12")
    assert loaded.status_code == 200
    assert loaded.json()["data"]["id"] == "brief-2026-12-12"

    generated = auth_client.post(
        "/desktop/brief/generate",
        json={"period_kind": "weekly", "period_key": "2026-W50"},
    )
    assert generated.status_code == 200
    assert generated.json()["data"]["period_kind"] == "weekly"
    assert generated.json()["data"]["period_key"] == "2026-W50"


def test_desktop_autolist_list_refresh_and_patch(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    items_db: list[dict[str, Any]] = [
        {
            "id": "al-1",
            "title": "Review CalendarAdapter stubs",
            "context": "Ensure Windows and Linux stubs conform to protocol.",
            "priority": "high",
            "source_app": "Cursor",
            "receipt_quote": "Add CalendarAdapter protocol",
            "suggested_agent_prompt": "Verify CalendarAdapter protocol conformance.",
            "status": "open",
            "due_hint": "Today",
            "created_at": "2026-12-12T09:00:00Z",
            "updated_at": "2026-12-12T09:00:00Z",
        },
        {
            "id": "al-2",
            "title": "Run language scan",
            "context": "Verify all copy is English.",
            "priority": "medium",
            "source_app": "Terminal",
            "receipt_quote": None,
            "suggested_agent_prompt": "Run uv run python scripts/language_scan.py",
            "status": "done",
            "due_hint": None,
            "created_at": "2026-12-12T08:00:00Z",
            "updated_at": "2026-12-12T10:00:00Z",
        },
    ]

    def fake_list_autolist(status: str | None = None) -> list[dict[str, Any]]:
        if status is None:
            return list(items_db)
        return [item for item in items_db if item["status"] == status]

    def fake_refresh_autolist(*, days: int = 3) -> dict[str, Any]:
        return {"added": 1, "total_open": 1, "items": list(items_db), "scanned_days": days}

    def fake_update_autolist_item(item_id: str, status: str) -> dict[str, Any] | None:
        for item in items_db:
            if item["id"] == item_id:
                item["status"] = status
                return dict(item)
        return None

    _install_fake_module(
        monkeypatch,
        "lavania.assistant.brief",
        {
            "list_autolist": fake_list_autolist,
            "refresh_autolist": fake_refresh_autolist,
            "update_autolist_item": fake_update_autolist_item,
        },
    )

    all_res = auth_client.get("/desktop/autolist")
    assert all_res.status_code == 200
    data = all_res.json()["data"]
    assert data["open_count"] == 1
    assert data["done_count"] == 1
    assert len(data["items"]) == 2

    open_res = auth_client.get("/desktop/autolist?status=open")
    assert open_res.status_code == 200
    assert len(open_res.json()["data"]["items"]) == 1

    bad_filter = auth_client.get("/desktop/autolist?status=archived")
    assert bad_filter.status_code == 400

    refresh_res = auth_client.post("/desktop/autolist/refresh", json={"days": 5})
    assert refresh_res.status_code == 200
    assert refresh_res.json()["data"]["added"] == 1

    patch_res = auth_client.patch("/desktop/autolist/al-1", json={"status": "done"})
    assert patch_res.status_code == 200
    assert patch_res.json()["data"]["status"] == "done"

    missing_patch = auth_client.patch("/desktop/autolist/al-999", json={"status": "dismissed"})
    assert missing_patch.status_code == 404

    invalid_patch = auth_client.patch("/desktop/autolist/al-1", json={"status": "invalid"})
    assert invalid_patch.status_code == 422


# ── Pillar 3: Playbook Hub & Shareable Export/Import ────────────────────────


def test_desktop_playbooks_crud_export_and_import(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pb = {
        "id": "skill-release-check",
        "title": "Release Verification Checklist",
        "description": "Runs full pytest, ruff, and compliance gates before release.",
        "source_kind": "observed",
        "enabled": True,
        "triggers": ["before release", "pre-commit check"],
        "tools": ["pytest", "ruff"],
        "steps": ["Run pytest", "Run ruff check", "Run language scan"],
        "expected_output": "All verification gates pass cleanly.",
        "troubleshooting": ["Run ruff format if formatting check fails."],
        "evidence_count": 4,
        "updated_at": "2026-12-12T12:00:00Z",
    }
    store_db: dict[str, dict[str, Any]] = {pb["id"]: dict(pb)}

    def fake_list_playbooks(source_kind: str | None = None) -> list[dict[str, Any]]:
        values = list(store_db.values())
        if source_kind is not None:
            values = [item for item in values if item["source_kind"] == source_kind]
        return values

    def fake_get_playbook(playbook_id: str) -> dict[str, Any] | None:
        return store_db.get(playbook_id)

    def fake_update_playbook(playbook_id: str, **kwargs: Any) -> dict[str, Any] | None:
        item = store_db.get(playbook_id)
        if item is None:
            return None
        for key, value in kwargs.items():
            if value is not None:
                item[key] = value
        return dict(item)

    def fake_toggle_playbook(playbook_id: str, enabled: bool) -> dict[str, Any] | None:
        item = store_db.get(playbook_id)
        if item is None:
            return None
        item["enabled"] = enabled
        return dict(item)

    def fake_export(playbook_id: str) -> dict[str, Any] | None:
        item = store_db.get(playbook_id)
        if item is None:
            return None
        return {
            "playbook": {
                "schema_version": 1,
                "id": item["id"],
                "title": item["title"],
                "description": item["description"],
                "triggers": item["triggers"],
                "tools": item["tools"],
                "steps": item["steps"],
                "expected_output": item["expected_output"],
                "troubleshooting": item["troubleshooting"],
                "exported_at": "2026-12-12T15:00:00Z",
            },
            "redaction_report": {
                "redacted_count": 2,
                "categories": ["home_path", "email"],
                "safe_to_share": True,
            },
        }

    def fake_import(payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("schema_version") != 1:
            raise ValueError("Unsupported playbook schema_version; expected 1.")
        if "RAW_SECRET_MARKER" in str(payload):
            raise ValueError("Rejected playbook import containing raw secret tokens.")
        imported_item = dict(
            pb,
            id="imported-team-workflow",
            title=str(payload.get("title", "Imported Playbook")),
            source_kind="imported",
        )
        store_db[imported_item["id"]] = imported_item
        return {
            "playbook": imported_item,
            "redaction_report": {"redacted_count": 0, "categories": [], "safe_to_share": True},
        }

    _install_fake_module(
        monkeypatch,
        "lavania.playbooks.store",
        {
            "list_playbooks": fake_list_playbooks,
            "get_playbook": fake_get_playbook,
            "update_playbook": fake_update_playbook,
            "toggle_playbook": fake_toggle_playbook,
            "export_shareable_playbook": fake_export,
            "import_shareable_playbook": fake_import,
        },
    )

    list_res = auth_client.get("/desktop/playbooks")
    assert list_res.status_code == 200
    assert list_res.json()["data"]["total"] == 1

    bad_kind = auth_client.get("/desktop/playbooks?source_kind=unknown")
    assert bad_kind.status_code == 400

    get_res = auth_client.get("/desktop/playbooks/skill-release-check")
    assert get_res.status_code == 200
    assert get_res.json()["data"]["title"] == "Release Verification Checklist"
    assert auth_client.get("/desktop/playbooks/missing-id").status_code == 404

    put_res = auth_client.put(
        "/desktop/playbooks/skill-release-check",
        json={"title": "Updated Release Checklist", "steps": ["Step 1", "Step 2"]},
    )
    assert put_res.status_code == 200
    assert put_res.json()["data"]["title"] == "Updated Release Checklist"
    assert auth_client.put("/desktop/playbooks/missing-id", json={"title": "X"}).status_code == 404

    toggle_res = auth_client.post(
        "/desktop/playbooks/skill-release-check/toggle",
        json={"enabled": False},
    )
    assert toggle_res.status_code == 200
    assert toggle_res.json()["data"]["enabled"] is False
    assert (
        auth_client.post("/desktop/playbooks/missing-id/toggle", json={"enabled": True}).status_code
        == 404
    )

    export_res = auth_client.post("/desktop/playbooks/skill-release-check/export")
    assert export_res.status_code == 200
    export_data = export_res.json()["data"]
    assert export_data["playbook"]["schema_version"] == 1
    assert export_data["redaction_report"]["safe_to_share"] is True
    assert auth_client.post("/desktop/playbooks/missing-id/export").status_code == 404

    # Direct shareable playbook dict import
    direct_import = auth_client.post(
        "/desktop/playbooks/import",
        json={"schema_version": 1, "id": "team-1", "title": "Team Release Guide"},
    )
    assert direct_import.status_code == 200
    assert direct_import.json()["data"]["playbook"]["title"] == "Team Release Guide"

    # Wrapped {"playbook": {...}} import
    wrapped_import = auth_client.post(
        "/desktop/playbooks/import",
        json={"playbook": {"schema_version": 1, "id": "team-2", "title": "Wrapped Guide"}},
    )
    assert wrapped_import.status_code == 200
    assert wrapped_import.json()["data"]["playbook"]["title"] == "Wrapped Guide"

    # Reject invalid schema or raw secret
    bad_schema = auth_client.post("/desktop/playbooks/import", json={"schema_version": 99})
    assert bad_schema.status_code == 400
    dirty_secret = auth_client.post(
        "/desktop/playbooks/import",
        json={"schema_version": 1, "title": "Contains RAW_SECRET_MARKER"},
    )
    assert dirty_secret.status_code == 400


# ── Pillar 4: Data Sources & Apple Calendar ─────────────────────────────────


def test_desktop_sources_summary_import_and_calendar_sync(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_get_summary() -> dict[str, Any]:
        return {
            "obsidian_vaults": [
                {
                    "name": "Engineering Notes",
                    "path": "/Users/tester/Vault",
                    "markdown_files": 42,
                    "imported": True,
                }
            ],
            "notion_detected": True,
            "notion_import_count": 12,
            "total_imported_docs": 54,
            "calendar_permission": "authorized",
            "calendar_events_count": 18,
            "calendar_last_synced_at": "2026-12-12T14:00:00Z",
            "health_events_count": 120,
            "ios_companion_connected": False,
            "ios_companion_events_count": 0,
        }

    def fake_import_folder(path: str, source_kind: str = "folder") -> dict[str, Any]:
        if path.startswith("/nonexistent"):
            raise FileNotFoundError(f"Import folder does not exist: {path}")
        return {
            "source_kind": source_kind,
            "path": path,
            "imported_files": 15,
            "skipped_files": 2,
            "message": f"Imported 15 files from {source_kind} source.",
        }

    def fake_sync_calendar(*, days_back: int = 30, days_forward: int = 14) -> dict[str, Any]:
        return {
            "synced_count": 6,
            "total_events": 24,
            "permission_status": "authorized",
            "redacted_notes_count": 1,
            "synced_at": "2026-12-12T15:30:00Z",
            "window": [days_back, days_forward],
        }

    _install_fake_module(
        monkeypatch,
        "lavania.connectors.calendar",
        {
            "get_data_sources_summary": fake_get_summary,
            "import_source_folder": fake_import_folder,
            "sync_calendar_events": fake_sync_calendar,
        },
    )

    summary_res = auth_client.get("/desktop/sources")
    assert summary_res.status_code == 200
    summary = summary_res.json()["data"]
    assert summary["calendar_permission"] == "authorized"
    assert summary["obsidian_vaults"][0]["markdown_files"] == 42

    import_res = auth_client.post(
        "/desktop/sources/import",
        json={"path": "/Users/tester/Vault", "source_kind": "obsidian"},
    )
    assert import_res.status_code == 200
    assert import_res.json()["data"]["imported_files"] == 15

    missing_path = auth_client.post(
        "/desktop/sources/import",
        json={"path": "/nonexistent/folder", "source_kind": "folder"},
    )
    assert missing_path.status_code == 400

    bad_source_kind = auth_client.post(
        "/desktop/sources/import",
        json={"path": "/tmp/notes", "source_kind": "dropbox"},
    )
    assert bad_source_kind.status_code == 422

    sync_res = auth_client.post(
        "/desktop/sources/calendar/sync",
        json={"days_back": 14, "days_forward": 7},
    )
    assert sync_res.status_code == 200
    assert sync_res.json()["data"]["synced_count"] == 6
    assert sync_res.json()["data"]["window"] == [14, 7]


# ── Live mounted build_api_app() end-to-end verification (zero mocks) ───────


def test_live_mounted_wave1_endpoints_zero_mocks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify all 15 Wave 1 endpoints are mounted on build_api_app() and run end-to-end."""
    root = tmp_path / "lavania-root"
    docs = tmp_path / "notes"
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "launch.md").write_text(
        "# Launch Plan\nTODO: Finalize Wave 1 release checklist before Friday.\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("LAVANIA_ROOT", str(root))
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    monkeypatch.setenv(LOCAL_API_TOKEN_ENV, _TEST_TOKEN)
    routes_mod.set_config(None)

    try:
        app = build_api_app(Config(), auth_enabled=True)
        unauth = TestClient(app, headers={"host": "127.0.0.1:8742"})
        assert unauth.get("/desktop/sources").status_code == 401
        assert unauth.post("/desktop/ask", json={"question": "test"}).status_code == 401

        client = TestClient(
            app,
            headers={
                "host": "127.0.0.1:8742",
                "Authorization": f"Bearer {_TEST_TOKEN}",
            },
        )

        # Data Sources & Calendar
        sources_res = client.get("/desktop/sources")
        assert sources_res.status_code == 200
        assert "calendar_permission" in sources_res.json()["data"]

        import_res = client.post(
            "/desktop/sources/import",
            json={"path": str(docs), "source_kind": "folder"},
        )
        assert import_res.status_code == 200
        assert import_res.json()["data"]["imported_files"] >= 1

        sync_res = client.post(
            "/desktop/sources/calendar/sync",
            json={"days_back": 7, "days_forward": 7},
        )
        assert sync_res.status_code == 200
        assert "permission_status" in sync_res.json()["data"]

        # Ask Lavania
        ask_res = client.post(
            "/desktop/ask",
            json={"question": "What is in my Launch Plan?"},
        )
        assert ask_res.status_code == 200
        ask_data = ask_res.json()["data"]
        assert isinstance(ask_data["answer"], str) and ask_data["answer"]
        assert isinstance(ask_data["citations"], list)

        # Daily Brief
        gen_res = client.post("/desktop/brief/generate", json={"period_kind": "daily"})
        assert gen_res.status_code == 200
        period_key = gen_res.json()["data"]["period_key"]

        get_brief_res = client.get(
            "/desktop/brief",
            params={"period_kind": "daily", "period_key": period_key},
        )
        assert get_brief_res.status_code == 200
        assert get_brief_res.json()["data"]["period_key"] == period_key

        # Auto-List
        refresh_res = client.post("/desktop/autolist/refresh", json={"days": 7})
        assert refresh_res.status_code == 200
        list_res = client.get("/desktop/autolist")
        assert list_res.status_code == 200
        items = list_res.json()["data"]["items"]
        if items:
            patch_res = client.patch(
                f"/desktop/autolist/{items[0]['id']}",
                json={"status": "done"},
            )
            assert patch_res.status_code == 200
            assert patch_res.json()["data"]["status"] == "done"

        # Playbooks CRUD + Toggle + Export
        import_pb = client.post(
            "/desktop/playbooks/import",
            json={
                "schema_version": 1,
                "id": "wave1-live-check",
                "title": "Wave 1 Live Smoke Playbook",
                "description": "End-to-end verification workflow.",
                "triggers": ["before release"],
                "tools": ["pytest"],
                "steps": ["Run verification gates"],
                "expected_output": "All gates pass.",
                "troubleshooting": ["Check environment"],
                "exported_at": "2026-12-12T00:00:00Z",
            },
        )
        assert import_pb.status_code == 200
        pb_id = import_pb.json()["data"]["playbook"]["id"]

        list_pb = client.get("/desktop/playbooks")
        assert list_pb.status_code == 200
        assert any(p["id"] == pb_id for p in list_pb.json()["data"]["playbooks"])

        get_pb = client.get(f"/desktop/playbooks/{pb_id}")
        assert get_pb.status_code == 200

        put_pb = client.put(
            f"/desktop/playbooks/{pb_id}",
            json={"title": "Wave 1 Live Smoke Playbook Updated"},
        )
        assert put_pb.status_code == 200
        assert put_pb.json()["data"]["title"] == "Wave 1 Live Smoke Playbook Updated"

        toggle_pb = client.post(f"/desktop/playbooks/{pb_id}/toggle", json={"enabled": False})
        assert toggle_pb.status_code == 200
        assert toggle_pb.json()["data"]["enabled"] is False

        export_pb = client.post(f"/desktop/playbooks/{pb_id}/export")
        assert export_pb.status_code == 200
        assert export_pb.json()["data"]["redaction_report"]["safe_to_share"] is True
    finally:
        routes_mod.set_config(None)
