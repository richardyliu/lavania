"""Unit and contract tests for Wave 3 polish REST API and 403 visitor guard (WP-10)."""

from __future__ import annotations

import os
import stat
import sys
import time
import tomllib
import types
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from lavania.api.wave3_polish import wave3_polish_router
from lavania.connectors import audio as audio_mod
from lavania.security.auth import LOCAL_API_TOKEN_ENV, LocalAPIAuthMiddleware
from lavania.store import fts

_OWNER_TOKEN = "wave3-owner-local-api-token-at-least-32-chars"
_SCOPED_VISITOR_TOKEN = "lv_agt_wave3_scoped_visitor_token_for_403_guard_checks"


def _build_wave3_test_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(LocalAPIAuthMiddleware)
    app.include_router(wave3_polish_router)
    return app


@pytest.fixture
def isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    root = tmp_path / "lavania-root"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    monkeypatch.setenv(LOCAL_API_TOKEN_ENV, _OWNER_TOKEN)
    monkeypatch.setenv("LAVANIA_ROOT", str(root))
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    monkeypatch.setenv("LAVANIA_AUDIO_MOCK", "1")
    return root


@pytest.fixture
def unauth_client(isolated_env: Path) -> TestClient:
    _ = isolated_env
    return TestClient(_build_wave3_test_app(), headers={"host": "127.0.0.1:8742"})


@pytest.fixture
def auth_client(isolated_env: Path) -> TestClient:
    _ = isolated_env
    return TestClient(
        _build_wave3_test_app(),
        headers={
            "host": "127.0.0.1:8742",
            "Authorization": f"Bearer {_OWNER_TOKEN}",
        },
    )


def _install_fake_module(
    monkeypatch: pytest.MonkeyPatch,
    module_name: str,
    attrs: dict[str, Any],
) -> types.ModuleType:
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
    if len(parts) > 1:
        parent_pkg = sys.modules[".".join(parts[:-1])]
        monkeypatch.setattr(parent_pkg, parts[-1], mod, raising=False)
    return mod


# ── 1. Auth boundary: 401 without token & 403 with lv_agt_* visitor token ──


_ALL_WAVE3_ROUTES: list[tuple[str, str, dict[str, Any] | None]] = [
    ("GET", "/desktop/onboarding/state", None),
    (
        "POST",
        "/desktop/onboarding/complete",
        {"skipped_cloud_setup": True, "first_ask_completed": True},
    ),
    ("POST", "/desktop/onboarding/reset", None),
    ("POST", "/desktop/agent-cli/install-shim", {"target_dir": "/tmp/unused-shim-dir"}),
    ("GET", "/desktop/privacy-guard", None),
    ("PUT", "/desktop/privacy-guard", {"exclude_private_browsing": True}),
    ("POST", "/desktop/privacy-guard/prune", {"dry_run": True}),
    ("GET", "/desktop/evidence/capture:cap-1?window_minutes=5", None),
    ("GET", "/desktop/audio/status", None),
    ("POST", "/desktop/audio/toggle", {"enabled": True, "engine": "auto"}),
    ("POST", "/desktop/audio/import", {"title": "Standup", "source_kind": "file_import"}),
    ("GET", "/desktop/audio/transcripts?limit=30", None),
    ("DELETE", "/desktop/audio/transcripts/aud-1", None),
]


@pytest.mark.parametrize(("method", "path", "body"), _ALL_WAVE3_ROUTES)
def test_all_wave3_endpoints_enforce_401_and_403_for_scoped_visitor_tokens(
    unauth_client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    missing = unauth_client.request(method, path, json=body)
    assert missing.status_code == 401
    assert missing.json() == {"success": False, "error": "unauthorized"}
    assert missing.headers["www-authenticate"] == "Bearer"

    wrong = unauth_client.request(
        method,
        path,
        json=body,
        headers={"Authorization": "Bearer non-visitor-wrong-bearer-token"},
    )
    assert wrong.status_code == 401
    assert wrong.json() == {"success": False, "error": "unauthorized"}

    visitor = unauth_client.request(
        method,
        path,
        json=body,
        headers={"Authorization": f"Bearer {_SCOPED_VISITOR_TOKEN}"},
    )
    assert visitor.status_code == 403
    assert visitor.json() == {
        "success": False,
        "error": "scoped visitor tokens are forbidden on desktop management routes",
    }
    assert visitor.headers["cache-control"] == "no-store"
    assert visitor.headers["connection"] == "close"


# ── 2. Onboarding Zero-Cloud-Key Transitions & Agent CLI Shim ──────────────


def test_onboarding_zero_cloud_key_lifecycle_and_shim_install(
    auth_client: TestClient,
    isolated_env: Path,
    tmp_path: Path,
) -> None:
    # Initial state
    state_res = auth_client.get("/desktop/onboarding/state")
    assert state_res.status_code == 200
    payload = state_res.json()
    assert payload["success"] is True
    data = payload["data"]
    assert set(data.keys()) == {
        "completed",
        "completed_at",
        "skipped_cloud_setup",
        "first_ask_completed",
        "shim_installed",
        "hardware_summary",
        "accessibility_granted",
        "edge_ready",
        "capture_running",
    }
    assert data["completed"] is False
    assert data["completed_at"] is None
    assert data["skipped_cloud_setup"] is True
    assert data["first_ask_completed"] is False
    assert data["shim_installed"] is False
    assert isinstance(data["hardware_summary"], str) and data["hardware_summary"]

    # Complete without any cloud API key
    comp_res = auth_client.post(
        "/desktop/onboarding/complete",
        json={"skipped_cloud_setup": True, "first_ask_completed": True},
    )
    assert comp_res.status_code == 200
    comp_data = comp_res.json()["data"]
    assert comp_data["completed"] is True
    assert comp_data["completed_at"] is not None
    assert comp_data["skipped_cloud_setup"] is True
    assert comp_data["first_ask_completed"] is True

    state_file = isolated_env / "onboarding_state.json"
    assert state_file.is_file()
    assert stat.S_IMODE(state_file.stat().st_mode) == 0o600

    # Install CLI shim into isolated tmp_path/bin (never mutates ~/.local/bin)
    shim_dir = tmp_path / "local-bin"
    shim_res = auth_client.post(
        "/desktop/agent-cli/install-shim",
        json={"target_dir": str(shim_dir)},
    )
    assert shim_res.status_code == 200
    shim_data = shim_res.json()["data"]
    assert set(shim_data.keys()) == {
        "installed",
        "shim_path",
        "claude_md_snippet",
        "cursor_rules_snippet",
        "raycast_script",
    }
    assert shim_data["installed"] is True
    shim_path = Path(shim_data["shim_path"])
    assert shim_path == shim_dir / "lavania"
    assert shim_path.is_file()
    assert os.access(shim_path, os.X_OK)
    assert "lavania query" in shim_data["claude_md_snippet"]
    assert "lavania query" in shim_data["cursor_rules_snippet"]
    assert "@raycast.schemaVersion" in shim_data["raycast_script"]

    # Onboarding state reflects shim_installed=True
    after_shim = auth_client.get("/desktop/onboarding/state").json()["data"]
    assert after_shim["shim_installed"] is True

    # Reset onboarding state preserves shim_installed while clearing completed
    reset_res = auth_client.post("/desktop/onboarding/reset")
    assert reset_res.status_code == 200
    reset_data = reset_res.json()["data"]
    assert reset_data["completed"] is False
    assert reset_data["completed_at"] is None
    assert reset_data["shim_installed"] is True


def test_agent_cli_install_shim_delegates_to_agent_cli_module_when_present(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    called: list[Path | None] = []

    def fake_install_shim(
        target_dir: Path | None = None,
        executable: str | None = None,
    ) -> dict[str, Any]:
        _ = executable
        called.append(target_dir)
        return {
            "installed": True,
            "shim_path": str((target_dir or tmp_path) / "lavania"),
            "target_executable": "/usr/local/bin/lavania",
            "claude_md_snippet": "CLAUDE snippet",
            "cursor_rules_snippet": "CURSOR snippet",
            "raycast_script": "#!/bin/bash\necho ok\n",
        }

    _install_fake_module(
        monkeypatch,
        "lavania.agent_cli.templates",
        {"install_shim": fake_install_shim},
    )

    target = tmp_path / "delegated-bin"
    res = auth_client.post(
        "/desktop/agent-cli/install-shim",
        json={"target_dir": str(target)},
    )
    assert res.status_code == 200
    assert called == [target]
    assert res.json()["data"]["claude_md_snippet"] == "CLAUDE snippet"


# ── 3. Privacy Guardrails & Storage Quota Auto-Prune ───────────────────────


def test_privacy_guard_get_update_and_prune_roundtrip(
    auth_client: TestClient,
    isolated_env: Path,
) -> None:
    # Seed existing config section to verify comment/section preservation
    cfg_file = isolated_env / "config.toml"
    cfg_file.write_text('[mcp]\nhost = "127.0.0.1"\nport = 8742\n', encoding="utf-8")

    # Seed protected files and stale prunable raw files
    (isolated_env / "HUMAN.md").write_text("# Human\nProtected profile.\n", encoding="utf-8")
    mem_dir = isolated_env / "memory"
    mem_dir.mkdir(parents=True, exist_ok=True)
    protected_mem = mem_dir / "work.md"
    protected_mem.write_text("# Durable Work Memory\n", encoding="utf-8")
    models_dir = isolated_env / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    protected_model = models_dir / "lfm2.gguf"
    protected_model.write_bytes(b"M" * 4096)

    screenshots_dir = isolated_env / "screenshots"
    screenshots_dir.mkdir(parents=True, exist_ok=True)
    stale_shot = screenshots_dir / "old_shot.enc"
    stale_shot.write_bytes(b"S" * 2048)

    buffer_dir = isolated_env / "capture-buffer"
    buffer_dir.mkdir(parents=True, exist_ok=True)
    stale_buf = buffer_dir / "old_capture.json"
    stale_buf.write_text('{"id":"old"}', encoding="utf-8")

    # Backdate stale files by 45 days (> 30d retention)
    old_mtime = time.time() - (45 * 86_400)
    os.utime(stale_shot, (old_mtime, old_mtime))
    os.utime(stale_buf, (old_mtime, old_mtime))

    # GET defaults
    get_res = auth_client.get("/desktop/privacy-guard")
    assert get_res.status_code == 200
    guard = get_res.json()["data"]
    assert guard["exclude_private_browsing"] is True
    assert guard["exclude_password_managers"] is True
    assert guard["exclude_banking_finance"] is True
    assert guard["max_storage_gb"] == 10.0
    assert guard["retention_days"] == 30
    assert guard["auto_prune_enabled"] is True
    assert set(guard["preset_counts"].keys()) == {
        "password_managers",
        "banking_finance",
        "private_browsing_patterns",
    }
    assert set(guard["skip_stats"].keys()) == {
        "skipped_private_browsing",
        "skipped_category",
        "skipped_custom",
        "total_skipped",
    }
    assert guard["storage"]["models_bytes"] == 4096
    assert guard["storage"]["screenshots_bytes"] == 2048

    # PUT updates atomically in config.toml
    put_res = auth_client.put(
        "/desktop/privacy-guard",
        json={
            "exclude_private_browsing": True,
            "exclude_password_managers": True,
            "exclude_banking_finance": False,
            "excluded_apps": ["Signal", "  Signal  ", "Telegram"],
            "excluded_domains": ["mail.proton.me", "*.internal.corp"],
            "max_storage_gb": 5.5,
            "retention_days": 14,
            "auto_prune_enabled": True,
        },
    )
    assert put_res.status_code == 200
    updated = put_res.json()["data"]
    assert updated["exclude_banking_finance"] is False
    assert updated["excluded_apps"] == ["Signal", "Telegram"]
    assert updated["excluded_domains"] == ["mail.proton.me", "*.internal.corp"]
    assert updated["max_storage_gb"] == 5.5
    assert updated["retention_days"] == 14

    parsed_toml = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
    assert parsed_toml["mcp"]["port"] == 8742
    assert parsed_toml["privacy_guard"]["retention_days"] == 14
    assert parsed_toml["privacy_guard"]["max_storage_gb"] == 5.5

    # Dry-run prune previews without deleting files
    dry_res = auth_client.post("/desktop/privacy-guard/prune", json={"dry_run": True})
    assert dry_res.status_code == 200
    dry_data = dry_res.json()["data"]
    assert dry_data["dry_run"] is True
    assert dry_data["deleted_files"] == 2
    assert dry_data["freed_bytes"] >= 2048
    assert stale_shot.exists() and stale_buf.exists()

    # Live prune removes stale raw files while preserving HUMAN.md, memory, config, and models
    live_res = auth_client.post("/desktop/privacy-guard/prune", json={"dry_run": False})
    assert live_res.status_code == 200
    live_data = live_res.json()["data"]
    assert live_data["dry_run"] is False
    assert live_data["deleted_files"] == 2
    assert not stale_shot.exists()
    assert not stale_buf.exists()
    assert (isolated_env / "HUMAN.md").exists()
    assert protected_mem.exists()
    assert cfg_file.exists()
    assert protected_model.exists()


def test_privacy_guard_delegates_to_capture_guard_module_when_present(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeCaptureGuard:
        def __init__(self, cfg: Any = None, root_dir: Path | None = None) -> None:
            self.cfg = cfg
            self.root_dir = root_dir

        def preset_counts(self) -> dict[str, int]:
            return {
                "password_managers": 11,
                "banking_finance": 17,
                "private_browsing_patterns": 13,
            }

        def get_skip_stats(self) -> dict[str, int]:
            return {
                "skipped_private_browsing": 4,
                "skipped_category": 2,
                "skipped_custom": 1,
                "total_skipped": 7,
            }

    class FakeStorageQuotaManager:
        def inspect_storage(self, root_dir: Path, cfg: Any = None) -> dict[str, Any]:
            _ = (root_dir, cfg)
            return {
                "captures_bytes": 100,
                "screenshots_bytes": 200,
                "audio_bytes": 300,
                "index_db_bytes": 400,
                "memory_bytes": 500,
                "models_bytes": 9000,
                "total_managed_bytes": 1500,
                "quota_bytes": 10 * 1024**3,
                "utilization_pct": 0.01,
            }

        def prune_to_policy(
            self,
            root_dir: Path,
            cfg: Any = None,
            *,
            dry_run: bool = False,
        ) -> dict[str, Any]:
            _ = (root_dir, cfg)
            return {
                "dry_run": dry_run,
                "deleted_files": 3,
                "freed_bytes": 600,
                "remaining_bytes": 900,
            }

    _install_fake_module(
        monkeypatch,
        "lavania.privacy.capture_guard",
        {
            "CaptureGuard": FakeCaptureGuard,
            "StorageQuotaManager": FakeStorageQuotaManager,
        },
    )

    get_res = auth_client.get("/desktop/privacy-guard")
    assert get_res.status_code == 200
    data = get_res.json()["data"]
    assert data["skip_stats"]["total_skipped"] == 7
    assert data["preset_counts"]["banking_finance"] == 17
    assert data["storage"]["models_bytes"] == 9000

    prune_res = auth_client.post("/desktop/privacy-guard/prune", json={"dry_run": True})
    assert prune_res.status_code == 200
    assert prune_res.json()["data"] == {
        "dry_run": True,
        "deleted_files": 3,
        "freed_bytes": 600,
        "remaining_bytes": 900,
    }


# ── 4. Verifiable Evidence Inspector Endpoint ──────────────────────────────


def test_evidence_endpoint_returns_scrubbed_context_and_404_when_missing(
    auth_client: TestClient,
    isolated_env: Path,
) -> None:
    with fts.cursor() as conn:
        audio_mod.ensure_schema(conn)
        conn.execute(
            """
            INSERT INTO captures (
                id, timestamp, app_name, bundle_id, window_title,
                focused_role, focused_value, visible_text, url
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "cap-ev-1",
                "2026-12-14T16:00:00+00:00",
                "Safari",
                "com.apple.Safari",
                "Release Checklist",
                "AXWebArea",
                "Verifying Wave 3 release checklist",
                "Wave 3 release checklist details",
                "https://github.com/lavania-ai/lavania",
            ),
        )
        audio_mod.insert_transcript(
            conn,
            transcript_id="aud-ev-2",
            session_id="sess-ev",
            started_at="2026-12-14T16:02:00+00:00",
            ended_at="2026-12-14T16:03:00+00:00",
            source_kind="file_import",
            title="Release Sync",
            speaker="Speaker 1",
            language="en",
            transcript_text="Confirmed all Wave 3 gates pass locally.",
            engine="mock",
            confidence=0.96,
            duration_seconds=60.0,
        )

    mem_sub = isolated_env / "memory" / "team"
    mem_sub.mkdir(parents=True, exist_ok=True)
    (mem_sub / "release.md").write_text("# Release\nShipped cleanly.\n", encoding="utf-8")

    # Capture lookup with surrounding audio event
    res = auth_client.get("/desktop/evidence/capture:cap-ev-1?window_minutes=5")
    assert res.status_code == 200
    ev = res.json()["data"]
    assert ev["evidence_id"] == "capture:cap-ev-1"
    assert ev["source_type"] == "capture"
    assert ev["url_domain"] == "github.com"
    assert [item["evidence_id"] for item in ev["surrounding_events"]] == ["audio:aud-ev-2"]

    # Nested memory path lookup works via :path route
    mem_res = auth_client.get("/desktop/evidence/memory:team/release.md")
    assert mem_res.status_code == 200
    assert mem_res.json()["data"]["evidence_id"] == "memory:team/release.md"

    # Missing ID -> 404
    missing_res = auth_client.get("/desktop/evidence/capture:unknown-id")
    assert missing_res.status_code == 404

    # Path traversal -> 400
    bad_res = auth_client.get("/desktop/evidence/memory:..%2Fenv")
    assert bad_res.status_code in {400, 404}


# ── 5. Opt-In Local Audio API Endpoints ────────────────────────────────────


def test_audio_status_toggle_import_list_and_delete_roundtrip(
    auth_client: TestClient,
    isolated_env: Path,
) -> None:
    # Default status is strictly opt-in (enabled=False)
    st_res = auth_client.get("/desktop/audio/status")
    assert st_res.status_code == 200
    st = st_res.json()["data"]
    assert set(st.keys()) == {
        "enabled",
        "active_engine",
        "available_engines",
        "recommended_model",
        "vad_enabled",
        "transcript_count",
        "total_duration_seconds",
    }
    assert st["enabled"] is False
    assert st["transcript_count"] == 0
    assert st["vad_enabled"] is True

    # Toggle enabled + engine persists in config.toml
    tog_res = auth_client.post(
        "/desktop/audio/toggle",
        json={"enabled": True, "engine": "sherpa_onnx"},
    )
    assert tog_res.status_code == 200
    tog_data = tog_res.json()["data"]
    assert tog_data["enabled"] is True
    assert tog_data["active_engine"] == "sherpa_onnx"

    cfg_toml = tomllib.loads((isolated_env / "config.toml").read_text(encoding="utf-8"))
    assert cfg_toml["audio"]["enabled"] is True
    assert cfg_toml["audio"]["engine"] == "sherpa_onnx"

    # Invalid engine -> 400
    bad_eng = auth_client.post(
        "/desktop/audio/toggle",
        json={"enabled": True, "engine": "cloud_whisper"},
    )
    assert bad_eng.status_code == 400

    # Import mock segments with synthetic secret to confirm L0 scrubbing
    fake_sk = "sk-" + "demo" + "00112233445566778899"
    fake_ssn = "123-" + "45-" + "6789"
    imp_res = auth_client.post(
        "/desktop/audio/import",
        json={
            "title": f"Security Review {fake_sk}",
            "source_kind": "meeting_system",
            "mock_segments": [
                {
                    "speaker": "Speaker 1",
                    "text": f"Never store {fake_sk} or SSN {fake_ssn} in local transcripts.",
                    "duration_seconds": 14.5,
                },
                {
                    "speaker": "Speaker 2",
                    "text": "Agreed, L0 scrubber masks secrets before SQLite insertion.",
                    "duration_seconds": 10.5,
                },
            ],
        },
    )
    assert imp_res.status_code == 200
    imp_data = imp_res.json()["data"]
    assert set(imp_data.keys()) == {
        "session_id",
        "engine",
        "inserted_count",
        "duration_seconds",
        "transcripts",
    }
    assert imp_data["inserted_count"] == 2
    assert imp_data["duration_seconds"] == 25.0
    first_tx = imp_data["transcripts"][0]
    assert fake_sk not in first_tx["title"]
    assert fake_sk not in first_tx["transcript_text"]
    assert fake_ssn not in first_tx["transcript_text"]
    assert "[SECRET_REDACTED]" in first_tx["transcript_text"]

    # List transcripts
    list_res = auth_client.get("/desktop/audio/transcripts?limit=30")
    assert list_res.status_code == 200
    transcripts = list_res.json()["data"]["transcripts"]
    assert len(transcripts) == 2

    # Status reflects new count & total duration
    st_after = auth_client.get("/desktop/audio/status").json()["data"]
    assert st_after["transcript_count"] == 2
    assert st_after["total_duration_seconds"] == 25.0

    # Delete one transcript -> 200; deleting again -> 404
    tx_id = transcripts[0]["id"]
    del_res = auth_client.delete(f"/desktop/audio/transcripts/{tx_id}")
    assert del_res.status_code == 200
    assert del_res.json()["data"] == {"deleted": True, "id": tx_id}

    del_again = auth_client.delete(f"/desktop/audio/transcripts/{tx_id}")
    assert del_again.status_code == 404
