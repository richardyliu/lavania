"""End-to-end tests for the authenticated desktop control-plane REST API (WP-6)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from lavania import __version__, paths
from lavania.api import build_api_app
from lavania.api import desktop as desktop_mod
from lavania.api import routes as routes_mod
from lavania.config import Config
from lavania.edge.sidecar import EDGE_MODEL_CATALOG, stop_active_sidecar
from lavania.platform import MemorySecretStore
from lavania.privacy.lfm_pii import ExtractedEntity
from lavania.privacy.vault import PseudonymVault
from lavania.security.auth import LOCAL_API_TOKEN_ENV
from lavania.store import fts

_TEST_TOKEN = "desktop-api-test-token-with-at-least-32-chars"


@pytest.fixture
def isolated_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "lavania-root"
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("LAVANIA_ROOT", str(root))
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv(LOCAL_API_TOKEN_ENV, _TEST_TOKEN)
    stop_active_sidecar()
    routes_mod.set_config(None)
    yield root
    stop_active_sidecar()
    routes_mod.set_config(None)


@pytest.fixture
def auth_client(isolated_root: Path) -> TestClient:
    cfg = Config()
    app = build_api_app(cfg, auth_enabled=True)
    return TestClient(
        app,
        headers={
            "host": "127.0.0.1:8742",
            "Authorization": f"Bearer {_TEST_TOKEN}",
        },
    )


@pytest.fixture
def unauth_client(isolated_root: Path) -> TestClient:
    cfg = Config()
    app = build_api_app(cfg, auth_enabled=True)
    return TestClient(app, headers={"host": "127.0.0.1:8742"})


# ── Authentication enforcement ──────────────────────────────────────────────


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("GET", "/desktop/overview", None),
        ("GET", "/hardware/profile", None),
        ("POST", "/hardware/tier", {"tier": "M"}),
        ("GET", "/edge/status", None),
        ("POST", "/edge/start", None),
        ("POST", "/edge/stop", None),
        ("POST", "/edge/pull", {"dry_run": True}),
        ("GET", "/privacy/status", None),
        ("POST", "/privacy/test", {"text": "hello"}),
        ("POST", "/privacy/purge-vault", {"confirm": False}),
        ("POST", "/capture/pause", None),
        ("POST", "/capture/resume", None),
        ("GET", "/mcp/clients", None),
        ("POST", "/mcp/clients/claude-desktop/install", None),
        ("POST", "/desktop/model/build", None),
    ],
)
def test_all_desktop_endpoints_require_bearer_auth(
    unauth_client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    response = unauth_client.request(method, path, json=body)
    assert response.status_code == 401
    assert response.json()["success"] is False


# ── GET /desktop/overview ───────────────────────────────────────────────────


def test_desktop_overview_returns_complete_aggregated_schema(
    auth_client: TestClient,
    isolated_root: Path,
) -> None:
    paths.ensure_private_dir(isolated_root)
    paths.atomic_write_private_text(paths.human_file(), "# Human Profile\nHello\n")

    response = auth_client.get("/desktop/overview")
    assert response.status_code == 200
    payload = response.json()
    assert payload["success"] is True

    data = payload["data"]
    assert isinstance(data["daemon_running"], bool)
    assert data["daemon_pid"] is None or isinstance(data["daemon_pid"], int)
    assert data["daemon_version"] == __version__
    assert data["capture_state"] in {"active", "paused", "stopped"}
    assert data["capture_paused"] is False

    assert data["human_md_path"] == str(paths.human_file())
    assert data["human_md_exists"] is True
    assert data["human_md_bytes"] == len(b"# Human Profile\nHello\n")

    counts = data["model_counts"]
    assert set(counts.keys()) == {"points", "lines", "faces", "volumes", "root", "last_build_at"}
    assert all(isinstance(counts[k], int) for k in ("points", "lines", "faces", "volumes", "root"))

    perms = data["permissions"]
    assert set(perms.keys()) == {
        "accessibility",
        "screen_recording",
        "ocr_ready",
        "ocr_backend",
        "ocr_state",
        "ocr_enabled",
        "ocr_runtime_available",
        "ocr_models_available",
        "ocr_detail",
    }
    assert isinstance(perms["accessibility"], bool)
    assert isinstance(perms["screen_recording"], bool)
    assert isinstance(perms["ocr_ready"], bool)
    assert isinstance(perms["ocr_backend"], str)

    assert set(data["hardware"].keys()) == set(
        auth_client.get("/hardware/profile").json()["data"].keys()
    )
    assert set(data["edge"].keys()) == set(auth_client.get("/edge/status").json()["data"].keys())
    assert set(data["privacy"].keys()) == set(
        auth_client.get("/privacy/status").json()["data"].keys()
    )


# ── Hardware profile & tier override ────────────────────────────────────────


def test_hardware_profile_and_tier_override_persistence(
    auth_client: TestClient,
    isolated_root: Path,
) -> None:
    expected_keys = {
        "os_name",
        "arch",
        "chip_brand",
        "total_ram_gb",
        "available_ram_gb",
        "disk_free_gb",
        "has_metal",
        "has_cuda",
        "has_npu",
        "on_ac_power",
        "memory_pressure",
        "tier",
        "tier_label",
        "tier_override",
        "edge_model",
        "edge_fast_pii_model",
        "edge_backend",
        "embedding_model",
        "tier2_default_mode",
        "tier2_local_model",
        "ram_resident_budget_mb",
        "ram_batch_peak_budget_mb",
        "heavy_job_allowed",
        "heavy_job_action",
        "heavy_job_reason",
    }

    profile_resp = auth_client.get("/hardware/profile")
    assert profile_resp.status_code == 200
    profile_data = profile_resp.json()["data"]
    assert set(profile_data.keys()) == expected_keys
    assert profile_data["tier_override"] == "auto"

    # Persist Tier S override into config.toml
    set_resp = auth_client.post("/hardware/tier", json={"tier": "S"})
    assert set_resp.status_code == 200
    updated = set_resp.json()["data"]
    assert set(updated.keys()) == expected_keys
    assert updated["tier"] == "S"
    assert updated["tier_override"] == "S"
    assert paths.config_file().is_file()
    assert 'tier_override = "S"' in paths.config_file().read_text(encoding="utf-8")

    # Verify GET reflects persisted override
    reloaded = auth_client.get("/hardware/profile").json()["data"]
    assert reloaded["tier"] == "S"
    assert reloaded["tier_override"] == "S"

    # Restore automatic tiering
    auto_resp = auth_client.post("/hardware/tier", json={"tier": "auto"})
    assert auto_resp.status_code == 200
    assert auto_resp.json()["data"]["tier_override"] == "auto"

    # Invalid tier rejected with 422
    bad_resp = auth_client.post("/hardware/tier", json={"tier": "MEGA"})
    assert bad_resp.status_code in {400, 422}


# ── Edge sidecar status, start/stop, pull ───────────────────────────────────


def test_edge_status_start_stop_in_mock_mode(auth_client: TestClient) -> None:
    initial = auth_client.get("/edge/status")
    assert initial.status_code == 200
    data = initial.json()["data"]
    assert set(data.keys()) == {
        "enabled",
        "running",
        "healthy",
        "backend",
        "model_id",
        "loopback_url",
        "pid",
        "rss_mb",
        "latency_ms",
        "idle_evict_seconds",
        "weights_downloaded",
        "catalog",
    }
    assert data["running"] is False
    assert data["healthy"] is False
    assert data["backend"] == "fake"
    assert len(data["catalog"]) == len(EDGE_MODEL_CATALOG)
    for item in data["catalog"]:
        assert set(item.keys()) == {
            "model_id",
            "backend",
            "filename",
            "size_hint_mb",
            "downloaded",
            "local_path",
        }

    # Start fake sidecar cleanly without spawning external binaries
    started = auth_client.post("/edge/start")
    assert started.status_code == 200
    started_data = started.json()["data"]
    assert started_data["running"] is True
    assert started_data["healthy"] is True
    assert started_data["backend"] == "fake"
    assert started_data["pid"] == os.getpid()

    # Stop sidecar cleanly
    stopped = auth_client.post("/edge/stop")
    assert stopped.status_code == 200
    stopped_data = stopped.json()["data"]
    assert stopped_data["running"] is False
    assert stopped_data["healthy"] is False
    assert stopped_data["pid"] is None


def test_edge_pull_dry_run_and_validation(auth_client: TestClient) -> None:
    dry_resp = auth_client.post("/edge/pull", json={"dry_run": True, "tier": "M", "model_id": None})
    assert dry_resp.status_code == 200
    data = dry_resp.json()["data"]
    assert set(data.keys()) == {
        "dry_run",
        "tier",
        "planned_files",
        "downloaded_files",
        "verified",
        "message",
    }
    assert data["dry_run"] is True
    assert data["tier"] == "M"
    assert "LFM2-350M-Extract-Q4_K_M.gguf" in data["planned_files"]
    assert data["downloaded_files"] == []

    # Specific model ID
    model_resp = auth_client.post(
        "/edge/pull",
        json={"dry_run": True, "tier": None, "model_id": "LFM2-350M-Extract"},
    )
    assert model_resp.status_code == 200
    assert model_resp.json()["data"]["planned_files"] == ["LFM2-350M-Extract-Q4_K_M.gguf"]

    # Non-dry-run in mock mode stays offline
    mock_pull = auth_client.post(
        "/edge/pull",
        json={"dry_run": False, "tier": "S", "model_id": None},
    )
    assert mock_pull.status_code == 200
    assert mock_pull.json()["data"]["dry_run"] is False
    assert mock_pull.json()["data"]["verified"] is True

    # Invalid model ID and invalid tier return 400
    assert (
        auth_client.post(
            "/edge/pull", json={"dry_run": True, "model_id": "nonexistent"}
        ).status_code
        == 400
    )
    assert (
        auth_client.post("/edge/pull", json={"dry_run": True, "tier": "INVALID"}).status_code == 400
    )


# ── Privacy status, ephemeral test, and purge-vault ─────────────────────────


def test_privacy_test_uses_ephemeral_vault_and_never_pollutes_durable_vault(
    auth_client: TestClient,
    isolated_root: Path,
) -> None:
    # Check baseline status before test
    before = auth_client.get("/privacy/status").json()["data"]
    assert set(before.keys()) == {
        "l0_enabled",
        "l1_enabled",
        "l2_enabled",
        "fail_closed",
        "rehydrate_high_sensitivity",
        "vault_total_entries",
        "counts_by_category",
        "counts_by_sensitivity",
        "keychain_backend",
    }
    assert before["vault_total_entries"] == 0
    assert before["keychain_backend"] == "memory"

    sample = (
        "Contact Alice Smith at alice@example.com about key "
        "sk-test-1234567890abcdef123456 in /Users/alice/notes.md"
    )
    resp = auth_client.post("/privacy/test", json={"text": sample})
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert set(data.keys()) == {
        "l0_masked_text",
        "l0_redaction_count",
        "l0_categories",
        "l1_spans",
        "l2_pseudonymized_text",
        "l2_tokens_assigned",
        "ephemeral_vault_only",
    }
    assert data["ephemeral_vault_only"] is True
    assert data["l0_redaction_count"] >= 2
    assert "sk-test-1234567890abcdef123456" not in data["l0_masked_text"]
    assert "/Users/alice" not in data["l0_masked_text"]
    assert "[SECRET_REDACTED]" in data["l0_masked_text"]
    assert "alice@example.com" not in data["l2_pseudonymized_text"]
    assert len(data["l1_spans"]) >= 1
    assert len(data["l2_tokens_assigned"]) >= 1
    for span in data["l1_spans"]:
        assert set(span.keys()) == {"text_preview", "category", "sensitivity", "start", "end"}

    # Durable vault MUST remain completely empty after sandbox dry-run
    after = auth_client.get("/privacy/status").json()["data"]
    assert after["vault_total_entries"] == 0

    # Empty text succeeds cleanly without error
    empty_resp = auth_client.post("/privacy/test", json={"text": ""})
    assert empty_resp.status_code == 200
    assert empty_resp.json()["data"]["ephemeral_vault_only"] is True
    assert empty_resp.json()["data"]["l0_redaction_count"] == 0


def test_privacy_purge_vault_requires_explicit_confirmation(
    auth_client: TestClient,
    isolated_root: Path,
) -> None:
    # Seed durable pseudonym_vault with one entity
    paths.ensure_dirs()
    with fts.cursor() as conn:
        vault = PseudonymVault(conn, MemorySecretStore())
        vault.pseudonymize(
            "Alice Smith joined Acme Corp",
            [
                ExtractedEntity(
                    text="Alice Smith",
                    category="PERSON",
                    sensitivity="medium",
                    start=0,
                    end=11,
                )
            ],
        )

    status_before = auth_client.get("/privacy/status").json()["data"]
    assert status_before["vault_total_entries"] == 1
    assert status_before["counts_by_category"]["PERSON"] == 1
    assert status_before["counts_by_sensitivity"]["medium"] == 1

    # confirm=False MUST fail with HTTP 400 and leave vault untouched
    rejected = auth_client.post("/privacy/purge-vault", json={"confirm": False})
    assert rejected.status_code == 400
    assert auth_client.get("/privacy/status").json()["data"]["vault_total_entries"] == 1

    # confirm=True wipes vault and rotates keys
    purged = auth_client.post("/privacy/purge-vault", json={"confirm": True})
    assert purged.status_code == 200
    purge_data = purged.json()["data"]
    assert purge_data["purged_entries"] == 1
    assert purge_data["keys_rotated"] is True
    assert "Purged 1" in purge_data["message"]

    assert auth_client.get("/privacy/status").json()["data"]["vault_total_entries"] == 0


# ── Capture pause & resume ──────────────────────────────────────────────────


def test_capture_pause_and_resume_persists_private_marker(
    auth_client: TestClient,
    isolated_root: Path,
) -> None:
    paused = auth_client.post("/capture/pause")
    assert paused.status_code == 200
    assert paused.json()["data"] == {"capture_state": "paused", "capture_paused": True}

    flag = paths.paused_flag()
    assert flag.is_file()
    mode = stat.S_IMODE(flag.stat().st_mode)
    assert mode == 0o600

    overview_paused = auth_client.get("/desktop/overview").json()["data"]
    assert overview_paused["capture_paused"] is True
    assert overview_paused["capture_state"] == "paused"

    resumed = auth_client.post("/capture/resume")
    assert resumed.status_code == 200
    assert resumed.json()["data"] == {"capture_state": "active", "capture_paused": False}
    assert not flag.exists()

    overview_resumed = auth_client.get("/desktop/overview").json()["data"]
    assert overview_resumed["capture_paused"] is False


# ── MCP client detection & managed install ──────────────────────────────────


def test_mcp_clients_list_and_install_file_based_clients(
    auth_client: TestClient,
    isolated_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Ensure PATH lookups are deterministic for CLI-based clients
    monkeypatch.setattr(desktop_mod.shutil, "which", lambda _name: None)

    listed = auth_client.get("/mcp/clients")
    assert listed.status_code == 200
    data = listed.json()["data"]
    assert set(data.keys()) == {"clients", "generic_config_json"}

    client_ids = [item["id"] for item in data["clients"]]
    assert client_ids == ["claude-code", "codex", "cursor-agent", "claude-desktop", "opencode"]
    for item in data["clients"]:
        assert set(item.keys()) == {
            "id",
            "name",
            "detected",
            "installed",
            "config_path",
            "status_detail",
        }
    generic = json.loads(data["generic_config_json"])
    assert "lavania" in generic["mcpServers"]

    # Install Claude Desktop, Cursor Agent, and OpenCode into isolated temp HOME
    for cid in ("claude-desktop", "cursor-agent", "opencode"):
        resp = auth_client.post(f"/mcp/clients/{cid}/install")
        assert resp.status_code == 200
        inst = resp.json()["data"]
        assert set(inst.keys()) == {"client_id", "installed", "verified", "message", "config_path"}
        assert inst["client_id"] == cid
        assert inst["installed"] is True
        assert inst["verified"] is True
        cfg_file = Path(inst["config_path"])
        assert cfg_file.is_file()
        assert stat.S_IMODE(cfg_file.stat().st_mode) == 0o600

    # Verify detection reflects installed state
    after = {item["id"]: item for item in auth_client.get("/mcp/clients").json()["data"]["clients"]}
    assert after["claude-desktop"]["installed"] is True
    assert after["cursor-agent"]["installed"] is True
    assert after["opencode"]["installed"] is True

    # Unknown client_id rejected with 404
    unknown = auth_client.post("/mcp/clients/unknown-client/install")
    assert unknown.status_code in {400, 404}


def test_mcp_clients_install_cli_client_with_mocked_subprocess(
    auth_client: TestClient,
    isolated_root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_which(name: str) -> str | None:
        return "/usr/local/bin/claude" if name == "claude" else None

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr(desktop_mod.shutil, "which", fake_which)
    monkeypatch.setattr(desktop_mod.subprocess, "run", fake_run)

    resp = auth_client.post("/mcp/clients/claude-code/install")
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert data["client_id"] == "claude-code"
    assert data["installed"] is True
    assert data["verified"] is True
    assert any(cmd[:3] == ["/usr/local/bin/claude", "mcp", "add"] for cmd in calls)

    # Missing CLI binary returns installed=False cleanly
    missing = auth_client.post("/mcp/clients/codex/install")
    assert missing.status_code == 200
    assert missing.json()["data"]["installed"] is False
    assert missing.json()["data"]["verified"] is False


# ── POST /desktop/model/build ───────────────────────────────────────────────


def test_desktop_model_build_runs_safely_in_mock_mode(
    auth_client: TestClient,
    isolated_root: Path,
) -> None:
    resp = auth_client.post("/desktop/model/build")
    assert resp.status_code == 200
    data = resp.json()["data"]
    assert set(data.keys()) == {"started", "message"}
    assert data["started"] is True
    assert paths.model_build_manifest().is_file()

    overview = auth_client.get("/desktop/overview").json()["data"]
    assert overview["model_counts"]["last_build_at"] is not None
