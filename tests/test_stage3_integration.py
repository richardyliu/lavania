"""Stage 3 integration tests for central CLI wiring, config sections, schema, and doctor."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lavania import config, doctor, paths
from lavania.cli import app
from lavania.hardware.profiler import HardwareProfiler
from lavania.platform import (
    HardwareProbeAdapter,
    MemorySecretStore,
    SecretStoreAdapter,
    get_hardware_probe_adapter,
    get_secret_store,
)
from lavania.platform.macos.hardware import MacHardwareProbeAdapter
from lavania.privacy.cli import _resolve_secret_store
from lavania.privacy.vault import PseudonymVault
from lavania.store import fts


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


# ---------------------------------------------------------------------------
# 1. Mounted CLI Sub-Apps & Help Output
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "expected_tokens"),
    [
        (["--help"], ["hardware", "edge", "privacy", "doctor", "onboard"]),
        (["hardware", "--help"], ["profile", "set-tier"]),
        (["edge", "--help"], ["status", "start", "stop", "pull"]),
        (["privacy", "--help"], ["status", "test", "purge-vault"]),
    ],
)
def test_mounted_cli_help_surfaces(args: list[str], expected_tokens: list[str]) -> None:
    runner = CliRunner()
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    for token in expected_tokens:
        assert token in result.output


def test_cli_hardware_profile_json_and_set_tier(ac_root: Path) -> None:
    runner = CliRunner()

    res = runner.invoke(app, ["hardware", "profile", "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert "profile" in payload
    assert "plan" in payload
    assert payload["plan"]["tier"] in {"S", "M", "L", "XL"}

    res_set = runner.invoke(app, ["hardware", "set-tier", "L"])
    assert res_set.exit_code == 0, res_set.output
    assert config.load().hardware.tier_override == "L"

    res_auto = runner.invoke(app, ["hardware", "set-tier", "auto"])
    assert res_auto.exit_code == 0, res_auto.output
    assert config.load().hardware.tier_override == "auto"


def test_cli_edge_status_and_pull_dry_run(ac_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    runner = CliRunner()

    res_status = runner.invoke(app, ["edge", "status", "--json"])
    assert res_status.exit_code == 0, res_status.output
    payload = json.loads(res_status.output)
    assert payload["healthy"] is True
    assert payload["backend"] == "fake"
    assert "127.0.0.1" in payload["base_url"]

    res_table = runner.invoke(app, ["edge", "status"])
    assert res_table.exit_code == 0, res_table.output
    assert "Lavania Edge Sidecar Status" in res_table.output

    res_pull = runner.invoke(app, ["edge", "pull", "--tier", "XL", "--dry-run"])
    assert res_pull.exit_code == 0, res_pull.output
    assert "LFM Open License v1.0" in res_pull.output


def test_cli_privacy_status_test_and_purge_vault(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    runner = CliRunner()

    # privacy status opens real index.db via fts.cursor() with 0600 permissions
    res_status = runner.invoke(app, ["privacy", "status", "--json"])
    assert res_status.exit_code == 0, res_status.output
    status_payload = json.loads(res_status.output)
    assert status_payload["fail_closed_policy"] == "strict"
    assert status_payload["l0_active"] is True
    assert status_payload["l1_healthy"] is True
    assert status_payload["vault_total_entries"] == 0
    assert paths.index_db().exists()
    assert _mode(paths.index_db()) == 0o600

    # privacy test dry-run catches L0 hard secret and L1/L2 PII
    synthetic_key = "sk-" + "1234567890abcdef1234567890"
    sample = f"Alice Chen at Acme Corp used {synthetic_key}"
    res_test = runner.invoke(
        app,
        ["privacy", "test", sample, "--rehydrate", "--export", "--json"],
    )
    assert res_test.exit_code == 0, res_test.output
    test_payload = json.loads(res_test.output)
    assert "[SECRET_REDACTED]" in test_payload["protected_text"]
    assert synthetic_key not in test_payload["protected_text"]
    assert "Alice Chen" not in test_payload["protected_text"]
    assert "Acme Corp" not in test_payload["protected_text"]
    assert test_payload["l2_token_count"] >= 2
    assert "Alice Chen" in test_payload["rehydrated_text"]
    assert "[REDACTED]" in test_payload["export_redacted_text"]

    # Seed one real vault entry in index.db and verify purge-vault removes it
    with fts.cursor() as conn:
        vault = PseudonymVault(conn, MemorySecretStore())
        vault.pseudonymize(
            "Alice Chen works at Acme Corp",
            [
                {"text": "Alice Chen", "category": "PERSON", "sensitivity": "medium"},
                {"text": "Acme Corp", "category": "ORG", "sensitivity": "medium"},
            ],
        )
        assert conn.execute("SELECT COUNT(*) FROM pseudonym_vault").fetchone()[0] == 2

    res_purge = runner.invoke(app, ["privacy", "purge-vault", "--yes"])
    assert res_purge.exit_code == 0, res_purge.output
    assert "Purged 2 vault entries" in res_purge.output
    with fts.cursor() as conn:
        assert conn.execute("SELECT COUNT(*) FROM pseudonym_vault").fetchone()[0] == 0
    assert _mode(paths.index_db()) == 0o600


# ---------------------------------------------------------------------------
# 2. Config Sections ([hardware], [edge], [privacy])
# ---------------------------------------------------------------------------


def test_config_hardware_edge_privacy_defaults_and_overrides(tmp_path: Path) -> None:
    default_cfg = config.load(tmp_path / "missing.toml")
    assert default_cfg.hardware.tier_override == "auto"
    assert default_cfg.hardware.allow_cloud_overflow is False
    assert default_cfg.edge.enabled is True
    assert default_cfg.edge.backend == "auto"
    assert default_cfg.edge.host == "127.0.0.1"
    assert default_cfg.edge.port == 8743
    assert default_cfg.edge.idle_evict_seconds == 60
    assert default_cfg.privacy.fail_closed is True
    assert default_cfg.privacy.l1_pii_enabled is True
    assert default_cfg.privacy.rehydrate_high_sensitivity is False

    # Default template parses cleanly with all 3 new sections
    template_path = tmp_path / "default.toml"
    assert config.write_default_if_missing(template_path) is True
    loaded_template = config.load(template_path)
    assert loaded_template.hardware == default_cfg.hardware
    assert loaded_template.edge == default_cfg.edge
    assert loaded_template.privacy == default_cfg.privacy

    # Explicit overrides load cleanly
    custom_path = tmp_path / "custom.toml"
    custom_path.write_text(
        """
[hardware]
tier_override = "xl"
allow_cloud_overflow = true

[edge]
enabled = false
backend = "mlx"
host = "localhost"
port = 8744
idle_evict_seconds = 120

[privacy]
fail_closed = false
l1_pii_enabled = false
rehydrate_high_sensitivity = true
""",
        encoding="utf-8",
    )
    custom = config.load(custom_path)
    assert custom.hardware.tier_override == "XL"
    assert custom.hardware.allow_cloud_overflow is True
    assert custom.edge.enabled is False
    assert custom.edge.backend == "mlx"
    assert custom.edge.host == "localhost"
    assert custom.edge.port == 8744
    assert custom.edge.idle_evict_seconds == 120
    assert custom.privacy.fail_closed is False
    assert custom.privacy.l1_pii_enabled is False
    assert custom.privacy.rehydrate_high_sensitivity is True


@pytest.mark.parametrize(
    ("toml_body", "match"),
    [
        ('[hardware]\ntier_override = "XXL"\n', "hardware.tier_override"),
        ('[edge]\nbackend = "cloud"\n', "edge.backend"),
        ('[edge]\nhost = "0.0.0.0"\n', "edge.host"),
        ("[edge]\nport = 70000\n", "edge.port"),
    ],
)
def test_config_rejects_invalid_hardware_or_edge_values(
    tmp_path: Path, toml_body: str, match: str
) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(toml_body, encoding="utf-8")
    with pytest.raises(RuntimeError, match=match):
        config.load(path)


# ---------------------------------------------------------------------------
# 3. SQLite pseudonym_vault Fresh Init & Migration + 0600 Permissions
# ---------------------------------------------------------------------------


def test_pseudonym_vault_created_in_fresh_db_with_0600_mode(ac_root: Path) -> None:
    with fts.cursor() as conn:
        cols = [
            row["name"] for row in conn.execute("PRAGMA table_info(pseudonym_vault)").fetchall()
        ]
    assert cols == ["token", "category", "sensitivity", "text_hmac", "ciphertext", "created_at"]
    assert _mode(paths.index_db()) == 0o600


def test_pseudonym_vault_migrated_into_existing_db_preserving_rows_and_mode(
    ac_root: Path,
) -> None:
    # Create an existing index.db and simulate a pre-Stage-3 DB missing pseudonym_vault.
    fts.initialize_runtime_schema()
    with fts.cursor() as conn:
        conn.execute("DROP TABLE pseudonym_vault")
        conn.execute(
            "INSERT INTO files (path, prefix, description, tags, status, entry_count) "
            "VALUES ('user-profile.md', 'user', 'Existing row', '', 'active', 1)"
        )
        assert (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pseudonym_vault'"
            ).fetchone()
            is None
        )

    # Re-opening via fts.cursor() and initialize_runtime_schema() migrates pseudonym_vault back
    # without touching existing rows and while keeping 0600 permissions.
    fts.initialize_runtime_schema()
    with fts.cursor() as conn:
        table = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='pseudonym_vault'"
        ).fetchone()
        preserved = conn.execute(
            "SELECT description FROM files WHERE path='user-profile.md'"
        ).fetchone()
    assert table is not None
    assert preserved is not None and preserved["description"] == "Existing row"
    assert _mode(paths.index_db()) == 0o600


# ---------------------------------------------------------------------------
# 4. Platform Protocol Conformance & Registry Wiring
# ---------------------------------------------------------------------------


def test_mac_hardware_probe_adapter_conforms_to_protocol() -> None:
    adapter = MacHardwareProbeAdapter()
    assert isinstance(adapter, HardwareProbeAdapter)


def test_hardware_profiler_uses_platform_registry_on_macos() -> None:
    if sys.platform != "darwin":
        pytest.skip("macOS registry wiring check requires darwin")
    registry_adapter = get_hardware_probe_adapter("darwin")
    assert isinstance(registry_adapter, MacHardwareProbeAdapter)
    assert isinstance(registry_adapter, HardwareProbeAdapter)

    profiler = HardwareProfiler()
    assert isinstance(profiler._probe_adapter, MacHardwareProbeAdapter)  # noqa: SLF001
    assert isinstance(profiler._probe_adapter, HardwareProbeAdapter)  # noqa: SLF001


def test_privacy_secret_store_resolution_respects_mock_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    mock_store = _resolve_secret_store()
    assert isinstance(mock_store, MemorySecretStore)
    assert isinstance(mock_store, SecretStoreAdapter)

    monkeypatch.delenv("LAVANIA_LLM_MOCK", raising=False)
    real_store = _resolve_secret_store()
    assert isinstance(real_store, SecretStoreAdapter)
    assert type(real_store) is type(get_secret_store())


# ---------------------------------------------------------------------------
# 5. Doctor Surfacing Hardware, Edge, Privacy Vault, and License Notices
# ---------------------------------------------------------------------------


def test_doctor_reports_hardware_edge_privacy_and_licenses_without_mutating_db(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import httpx

    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    monkeypatch.setattr(httpx, "head", lambda url, **kw: object())

    assert not paths.index_db().exists()
    checks = doctor.run_checks("127.0.0.1", 0)
    by_name = {c.name: c for c in checks}

    assert "hardware tier" in by_name
    assert "Tier " in by_name["hardware tier"].detail

    assert "local edge sidecar" in by_name
    assert by_name["local edge sidecar"].status == "ok"

    assert "privacy firewall" in by_name
    assert by_name["privacy firewall"].status == "ok"
    assert "pseudonym_vault" in by_name["privacy firewall"].detail

    assert "license notices" in by_name
    assert by_name["license notices"].status == "ok"
    assert "LFM Open License v1.0" in by_name["license notices"].detail

    # Doctor must remain strictly read-only and never create index.db on disk.
    assert not paths.index_db().exists()
