"""Tests for hardware probing, tier discrimination, runtime guards, and CLI."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from lavania import paths
from lavania.hardware import (
    HardwareProfile,
    HardwareProfiler,
    HardwareTier,
    can_run_heavy_local_job,
    hardware_app,
    load_tier_override,
    save_tier_override,
)
from lavania.platform.macos.hardware import MacHardwareProbeAdapter


class _FakeProbeAdapter:
    """Deterministic stub matching the ``HardwareProbeAdapter`` protocol."""

    def __init__(self, signals: dict[str, Any]) -> None:
        self._signals = dict(signals)

    def probe_signals(self, data_root: Path | None = None) -> dict[str, Any]:
        return dict(self._signals)

    def probe_memory_pressure(self) -> str:
        return str(self._signals.get("memory_pressure", "normal"))

    def probe_available_ram_gb(self) -> float:
        return float(self._signals.get("available_ram_gb", 0.0))

    def probe_on_ac_power(self) -> bool:
        return bool(self._signals.get("on_ac_power", True))


def _make_profile(
    *,
    os_name: str = "darwin",
    arch: str = "arm64",
    chip_brand: str = "Apple M4 Max",
    total_ram_gb: float = 36.0,
    available_ram_gb: float = 20.0,
    disk_free_gb: float = 120.0,
    has_metal: bool = True,
    has_cuda: bool = False,
    has_npu: bool = True,
    on_ac_power: bool = True,
    memory_pressure: str = "normal",
) -> HardwareProfile:
    return HardwareProfile.from_signals(
        {
            "os_name": os_name,
            "arch": arch,
            "chip_brand": chip_brand,
            "total_ram_gb": total_ram_gb,
            "available_ram_gb": available_ram_gb,
            "disk_free_gb": disk_free_gb,
            "has_metal": has_metal,
            "has_cuda": has_cuda,
            "has_npu": has_npu,
            "on_ac_power": on_ac_power,
            "memory_pressure": memory_pressure,
        }
    )


@pytest.fixture(autouse=True)
def _isolated_lavania_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / ".lavania"
    monkeypatch.setenv("LAVANIA_ROOT", str(root))
    return root


# ---------------------------------------------------------------------------
# 1. Deterministic 4-Tier Allocation Matrix (Spec Section 5.2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("total_ram_gb", "chip_brand", "expected_tier"),
    [
        (8.0, "Apple M1", HardwareTier.S),
        (15.9, "Apple M2", HardwareTier.S),
        (16.0, "Apple M2", HardwareTier.M),
        (18.0, "Apple M3 Pro", HardwareTier.M),
        (23.9, "Apple M3 Pro", HardwareTier.M),
        (24.0, "Apple M4", HardwareTier.L),
        (31.9, "Apple M4 Pro", HardwareTier.L),
        (32.0, "Apple M2 Max", HardwareTier.XL),
        (36.0, "Apple M4 Max", HardwareTier.XL),
        (64.0, "Apple M4 Max", HardwareTier.XL),
    ],
)
def test_apple_silicon_ram_tier_matrix(
    total_ram_gb: float,
    chip_brand: str,
    expected_tier: HardwareTier,
) -> None:
    profile = _make_profile(
        chip_brand=chip_brand,
        total_ram_gb=total_ram_gb,
        available_ram_gb=total_ram_gb * 0.5,
        disk_free_gb=100.0,
    )
    plan = HardwareProfiler(_FakeProbeAdapter(profile.to_dict())).resolve_plan(profile)
    assert plan.tier is expected_tier
    assert plan.detected_tier is expected_tier
    assert plan.is_overridden is False
    assert plan.downgrade_reasons == ()
    assert plan.warnings == ()


def test_tier_execution_plan_details_match_spec_matrix() -> None:
    profiler = HardwareProfiler(_FakeProbeAdapter(_make_profile().to_dict()))

    plan_s = profiler.resolve_plan(_make_profile(total_ram_gb=8.0, chip_brand="Apple M1"))
    assert plan_s.tier is HardwareTier.S
    assert plan_s.label == "Ultra-Light"
    assert plan_s.backend == "llama.cpp"
    assert plan_s.edge_model == "LFM2-350M-Extract"
    assert plan_s.edge_model_quant == "Q4_K_M"
    assert plan_s.edge_resident is False
    assert plan_s.idle_evict_seconds == 60
    assert plan_s.embeddings_enabled is False
    assert plan_s.embedding_model is None
    assert plan_s.tier2_strategy == "pseudonymized_cloud"
    assert plan_s.tier2_local_model is None
    assert plan_s.min_disk_free_gb == 3.0
    assert plan_s.resident_ram_budget_mb == 150
    assert plan_s.peak_ram_budget_mb == 600

    plan_m = profiler.resolve_plan(_make_profile(total_ram_gb=18.0, chip_brand="Apple M3 Pro"))
    assert plan_m.tier is HardwareTier.M
    assert plan_m.label == "Balanced Edge"
    assert plan_m.backend == "llama.cpp"
    assert plan_m.edge_model == "LFM2-350M-Extract"
    assert plan_m.edge_model_quant == "Q4_K_M"
    assert plan_m.edge_resident is True
    assert plan_m.idle_evict_seconds is None
    assert plan_m.embeddings_enabled is True
    assert plan_m.embeddings_optional is True
    assert plan_m.embedding_model == "LFM2.5-Encoder-230M"
    assert plan_m.tier2_strategy == "pseudonymized_cloud"
    assert plan_m.min_disk_free_gb == 5.0
    assert plan_m.resident_ram_budget_mb == 700

    plan_l = profiler.resolve_plan(_make_profile(total_ram_gb=24.0, chip_brand="Apple M4"))
    assert plan_l.tier is HardwareTier.L
    assert plan_l.label == "Rich Hybrid"
    assert plan_l.backend == "mlx"
    assert plan_l.edge_model == "LFM2.5-1.2B-Instruct"
    assert plan_l.edge_model_quant == "MLX 4-bit"
    assert plan_l.edge_resident is True
    assert plan_l.embeddings_enabled is True
    assert plan_l.embeddings_optional is False
    assert plan_l.embedding_model == "LFM2.5-Encoder-350M"
    assert plan_l.tier2_local_model == "LFM2.5-8B-A1B"
    assert plan_l.min_disk_free_gb == 12.0
    assert plan_l.resident_ram_budget_mb == 1500
    assert plan_l.peak_ram_budget_mb == 7000

    plan_xl = profiler.resolve_plan(_make_profile(total_ram_gb=36.0, chip_brand="Apple M4 Max"))
    assert plan_xl.tier is HardwareTier.XL
    assert plan_xl.label == "Sovereign Workstation"
    assert plan_xl.backend == "mlx"
    assert plan_xl.edge_model == "LFM2.5-1.2B-Instruct"
    assert plan_xl.edge_model_quant == "MLX 4-bit"
    assert plan_xl.fast_pii_model == "LFM2-350M-Extract"
    assert plan_xl.edge_resident is True
    assert plan_xl.embedding_model == "LFM2.5-Encoder-350M"
    assert plan_xl.tier2_strategy == "sovereign_offline_24b"
    assert plan_xl.tier2_local_model == "LFM2.5-24B-A2B"
    assert plan_xl.tier2_requires_ac_power is True
    assert plan_xl.min_disk_free_gb == 25.0
    assert plan_xl.resident_ram_budget_mb == 2200
    assert plan_xl.peak_ram_budget_mb == 16000


# ---------------------------------------------------------------------------
# 2. Non-Apple-Silicon / Windows / Linux & Low-Disk Downgrade Rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("os_name", "arch", "chip_brand", "total_ram_gb", "expected_tier", "expect_downgrade"),
    [
        ("darwin", "x86_64", "Intel Core i9-9980HK", 32.0, HardwareTier.M, True),
        ("darwin", "x86_64", "Intel Core i5-8257U", 8.0, HardwareTier.S, False),
        ("windows", "x86_64", "AMD Ryzen 9 7950X", 64.0, HardwareTier.M, True),
        ("windows", "x86_64", "Intel Core i5-1240P", 12.0, HardwareTier.S, False),
        ("linux", "x86_64", "AMD EPYC 9654", 64.0, HardwareTier.M, True),
        ("linux", "arm64", "Ampere Altra", 32.0, HardwareTier.M, True),
        ("linux", "x86_64", "Intel Core i7-1165G7", 16.0, HardwareTier.M, False),
    ],
)
def test_non_apple_silicon_compat_cap(
    os_name: str,
    arch: str,
    chip_brand: str,
    total_ram_gb: float,
    expected_tier: HardwareTier,
    expect_downgrade: bool,
) -> None:
    profile = _make_profile(
        os_name=os_name,
        arch=arch,
        chip_brand=chip_brand,
        total_ram_gb=total_ram_gb,
        has_metal=(os_name == "darwin"),
        has_npu=False,
        disk_free_gb=100.0,
    )
    plan = HardwareProfiler(_FakeProbeAdapter(profile.to_dict())).resolve_plan(profile)
    assert plan.tier is expected_tier
    assert plan.backend == "llama.cpp"
    assert plan.edge_model_quant == "Q4_K_M"
    assert bool(plan.downgrade_reasons) is expect_downgrade


@pytest.mark.parametrize(
    ("disk_free_gb", "expected_tier", "expect_downgrade", "expect_warning"),
    [
        (25.0, HardwareTier.XL, False, False),
        (24.9, HardwareTier.L, True, False),
        (12.0, HardwareTier.L, True, False),
        (11.5, HardwareTier.M, True, False),
        (5.0, HardwareTier.M, True, False),
        (4.2, HardwareTier.S, True, False),
        (3.0, HardwareTier.S, True, False),
        (1.8, HardwareTier.S, True, True),
    ],
)
def test_low_disk_automatic_step_down(
    disk_free_gb: float,
    expected_tier: HardwareTier,
    expect_downgrade: bool,
    expect_warning: bool,
) -> None:
    profile = _make_profile(total_ram_gb=36.0, disk_free_gb=disk_free_gb)
    plan = HardwareProfiler(_FakeProbeAdapter(profile.to_dict())).resolve_plan(profile)
    assert plan.tier is expected_tier
    assert bool(plan.downgrade_reasons) is expect_downgrade
    assert bool(plan.warnings) is expect_warning


def test_tier_s_with_critically_low_disk_warns() -> None:
    profile = _make_profile(total_ram_gb=8.0, disk_free_gb=2.1)
    plan = HardwareProfiler(_FakeProbeAdapter(profile.to_dict())).resolve_plan(profile)
    assert plan.tier is HardwareTier.S
    assert plan.downgrade_reasons == ()
    assert len(plan.warnings) == 1
    assert "3 GB" in plan.warnings[0]


# ---------------------------------------------------------------------------
# 3. Dynamic Runtime Pressure & Battery Guard (Spec Section 5.3)
# ---------------------------------------------------------------------------


def test_heavy_job_allowed_when_healthy() -> None:
    profile = _make_profile(available_ram_gb=18.0, on_ac_power=True, memory_pressure="normal")
    decision = can_run_heavy_local_job(profile, required_ram_gb=12.0, is_24b_structural=True)
    assert decision.allowed is True
    assert decision.action == "run_local"
    assert decision.evict_idle_sidecar is False
    assert decision.overflow_to_cloud is False
    assert decision.required_headroom_gb == 16.2


def test_heavy_job_critical_pressure_aborts_and_evicts() -> None:
    profile = _make_profile(available_ram_gb=24.0, on_ac_power=True, memory_pressure="critical")
    decision = can_run_heavy_local_job(
        profile,
        required_ram_gb=4.0,
        allow_cloud_overflow=True,
        is_24b_structural=True,
    )
    assert decision.allowed is False
    assert decision.action == "abort"
    assert decision.evict_idle_sidecar is True
    assert decision.overflow_to_cloud is False


def test_heavy_job_warn_pressure_defers_or_overflows() -> None:
    profile = _make_profile(available_ram_gb=24.0, on_ac_power=True, memory_pressure="warn")

    deferred = can_run_heavy_local_job(profile, required_ram_gb=8.0, allow_cloud_overflow=False)
    assert deferred.allowed is False
    assert deferred.action == "defer"
    assert deferred.evict_idle_sidecar is False
    assert deferred.overflow_to_cloud is False

    overflow = can_run_heavy_local_job(profile, required_ram_gb=8.0, allow_cloud_overflow=True)
    assert overflow.allowed is False
    assert overflow.action == "overflow_cloud"
    assert overflow.evict_idle_sidecar is False
    assert overflow.overflow_to_cloud is True


def test_heavy_job_headroom_1_35x_threshold() -> None:
    # 10.0 * 1.35 = 13.5 GB required headroom
    exact_ok = _make_profile(available_ram_gb=13.5, on_ac_power=True, memory_pressure="normal")
    assert can_run_heavy_local_job(exact_ok, required_ram_gb=10.0).allowed is True

    just_below = _make_profile(available_ram_gb=13.49, on_ac_power=True, memory_pressure="normal")
    deferred = can_run_heavy_local_job(just_below, required_ram_gb=10.0, allow_cloud_overflow=False)
    assert deferred.allowed is False
    assert deferred.action == "defer"
    assert deferred.overflow_to_cloud is False

    overflow = can_run_heavy_local_job(just_below, required_ram_gb=10.0, allow_cloud_overflow=True)
    assert overflow.allowed is False
    assert overflow.action == "overflow_cloud"
    assert overflow.overflow_to_cloud is True


def test_heavy_job_battery_deferral_and_override() -> None:
    battery_profile = _make_profile(
        available_ram_gb=22.0, on_ac_power=False, memory_pressure="normal"
    )

    deferred = can_run_heavy_local_job(
        battery_profile,
        required_ram_gb=12.0,
        is_24b_structural=True,
        allow_on_battery=False,
    )
    assert deferred.allowed is False
    assert deferred.action == "defer"
    assert "battery" in deferred.reason.lower()

    allowed_override = can_run_heavy_local_job(
        battery_profile,
        required_ram_gb=12.0,
        is_24b_structural=True,
        allow_on_battery=True,
    )
    assert allowed_override.allowed is True
    assert allowed_override.action == "run_local"

    non_24b_on_battery = can_run_heavy_local_job(
        battery_profile,
        required_ram_gb=6.0,
        is_24b_structural=False,
        allow_on_battery=False,
    )
    assert non_24b_on_battery.allowed is True
    assert non_24b_on_battery.action == "run_local"


def test_heavy_job_rejects_negative_ram() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        can_run_heavy_local_job(_make_profile(), required_ram_gb=-1.0)


# ---------------------------------------------------------------------------
# 4. Manual Tier Override Persistence in config.toml
# ---------------------------------------------------------------------------


def test_tier_override_persistence_and_permissions() -> None:
    cfg = paths.config_file()
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text('# Existing comment\n[models.default]\nmodel = "test"\n', encoding="utf-8")

    assert load_tier_override(cfg) == "auto"
    assert save_tier_override("l", cfg) == "L"
    assert load_tier_override(cfg) == "L"

    content = cfg.read_text(encoding="utf-8")
    assert "# Existing comment" in content
    assert 'model = "test"' in content
    assert 'tier_override = "L"' in content

    mode = stat.S_IMODE(cfg.stat().st_mode)
    assert mode == 0o600

    # Profile with 16 GB RAM overridden up to XL warns cleanly.
    profile_16g = _make_profile(total_ram_gb=16.0, disk_free_gb=50.0)
    profiler = HardwareProfiler(_FakeProbeAdapter(profile_16g.to_dict()), config_path=cfg)
    save_tier_override("XL", cfg)
    plan = profiler.resolve_plan(profile_16g)
    assert plan.tier is HardwareTier.XL
    assert plan.detected_tier is HardwareTier.M
    assert plan.is_overridden is True
    assert any("exceeds auto-detected Tier M" in w for w in plan.warnings)

    # Restore auto
    assert save_tier_override("auto", cfg) == "auto"
    restored = profiler.resolve_plan(profile_16g)
    assert restored.tier is HardwareTier.M
    assert restored.is_overridden is False


def test_tier_override_rejects_invalid_and_symlink(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Unsupported tier override"):
        save_tier_override("XXL")

    target = tmp_path / "real.toml"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "link.toml"
    link.symlink_to(target)
    with pytest.raises(RuntimeError, match="symlink"):
        save_tier_override("M", link)
    with pytest.raises(RuntimeError, match="symlink"):
        load_tier_override(link)


# ---------------------------------------------------------------------------
# 5. MacHardwareProbeAdapter Unit Tests (Mocked Subprocesses)
# ---------------------------------------------------------------------------


_SAMPLE_VM_STAT = """Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               78480.
Pages active:                            937732.
Pages inactive:                          920087.
Pages speculative:                        27055.
Pages wired down:                        217073.
Pages purgeable:                          25002.
"""


def test_mac_adapter_probing_with_mocked_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    responses: dict[tuple[str, ...], str] = {
        ("sysctl", "-n", "machdep.cpu.brand_string"): "Apple M4 Max",
        ("sysctl", "-n", "hw.memsize"): str(36 * 1024**3),
        ("sysctl", "-n", "hw.pagesize"): "16384",
        ("sysctl", "-n", "kern.memorystatus_vm_pressure_level"): "1",
        ("vm_stat",): _SAMPLE_VM_STAT,
        ("pmset", "-g", "batt"): "Now drawing from 'AC Power'\n -InternalBattery-0 100%; charged",
    }
    monkeypatch.setattr("platform.system", lambda: "Darwin")
    monkeypatch.setattr("platform.machine", lambda: "arm64")

    adapter = MacHardwareProbeAdapter(command_runner=lambda argv: responses.get(tuple(argv)))
    signals = adapter.probe_signals(data_root=tmp_path / "nonexistent-child")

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
    }
    assert set(signals.keys()) == expected_keys
    assert signals["os_name"] == "darwin"
    assert signals["arch"] == "arm64"
    assert signals["chip_brand"] == "Apple M4 Max"
    assert signals["total_ram_gb"] == 36.0
    assert signals["available_ram_gb"] == round(
        (78480 + 920087 + 27055 + 25002) * 16384 / (1024**3), 2
    )
    assert signals["disk_free_gb"] > 0.0
    assert signals["has_metal"] is True
    assert signals["has_cuda"] is False
    assert signals["has_npu"] is True
    assert signals["on_ac_power"] is True
    assert signals["memory_pressure"] == "normal"


@pytest.mark.parametrize(
    ("raw_level", "expected"),
    [
        ("1", "normal"),
        ("2", "warn"),
        ("4", "critical"),
        (None, "normal"),
        ("unexpected", "normal"),
    ],
)
def test_mac_adapter_memory_pressure_mapping(raw_level: str | None, expected: str) -> None:
    adapter = MacHardwareProbeAdapter(command_runner=lambda _argv: raw_level)
    assert adapter.probe_memory_pressure() == expected


@pytest.mark.parametrize(
    ("pmset_output", "expected_ac"),
    [
        ("Now drawing from 'AC Power'\n -InternalBattery-0 80%; charging", True),
        ("Now drawing from 'Battery Power'\n -InternalBattery-0 75%; discharging", False),
        ("Now drawing from 'AC Power'", True),
        ("Now drawing from 'UPS Power'", True),  # Desktop Mac with no InternalBattery
        (None, True),  # Desktop Mac / unavailable pmset
    ],
)
def test_mac_adapter_ac_power_detection(pmset_output: str | None, expected_ac: bool) -> None:
    adapter = MacHardwareProbeAdapter(command_runner=lambda _argv: pmset_output)
    assert adapter.probe_on_ac_power() is expected_ac


# ---------------------------------------------------------------------------
# 6. CLI Tests (`lavania hardware profile [--json]` & `set-tier`)
# ---------------------------------------------------------------------------


def test_hardware_cli_profile_json_and_set_tier(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_profile = _make_profile(
        chip_brand="Apple M4 Max",
        total_ram_gb=36.0,
        available_ram_gb=19.5,
        disk_free_gb=250.0,
        on_ac_power=True,
    )
    fake_adapter = _FakeProbeAdapter(fake_profile.to_dict())
    monkeypatch.setattr(
        "lavania.hardware.profiler._default_probe_adapter",
        lambda: fake_adapter,
    )

    runner = CliRunner()

    # profile --json
    res_json = runner.invoke(hardware_app, ["profile", "--json"])
    assert res_json.exit_code == 0, res_json.output
    payload = json.loads(res_json.output)
    assert payload["profile"]["chip_brand"] == "Apple M4 Max"
    assert payload["profile"]["total_ram_gb"] == 36.0
    assert payload["plan"]["tier"] == "XL"
    assert payload["plan"]["is_overridden"] is False

    # Human-readable Rich profile output
    res_table = runner.invoke(hardware_app, ["profile"])
    assert res_table.exit_code == 0, res_table.output
    assert "Apple M4 Max" in res_table.output
    assert "Tier XL" in res_table.output

    # set-tier M
    res_set = runner.invoke(hardware_app, ["set-tier", "M"])
    assert res_set.exit_code == 0, res_set.output
    assert "Tier M" in res_set.output
    assert load_tier_override() == "M"

    # profile --json reflects persisted override
    res_after = runner.invoke(hardware_app, ["profile", "--json"])
    assert res_after.exit_code == 0
    payload_after = json.loads(res_after.output)
    assert payload_after["plan"]["tier"] == "M"
    assert payload_after["plan"]["detected_tier"] == "XL"
    assert payload_after["plan"]["is_overridden"] is True

    # set-tier auto restores XL
    res_auto = runner.invoke(hardware_app, ["set-tier", "auto"])
    assert res_auto.exit_code == 0
    assert "Restored automatic hardware tiering" in res_auto.output
    assert load_tier_override() == "auto"

    # invalid tier returns non-zero exit code
    res_bad = runner.invoke(hardware_app, ["set-tier", "invalid"])
    assert res_bad.exit_code == 1
    assert "Unsupported tier override" in res_bad.output


# ---------------------------------------------------------------------------
# 7. Live Host Smoke Test (verifies 36 GB Apple M4 Max -> Tier XL when present)
# ---------------------------------------------------------------------------


def test_live_macos_hardware_probe() -> None:
    if sys.platform != "darwin":
        pytest.skip("Live macOS hardware probe requires darwin")

    profiler = HardwareProfiler()
    profile = profiler.probe()
    plan = profiler.resolve_plan(profile)

    assert profile.os_name == "darwin"
    assert profile.total_ram_gb > 0.0
    assert profile.disk_free_gb >= 0.0
    assert profile.chip_brand
    assert profile.memory_pressure in {"normal", "warn", "critical"}

    if "M4 Max" in profile.chip_brand and profile.total_ram_gb >= 32.0:
        assert profile.is_apple_silicon is True
        assert profile.total_ram_gb == 36.0 or profile.total_ram_gb >= 32.0
        if profile.disk_free_gb >= 25.0:
            assert plan.tier is HardwareTier.XL
            assert plan.backend == "mlx"
            assert plan.edge_model == "LFM2.5-1.2B-Instruct"
            assert plan.fast_pii_model == "LFM2-350M-Extract"
            assert plan.tier2_local_model == "LFM2.5-24B-A2B"
