"""Hardware profiler, deterministic tier discriminator, and runtime pressure guard."""

from __future__ import annotations

import os
import platform
import shutil
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .. import paths
from .models import (
    TIER_ORDER,
    HardwareProfile,
    HardwareTier,
    HeavyJobDecision,
    MemoryPressure,
    TierExecutionPlan,
)

HEADROOM_SAFETY_MULTIPLIER = 1.35
VALID_TIER_OVERRIDES: tuple[str, ...] = ("auto", "S", "M", "L", "XL")

_BYTES_PER_GIB = float(1024**3)


class _ProbeAdapterLike(Protocol):
    """Duck-typed subset of ``HardwareProbeAdapter`` used by ``HardwareProfiler``."""

    def probe_signals(self, data_root: Path | None = None) -> dict[str, Any]: ...
    def probe_memory_pressure(self) -> MemoryPressure: ...
    def probe_available_ram_gb(self) -> float: ...
    def probe_on_ac_power(self) -> bool: ...


@dataclass(frozen=True)
class _TierSpec:
    tier: HardwareTier
    label: str
    min_disk_free_gb: float
    edge_model: str
    apple_silicon_backend: str
    apple_silicon_quant: str
    compat_backend: str
    compat_quant: str
    fast_pii_model: str | None
    edge_resident: bool
    idle_evict_seconds: int | None
    embedding_model: str | None
    embeddings_enabled: bool
    embeddings_optional: bool
    tier2_strategy: str
    tier2_local_model: str | None
    tier2_requires_ac_power: bool
    resident_ram_budget_mb: int
    peak_ram_budget_mb: int


_TIER_SPECS: dict[HardwareTier, _TierSpec] = {
    HardwareTier.S: _TierSpec(
        tier=HardwareTier.S,
        label="Ultra-Light",
        min_disk_free_gb=3.0,
        edge_model="LFM2-350M-Extract",
        apple_silicon_backend="llama.cpp",
        apple_silicon_quant="Q4_K_M",
        compat_backend="llama.cpp",
        compat_quant="Q4_K_M",
        fast_pii_model=None,
        edge_resident=False,
        idle_evict_seconds=60,
        embedding_model=None,
        embeddings_enabled=False,
        embeddings_optional=False,
        tier2_strategy="pseudonymized_cloud",
        tier2_local_model=None,
        tier2_requires_ac_power=False,
        resident_ram_budget_mb=150,
        peak_ram_budget_mb=600,
    ),
    HardwareTier.M: _TierSpec(
        tier=HardwareTier.M,
        label="Balanced Edge",
        min_disk_free_gb=5.0,
        edge_model="LFM2-350M-Extract",
        apple_silicon_backend="llama.cpp",
        apple_silicon_quant="Q4_K_M",
        compat_backend="llama.cpp",
        compat_quant="Q4_K_M",
        fast_pii_model=None,
        edge_resident=True,
        idle_evict_seconds=None,
        embedding_model="LFM2.5-Encoder-230M",
        embeddings_enabled=True,
        embeddings_optional=True,
        tier2_strategy="pseudonymized_cloud",
        tier2_local_model=None,
        tier2_requires_ac_power=False,
        resident_ram_budget_mb=700,
        peak_ram_budget_mb=700,
    ),
    HardwareTier.L: _TierSpec(
        tier=HardwareTier.L,
        label="Rich Hybrid",
        min_disk_free_gb=12.0,
        edge_model="LFM2.5-1.2B-Instruct",
        apple_silicon_backend="mlx",
        apple_silicon_quant="MLX 4-bit",
        compat_backend="llama.cpp",
        compat_quant="Q4_K_M",
        fast_pii_model=None,
        edge_resident=True,
        idle_evict_seconds=None,
        embedding_model="LFM2.5-Encoder-350M",
        embeddings_enabled=True,
        embeddings_optional=False,
        tier2_strategy="hybrid_cloud_or_offline_8b",
        tier2_local_model="LFM2.5-8B-A1B",
        tier2_requires_ac_power=False,
        resident_ram_budget_mb=1500,
        peak_ram_budget_mb=7000,
    ),
    HardwareTier.XL: _TierSpec(
        tier=HardwareTier.XL,
        label="Sovereign Workstation",
        min_disk_free_gb=25.0,
        edge_model="LFM2.5-1.2B-Instruct",
        apple_silicon_backend="mlx",
        apple_silicon_quant="MLX 4-bit",
        compat_backend="llama.cpp",
        compat_quant="Q4_K_M",
        fast_pii_model="LFM2-350M-Extract",
        edge_resident=True,
        idle_evict_seconds=None,
        embedding_model="LFM2.5-Encoder-350M",
        embeddings_enabled=True,
        embeddings_optional=False,
        tier2_strategy="sovereign_offline_24b",
        tier2_local_model="LFM2.5-24B-A2B",
        tier2_requires_ac_power=True,
        resident_ram_budget_mb=2200,
        peak_ram_budget_mb=16000,
    ),
}


def _tier_index(tier: HardwareTier) -> int:
    return TIER_ORDER.index(tier)


def _normalize_tier_override(value: str) -> str:
    cleaned = value.strip()
    if cleaned.lower() == "auto":
        return "auto"
    upper = cleaned.upper()
    if upper in {"S", "M", "L", "XL"}:
        return upper
    valid = ", ".join(VALID_TIER_OVERRIDES)
    raise ValueError(f"Unsupported tier override {value!r}; expected one of: {valid}.")


def load_tier_override(config_path: Path | None = None) -> str:
    """Read ``[hardware].tier_override`` from ``config.toml`` (defaults to ``'auto'``)."""
    target = config_path or paths.config_file()
    if target.is_symlink():
        raise RuntimeError(f"config file must not be a symlink: {target}")
    if not target.exists():
        return "auto"
    with open(target, "rb") as handle:
        raw = tomllib.load(handle)
    section = raw.get("hardware")
    if not isinstance(section, dict):
        return "auto"
    raw_override = section.get("tier_override", "auto")
    if raw_override is None or str(raw_override).strip() == "":
        return "auto"
    return _normalize_tier_override(str(raw_override))


def save_tier_override(tier: str, config_path: Path | None = None) -> str:
    """Persist ``[hardware].tier_override`` into ``config.toml`` preserving comments."""
    import tomlkit
    from tomlkit.items import Table

    normalized = _normalize_tier_override(tier)
    target = config_path or paths.config_file()
    if target.is_symlink():
        raise RuntimeError(f"config file must not be a symlink: {target}")

    if target.exists():
        document = tomlkit.parse(target.read_text(encoding="utf-8"))
    else:
        document = tomlkit.document()

    hardware = document.get("hardware")
    if not isinstance(hardware, Table):
        hardware = tomlkit.table()
        document["hardware"] = hardware
    hardware["tier_override"] = normalized

    paths.ensure_private_dir(target.parent)
    paths.atomic_write_private_text(target, tomlkit.dumps(document))
    return normalized


def _ram_to_base_tier(total_ram_gb: float) -> HardwareTier:
    if total_ram_gb < 16.0:
        return HardwareTier.S
    if total_ram_gb < 24.0:
        return HardwareTier.M
    if total_ram_gb < 32.0:
        return HardwareTier.L
    return HardwareTier.XL


def _build_plan(
    *,
    tier: HardwareTier,
    detected_tier: HardwareTier,
    profile: HardwareProfile,
    is_overridden: bool,
    override_value: str,
    downgrade_reasons: list[str],
    warnings: list[str],
) -> TierExecutionPlan:
    spec = _TIER_SPECS[tier]
    if profile.is_apple_silicon:
        backend = spec.apple_silicon_backend
        quant = spec.apple_silicon_quant
    else:
        backend = spec.compat_backend
        quant = spec.compat_quant

    return TierExecutionPlan(
        tier=tier,
        label=spec.label,
        detected_tier=detected_tier,
        backend=backend,
        edge_model=spec.edge_model,
        edge_model_quant=quant,
        fast_pii_model=spec.fast_pii_model,
        edge_resident=spec.edge_resident,
        idle_evict_seconds=spec.idle_evict_seconds,
        embedding_model=spec.embedding_model,
        embeddings_enabled=spec.embeddings_enabled,
        embeddings_optional=spec.embeddings_optional,
        tier2_strategy=spec.tier2_strategy,
        tier2_local_model=spec.tier2_local_model,
        tier2_requires_ac_power=spec.tier2_requires_ac_power,
        min_disk_free_gb=spec.min_disk_free_gb,
        resident_ram_budget_mb=spec.resident_ram_budget_mb,
        peak_ram_budget_mb=spec.peak_ram_budget_mb,
        is_overridden=is_overridden,
        override_value=override_value,
        downgrade_reasons=tuple(downgrade_reasons),
        warnings=tuple(warnings),
    )


def can_run_heavy_local_job(
    profile: HardwareProfile,
    required_ram_gb: float,
    *,
    allow_cloud_overflow: bool = False,
    allow_on_battery: bool = False,
    is_24b_structural: bool = False,
) -> HeavyJobDecision:
    """Enforce runtime memory-pressure, RAM-headroom, and battery guards (Spec Section 5.3)."""
    if required_ram_gb < 0:
        raise ValueError("required_ram_gb must be non-negative.")

    required_headroom_gb = round(required_ram_gb * HEADROOM_SAFETY_MULTIPLIER, 2)

    # Rule 1: Critical memory pressure always aborts and evicts idle edge sidecar.
    if profile.memory_pressure == "critical":
        return HeavyJobDecision(
            allowed=False,
            action="abort",
            reason=(
                "Critical memory pressure detected; aborting heavy local job and "
                "evicting idle edge sidecar."
            ),
            evict_idle_sidecar=True,
            overflow_to_cloud=False,
            required_ram_gb=round(required_ram_gb, 2),
            required_headroom_gb=required_headroom_gb,
            available_ram_gb=profile.available_ram_gb,
        )

    # Rule 2: Warn pressure or insufficient 1.35x RAM headroom defers unless cloud overflow is opted in.
    insufficient_headroom = profile.available_ram_gb < (
        required_ram_gb * HEADROOM_SAFETY_MULTIPLIER
    )
    if profile.memory_pressure == "warn" or insufficient_headroom:
        causes: list[str] = []
        if profile.memory_pressure == "warn":
            causes.append("memory pressure is 'warn'")
        if insufficient_headroom:
            causes.append(
                f"available RAM ({profile.available_ram_gb:.2f} GB) is below "
                f"required headroom ({required_headroom_gb:.2f} GB = "
                f"{required_ram_gb:.2f} GB * 1.35)"
            )
        cause_text = " and ".join(causes)
        if allow_cloud_overflow:
            return HeavyJobDecision(
                allowed=False,
                action="overflow_cloud",
                reason=(
                    f"Cannot run locally because {cause_text}; overflowing to "
                    "pseudonymized cloud per user configuration."
                ),
                evict_idle_sidecar=False,
                overflow_to_cloud=True,
                required_ram_gb=round(required_ram_gb, 2),
                required_headroom_gb=required_headroom_gb,
                available_ram_gb=profile.available_ram_gb,
            )
        return HeavyJobDecision(
            allowed=False,
            action="defer",
            reason=f"Deferring heavy local job to retry queue because {cause_text}.",
            evict_idle_sidecar=False,
            overflow_to_cloud=False,
            required_ram_gb=round(required_ram_gb, 2),
            required_headroom_gb=required_headroom_gb,
            available_ram_gb=profile.available_ram_gb,
        )

    # Rule 3: 24B structural builds require AC power unless explicitly overridden.
    if is_24b_structural and not profile.on_ac_power and not allow_on_battery:
        return HeavyJobDecision(
            allowed=False,
            action="defer",
            reason=(
                "System is running on battery power; deferring 24B structural build "
                "until plugged into AC power (override with --on-battery)."
            ),
            evict_idle_sidecar=False,
            overflow_to_cloud=False,
            required_ram_gb=round(required_ram_gb, 2),
            required_headroom_gb=required_headroom_gb,
            available_ram_gb=profile.available_ram_gb,
        )

    return HeavyJobDecision(
        allowed=True,
        action="run_local",
        reason="Memory pressure, RAM headroom, and power state allow local execution.",
        evict_idle_sidecar=False,
        overflow_to_cloud=False,
        required_ram_gb=round(required_ram_gb, 2),
        required_headroom_gb=required_headroom_gb,
        available_ram_gb=profile.available_ram_gb,
    )


class _GenericFallbackProbeAdapter:
    """Cross-platform stdlib fallback probe used on non-macOS hosts."""

    def _read_linux_meminfo_gb(self) -> tuple[float, float]:
        meminfo = Path("/proc/meminfo")
        if not meminfo.exists():
            return 0.0, 0.0
        total_kb = 0
        avail_kb = 0
        try:
            for line in meminfo.read_text(encoding="utf-8").splitlines():
                if line.startswith("MemTotal:"):
                    total_kb = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail_kb = int(line.split()[1])
        except (OSError, ValueError, IndexError):
            return 0.0, 0.0
        return round((total_kb * 1024) / _BYTES_PER_GIB, 2), round(
            (avail_kb * 1024) / _BYTES_PER_GIB, 2
        )

    def probe_memory_pressure(self) -> MemoryPressure:
        return "normal"

    def probe_available_ram_gb(self) -> float:
        _, available = self._read_linux_meminfo_gb()
        return available

    def probe_on_ac_power(self) -> bool:
        return True

    def probe_signals(self, data_root: Path | None = None) -> dict[str, Any]:
        os_name = platform.system().strip().lower() or "unknown"
        if os_name.startswith("win"):
            os_name = "windows"
        arch = platform.machine().strip().lower() or "unknown"
        if arch == "aarch64":
            arch = "arm64"
        elif arch == "amd64":
            arch = "x86_64"

        total_ram_gb, available_ram_gb = self._read_linux_meminfo_gb()
        if total_ram_gb <= 0.0 and hasattr(os, "sysconf"):
            try:
                pages = os.sysconf("SC_PHYS_PAGES")
                page_size = os.sysconf("SC_PAGE_SIZE")
                if pages > 0 and page_size > 0:
                    total_ram_gb = round((pages * page_size) / _BYTES_PER_GIB, 2)
            except (OSError, ValueError):
                pass

        target = (data_root or paths.root()).expanduser()
        while not target.exists() and target != target.parent:
            target = target.parent
        try:
            disk_free_gb = round(shutil.disk_usage(target).free / _BYTES_PER_GIB, 2)
        except OSError:
            disk_free_gb = 0.0

        return {
            "os_name": os_name,
            "arch": arch,
            "chip_brand": platform.processor().strip() or "Unknown Processor",
            "total_ram_gb": total_ram_gb,
            "available_ram_gb": available_ram_gb,
            "disk_free_gb": disk_free_gb,
            "has_metal": False,
            "has_cuda": False,
            "has_npu": False,
            "on_ac_power": self.probe_on_ac_power(),
            "memory_pressure": self.probe_memory_pressure(),
        }


def _default_probe_adapter() -> _ProbeAdapterLike:
    from ..platform.errors import PlatformNotSupportedError
    from ..platform.registry import current_os, get_hardware_probe_adapter

    try:
        if current_os() == "darwin":
            return get_hardware_probe_adapter("darwin")
    except PlatformNotSupportedError:
        pass
    return _GenericFallbackProbeAdapter()


class HardwareProfiler:
    """Probes host hardware and resolves deterministic ``TierExecutionPlan`` values."""

    def __init__(
        self,
        probe_adapter: _ProbeAdapterLike | None = None,
        *,
        data_root: Path | None = None,
        config_path: Path | None = None,
    ) -> None:
        self._probe_adapter = probe_adapter or _default_probe_adapter()
        self._data_root = data_root
        self._config_path = config_path

    def probe(self, data_root: Path | None = None) -> HardwareProfile:
        """Probe current host hardware and resource headroom."""
        target_root = data_root or self._data_root or paths.root()
        signals = self._probe_adapter.probe_signals(data_root=target_root)
        return HardwareProfile.from_signals(signals)

    def resolve_plan(
        self,
        profile: HardwareProfile,
        *,
        tier_override: str | None = None,
    ) -> TierExecutionPlan:
        """Resolve the execution tier and resource plan for ``profile``."""
        ram_tier = _ram_to_base_tier(profile.total_ram_gb)
        detected_tier = ram_tier
        downgrade_reasons: list[str] = []
        warnings: list[str] = []

        # Non-Apple-Silicon / Windows / Linux compatibility cap (Spec Section 5.2).
        if not profile.is_apple_silicon and _tier_index(detected_tier) > _tier_index(
            HardwareTier.M
        ):
            downgrade_reasons.append(
                f"Non-Apple-Silicon host ({profile.os_name}/{profile.arch}) uses "
                f"llama.cpp compatibility mode capped at Tier M (RAM tier was Tier {ram_tier.value})."
            )
            detected_tier = HardwareTier.M

        # Low-disk automatic step-down rule (Spec Section 5.2).
        pre_disk_tier = detected_tier
        while (
            detected_tier != HardwareTier.S
            and profile.disk_free_gb < _TIER_SPECS[detected_tier].min_disk_free_gb
        ):
            detected_tier = TIER_ORDER[_tier_index(detected_tier) - 1]

        if detected_tier != pre_disk_tier:
            needed = _TIER_SPECS[pre_disk_tier].min_disk_free_gb
            downgrade_reasons.append(
                f"Free disk space ({profile.disk_free_gb:.2f} GB) is below Tier "
                f"{pre_disk_tier.value} minimum ({needed:.0f} GB); stepped down to "
                f"Tier {detected_tier.value}."
            )

        tier_s_min = _TIER_SPECS[HardwareTier.S].min_disk_free_gb
        if profile.disk_free_gb < tier_s_min:
            warnings.append(
                f"Free disk space ({profile.disk_free_gb:.2f} GB) is below the Tier S "
                f"minimum ({tier_s_min:.0f} GB); free disk space before downloading edge weights."
            )

        override = (
            _normalize_tier_override(tier_override)
            if tier_override is not None
            else load_tier_override(self._config_path)
        )

        if override == "auto":
            return _build_plan(
                tier=detected_tier,
                detected_tier=detected_tier,
                profile=profile,
                is_overridden=False,
                override_value="auto",
                downgrade_reasons=downgrade_reasons,
                warnings=warnings,
            )

        active_tier = HardwareTier.from_str(override)
        if _tier_index(active_tier) > _tier_index(detected_tier):
            warnings.append(
                f"Manual override Tier {active_tier.value} exceeds auto-detected "
                f"Tier {detected_tier.value}; monitor memory pressure and disk headroom."
            )
        if profile.disk_free_gb < _TIER_SPECS[active_tier].min_disk_free_gb:
            needed = _TIER_SPECS[active_tier].min_disk_free_gb
            warning = (
                f"Free disk space ({profile.disk_free_gb:.2f} GB) is below Tier "
                f"{active_tier.value} minimum ({needed:.0f} GB)."
            )
            if warning not in warnings:
                warnings.append(warning)

        return _build_plan(
            tier=active_tier,
            detected_tier=detected_tier,
            profile=profile,
            is_overridden=True,
            override_value=active_tier.value,
            downgrade_reasons=downgrade_reasons,
            warnings=warnings,
        )
