"""Typed data models for hardware probing, tier planning, and runtime guards."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal, cast

MemoryPressure = Literal["normal", "warn", "critical"]
HeavyJobAction = Literal["run_local", "defer", "overflow_cloud", "abort"]

VALID_MEMORY_PRESSURES: tuple[MemoryPressure, ...] = ("normal", "warn", "critical")


class HardwareTier(StrEnum):
    """Deterministic hardware execution tiers (Spec Section 5.2)."""

    S = "S"
    M = "M"
    L = "L"
    XL = "XL"

    @classmethod
    def from_str(cls, value: str) -> HardwareTier:
        normalized = value.strip().upper()
        for member in cls:
            if member.value == normalized:
                return member
        valid = ", ".join(member.value for member in cls)
        raise ValueError(f"Unsupported hardware tier {value!r}; expected one of: {valid}.")


TIER_ORDER: tuple[HardwareTier, ...] = (
    HardwareTier.S,
    HardwareTier.M,
    HardwareTier.L,
    HardwareTier.XL,
)


@dataclass(frozen=True)
class HardwareProfile:
    """Snapshot of host hardware and live resource signals (Spec Section 5.1)."""

    os_name: str
    arch: str
    chip_brand: str
    total_ram_gb: float
    available_ram_gb: float
    disk_free_gb: float
    has_metal: bool
    has_cuda: bool
    has_npu: bool
    on_ac_power: bool
    memory_pressure: MemoryPressure

    @property
    def is_apple_silicon(self) -> bool:
        return self.os_name.lower() == "darwin" and self.arch.lower() == "arm64"

    @classmethod
    def from_signals(cls, signals: Mapping[str, Any]) -> HardwareProfile:
        raw_pressure = str(signals.get("memory_pressure", "normal")).strip().lower()
        pressure: MemoryPressure = (
            cast(MemoryPressure, raw_pressure)
            if raw_pressure in VALID_MEMORY_PRESSURES
            else "normal"
        )
        os_name = str(signals.get("os_name", "unknown")).strip().lower()
        if os_name.startswith("win"):
            os_name = "windows"
        arch = str(signals.get("arch", "unknown")).strip().lower()
        if arch == "aarch64":
            arch = "arm64"
        elif arch == "amd64":
            arch = "x86_64"

        return cls(
            os_name=os_name,
            arch=arch,
            chip_brand=str(signals.get("chip_brand", "Unknown Processor")).strip(),
            total_ram_gb=round(max(0.0, float(signals.get("total_ram_gb", 0.0))), 2),
            available_ram_gb=round(max(0.0, float(signals.get("available_ram_gb", 0.0))), 2),
            disk_free_gb=round(max(0.0, float(signals.get("disk_free_gb", 0.0))), 2),
            has_metal=bool(signals.get("has_metal", False)),
            has_cuda=bool(signals.get("has_cuda", False)),
            has_npu=bool(signals.get("has_npu", False)),
            on_ac_power=bool(signals.get("on_ac_power", True)),
            memory_pressure=pressure,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "os_name": self.os_name,
            "arch": self.arch,
            "chip_brand": self.chip_brand,
            "total_ram_gb": self.total_ram_gb,
            "available_ram_gb": self.available_ram_gb,
            "disk_free_gb": self.disk_free_gb,
            "has_metal": self.has_metal,
            "has_cuda": self.has_cuda,
            "has_npu": self.has_npu,
            "on_ac_power": self.on_ac_power,
            "memory_pressure": self.memory_pressure,
            "is_apple_silicon": self.is_apple_silicon,
        }


@dataclass(frozen=True)
class TierExecutionPlan:
    """Resolved edge/deep model allocation and resource budget (Spec Section 5.2)."""

    tier: HardwareTier
    label: str
    detected_tier: HardwareTier
    backend: str
    edge_model: str
    edge_model_quant: str
    fast_pii_model: str | None
    edge_resident: bool
    idle_evict_seconds: int | None
    embedding_model: str | None
    embeddings_enabled: bool
    embeddings_optional: bool
    tier2_strategy: str
    tier2_local_model: str | None
    tier2_requires_ac_power: bool
    min_disk_free_gb: float
    resident_ram_budget_mb: int
    peak_ram_budget_mb: int
    is_overridden: bool = False
    override_value: str = "auto"
    downgrade_reasons: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier.value,
            "label": self.label,
            "detected_tier": self.detected_tier.value,
            "is_overridden": self.is_overridden,
            "override_value": self.override_value,
            "backend": self.backend,
            "edge_model": self.edge_model,
            "edge_model_quant": self.edge_model_quant,
            "fast_pii_model": self.fast_pii_model,
            "edge_resident": self.edge_resident,
            "idle_evict_seconds": self.idle_evict_seconds,
            "embedding_model": self.embedding_model,
            "embeddings_enabled": self.embeddings_enabled,
            "embeddings_optional": self.embeddings_optional,
            "tier2_strategy": self.tier2_strategy,
            "tier2_local_model": self.tier2_local_model,
            "tier2_requires_ac_power": self.tier2_requires_ac_power,
            "min_disk_free_gb": self.min_disk_free_gb,
            "resident_ram_budget_mb": self.resident_ram_budget_mb,
            "peak_ram_budget_mb": self.peak_ram_budget_mb,
            "downgrade_reasons": list(self.downgrade_reasons),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class HeavyJobDecision:
    """Outcome of the runtime pressure, RAM headroom, and battery guard (Spec Section 5.3)."""

    allowed: bool
    action: HeavyJobAction
    reason: str
    evict_idle_sidecar: bool = False
    overflow_to_cloud: bool = False
    required_ram_gb: float = 0.0
    required_headroom_gb: float = 0.0
    available_ram_gb: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "reason": self.reason,
            "evict_idle_sidecar": self.evict_idle_sidecar,
            "overflow_to_cloud": self.overflow_to_cloud,
            "required_ram_gb": self.required_ram_gb,
            "required_headroom_gb": self.required_headroom_gb,
            "available_ram_gb": self.available_ram_gb,
        }
