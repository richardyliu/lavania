"""macOS hardware probing adapter using standard-library subprocess calls.

This module is intentionally self-contained (stdlib only) so it implements the
``HardwareProbeAdapter`` protocol without importing macOS frameworks or leaking
OS-specific commands into business modules.
"""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

MemoryPressure = Literal["normal", "warn", "critical"]

_BYTES_PER_GIB = float(1024**3)
_VM_STAT_PAGE_SIZE_RE = re.compile(r"page size of (\d+) bytes", re.IGNORECASE)
_VM_STAT_LINE_RE = re.compile(r"^([^:]+):\s+(\d+)\.?\s*$")

_RECLAIMABLE_VM_KEYS = (
    "Pages free",
    "Pages inactive",
    "Pages speculative",
    "Pages purgeable",
)


def _normalize_arch(machine: str) -> str:
    lowered = machine.strip().lower()
    if lowered in {"arm64", "aarch64"}:
        return "arm64"
    if lowered in {"x86_64", "amd64"}:
        return "x86_64"
    return lowered or "unknown"


def _existing_ancestor(path: Path) -> Path:
    candidate = path.expanduser()
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent
    return candidate if candidate.exists() else Path.home()


class MacHardwareProbeAdapter:
    """Production macOS implementation of ``HardwareProbeAdapter``."""

    def __init__(
        self,
        *,
        command_runner: Callable[[list[str]], str | None] | None = None,
        timeout_seconds: float = 3.0,
    ) -> None:
        self._command_runner = command_runner
        self._timeout_seconds = timeout_seconds

    def _run(self, argv: list[str]) -> str | None:
        if self._command_runner is not None:
            return self._command_runner(argv)
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0:
            return None
        return proc.stdout.strip()

    def _probe_total_ram_gb(self) -> float:
        raw = self._run(["sysctl", "-n", "hw.memsize"])
        if not raw:
            return 0.0
        try:
            total_bytes = int(raw.strip())
        except ValueError:
            return 0.0
        if total_bytes <= 0:
            return 0.0
        return round(total_bytes / _BYTES_PER_GIB, 2)

    def _probe_chip_brand(self) -> str:
        raw = self._run(["sysctl", "-n", "machdep.cpu.brand_string"])
        if raw and raw.strip():
            return raw.strip()
        fallback = platform.processor().strip()
        return fallback or "Unknown Apple Processor"

    def _probe_page_size(self, vm_stat_output: str | None = None) -> int:
        raw = self._run(["sysctl", "-n", "hw.pagesize"])
        if raw:
            try:
                page_size = int(raw.strip())
                if page_size > 0:
                    return page_size
            except ValueError:
                pass
        if vm_stat_output:
            match = _VM_STAT_PAGE_SIZE_RE.search(vm_stat_output)
            if match:
                parsed = int(match.group(1))
                if parsed > 0:
                    return parsed
        return 16384 if _normalize_arch(platform.machine()) == "arm64" else 4096

    def probe_memory_pressure(self) -> MemoryPressure:
        """Query macOS VM memory pressure via ``kern.memorystatus_vm_pressure_level``."""
        raw = self._run(["sysctl", "-n", "kern.memorystatus_vm_pressure_level"])
        if not raw:
            return "normal"
        try:
            level = int(raw.strip())
        except ValueError:
            return "normal"
        if level >= 4:
            return "critical"
        if level >= 2:
            return "warn"
        return "normal"

    def probe_available_ram_gb(self) -> float:
        """Estimate free and reclaimable RAM headroom in GiB via ``vm_stat``."""
        vm_output = self._run(["vm_stat"])
        if not vm_output:
            return 0.0

        page_size = self._probe_page_size(vm_output)
        counts: dict[str, int] = {}
        for line in vm_output.splitlines():
            match = _VM_STAT_LINE_RE.match(line.strip())
            if match:
                counts[match.group(1).strip()] = int(match.group(2))

        reclaimable_pages = sum(counts.get(key, 0) for key in _RECLAIMABLE_VM_KEYS)
        if reclaimable_pages <= 0:
            return 0.0

        available_gb = (reclaimable_pages * page_size) / _BYTES_PER_GIB
        total_ram_gb = self._probe_total_ram_gb()
        if total_ram_gb > 0:
            available_gb = min(available_gb, total_ram_gb)
        return round(max(0.0, available_gb), 2)

    def probe_on_ac_power(self) -> bool:
        """Return ``True`` when on AC power or running on a desktop Mac with no battery."""
        output = self._run(["pmset", "-g", "batt"])
        if not output:
            return True
        lowered = output.lower()
        if "ac power" in lowered:
            return True
        if "battery power" in lowered:
            return False
        return "internalbattery" not in lowered

    def _probe_disk_free_gb(self, data_root: Path | None = None) -> float:
        target = _existing_ancestor(data_root or (Path.home() / ".lavania"))
        try:
            usage = shutil.disk_usage(target)
        except OSError:
            return 0.0
        return round(max(0.0, usage.free / _BYTES_PER_GIB), 2)

    def probe_signals(self, data_root: Path | None = None) -> dict[str, Any]:
        """Collect all macOS hardware signals required by ``HardwareProfile``."""
        os_name = platform.system().strip().lower() or "darwin"
        arch = _normalize_arch(platform.machine())
        total_ram_gb = self._probe_total_ram_gb()
        available_ram_gb = self.probe_available_ram_gb()
        if total_ram_gb > 0:
            available_ram_gb = min(available_ram_gb, total_ram_gb)

        is_darwin = os_name == "darwin"
        is_apple_silicon = is_darwin and arch == "arm64"

        return {
            "os_name": os_name,
            "arch": arch,
            "chip_brand": self._probe_chip_brand(),
            "total_ram_gb": total_ram_gb,
            "available_ram_gb": available_ram_gb,
            "disk_free_gb": self._probe_disk_free_gb(data_root),
            "has_metal": is_darwin,
            "has_cuda": False,
            "has_npu": is_apple_silicon,
            "on_ac_power": self.probe_on_ac_power(),
            "memory_pressure": self.probe_memory_pressure(),
        }
