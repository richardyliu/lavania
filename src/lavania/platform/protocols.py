"""Cross-platform OS adapter protocol contracts for Lavania.

Business modules (capture, timeline, session, writer, privacy, mcp, hardware)
depend on these runtime-checkable protocols instead of importing OS-specific
frameworks or invoking native platform tools directly.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from .wire import CaptureEvent

MemoryPressureLevel = Literal["normal", "warn", "critical"]
OcrDetailedResult = tuple[list[str], list[list[int]], list[float]]
PermissionDialogAction = Literal["cancel", "open_settings", "check_again"]


@runtime_checkable
class CaptureAdapter(Protocol):
    """OS-specific accessibility capture, lock-state, and permission adapter."""

    def platform_id(self) -> str:
        """Return a canonical platform identifier (e.g. ``darwin-arm64``)."""
        ...

    def has_accessibility_permission(self, *, refresh: bool = False) -> bool:
        """Return True when accessibility tree inspection is currently authorized."""
        ...

    def request_accessibility_permission(self) -> bool:
        """Prompt or register the capture helper for accessibility permission."""
        ...

    def has_screen_recording_permission(self) -> bool:
        """Return True when screen capture permission is currently authorized."""
        ...

    def request_screen_recording_permission(self) -> bool:
        """Prompt or register the runtime for screen capture permission."""
        ...

    def is_screen_locked(self) -> bool:
        """Return True when the screen is locked, asleep, or state is unknown (fail-closed)."""
        ...

    def capture_frontmost(self, *, focused_window_only: bool = True) -> CaptureEvent | None:
        """Capture a single wire-v1 snapshot of the active window, or None if unavailable."""
        ...

    def stream_events(self) -> Iterator[CaptureEvent]:
        """Yield wire-v1 capture events from the platform's event watcher."""
        ...


@runtime_checkable
class OcrAdapter(Protocol):
    """OS-specific local OCR adapter (on-device, never cloud)."""

    def backend_name(self) -> str | None:
        """Return the active OCR backend identifier, or None if unavailable."""
        ...

    def is_available(self) -> bool:
        """Return True when a local OCR backend is ready or compilable on this host."""
        ...

    def warm(self, tier: str = "tiny") -> bool:
        """Pre-warm OCR weights or native helper for ``tier``."""
        ...

    def recognize_detailed(
        self, image_bytes: bytes, *, tier: str = "tiny"
    ) -> OcrDetailedResult | None:
        """Recognize text with bounding boxes and confidence scores, or None on failure."""
        ...

    def recognize_text(self, image_bytes: bytes, *, tier: str = "tiny") -> str | None:
        """Recognize plain text lines from raw image bytes, or None on failure."""
        ...


@runtime_checkable
class SecretStoreAdapter(Protocol):
    """OS-backed secret storage for encryption and HMAC keys."""

    def get_secret(self, key: str) -> bytes | None:
        """Retrieve secret bytes for ``key``, or None if not stored."""
        ...

    def set_secret(self, key: str, value: bytes) -> None:
        """Persist secret bytes for ``key``, overwriting any existing entry."""
        ...

    def delete_secret(self, key: str) -> bool:
        """Delete ``key``. Return True if an entry was removed, False if absent."""
        ...

    def get_or_create_secret(self, key: str, generator: Callable[[], bytes]) -> bytes:
        """Return stored secret bytes for ``key``, or generate, store, and return them."""
        ...


@runtime_checkable
class ServiceManagerAdapter(Protocol):
    """OS-specific background service lifecycle manager (LaunchAgent / Task Scheduler / systemd)."""

    def service_label(self) -> str:
        """Return the canonical service label/unit name."""
        ...

    def is_loaded(self) -> bool:
        """Return True if the service is currently registered with the OS manager."""
        ...

    def install(self, binary: str) -> Path:
        """Install and load the service definition for ``binary``, returning its config path."""
        ...

    def uninstall(self) -> None:
        """Unload and remove the service definition."""
        ...

    def start(self) -> bool:
        """Start the registered service. Return True on success."""
        ...

    def stop(self) -> bool:
        """Stop the registered service. Return True on success."""
        ...

    def restart(self) -> bool:
        """Atomically restart the registered service. Return True on success."""
        ...


@runtime_checkable
class HardwareProbeAdapter(Protocol):
    """OS-specific hardware and runtime resource probe."""

    def probe_signals(self, data_root: Path | None = None) -> dict[str, Any]:
        """Return raw hardware signals dictionary for HardwareProfiler.

        Expected keys: ``os_name``, ``arch``, ``chip_brand``, ``total_ram_gb``,
        ``available_ram_gb``, ``disk_free_gb``, ``has_metal``, ``has_cuda``,
        ``has_npu``, ``on_ac_power``, ``memory_pressure``.
        """
        ...

    def probe_memory_pressure(self) -> MemoryPressureLevel:
        """Return current OS memory pressure level: normal, warn, or critical."""
        ...

    def probe_available_ram_gb(self) -> float:
        """Return currently available/reclaimable physical RAM in GB."""
        ...

    def probe_on_ac_power(self) -> bool:
        """Return True when connected to AC power (or on a desktop host with no battery)."""
        ...


@runtime_checkable
class DialogAdapter(Protocol):
    """OS-specific interactive native dialog, notification, and settings adapter."""

    def is_available(self) -> bool:
        """Return True when native OS dialogs can be displayed on this host."""
        ...

    def confirm(
        self,
        *,
        title: str,
        message: str,
        action: str,
        timeout: float = 300.0,
    ) -> bool | None:
        """Show a confirmation dialog with Cancel and ``action`` buttons.

        Returns True if ``action`` was chosen, False if cancelled, or None if
        the native dialog could not be displayed so callers can fall back to
        a terminal prompt.
        """
        ...

    def wait_for_permission(
        self,
        *,
        title: str,
        message: str,
        timeout: float = 300.0,
    ) -> PermissionDialogAction | None:
        """Show a permission wait dialog (Cancel / Open Settings / Check Again).

        Returns the chosen action, or None if the native dialog could not be
        displayed.
        """
        ...

    def choose_import_sources(
        self,
        *,
        title: str,
        choices: list[str],
        timeout: float = 300.0,
    ) -> list[str] | None:
        """Show a multi-select picker for import sources.

        Returns the selected items (empty list if cancelled), or None if the
        native dialog could not be displayed.
        """
        ...

    def choose_folder(
        self,
        *,
        prompt: str,
        timeout: float = 300.0,
    ) -> str | None:
        """Show a native folder picker dialog.

        Returns the selected folder path string, ``""`` if cancelled by the
        user, or None if the native dialog could not be displayed.
        """
        ...

    def notify(
        self,
        *,
        title: str,
        message: str,
        timeout: float = 5.0,
    ) -> bool:
        """Send a non-blocking OS notification. Return True on success."""
        ...

    def open_privacy_settings(self, pane: str) -> bool:
        """Open the OS privacy settings pane (e.g. Accessibility or Screen Capture).

        Return True if the settings launch command succeeded, False otherwise.
        """
        ...


@runtime_checkable
class CalendarAdapter(Protocol):
    """OS-specific read-only calendar permission and event fetch adapter."""

    def permission_status(self) -> str:
        """Return calendar access status: authorized, denied, not_determined, or restricted."""
        ...

    def fetch_events(self, start_iso: str, end_iso: str) -> list[dict[str, Any]]:
        """Return normalized read-only calendar events overlapping ``[start_iso, end_iso]``."""
        ...
