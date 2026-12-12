"""Windows typed platform adapter stubs (not yet implemented in v1).

All seven platform protocol implementations raise a clear English
:class:`PlatformNotSupportedError` describing the planned native Windows
integration path (UIAutomation, WinRT OCR / ONNX PP-OCRv6, Credential Manager
/ DPAPI, Windows Task Scheduler / Service, WMI / DXGI, Win32 dialogs, and
AppointmentStore calendar access).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from ..errors import PlatformNotSupportedError
from ..protocols import MemoryPressureLevel, OcrDetailedResult, PermissionDialogAction
from ..wire import CaptureEvent


def _unsupported(capability: str, planned_backend: str) -> PlatformNotSupportedError:
    return PlatformNotSupportedError(
        f"Windows {capability} adapter is not supported in Lavania v1 "
        f"(planned backend: {planned_backend})."
    )


class WindowsCaptureAdapter:
    """Typed Windows stub implementing :class:`CaptureAdapter`."""

    def platform_id(self) -> str:
        return "windows-x86_64"

    def has_accessibility_permission(self, *, refresh: bool = False) -> bool:
        del refresh
        raise _unsupported("capture", "UIAutomation native helper")

    def request_accessibility_permission(self) -> bool:
        raise _unsupported("capture", "UIAutomation native helper")

    def has_screen_recording_permission(self) -> bool:
        raise _unsupported("screen recording", "Windows Graphics Capture API")

    def request_screen_recording_permission(self) -> bool:
        raise _unsupported("screen recording", "Windows Graphics Capture API")

    def is_screen_locked(self) -> bool:
        raise _unsupported("lock-state probe", "Win32 session notification API")

    def capture_frontmost(self, *, focused_window_only: bool = True) -> CaptureEvent | None:
        del focused_window_only
        raise _unsupported("capture", "UIAutomation native helper")

    def stream_events(self) -> Iterator[CaptureEvent]:
        raise _unsupported("capture event stream", "UIAutomation native helper")


class WindowsOcrAdapter:
    """Typed Windows stub implementing :class:`OcrAdapter`."""

    def backend_name(self) -> str | None:
        raise _unsupported("OCR", "WinRT Windows.Media.Ocr / ONNX PP-OCRv6")

    def is_available(self) -> bool:
        raise _unsupported("OCR", "WinRT Windows.Media.Ocr / ONNX PP-OCRv6")

    def warm(self, tier: str = "tiny") -> bool:
        del tier
        raise _unsupported("OCR", "WinRT Windows.Media.Ocr / ONNX PP-OCRv6")

    def recognize_detailed(
        self, image_bytes: bytes, *, tier: str = "tiny"
    ) -> OcrDetailedResult | None:
        del image_bytes, tier
        raise _unsupported("OCR", "WinRT Windows.Media.Ocr / ONNX PP-OCRv6")

    def recognize_text(self, image_bytes: bytes, *, tier: str = "tiny") -> str | None:
        del image_bytes, tier
        raise _unsupported("OCR", "WinRT Windows.Media.Ocr / ONNX PP-OCRv6")


class WindowsSecretStoreAdapter:
    """Typed Windows stub implementing :class:`SecretStoreAdapter`."""

    def get_secret(self, key: str) -> bytes | None:
        del key
        raise _unsupported("secret store", "Windows Credential Manager / DPAPI")

    def set_secret(self, key: str, value: bytes) -> None:
        del key, value
        raise _unsupported("secret store", "Windows Credential Manager / DPAPI")

    def delete_secret(self, key: str) -> bool:
        del key
        raise _unsupported("secret store", "Windows Credential Manager / DPAPI")

    def get_or_create_secret(self, key: str, generator: Callable[[], bytes]) -> bytes:
        del key, generator
        raise _unsupported("secret store", "Windows Credential Manager / DPAPI")


class WindowsServiceManagerAdapter:
    """Typed Windows stub implementing :class:`ServiceManagerAdapter`."""

    def __init__(self, label: str = "com.lavania.daemon") -> None:
        self._label = label

    def service_label(self) -> str:
        return self._label

    def is_loaded(self) -> bool:
        raise _unsupported("service manager", "Windows Task Scheduler / Service")

    def install(self, binary: str) -> Path:
        del binary
        raise _unsupported("service manager", "Windows Task Scheduler / Service")

    def uninstall(self) -> None:
        raise _unsupported("service manager", "Windows Task Scheduler / Service")

    def start(self) -> bool:
        raise _unsupported("service manager", "Windows Task Scheduler / Service")

    def stop(self) -> bool:
        raise _unsupported("service manager", "Windows Task Scheduler / Service")

    def restart(self) -> bool:
        raise _unsupported("service manager", "Windows Task Scheduler / Service")


class WindowsHardwareProbeAdapter:
    """Typed Windows stub implementing :class:`HardwareProbeAdapter`."""

    def probe_signals(self, data_root: Path | None = None) -> dict[str, Any]:
        del data_root
        raise _unsupported("hardware probe", "WMI / DXGI / GlobalMemoryStatusEx")

    def probe_memory_pressure(self) -> MemoryPressureLevel:
        raise _unsupported("hardware probe", "GlobalMemoryStatusEx")

    def probe_available_ram_gb(self) -> float:
        raise _unsupported("hardware probe", "GlobalMemoryStatusEx")

    def probe_on_ac_power(self) -> bool:
        raise _unsupported("hardware probe", "Win32 GetSystemPowerStatus")


class WindowsDialogAdapter:
    """Typed Windows stub implementing :class:`DialogAdapter`."""

    def is_available(self) -> bool:
        raise _unsupported("dialog", "Win32 TaskDialog / Windows App SDK notifications")

    def confirm(
        self,
        *,
        title: str,
        message: str,
        action: str,
        timeout: float = 300.0,
    ) -> bool | None:
        del title, message, action, timeout
        raise _unsupported("dialog", "Win32 TaskDialog / Windows App SDK notifications")

    def wait_for_permission(
        self,
        *,
        title: str,
        message: str,
        timeout: float = 300.0,
    ) -> PermissionDialogAction | None:
        del title, message, timeout
        raise _unsupported("dialog", "Win32 TaskDialog / Windows App SDK notifications")

    def choose_import_sources(
        self,
        *,
        title: str,
        choices: list[str],
        timeout: float = 300.0,
    ) -> list[str] | None:
        del title, choices, timeout
        raise _unsupported("dialog", "Win32 Common Item Dialog / Windows App SDK")

    def choose_folder(
        self,
        *,
        prompt: str,
        timeout: float = 300.0,
    ) -> str | None:
        del prompt, timeout
        raise _unsupported("dialog", "Win32 IFileOpenDialog folder picker")

    def notify(
        self,
        *,
        title: str,
        message: str,
        timeout: float = 5.0,
    ) -> bool:
        del title, message, timeout
        raise _unsupported("notification", "Windows Toast Notification API")

    def open_privacy_settings(self, pane: str) -> bool:
        del pane
        raise _unsupported("privacy settings", "ms-settings:privacy URI launcher")


class WindowsCalendarAdapter:
    """Typed Windows stub implementing :class:`CalendarAdapter`."""

    def permission_status(self) -> str:
        raise _unsupported("calendar", "Windows.ApplicationModel.Appointments AppointmentStore")

    def fetch_events(self, start_iso: str, end_iso: str) -> list[dict[str, Any]]:
        del start_iso, end_iso
        raise _unsupported("calendar", "Windows.ApplicationModel.Appointments AppointmentStore")
