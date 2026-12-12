"""OS-aware factory registry for Lavania cross-platform adapters."""

from __future__ import annotations

import sys
from typing import Literal

from ..paths import KEYCHAIN_SERVICE
from .errors import PlatformNotSupportedError
from .linux.adapter import (
    LinuxCalendarAdapter,
    LinuxCaptureAdapter,
    LinuxDialogAdapter,
    LinuxHardwareProbeAdapter,
    LinuxOcrAdapter,
    LinuxSecretStoreAdapter,
    LinuxServiceManagerAdapter,
)
from .macos.capture import MacCaptureAdapter
from .macos.dialogs import MacDialogAdapter
from .macos.ocr import MacOcrAdapter
from .macos.secrets import MacKeychainSecretStore
from .macos.service import MacLaunchAgentServiceManager
from .protocols import (
    CalendarAdapter,
    CaptureAdapter,
    DialogAdapter,
    HardwareProbeAdapter,
    OcrAdapter,
    SecretStoreAdapter,
    ServiceManagerAdapter,
)
from .windows.adapter import (
    WindowsCalendarAdapter,
    WindowsCaptureAdapter,
    WindowsDialogAdapter,
    WindowsHardwareProbeAdapter,
    WindowsOcrAdapter,
    WindowsSecretStoreAdapter,
    WindowsServiceManagerAdapter,
)

CanonicalOs = Literal["darwin", "windows", "linux"]


def current_os(platform_name: str | None = None) -> CanonicalOs:
    """Normalize ``sys.platform`` (or an override) to ``darwin``, ``windows``, or ``linux``."""
    raw = (platform_name if platform_name is not None else sys.platform).strip().lower()
    if raw.startswith("darwin") or raw == "macos":
        return "darwin"
    if raw.startswith("win") or raw in {"cygwin", "msys"}:
        return "windows"
    if raw.startswith("linux"):
        return "linux"
    raise PlatformNotSupportedError(
        f"Unsupported operating system {raw!r}; Lavania supports darwin, windows, and linux."
    )


def get_capture_adapter(os_name: str | None = None) -> CaptureAdapter:
    """Return the :class:`CaptureAdapter` implementation for the target OS."""
    target = current_os(os_name)
    if target == "darwin":
        return MacCaptureAdapter()
    if target == "windows":
        return WindowsCaptureAdapter()
    return LinuxCaptureAdapter()


def get_ocr_adapter(os_name: str | None = None) -> OcrAdapter:
    """Return the :class:`OcrAdapter` implementation for the target OS."""
    target = current_os(os_name)
    if target == "darwin":
        return MacOcrAdapter()
    if target == "windows":
        return WindowsOcrAdapter()
    return LinuxOcrAdapter()


def get_secret_store_adapter(
    os_name: str | None = None,
    *,
    service: str = KEYCHAIN_SERVICE,
) -> SecretStoreAdapter:
    """Return the :class:`SecretStoreAdapter` implementation for the target OS."""
    target = current_os(os_name)
    if target == "darwin":
        return MacKeychainSecretStore(service=service)
    if target == "windows":
        return WindowsSecretStoreAdapter()
    return LinuxSecretStoreAdapter()


get_secret_store = get_secret_store_adapter


def get_service_manager_adapter(
    os_name: str | None = None,
    *,
    label: str = "com.lavania.daemon",
) -> ServiceManagerAdapter:
    """Return the :class:`ServiceManagerAdapter` implementation for the target OS."""
    target = current_os(os_name)
    if target == "darwin":
        return MacLaunchAgentServiceManager(label=label)
    if target == "windows":
        return WindowsServiceManagerAdapter(label=label)
    return LinuxServiceManagerAdapter(label=label)


def get_hardware_probe_adapter(os_name: str | None = None) -> HardwareProbeAdapter:
    """Return the :class:`HardwareProbeAdapter` implementation for the target OS.

    Lazy-imports ``lavania.platform.macos.hardware.MacHardwareProbeAdapter`` on
    macOS so the hardware probe module remains decoupled from core platform imports.
    """
    target = current_os(os_name)
    if target == "darwin":
        try:
            from .macos.hardware import MacHardwareProbeAdapter
        except ModuleNotFoundError as exc:
            raise PlatformNotSupportedError(
                "macOS hardware probe adapter is not available in this build."
            ) from exc
        return MacHardwareProbeAdapter()
    if target == "windows":
        return WindowsHardwareProbeAdapter()
    return LinuxHardwareProbeAdapter()


def get_dialog_adapter(os_name: str | None = None) -> DialogAdapter:
    """Return the :class:`DialogAdapter` implementation for the target OS."""
    target = current_os(os_name)
    if target == "darwin":
        return MacDialogAdapter()
    if target == "windows":
        return WindowsDialogAdapter()
    return LinuxDialogAdapter()


def get_calendar_adapter(os_name: str | None = None) -> CalendarAdapter:
    """Return the :class:`CalendarAdapter` implementation for the target OS.

    Lazy-imports ``lavania.platform.macos.calendar.MacCalendarAdapter`` on
    macOS so the calendar adapter remains decoupled from core platform imports.
    """
    target = current_os(os_name)
    if target == "darwin":
        try:
            from .macos.calendar import MacCalendarAdapter
        except ModuleNotFoundError as exc:
            raise PlatformNotSupportedError(
                "macOS calendar adapter is not available in this build."
            ) from exc
        return MacCalendarAdapter()
    if target == "windows":
        return WindowsCalendarAdapter()
    return LinuxCalendarAdapter()
