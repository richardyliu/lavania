"""Cross-platform OS adapter protocols, wire schema, and factories for Lavania."""

from __future__ import annotations

from .errors import PlatformNotSupportedError
from .protocols import (
    CalendarAdapter,
    CaptureAdapter,
    DialogAdapter,
    HardwareProbeAdapter,
    MemoryPressureLevel,
    OcrAdapter,
    OcrDetailedResult,
    PermissionDialogAction,
    SecretStoreAdapter,
    ServiceManagerAdapter,
)
from .registry import (
    CanonicalOs,
    current_os,
    get_calendar_adapter,
    get_capture_adapter,
    get_dialog_adapter,
    get_hardware_probe_adapter,
    get_ocr_adapter,
    get_secret_store,
    get_secret_store_adapter,
    get_service_manager_adapter,
)
from .secrets import MemorySecretStore
from .wire import WIRE_SCHEMA_VERSION, CaptureEvent, iter_ndjson_events

__all__ = [
    "WIRE_SCHEMA_VERSION",
    "CalendarAdapter",
    "CanonicalOs",
    "CaptureAdapter",
    "CaptureEvent",
    "DialogAdapter",
    "HardwareProbeAdapter",
    "MemoryPressureLevel",
    "MemorySecretStore",
    "OcrAdapter",
    "OcrDetailedResult",
    "PermissionDialogAction",
    "PlatformNotSupportedError",
    "SecretStoreAdapter",
    "ServiceManagerAdapter",
    "current_os",
    "get_calendar_adapter",
    "get_capture_adapter",
    "get_dialog_adapter",
    "get_hardware_probe_adapter",
    "get_ocr_adapter",
    "get_secret_store",
    "get_secret_store_adapter",
    "get_service_manager_adapter",
    "iter_ndjson_events",
]
