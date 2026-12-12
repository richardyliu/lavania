"""macOS production platform adapters.

NOTE: ``hardware.py`` is intentionally NOT eagerly imported here so that the
hardware probe module remains decoupled and lazily loaded via
:mod:`lavania.platform.registry`.
"""

from __future__ import annotations

from .calendar import MacCalendarAdapter
from .capture import MacCaptureAdapter
from .dialogs import MacDialogAdapter
from .ocr import MacOcrAdapter
from .secrets import MacKeychainSecretStore
from .service import MacLaunchAgentServiceManager

__all__ = [
    "MacCalendarAdapter",
    "MacCaptureAdapter",
    "MacDialogAdapter",
    "MacKeychainSecretStore",
    "MacLaunchAgentServiceManager",
    "MacOcrAdapter",
]
