"""macOS production platform adapters.

NOTE: ``hardware.py`` is intentionally NOT eagerly imported here so that the
hardware probe module remains decoupled and lazily loaded via
:mod:`lavania.platform.registry`.
"""

from __future__ import annotations

from .capture import MacCaptureAdapter
from .ocr import MacOcrAdapter
from .secrets import MacKeychainSecretStore
from .service import MacLaunchAgentServiceManager

__all__ = [
    "MacCaptureAdapter",
    "MacKeychainSecretStore",
    "MacLaunchAgentServiceManager",
    "MacOcrAdapter",
]
