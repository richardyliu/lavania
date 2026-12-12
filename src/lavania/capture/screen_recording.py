"""Screen-Recording permission helpers (delegated to platform adapter layer).

Without this permission, screenshot APIs on macOS silently return ONLY the
desktop wallpaper — every other app's window is blanked by the OS — so a daemon
that captures screenshots stores useless wallpaper frames. A launchd background
process calling the capture API never gets prompted, so the permission must be
*requested* (which also registers the binary, here ``Lavania Backend``, in the
Screen Recording list so the user can toggle it on). Only explicit
onboarding/setup actions call the request function; ordinary Runtime startup
uses the preflight check only.

Native framework loading lives exclusively in
:mod:`lavania.platform.macos.capture`. Non-Darwin hosts treat the permission as
not applicable. On macOS, an unresolvable native probe fails closed so
onboarding can never claim a permission it did not actually prove.
"""

from __future__ import annotations

import ctypes
import sys

from ..logger import get
from ..platform.macos import capture as mac_capture

logger = get("lavania.capture.screen_recording")

_cg: ctypes.CDLL | None = None
_resolved = False


def _coregraphics() -> ctypes.CDLL | None:
    global _cg, _resolved
    if _resolved:
        return _cg
    _resolved = True
    _cg = mac_capture.load_coregraphics()
    return _cg


def has_screen_recording() -> bool:
    """Whether Screen Recording is granted (fail-closed on macOS)."""
    lib = _coregraphics()
    if lib is None:
        return sys.platform != "darwin"
    return mac_capture.has_screen_recording(lib)


def request_screen_recording() -> bool:
    """Register this process (``Lavania Backend``) in the Screen Recording list + prompt.

    Returns whether access is granted *now* (usually False on first call — the user
    still has to flip the toggle, but the binary now appears in System Settings).
    This may show a system dialog and must only be called after an explicit
    user-facing confirmation, never during ordinary Runtime startup.
    """
    lib = _coregraphics()
    if lib is None:
        return sys.platform != "darwin"
    return mac_capture.request_screen_recording(lib)
