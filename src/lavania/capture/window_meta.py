"""Foreground app / window metadata probe (delegated to platform adapter layer).

Extracted from Einsia-Partner's capture_service.get_active_window_macos().
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass

from ..platform.macos import capture as mac_capture


@dataclass
class WindowMeta:
    app_name: str = ""
    title: str = ""
    bundle_id: str = ""


def active_window() -> WindowMeta:
    info = mac_capture.query_active_window(runner=subprocess.run)
    if info is None:
        return WindowMeta()
    return WindowMeta(app_name=info[0], title=info[1], bundle_id=info[2])
