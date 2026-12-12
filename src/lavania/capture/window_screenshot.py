"""Focused window screenshot via platform window-bounds probe + mss."""

from __future__ import annotations

import io
import subprocess
from dataclasses import dataclass

from PIL import Image

from ..platform.macos import capture as mac_capture

try:
    import mss
except ImportError:
    mss = None  # type: ignore[assignment]


@dataclass
class WindowBounds:
    x: int
    y: int
    w: int
    h: int


_BOUNDS_SCRIPT = mac_capture._WINDOW_BOUNDS_SCRIPT


def get_focused_window_bounds() -> WindowBounds | None:
    bounds = mac_capture.query_focused_window_bounds(runner=subprocess.run)
    if bounds is None:
        return None
    return WindowBounds(x=bounds[0], y=bounds[1], w=bounds[2], h=bounds[3])


def grab_focused_window() -> Image.Image | None:
    if mss is None:
        return None
    bounds = get_focused_window_bounds()
    if bounds is None:
        return None
    try:
        with mss.mss() as sct:
            raw = sct.grab(
                {
                    "left": bounds.x,
                    "top": bounds.y,
                    "width": bounds.w,
                    "height": bounds.h,
                }
            )
            return Image.frombytes("RGB", raw.size, raw.rgb)
    except Exception:
        return None


def pil_to_jpeg_bytes(pil_img: Image.Image, quality: int = 85) -> bytes:
    buf = io.BytesIO()
    pil_img.save(buf, format="JPEG", quality=quality, optimize=True)
    return buf.getvalue()
