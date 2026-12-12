"""macOS capture, screen-recording TCC, and screen-lock probes.

Isolates all macOS-only framework imports and native system probes
(CoreGraphics via ctypes, Quartz session dictionary, ``ioreg``, and the Swift
``lavania-ax-helper`` / ``lavania-ax-watcher`` binaries) behind the
:class:`CaptureAdapter` protocol.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import datetime
import platform
import re
import subprocess
import sys
from collections.abc import Callable, Iterator
from typing import Any

from ...logger import get
from ..wire import WIRE_SCHEMA_VERSION, CaptureEvent

logger = get("lavania.platform.macos.capture")

_LOCK_VALUE = r"(Yes|No|true|false|1|0)"
_IOREG_CONSOLE_LOCK = re.compile(
    rf'"IOConsoleLocked"\s*=\s*{_LOCK_VALUE}\b',
    re.IGNORECASE,
)
_IOREG_SESSION_BLOCK = re.compile(r"\{([^{}]*)\}")
_IOREG_ON_CONSOLE = re.compile(rf'"kCGSSessionOnConsoleKey"\s*=\s*{_LOCK_VALUE}\b', re.I)
_IOREG_SESSION_LOCK = re.compile(rf'"CGSSessionScreenIsLocked"\s*=\s*{_LOCK_VALUE}\b', re.I)


def _lock_value(value: str) -> bool:
    return value.lower() in {"yes", "true", "1"}


# --------------------------------------------------------------------------- #
# CoreGraphics Screen-Recording (kTCCServiceScreenCapture)
# --------------------------------------------------------------------------- #
def load_coregraphics() -> ctypes.CDLL | None:
    """Resolve macOS CoreGraphics via ctypes for screen-recording TCC checks.

    Returns ``None`` on non-Darwin hosts or if CoreGraphics cannot be loaded.
    """
    if sys.platform != "darwin":
        return None
    try:
        path = (
            ctypes.util.find_library("CoreGraphics")
            or "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"
        )
        lib = ctypes.CDLL(path)
        lib.CGPreflightScreenCaptureAccess.restype = ctypes.c_bool
        lib.CGRequestScreenCaptureAccess.restype = ctypes.c_bool
        return lib
    except Exception as exc:  # noqa: BLE001 — surfaced as denied on macOS
        logger.debug("CoreGraphics unavailable for screen-recording check: %s", exc)
        return None


def has_screen_recording(lib: ctypes.CDLL | None = None) -> bool:
    """Whether Screen Recording is granted (fail-closed on macOS)."""
    resolved = lib if lib is not None else load_coregraphics()
    if resolved is None:
        return sys.platform != "darwin"
    try:
        return bool(resolved.CGPreflightScreenCaptureAccess())
    except Exception as exc:  # noqa: BLE001
        logger.debug("CGPreflightScreenCaptureAccess failed: %s", exc)
        return sys.platform != "darwin"


def request_screen_recording(lib: ctypes.CDLL | None = None) -> bool:
    """Register this process in Screen Recording settings and prompt the user."""
    resolved = lib if lib is not None else load_coregraphics()
    if resolved is None:
        return sys.platform != "darwin"
    try:
        granted = bool(resolved.CGRequestScreenCaptureAccess())
        if granted:
            logger.info("Screen Recording permission granted")
        else:
            logger.warning(
                "Screen Recording NOT granted — screenshots will be wallpaper-only until "
                "the user enables 'Lavania Backend' under System Settings -> Privacy & Security "
                "-> Screen Recording, then restarts Lavania"
            )
        return granted
    except Exception as exc:  # noqa: BLE001
        logger.debug("CGRequestScreenCaptureAccess failed: %s", exc)
        return False


# --------------------------------------------------------------------------- #
# Quartz + ioreg lock-screen probes (fail-closed)
# --------------------------------------------------------------------------- #
def quartz_screen_is_locked() -> bool | None:
    """Read ``CGSSessionScreenIsLocked`` via Quartz (pyobjc).

    Returns the boolean lock state, or ``None`` when Quartz is unavailable or
    the session dictionary does not carry the key.
    """
    try:
        from Quartz import CGSessionCopyCurrentDictionary
    except Exception:  # noqa: BLE001 — pyobjc not present (e.g. Linux CI / minimal venv)
        return None
    try:
        session = CGSessionCopyCurrentDictionary()
        if not session:
            return None
        if "CGSSessionScreenIsLocked" not in session:
            return None
        return bool(session["CGSSessionScreenIsLocked"])
    except Exception as exc:  # noqa: BLE001
        logger.debug("Quartz lock probe failed: %s", exc)
        return None


def ioreg_says_locked(
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> bool | None:
    """Subprocess fallback: read explicit console/session lock flags from ``ioreg``."""
    run_cmd = runner or subprocess.run
    try:
        out = run_cmd(
            ["/usr/sbin/ioreg", "-n", "Root", "-d", "1"],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
    except Exception as exc:  # noqa: BLE001 — not macOS, no ioreg, timeout, etc.
        logger.debug("ioreg lock probe unavailable: %s", exc)
        return None
    if out.returncode != 0:
        return None
    console = _IOREG_CONSOLE_LOCK.search(out.stdout)
    if console is not None:
        return _lock_value(console.group(1))

    active_values: list[bool] = []
    for block in _IOREG_SESSION_BLOCK.findall(out.stdout):
        on_console = _IOREG_ON_CONSOLE.search(block)
        if on_console is None or not _lock_value(on_console.group(1)):
            continue
        locked = _IOREG_SESSION_LOCK.search(block)
        if locked is not None:
            active_values.append(_lock_value(locked.group(1)))
    if not active_values:
        return None
    return any(active_values)


def is_screen_locked() -> bool:
    """Return True when the macOS screen is locked, asleep, or state is unknown."""
    try:
        quartz = quartz_screen_is_locked()
        if quartz is not None:
            return quartz
        ioreg = ioreg_says_locked()
        if ioreg is not None:
            return ioreg
    except Exception as exc:  # noqa: BLE001
        logger.warning("lock detection errored; suppressing capture: %s", exc)
    return True


# --------------------------------------------------------------------------- #
# System Events foreground window metadata & bounds probes (macOS)
# --------------------------------------------------------------------------- #
_ACTIVE_WINDOW_SCRIPT = """
tell application "System Events"
    set frontProc to first application process whose frontmost is true
    set appName to name of frontProc
    try
        set bundleId to bundle identifier of frontProc
    on error
        set bundleId to ""
    end try
    try
        set winTitle to name of front window of frontProc
    on error
        set winTitle to ""
    end try
    return appName & "\\n" & winTitle & "\\n" & bundleId
end tell
"""

_WINDOW_BOUNDS_SCRIPT = """
tell application "System Events"
    set frontProc to first application process whose frontmost is true
    try
        set win to front window of frontProc
        set pos to position of win
        set sz to size of win
        return (item 1 of pos as string) & "," & (item 2 of pos as string) & "," & (item 1 of sz as string) & "," & (item 2 of sz as string)
    on error
        return ""
    end try
end tell
"""


def query_active_window(
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[str, str, str] | None:
    """Query frontmost ``(app_name, title, bundle_id)`` via macOS System Events."""
    if platform.system() != "Darwin":
        return None
    run_cmd = runner or subprocess.run
    try:
        proc = run_cmd(
            ["osascript", "-e", _ACTIVE_WINDOW_SCRIPT],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        logger.warning("macOS active window probe failed: %s", exc)
        return None
    if proc.returncode != 0:
        logger.debug(
            "macOS active window probe rc=%d stderr=%s",
            proc.returncode,
            proc.stderr.strip()[:200],
        )
        return None
    parts = proc.stdout.strip().split("\n")
    return (
        parts[0] if len(parts) > 0 else "",
        parts[1] if len(parts) > 1 else "",
        parts[2] if len(parts) > 2 else "",
    )


def query_focused_window_bounds(
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> tuple[int, int, int, int] | None:
    """Query focused window ``(x, y, w, h)`` bounds via macOS System Events."""
    run_cmd = runner or subprocess.run
    try:
        proc = run_cmd(
            ["osascript", "-e", _WINDOW_BOUNDS_SCRIPT],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    parts = proc.stdout.strip().split(",")
    if len(parts) != 4:
        return None
    try:
        return (
            int(float(parts[0])),
            int(float(parts[1])),
            int(float(parts[2])),
            int(float(parts[3])),
        )
    except (ValueError, TypeError):
        return None


def _ax_payload_to_event(raw_json: dict[str, Any], *, platform_id: str) -> CaptureEvent | None:
    """Convert an ``AXProvider`` raw JSON tree into a wire-v1 :class:`CaptureEvent`."""
    apps = raw_json.get("apps")
    if not isinstance(apps, list) or not apps:
        return None
    front = next((a for a in apps if isinstance(a, dict) and a.get("is_frontmost")), None)
    if front is None:
        front = next((a for a in apps if isinstance(a, dict)), None)
    if front is None:
        return None

    windows = front.get("windows") or []
    focused_win = next((w for w in windows if isinstance(w, dict) and w.get("focused")), None)
    if focused_win is None and windows and isinstance(windows[0], dict):
        focused_win = windows[0]
    window_title = str((focused_win or {}).get("title") or "")

    focused_el = front.get("focused_element")
    is_secure = False
    focused_text: str | None = None
    if isinstance(focused_el, dict):
        subrole = str(focused_el.get("subrole") or "").strip()
        role = str(focused_el.get("role") or "").strip()
        value = focused_el.get("value")
        is_secure = subrole == "AXSecureTextField" or (
            role == "AXTextField" and value == "[REDACTED]"
        )
        if not is_secure and isinstance(value, str):
            focused_text = value

    visible_parts: list[str] = []
    if not is_secure and isinstance(focused_win, dict):
        for el in focused_win.get("elements") or []:
            if isinstance(el, dict):
                val = el.get("value") or el.get("title")
                if isinstance(val, str) and val.strip():
                    visible_parts.append(val.strip())
    visible_text = "\n".join(visible_parts)

    captured_at = str(
        raw_json.get("timestamp") or datetime.datetime.now(datetime.UTC).astimezone().isoformat()
    )
    app_id_raw = front.get("bundle_id")
    url_raw = (focused_win or {}).get("url")
    return CaptureEvent(
        schema_version=WIRE_SCHEMA_VERSION,
        event_type="periodic_snapshot",
        captured_at=captured_at,
        platform=platform_id,
        app_id=str(app_id_raw) if app_id_raw is not None else None,
        app_name=str(front.get("name") or ""),
        window_title=window_title,
        is_secure_input=is_secure,
        url=str(url_raw) if url_raw is not None else None,
        focused_text=focused_text,
        visible_text=visible_text,
        needs_ocr_fallback=not is_secure and not visible_text,
    )


class MacCaptureAdapter:
    """macOS production implementation of :class:`CaptureAdapter`."""

    def platform_id(self) -> str:
        arch = platform.machine().lower() or "arm64"
        return f"darwin-{arch}"

    def has_accessibility_permission(self, *, refresh: bool = False) -> bool:
        from ...capture import ax_capture

        return ax_capture.ax_trusted(refresh=refresh)

    def request_accessibility_permission(self) -> bool:
        from ...capture import ax_capture

        return ax_capture.request_accessibility_permission()

    def has_screen_recording_permission(self) -> bool:
        return has_screen_recording()

    def request_screen_recording_permission(self) -> bool:
        return request_screen_recording()

    def is_screen_locked(self) -> bool:
        return is_screen_locked()

    def capture_frontmost(self, *, focused_window_only: bool = True) -> CaptureEvent | None:
        from ...capture import ax_capture

        provider = ax_capture.AXProvider()
        if not provider.available:
            return None
        result = provider.capture_frontmost(focused_window_only=focused_window_only)
        if result is None or not isinstance(result.raw_json, dict):
            return None
        return _ax_payload_to_event(result.raw_json, platform_id=self.platform_id())

    def stream_events(self) -> Iterator[CaptureEvent]:
        from ...capture import watcher

        binary = watcher._resolve_watcher_path()
        if binary is None:
            return
        proc = subprocess.Popen(
            [str(binary)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        try:
            if proc.stdout is None:
                return
            for line in proc.stdout:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    yield CaptureEvent.from_ndjson(stripped)
                except ValueError:
                    logger.debug("Skipping non-wire-v1 watcher line")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
