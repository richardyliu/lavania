"""Screen-state privacy signals for the capture layer.

Two read-only probes the scheduler consults at capture time to honour the
privacy guardrails (spec E7):

* :func:`is_screen_locked` — is the login/lock screen up (or the machine
  asleep)? When True the scheduler skips the whole capture — nothing should be
  collected behind the lock screen.
* :func:`is_secure_input_active` — is the currently focused element a secure
  text field (a password box)? When True the scheduler skips the screenshot AND
  AX collection for that window so a password (or the screen around it) never
  lands in the buffer.

Both are deliberately small, side-effect-free, and privacy-conservative. Lock
detection is **fail-CLOSED** — an error / "don't know" is treated as locked.
Secure-input detection likewise lets a positive "looks secure" signal win. A
missed frame is recoverable; buffering a lock screen or password is not.

Platform-specific session/registry probes are delegated to
:mod:`lavania.platform.macos.capture`, while keeping
:func:`_quartz_screen_is_locked` and :func:`_ioreg_says_locked` as
monkeypatchable seams for unit tests.
"""

from __future__ import annotations

import subprocess
from typing import Any

from ..logger import get
from ..platform.macos import capture as mac_capture

logger = get("lavania.capture.screen_state")

_SECURE_TEXT_SUBROLE = "AXSecureTextField"
_SECURE_TEXT_ROLE = "AXTextField"


# --------------------------------------------------------------------------- #
# Lock / sleep detection (fail-closed)
# --------------------------------------------------------------------------- #
def _quartz_screen_is_locked() -> bool | None:
    """Delegate session-lock check to the macOS platform capture adapter."""
    return mac_capture.quartz_screen_is_locked()


def _ioreg_says_locked() -> bool | None:
    """Delegate console-lock subprocess fallback to the macOS platform capture adapter."""
    return mac_capture.ioreg_says_locked(runner=subprocess.run)


def is_screen_locked() -> bool:
    """True when the screen is locked, asleep, or cannot be established.

    Delegates through the platform lock probes. If neither yields a definite
    answer, returns True (fail-closed) so a broken probe cannot collect private
    lock-screen context. Never raises.
    """
    try:
        quartz = _quartz_screen_is_locked()
        if quartz is not None:
            return quartz
        ioreg = _ioreg_says_locked()
        if ioreg is not None:
            return ioreg
    except Exception as exc:  # noqa: BLE001 — fail-closed belt-and-suspenders
        logger.warning("lock detection errored; suppressing capture: %s", exc)
    return True


# --------------------------------------------------------------------------- #
# Secure-input (password box) detection (fail-conservative)
# --------------------------------------------------------------------------- #
def _focused_element_from_capture(out: dict[str, Any]) -> dict[str, Any] | None:
    """The OS-reported focused element from a built capture's ax_tree.

    Reads the frontmost app's ``focused_element`` (the AX helper emits a compact
    ``{role, subrole, ...}`` dict — secure fields are role ``AXTextField`` +
    subrole ``AXSecureTextField``). Returns ``None`` when the capture has no
    ax_tree / no frontmost app / no focused element.
    """
    ax_tree = out.get("ax_tree")
    if not isinstance(ax_tree, dict):
        return None
    apps = ax_tree.get("apps") or []
    if not isinstance(apps, list):
        return None
    front = next(
        (a for a in apps if isinstance(a, dict) and a.get("is_frontmost")),
        None,
    )
    if front is None:
        front = next((a for a in apps if isinstance(a, dict)), None)
    if front is None:
        return None
    fe = front.get("focused_element")
    return fe if isinstance(fe, dict) else None


def is_secure_input_active(out: dict[str, Any]) -> bool:
    """True when the focused element of ``out`` is a secure text field.

    Reads the (already-captured, read-only) AX info on the built capture dict.
    **Fail-conservative**: if the role/subrole markers say "secure", suppress —
    but a probe error returns ``False`` (we have nothing concrete to suppress)
    rather than raising; the suppression only fires on a positive signal. Never
    raises.
    """
    try:
        fe = _focused_element_from_capture(out)
        if not fe:
            return False
        subrole = (fe.get("subrole") or "").strip()
        role = (fe.get("role") or "").strip()
        if subrole == _SECURE_TEXT_SUBROLE:
            return True
        # Conservative belt: some helpers report only the redaction marker / a
        # secure role without the subrole. A redacted value on an editable text
        # field is the strongest "this is a password box" signal we have.
        if role == _SECURE_TEXT_ROLE and (fe.get("value") or "") == "[REDACTED]":
            return True
    except Exception as exc:  # noqa: BLE001
        logger.debug("secure-input probe errored: %s", exc)
    return False
