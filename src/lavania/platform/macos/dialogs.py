"""macOS native interactive dialog, notification, and System Settings adapter.

Isolates all AppleScript / ``osascript`` UI prompts and ``open`` System
Settings invocations behind the :class:`DialogAdapter` protocol.
"""

from __future__ import annotations

import shutil
import subprocess
import sys

from ..protocols import PermissionDialogAction

_CONFIRM_SCRIPT = """
on run argv
    set dialogTitle to item 1 of argv
    set dialogMessage to item 2 of argv
    set actionLabel to item 3 of argv
    tell current application to activate
    try
        set chosen to button returned of (display dialog dialogMessage with title dialogTitle buttons {"Cancel", actionLabel} default button actionLabel cancel button "Cancel" with icon note)
        return chosen
    on error number -128
        return "Cancel"
    end try
end run
"""

_WAIT_SCRIPT = """
on run argv
    set dialogTitle to item 1 of argv
    set dialogMessage to item 2 of argv
    tell current application to activate
    try
        set chosen to button returned of (display dialog dialogMessage with title dialogTitle buttons {"Cancel", "Open Settings", "Check Again"} default button "Check Again" cancel button "Cancel" with icon caution)
        return chosen
    on error number -128
        return "Cancel"
    end try
end run
"""

_NOTIFICATION_SCRIPT = """
on run argv
    display notification (item 2 of argv) with title (item 1 of argv)
    return "Notified"
end run
"""

_CHOOSE_IMPORT_SOURCES_SCRIPT = """
on run argv
    set sourceChoices to items 2 thru -1 of argv
    tell current application to activate
    try
        set chosen to choose from list sourceChoices with title (item 1 of argv) with prompt "Choose any sources to import. You can skip this and import later." default items {item 1 of sourceChoices} OK button name "Continue" cancel button name "Not Now" with multiple selections allowed
        if chosen is false then return ""
        set AppleScript's text item delimiters to linefeed
        return chosen as text
    on error number -128
        return ""
    end try
end run
"""

_CHOOSE_FOLDER_SCRIPT = """
on run argv
    tell current application to activate
    try
        set chosen to choose folder with prompt (item 1 of argv)
        return POSIX path of chosen
    on error number -128
        return ""
    end try
end run
"""


class MacDialogAdapter:
    """macOS production implementation of :class:`DialogAdapter`."""

    def is_available(self) -> bool:
        return sys.platform == "darwin" and shutil.which("osascript") is not None

    def _run_osascript(self, script: str, *args: str, timeout: float | None = None) -> str | None:
        if not self.is_available():
            return None
        try:
            result = subprocess.run(
                ["osascript", "-e", script, *args],
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode != 0:
            return None
        return result.stdout.strip()

    def confirm(
        self,
        *,
        title: str,
        message: str,
        action: str,
        timeout: float = 300.0,
    ) -> bool | None:
        result = self._run_osascript(_CONFIRM_SCRIPT, title, message, action, timeout=timeout)
        if result is None:
            return None
        return result == action

    def wait_for_permission(
        self,
        *,
        title: str,
        message: str,
        timeout: float = 300.0,
    ) -> PermissionDialogAction | None:
        result = self._run_osascript(_WAIT_SCRIPT, title, message, timeout=timeout)
        if result is None:
            return None
        if result == "Open Settings":
            return "open_settings"
        if result == "Check Again":
            return "check_again"
        return "cancel"

    def choose_import_sources(
        self,
        *,
        title: str,
        choices: list[str],
        timeout: float = 300.0,
    ) -> list[str] | None:
        if not choices:
            return []
        result = self._run_osascript(
            _CHOOSE_IMPORT_SOURCES_SCRIPT,
            title,
            *choices,
            timeout=timeout,
        )
        if result is None:
            return None
        return [item for item in result.splitlines() if item in choices]

    def choose_folder(
        self,
        *,
        prompt: str,
        timeout: float = 300.0,
    ) -> str | None:
        return self._run_osascript(_CHOOSE_FOLDER_SCRIPT, prompt, timeout=timeout)

    def notify(
        self,
        *,
        title: str,
        message: str,
        timeout: float = 5.0,
    ) -> bool:
        return (
            self._run_osascript(_NOTIFICATION_SCRIPT, title, message, timeout=timeout) is not None
        )

    def open_privacy_settings(self, pane: str) -> bool:
        if sys.platform != "darwin":
            return False
        try:
            result = subprocess.run(
                ["open", f"x-apple.systempreferences:com.apple.preference.security?{pane}"],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            return False
        return result.returncode == 0
