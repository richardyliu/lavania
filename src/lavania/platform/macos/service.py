"""macOS LaunchAgent service manager isolating all ``launchctl`` invocations."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def launchctl_print(target: str, *, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    """Run ``launchctl print <target>`` and return the completed process."""
    return subprocess.run(
        ["launchctl", "print", target],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def launchctl_bootstrap(
    domain: str, plist: Path | str, *, timeout: float = 30.0
) -> subprocess.CompletedProcess[str]:
    """Run ``launchctl bootstrap <domain> <plist>`` and return the completed process."""
    return subprocess.run(
        ["launchctl", "bootstrap", domain, str(plist)],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def launchctl_kickstart(
    target: str, *, kill: bool = False, timeout: float = 30.0
) -> subprocess.CompletedProcess[str]:
    """Run ``launchctl kickstart [-k] <target>`` and return the completed process."""
    command = ["launchctl", "kickstart"]
    if kill:
        command.append("-k")
    command.append(target)
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def launchctl_bootout(target: str, *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    """Run ``launchctl bootout <target>`` and return the completed process."""
    return subprocess.run(
        ["launchctl", "bootout", target],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


class MacLaunchAgentServiceManager:
    """macOS LaunchAgent implementation of :class:`ServiceManagerAdapter`."""

    def __init__(self, label: str = "com.lavania.daemon") -> None:
        if not isinstance(label, str) or not label.strip():
            raise ValueError("LaunchAgent label must be a non-empty string")
        self._label = label

    def service_label(self) -> str:
        return self._label

    def _gui_target(self) -> str:
        return f"gui/{os.getuid()}/{self._label}"

    def is_loaded(self) -> bool:
        try:
            result = launchctl_print(self._gui_target(), timeout=10.0)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0

    def install(self, binary: str) -> Path:
        from ... import launchagent

        return launchagent.install(binary)

    def uninstall(self) -> None:
        from ... import launchagent

        launchagent.uninstall()

    def start(self) -> bool:
        try:
            result = launchctl_kickstart(self._gui_target(), kill=False)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0

    def stop(self) -> bool:
        try:
            result = launchctl_bootout(self._gui_target())
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0

    def restart(self) -> bool:
        try:
            result = launchctl_kickstart(self._gui_target(), kill=True)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0
