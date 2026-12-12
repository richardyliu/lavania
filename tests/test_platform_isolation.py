"""Platform isolation gate and cross-platform adapter unit tests (WP-2).

Enforces two guarantees:
1. Static AST/regex audit over ALL ``src/lavania/**/*.py`` outside
   ``src/lavania/platform/macos/`` proving ZERO macOS framework imports and
   ZERO direct invocations of ``launchctl``, ``sysctl``, ``pmset``,
   ``/usr/bin/security``, ``/usr/sbin/ioreg``, or ``/System/Library/Frameworks/``.
2. Contract tests for the five platform ``Protocol`` interfaces, NDJSON Capture
   Wire Protocol v1, ``MemorySecretStore``, mocked ``MacKeychainSecretStore``,
   Windows/Linux ``PlatformNotSupportedError`` stubs, and Windows home-path
   scrubbing.
"""

from __future__ import annotations

import ast
import base64
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from lavania.platform import (
    WIRE_SCHEMA_VERSION,
    CaptureAdapter,
    CaptureEvent,
    DialogAdapter,
    HardwareProbeAdapter,
    MemorySecretStore,
    OcrAdapter,
    PlatformNotSupportedError,
    SecretStoreAdapter,
    ServiceManagerAdapter,
    current_os,
    get_capture_adapter,
    get_dialog_adapter,
    get_hardware_probe_adapter,
    get_ocr_adapter,
    get_secret_store_adapter,
    get_service_manager_adapter,
    iter_ndjson_events,
)
from lavania.platform.linux import (
    LinuxCaptureAdapter,
    LinuxDialogAdapter,
    LinuxHardwareProbeAdapter,
    LinuxOcrAdapter,
    LinuxSecretStoreAdapter,
    LinuxServiceManagerAdapter,
)
from lavania.platform.macos import (
    MacCaptureAdapter,
    MacDialogAdapter,
    MacKeychainSecretStore,
    MacLaunchAgentServiceManager,
    MacOcrAdapter,
)
from lavania.platform.windows import (
    WindowsCaptureAdapter,
    WindowsDialogAdapter,
    WindowsHardwareProbeAdapter,
    WindowsOcrAdapter,
    WindowsSecretStoreAdapter,
    WindowsServiceManagerAdapter,
)
from lavania.privacy import scrub

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_LAVANIA = REPO_ROOT / "src" / "lavania"
MACOS_PLATFORM_DIR = SRC_LAVANIA / "platform" / "macos"

FORBIDDEN_MACOS_FRAMEWORKS = frozenset(
    {
        "AppKit",
        "Foundation",
        "Quartz",
        "ApplicationServices",
        "CoreGraphics",
        "objc",
        "Cocoa",
    }
)
FORBIDDEN_MACOS_COMMANDS = frozenset(
    {
        "launchctl",
        "sysctl",
        "pmset",
        "osascript",
        "/usr/bin/security",
        "/usr/sbin/ioreg",
    }
)
FORBIDDEN_SUBSTRINGS = (
    "/System/Library/Frameworks/",
    "/usr/bin/security",
)
_SUBPROCESS_CALL_NAMES = frozenset(
    {
        "run",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "system",
        "popen",
    }
)
_SHELL_CMD_REGEX = re.compile(
    r"(?:^|[\s;&|])(?:/usr/bin/security|/usr/sbin/ioreg|launchctl|sysctl|pmset|osascript)\b"
)


def _extract_first_command_token(node: ast.AST) -> str | None:
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        first = node.elts[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _scan_source_for_macos_leaks(source: str, label: str) -> list[str]:
    """Scan Python source code via AST + regex for macOS framework/tool leaks."""
    violations: list[str] = []
    tree = ast.parse(source, filename=label)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_pkg = alias.name.split(".")[0]
                if root_pkg in FORBIDDEN_MACOS_FRAMEWORKS:
                    violations.append(
                        f"{label}:{node.lineno}: forbidden macOS framework import {alias.name!r}"
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                root_pkg = node.module.split(".")[0]
                if root_pkg in FORBIDDEN_MACOS_FRAMEWORKS:
                    violations.append(
                        f"{label}:{node.lineno}: forbidden macOS framework import from {node.module!r}"
                    )
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                func_name = node.func.id

            # Catch dynamic library lookups for macOS frameworks.
            if func_name in {"find_library", "CDLL", "LoadLibrary"} and node.args:
                arg0 = node.args[0]
                if (
                    isinstance(arg0, ast.Constant)
                    and isinstance(arg0.value, str)
                    and (
                        arg0.value in FORBIDDEN_MACOS_FRAMEWORKS
                        or "/System/Library/Frameworks/" in arg0.value
                    )
                ):
                    violations.append(
                        f"{label}:{node.lineno}: forbidden macOS library load {arg0.value!r}"
                    )

            # Catch subprocess / os command invocations of macOS tools.
            if func_name in _SUBPROCESS_CALL_NAMES and node.args:
                cmd = _extract_first_command_token(node.args[0])
                if cmd is not None and (
                    cmd in FORBIDDEN_MACOS_COMMANDS or _SHELL_CMD_REGEX.search(cmd)
                ):
                    violations.append(
                        f"{label}:{node.lineno}: forbidden macOS command call {cmd!r}"
                    )
        elif isinstance(node, (ast.List, ast.Tuple)) and node.elts:
            first = node.elts[0]
            if (
                isinstance(first, ast.Constant)
                and isinstance(first.value, str)
                and first.value in FORBIDDEN_MACOS_COMMANDS
            ):
                violations.append(
                    f"{label}:{node.lineno}: forbidden macOS command list starting with {first.value!r}"
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for forbidden in FORBIDDEN_SUBSTRINGS:
                if forbidden in node.value:
                    violations.append(
                        f"{label}:{node.lineno}: forbidden macOS path literal {forbidden!r}"
                    )

    return violations


# --------------------------------------------------------------------------- #
# 1. Static Platform Isolation Gate
# --------------------------------------------------------------------------- #
def test_no_macos_apis_outside_platform_macos() -> None:
    """Every file under src/lavania/ outside platform/macos/ has zero macOS API leaks."""
    all_violations: list[str] = []
    scanned = 0
    for path in sorted(SRC_LAVANIA.rglob("*.py")):
        if MACOS_PLATFORM_DIR in path.parents:
            continue
        scanned += 1
        rel = str(path.relative_to(REPO_ROOT))
        source = path.read_text(encoding="utf-8")
        all_violations.extend(_scan_source_for_macos_leaks(source, rel))

    assert scanned > 50, f"Expected to scan full src/lavania tree, only scanned {scanned}"
    assert all_violations == [], "macOS platform isolation violations:\n" + "\n".join(
        f"  - {item}" for item in all_violations
    )


@pytest.mark.parametrize(
    "snippet",
    [
        "import AppKit\n",
        "from Quartz import CGSessionCopyCurrentDictionary\n",
        "import ctypes.util\nctypes.util.find_library('CoreGraphics')\n",
        "import subprocess\nsubprocess.run(['launchctl', 'print', 'gui/501/x'])\n",
        "import subprocess\nsubprocess.run(['sysctl', '-n', 'hw.memsize'])\n",
        "import subprocess\nsubprocess.run(['pmset', '-g', 'batt'])\n",
        "import subprocess\nsubprocess.run(['osascript', '-e', 'display dialog \"hi\"'])\n",
        "import subprocess\nsubprocess.run(['/usr/bin/security', 'find-generic-password'])\n",
        "PATH = '/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics'\n",
    ],
)
def test_static_isolation_scanner_catches_synthetic_leaks(snippet: str) -> None:
    """Meta-test proving the static gate catches every forbidden macOS pattern."""
    findings = _scan_source_for_macos_leaks(snippet, "synthetic.py")
    assert findings, f"Scanner failed to catch violation in:\n{snippet}"


def test_platform_macos_init_does_not_eagerly_import_hardware() -> None:
    """platform/macos/__init__.py must never eagerly import platform/macos/hardware.py."""
    init_source = (MACOS_PLATFORM_DIR / "__init__.py").read_text(encoding="utf-8")
    tree = ast.parse(init_source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "hardware" not in alias.name
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "") != "hardware"
            assert not (node.module or "").endswith(".hardware")
            for alias in node.names:
                assert alias.name != "hardware"


# --------------------------------------------------------------------------- #
# 2. Protocol Conformance & Registry
# --------------------------------------------------------------------------- #
def test_all_adapters_conform_to_runtime_protocols() -> None:
    assert isinstance(MacCaptureAdapter(), CaptureAdapter)
    assert isinstance(MacOcrAdapter(), OcrAdapter)
    assert isinstance(MacKeychainSecretStore(), SecretStoreAdapter)
    assert isinstance(MacLaunchAgentServiceManager(), ServiceManagerAdapter)
    assert isinstance(MacDialogAdapter(), DialogAdapter)
    assert isinstance(MemorySecretStore(), SecretStoreAdapter)

    assert isinstance(WindowsCaptureAdapter(), CaptureAdapter)
    assert isinstance(WindowsOcrAdapter(), OcrAdapter)
    assert isinstance(WindowsSecretStoreAdapter(), SecretStoreAdapter)
    assert isinstance(WindowsServiceManagerAdapter(), ServiceManagerAdapter)
    assert isinstance(WindowsHardwareProbeAdapter(), HardwareProbeAdapter)
    assert isinstance(WindowsDialogAdapter(), DialogAdapter)

    assert isinstance(LinuxCaptureAdapter(), CaptureAdapter)
    assert isinstance(LinuxOcrAdapter(), OcrAdapter)
    assert isinstance(LinuxSecretStoreAdapter(), SecretStoreAdapter)
    assert isinstance(LinuxServiceManagerAdapter(), ServiceManagerAdapter)
    assert isinstance(LinuxHardwareProbeAdapter(), HardwareProbeAdapter)
    assert isinstance(LinuxDialogAdapter(), DialogAdapter)


def test_registry_returns_os_specific_adapters() -> None:
    assert current_os("darwin") == "darwin"
    assert current_os("win32") == "windows"
    assert current_os("linux") == "linux"
    with pytest.raises(PlatformNotSupportedError):
        current_os("plan9")

    assert isinstance(get_capture_adapter("darwin"), MacCaptureAdapter)
    assert isinstance(get_capture_adapter("windows"), WindowsCaptureAdapter)
    assert isinstance(get_capture_adapter("linux"), LinuxCaptureAdapter)

    assert isinstance(get_ocr_adapter("darwin"), MacOcrAdapter)
    assert isinstance(get_ocr_adapter("windows"), WindowsOcrAdapter)
    assert isinstance(get_ocr_adapter("linux"), LinuxOcrAdapter)

    assert isinstance(get_secret_store_adapter("darwin"), MacKeychainSecretStore)
    assert isinstance(get_secret_store_adapter("windows"), WindowsSecretStoreAdapter)
    assert isinstance(get_secret_store_adapter("linux"), LinuxSecretStoreAdapter)

    assert isinstance(get_service_manager_adapter("darwin"), MacLaunchAgentServiceManager)
    assert isinstance(get_service_manager_adapter("windows"), WindowsServiceManagerAdapter)
    assert isinstance(get_service_manager_adapter("linux"), LinuxServiceManagerAdapter)

    assert isinstance(get_hardware_probe_adapter("windows"), WindowsHardwareProbeAdapter)
    assert isinstance(get_hardware_probe_adapter("linux"), LinuxHardwareProbeAdapter)

    assert isinstance(get_dialog_adapter("darwin"), MacDialogAdapter)
    assert isinstance(get_dialog_adapter("windows"), WindowsDialogAdapter)
    assert isinstance(get_dialog_adapter("linux"), LinuxDialogAdapter)


# --------------------------------------------------------------------------- #
# 3. NDJSON Capture Wire Protocol v1
# --------------------------------------------------------------------------- #
def test_capture_event_wire_v1_roundtrip() -> None:
    spec_payload = {
        "schema_version": 1,
        "event_type": "focus_changed",
        "captured_at": "2026-12-12T11:30:05.120-08:00",
        "platform": "darwin-arm64",
        "app_id": "com.tinyspeck.slackmacgap",
        "app_name": "Slack",
        "window_title": "#launch-planning",
        "is_secure_input": False,
        "url": None,
        "focused_text": "Target v1 release next Tuesday",
        "visible_text": "Line 1\nLine 2 with notes",
        "needs_ocr_fallback": False,
    }
    event = CaptureEvent.from_dict(spec_payload)
    assert event.schema_version == WIRE_SCHEMA_VERSION
    assert event.to_dict() == spec_payload

    encoded = event.to_ndjson()
    assert "\n" not in encoded
    decoded = CaptureEvent.from_ndjson(encoded + "\n")
    assert decoded == event

    stream = list(iter_ndjson_events(["", "   \n", encoded + "\n", encoded]))
    assert stream == [event, event]


def test_capture_event_wire_v1_validation_errors() -> None:
    with pytest.raises(ValueError, match="Unsupported capture wire schema_version"):
        CaptureEvent(
            schema_version=2,
            event_type="focus_changed",
            captured_at="2026-12-12T11:30:05Z",
            platform="darwin-arm64",
            app_name="Slack",
        )
    with pytest.raises(ValueError, match="empty NDJSON"):
        CaptureEvent.from_ndjson("   ")
    with pytest.raises(ValueError, match="Invalid NDJSON"):
        CaptureEvent.from_ndjson("{not-json")
    with pytest.raises(ValueError, match="JSON object"):
        CaptureEvent.from_ndjson("[1, 2, 3]")
    with pytest.raises(ValueError, match="missing required fields"):
        CaptureEvent.from_ndjson(json.dumps({"schema_version": 1}))


# --------------------------------------------------------------------------- #
# 4. MemorySecretStore
# --------------------------------------------------------------------------- #
def test_memory_secret_store_lifecycle() -> None:
    store = MemorySecretStore()
    assert store.get_secret("vault.fernet") is None
    assert store.delete_secret("vault.fernet") is False

    secret_bytes = b"\x00\x01\x02lavania-secret-key\xff"
    store.set_secret("vault.fernet", secret_bytes)
    assert store.get_secret("vault.fernet") == secret_bytes
    assert store.keys() == ["vault.fernet"]
    assert "lavania-secret-key" not in repr(store)

    calls = 0

    def _gen() -> bytes:
        nonlocal calls
        calls += 1
        return b"generated-hmac-key"

    assert store.get_or_create_secret("vault.hmac", _gen) == b"generated-hmac-key"
    assert store.get_or_create_secret("vault.hmac", _gen) == b"generated-hmac-key"
    assert calls == 1

    assert store.delete_secret("vault.fernet") is True
    assert store.get_secret("vault.fernet") is None
    store.clear()
    assert store.keys() == []

    with pytest.raises(ValueError):
        store.get_secret("")
    with pytest.raises(TypeError):
        store.set_secret("k", "not-bytes")  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# 5. Mocked MacKeychainSecretStore
# --------------------------------------------------------------------------- #
def test_mac_keychain_secret_store_mocked_crud(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_db: dict[tuple[str, str], str] = {}
    recorded_cmds: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(args))
        assert args[0] == "/usr/bin/security"
        verb = args[1]
        service = args[args.index("-s") + 1]
        account = args[args.index("-a") + 1]
        if verb == "add-generic-password":
            value = args[args.index("-w") + 1]
            fake_db[(service, account)] = value
            return subprocess.CompletedProcess(args, 0, "", "")
        if verb == "find-generic-password":
            if (service, account) not in fake_db:
                return subprocess.CompletedProcess(args, 44, "", "not found")
            return subprocess.CompletedProcess(args, 0, fake_db[(service, account)] + "\n", "")
        if verb == "delete-generic-password":
            if (service, account) not in fake_db:
                return subprocess.CompletedProcess(args, 44, "", "not found")
            del fake_db[(service, account)]
            return subprocess.CompletedProcess(args, 0, "", "")
        raise AssertionError(f"Unexpected security verb: {verb}")

    monkeypatch.setattr(subprocess, "run", fake_run)

    store = MacKeychainSecretStore()
    assert store.service == "com.lavania.vault"
    assert store.get_secret("fernet_key") is None

    raw_key = b"\x00\xfe\x10binary-vault-key-32bytes-exact!!"
    store.set_secret("fernet_key", raw_key)
    assert fake_db[("com.lavania.vault", "fernet_key")] == base64.b64encode(raw_key).decode("ascii")
    assert store.get_secret("fernet_key") == raw_key

    created_count = 0

    def _make_hmac() -> bytes:
        nonlocal created_count
        created_count += 1
        return b"hmac-key-bytes"

    assert store.get_or_create_secret("hmac_key", _make_hmac) == b"hmac-key-bytes"
    assert store.get_or_create_secret("hmac_key", _make_hmac) == b"hmac-key-bytes"
    assert created_count == 1

    assert store.delete_secret("fernet_key") is True
    assert store.delete_secret("fernet_key") is False
    assert store.get_secret("fernet_key") is None


def test_mac_keychain_secret_store_error_handling_never_leaks_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_payload = b"ultra-sensitive-key-material-do-not-leak"

    def fail_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 51, "stdout-noise", "stderr-noise")

    monkeypatch.setattr(subprocess, "run", fail_run)
    store = MacKeychainSecretStore()

    with pytest.raises(RuntimeError) as exc_info:
        store.set_secret("fernet_key", secret_payload)
    message = str(exc_info.value)
    assert "ultra-sensitive-key-material" not in message
    assert base64.b64encode(secret_payload).decode("ascii") not in message
    assert "exit code 51" in message

    def missing_bin(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("/usr/bin/security")

    monkeypatch.setattr(subprocess, "run", missing_bin)
    with pytest.raises(PlatformNotSupportedError, match="macOS Keychain"):
        store.get_secret("fernet_key")


# --------------------------------------------------------------------------- #
# 6. Windows & Linux Typed Stubs
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("adapter", "method_name", "args"),
    [
        # Windows stubs
        (WindowsCaptureAdapter(), "has_accessibility_permission", ()),
        (WindowsCaptureAdapter(), "request_accessibility_permission", ()),
        (WindowsCaptureAdapter(), "has_screen_recording_permission", ()),
        (WindowsCaptureAdapter(), "request_screen_recording_permission", ()),
        (WindowsCaptureAdapter(), "is_screen_locked", ()),
        (WindowsCaptureAdapter(), "capture_frontmost", ()),
        (WindowsCaptureAdapter(), "stream_events", ()),
        (WindowsOcrAdapter(), "backend_name", ()),
        (WindowsOcrAdapter(), "is_available", ()),
        (WindowsOcrAdapter(), "warm", ()),
        (WindowsOcrAdapter(), "recognize_detailed", (b"img",)),
        (WindowsOcrAdapter(), "recognize_text", (b"img",)),
        (WindowsSecretStoreAdapter(), "get_secret", ("k",)),
        (WindowsSecretStoreAdapter(), "set_secret", ("k", b"v")),
        (WindowsSecretStoreAdapter(), "delete_secret", ("k",)),
        (WindowsSecretStoreAdapter(), "get_or_create_secret", ("k", lambda: b"v")),
        (WindowsServiceManagerAdapter(), "is_loaded", ()),
        (WindowsServiceManagerAdapter(), "install", ("/bin/lavania",)),
        (WindowsServiceManagerAdapter(), "uninstall", ()),
        (WindowsServiceManagerAdapter(), "start", ()),
        (WindowsServiceManagerAdapter(), "stop", ()),
        (WindowsServiceManagerAdapter(), "restart", ()),
        (WindowsHardwareProbeAdapter(), "probe_signals", ()),
        (WindowsHardwareProbeAdapter(), "probe_memory_pressure", ()),
        (WindowsHardwareProbeAdapter(), "probe_available_ram_gb", ()),
        (WindowsHardwareProbeAdapter(), "probe_on_ac_power", ()),
        (WindowsDialogAdapter(), "is_available", ()),
        (WindowsDialogAdapter(), "open_privacy_settings", ("Privacy_Accessibility",)),
        # Linux stubs
        (LinuxCaptureAdapter(), "has_accessibility_permission", ()),
        (LinuxCaptureAdapter(), "request_accessibility_permission", ()),
        (LinuxCaptureAdapter(), "has_screen_recording_permission", ()),
        (LinuxCaptureAdapter(), "request_screen_recording_permission", ()),
        (LinuxCaptureAdapter(), "is_screen_locked", ()),
        (LinuxCaptureAdapter(), "capture_frontmost", ()),
        (LinuxCaptureAdapter(), "stream_events", ()),
        (LinuxOcrAdapter(), "backend_name", ()),
        (LinuxOcrAdapter(), "is_available", ()),
        (LinuxOcrAdapter(), "warm", ()),
        (LinuxOcrAdapter(), "recognize_detailed", (b"img",)),
        (LinuxOcrAdapter(), "recognize_text", (b"img",)),
        (LinuxSecretStoreAdapter(), "get_secret", ("k",)),
        (LinuxSecretStoreAdapter(), "set_secret", ("k", b"v")),
        (LinuxSecretStoreAdapter(), "delete_secret", ("k",)),
        (LinuxSecretStoreAdapter(), "get_or_create_secret", ("k", lambda: b"v")),
        (LinuxServiceManagerAdapter(), "is_loaded", ()),
        (LinuxServiceManagerAdapter(), "install", ("/bin/lavania",)),
        (LinuxServiceManagerAdapter(), "uninstall", ()),
        (LinuxServiceManagerAdapter(), "start", ()),
        (LinuxServiceManagerAdapter(), "stop", ()),
        (LinuxServiceManagerAdapter(), "restart", ()),
        (LinuxHardwareProbeAdapter(), "probe_signals", ()),
        (LinuxHardwareProbeAdapter(), "probe_memory_pressure", ()),
        (LinuxHardwareProbeAdapter(), "probe_available_ram_gb", ()),
        (LinuxHardwareProbeAdapter(), "probe_on_ac_power", ()),
        (LinuxDialogAdapter(), "is_available", ()),
        (LinuxDialogAdapter(), "open_privacy_settings", ("Privacy_Accessibility",)),
    ],
)
def test_windows_and_linux_stubs_raise_platform_not_supported(
    adapter: Any, method_name: str, args: tuple[Any, ...]
) -> None:
    assert issubclass(PlatformNotSupportedError, NotImplementedError)
    with pytest.raises(PlatformNotSupportedError, match="not supported in Lavania v1"):
        getattr(adapter, method_name)(*args)


# --------------------------------------------------------------------------- #
# 7. Windows & POSIX Home-Path Scrubbing
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("raw_text", "leaked_user"),
    [
        (r"Opened C:\Users\alice\Documents\roadmap.md", "alice"),
        (r"cwd: D:\Users\bob", "bob"),
        (r"log path c:\users\tester\AppData\Local\lavania.log", "tester"),
        ("Opened C:/Users/alice/projects/lavania", "alice"),
        ("Saved at E:/Users/bob", "bob"),
        ("POSIX path /Users/alice/notes.md", "alice"),
        ("Linux path /home/bob/workspace", "bob"),
    ],
)
def test_scrub_redacts_windows_and_posix_home_paths(raw_text: str, leaked_user: str) -> None:
    default_res = scrub.scan(raw_text)
    assert default_res.clean is False
    assert "home_path" in default_res.hits
    assert leaked_user not in default_res.redacted
    assert "[REDACTED]" in default_res.redacted

    l0_redacted = scrub.redact(raw_text, mask=scrub.SECRET_MASK)
    assert leaked_user not in l0_redacted
    assert "[SECRET_REDACTED]" in l0_redacted


# --------------------------------------------------------------------------- #
# 8. Delegated macOS Service & Capture Adapter Smoke Tests
# --------------------------------------------------------------------------- #
def test_mac_service_manager_delegates_to_launchctl(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(list(args))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    mgr = MacLaunchAgentServiceManager()
    assert mgr.service_label() == "com.lavania.daemon"
    assert mgr.is_loaded() is True
    assert mgr.start() is True
    assert mgr.restart() is True
    assert mgr.stop() is True
    assert [cmd[:2] for cmd in seen] == [
        ["launchctl", "print"],
        ["launchctl", "kickstart"],
        ["launchctl", "kickstart"],
        ["launchctl", "bootout"],
    ]
    assert "-k" in seen[2]


def test_mac_capture_adapter_platform_id_and_non_darwin_safe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = MacCaptureAdapter()
    assert adapter.platform_id().startswith("darwin-")
    monkeypatch.setattr(sys, "platform", "linux")
    assert adapter.has_screen_recording_permission() is True


# --------------------------------------------------------------------------- #
# 9. DialogAdapter: MacDialogAdapter & Windows/Linux Keyword Stubs
# --------------------------------------------------------------------------- #
def test_mac_dialog_adapter_mocked_operations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/osascript")
    responses: list[subprocess.CompletedProcess[str]] = [
        subprocess.CompletedProcess(["osascript"], 0, "Request Accessibility\n", ""),
        subprocess.CompletedProcess(["osascript"], 0, "Cancel\n", ""),
        subprocess.CompletedProcess(["osascript"], 0, "Open Settings\n", ""),
        subprocess.CompletedProcess(["osascript"], 0, "Check Again\n", ""),
        subprocess.CompletedProcess(["osascript"], 0, "Cancel\n", ""),
        subprocess.CompletedProcess(["osascript"], 0, "Obsidian\nUnknown\n", ""),
        subprocess.CompletedProcess(["osascript"], 0, "/tmp/notes\n", ""),
        subprocess.CompletedProcess(["osascript"], 0, "\n", ""),
        subprocess.CompletedProcess(["osascript"], 0, "Notified\n", ""),
        subprocess.CompletedProcess(["open"], 0, "", ""),
    ]
    seen_cmds: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        return responses.pop(0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    adapter = MacDialogAdapter()

    assert adapter.is_available() is True
    assert adapter.confirm(title="T", message="M", action="Request Accessibility") is True
    assert adapter.confirm(title="T", message="M", action="Request Accessibility") is False
    assert adapter.wait_for_permission(title="T", message="M") == "open_settings"
    assert adapter.wait_for_permission(title="T", message="M") == "check_again"
    assert adapter.wait_for_permission(title="T", message="M") == "cancel"
    assert adapter.choose_import_sources(title="Import", choices=["Obsidian", "Local"]) == [
        "Obsidian"
    ]
    assert adapter.choose_folder(prompt="Pick folder") == "/tmp/notes"
    assert adapter.choose_folder(prompt="Pick folder") == ""
    assert adapter.notify(title="Ready", message="All checks passed", timeout=5) is True
    assert adapter.open_privacy_settings("Privacy_Accessibility") is True
    assert seen_cmds[-1] == [
        "open",
        "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility",
    ]


def test_mac_dialog_adapter_handles_unavailable_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = MacDialogAdapter()
    monkeypatch.setattr(sys, "platform", "linux")
    assert adapter.is_available() is False
    assert adapter.confirm(title="T", message="M", action="Allow") is None
    assert adapter.wait_for_permission(title="T", message="M") is None
    assert adapter.choose_import_sources(title="Import", choices=["Local"]) is None
    assert adapter.choose_folder(prompt="Pick") is None
    assert adapter.notify(title="Ready", message="Done") is False
    assert adapter.open_privacy_settings("Privacy_Accessibility") is False

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/osascript")

    def raise_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 1))

    monkeypatch.setattr(subprocess, "run", raise_timeout)
    assert adapter.confirm(title="T", message="M", action="Allow", timeout=10) is None
    assert adapter.notify(title="Ready", message="Done", timeout=5) is False


@pytest.mark.parametrize("adapter", [WindowsDialogAdapter(), LinuxDialogAdapter()])
def test_windows_and_linux_dialog_keyword_stubs_raise_platform_not_supported(
    adapter: DialogAdapter,
) -> None:
    with pytest.raises(PlatformNotSupportedError, match="not supported in Lavania v1"):
        adapter.confirm(title="T", message="M", action="Allow")
    with pytest.raises(PlatformNotSupportedError, match="not supported in Lavania v1"):
        adapter.wait_for_permission(title="T", message="M")
    with pytest.raises(PlatformNotSupportedError, match="not supported in Lavania v1"):
        adapter.choose_import_sources(title="Import", choices=["Local"])
    with pytest.raises(PlatformNotSupportedError, match="not supported in Lavania v1"):
        adapter.choose_folder(prompt="Pick")
    with pytest.raises(PlatformNotSupportedError, match="not supported in Lavania v1"):
        adapter.notify(title="Ready", message="Done")
