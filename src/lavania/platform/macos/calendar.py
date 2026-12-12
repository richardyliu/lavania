"""macOS Apple Calendar (EventKit) adapter wrapping ``lavania-calendar-helper``.

All macOS EventKit helper binary discovery and subprocess execution stays
strictly isolated inside ``src/lavania/platform/macos/``.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ... import paths
from ...logger import get

logger = get("lavania.platform.macos.calendar")

_HELPER_NAME = "lavania-calendar-helper"
_VALID_PERMISSION_STATUSES: frozenset[str] = frozenset(
    {"authorized", "denied", "not_determined", "restricted"}
)
_DEFAULT_TIMEOUT_SECONDS = 15.0


def _is_executable_file(path: Path) -> bool:
    try:
        return path.is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


def _parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _normalize_event(raw: dict[str, Any]) -> dict[str, Any] | None:
    event_id = str(raw.get("id") or "").strip()
    title = str(raw.get("title") or "").strip()
    start_at = str(raw.get("start_at") or "").strip()
    end_at = str(raw.get("end_at") or "").strip()
    if not event_id or not start_at or not end_at:
        return None

    location_val = raw.get("location")
    notes_val = raw.get("notes")
    try:
        attendees_count = max(0, int(raw.get("attendees_count") or 0))
    except (TypeError, ValueError):
        attendees_count = 0

    return {
        "id": event_id,
        "calendar_name": str(raw.get("calendar_name") or "Calendar").strip() or "Calendar",
        "title": title or "(Untitled Event)",
        "start_at": start_at,
        "end_at": end_at,
        "is_all_day": bool(raw.get("is_all_day", False)),
        "location": str(location_val) if isinstance(location_val, str) and location_val else None,
        "notes": str(notes_val) if isinstance(notes_val, str) and notes_val else None,
        "attendees_count": attendees_count,
    }


def resolve_calendar_helper_path(explicit_path: Path | None = None) -> Path | None:
    """Locate the compiled ``lavania-calendar-helper`` executable."""
    if explicit_path is not None:
        resolved = explicit_path.expanduser().resolve()
        return resolved if _is_executable_file(resolved) else None

    env_override = os.environ.get("LAVANIA_CALENDAR_HELPER")
    if env_override:
        candidate = Path(env_override).expanduser().resolve()
        if _is_executable_file(candidate):
            return candidate
        logger.warning("LAVANIA_CALENDAR_HELPER is set but not executable: %s", candidate)

    candidates: list[Path] = []

    helpers_env = os.environ.get("LAVANIA_APP_HELPERS_DIR")
    if helpers_env:
        candidates.append(Path(helpers_env).expanduser() / _HELPER_NAME)

    # Check macOS .app bundle Contents/Helpers relative to the running executable.
    try:
        exe_path = Path(sys.executable).resolve()
        for parent in exe_path.parents:
            if parent.name == "Contents":
                candidates.append(parent / "Helpers" / _HELPER_NAME)
                break
            if parent.suffix == ".app":
                candidates.append(parent / "Contents" / "Helpers" / _HELPER_NAME)
                break
    except OSError:
        pass

    # Repo-local compiled helper in development checkouts.
    repo_root = Path(__file__).resolve().parents[4]
    candidates.append(repo_root / "build" / "helpers" / _HELPER_NAME)

    # User-local compiled native helpers directory.
    candidates.append(paths.native_helpers_dir() / _HELPER_NAME)

    # Bundled macOS app installed in standard Applications folder.
    candidates.append(Path("/Applications/Lavania.app/Contents/Helpers") / _HELPER_NAME)

    for candidate in candidates:
        if _is_executable_file(candidate):
            return candidate.resolve()

    on_path = shutil.which(_HELPER_NAME)
    if on_path:
        return Path(on_path).resolve()

    return None


class MacCalendarAdapter:
    """Read-only macOS Apple Calendar adapter backed by ``lavania-calendar-helper``."""

    def __init__(
        self,
        *,
        helper_path: Path | None = None,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self._explicit_helper_path = helper_path
        self._timeout_seconds = max(1.0, float(timeout_seconds))
        self._runner = runner

    def helper_path(self) -> Path | None:
        """Return the resolved path to ``lavania-calendar-helper``, or None."""
        return resolve_calendar_helper_path(self._explicit_helper_path)

    def _run_helper(self, args: list[str]) -> subprocess.CompletedProcess[str] | None:
        if self._runner is not None:
            helper_bin = (
                str(self._explicit_helper_path)
                if self._explicit_helper_path is not None
                else _HELPER_NAME
            )
            run_fn = self._runner
        else:
            if sys.platform != "darwin":
                return None
            resolved = self.helper_path()
            if resolved is None:
                logger.debug("lavania-calendar-helper binary not found on host.")
                return None
            helper_bin = str(resolved)
            run_fn = subprocess.run

        try:
            return run_fn(
                [helper_bin, *args],
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            logger.warning(
                "lavania-calendar-helper timed out after %.1fs",
                self._timeout_seconds,
            )
            return None
        except OSError as exc:
            logger.warning("Failed to invoke lavania-calendar-helper: %s", exc)
            return None

    def permission_status(self) -> str:
        """Return macOS EventKit permission status without prompting."""
        proc = self._run_helper(["--check-permission"])
        if proc is None:
            return "not_determined"
        if proc.returncode != 0:
            logger.warning(
                "lavania-calendar-helper --check-permission exited %d: %s",
                proc.returncode,
                (proc.stderr or "").strip()[:200],
            )
            return "denied"
        try:
            payload = json.loads((proc.stdout or "").strip())
        except json.JSONDecodeError:
            logger.warning("Failed to parse calendar permission JSON from helper.")
            return "not_determined"
        status = str(payload.get("status") or "").strip() if isinstance(payload, dict) else ""
        return status if status in _VALID_PERMISSION_STATUSES else "not_determined"

    def fetch_events(self, start_iso: str, end_iso: str) -> list[dict[str, Any]]:
        """Fetch read-only calendar events in the ``[start_iso, end_iso]`` window."""
        now = datetime.now(UTC)
        start_dt = _parse_iso(start_iso)
        end_dt = _parse_iso(end_iso)

        days_back = 30
        days_forward = 14
        if start_dt is not None:
            days_back = max(0, min(3650, math.ceil((now - start_dt).total_seconds() / 86_400)))
        if end_dt is not None:
            days_forward = max(0, min(3650, math.ceil((end_dt - now).total_seconds() / 86_400)))

        args = ["--days-back", str(days_back), "--days-forward", str(days_forward)]
        if start_dt is not None and end_dt is not None:
            args.extend(["--start", start_dt.isoformat(), "--end", end_dt.isoformat()])

        proc = self._run_helper(args)
        if proc is None:
            return []
        if proc.returncode != 0:
            logger.warning(
                "lavania-calendar-helper fetch exited %d: %s",
                proc.returncode,
                (proc.stderr or "").strip()[:200],
            )
            return []

        events: list[dict[str, Any]] = []
        for raw_line in (proc.stdout or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                logger.debug("Skipping malformed NDJSON line from lavania-calendar-helper.")
                continue
            if not isinstance(parsed, dict):
                continue
            normalized = _normalize_event(parsed)
            if normalized is not None:
                events.append(normalized)
        return events


class MockCalendarAdapter:
    """In-memory deterministic calendar adapter for offline unit tests."""

    def __init__(
        self,
        *,
        status: str = "authorized",
        events: list[dict[str, Any]] | None = None,
    ) -> None:
        if status not in _VALID_PERMISSION_STATUSES:
            raise ValueError(
                f"Invalid mock calendar permission status {status!r}; "
                f"expected one of {', '.join(sorted(_VALID_PERMISSION_STATUSES))}."
            )
        self._status = status
        self._events = [dict(item) for item in (events or [])]

    def permission_status(self) -> str:
        return self._status

    def fetch_events(self, start_iso: str, end_iso: str) -> list[dict[str, Any]]:
        if self._status != "authorized":
            return []

        start_dt = _parse_iso(start_iso)
        end_dt = _parse_iso(end_iso)

        results: list[dict[str, Any]] = []
        for raw in self._events:
            normalized = _normalize_event(raw)
            if normalized is None:
                continue
            if start_dt is not None and end_dt is not None:
                ev_start = _parse_iso(normalized["start_at"])
                ev_end = _parse_iso(normalized["end_at"])
                if (
                    ev_start is not None
                    and ev_end is not None
                    and (ev_end < start_dt or ev_start > end_dt)
                ):
                    continue
            results.append(normalized)
        return results
