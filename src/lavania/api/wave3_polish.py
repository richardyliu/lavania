"""Authenticated Wave 3 polish REST API routes (WP-10).

Exposes the loopback-only, owner-token-only Wave 3 endpoints consumed by the
native Lavania macOS desktop application:

- 60-Second Zero-Account Onboarding & Agent CLI Shim:
  - ``GET /desktop/onboarding/state``
  - ``POST /desktop/onboarding/complete``
  - ``POST /desktop/onboarding/reset``
  - ``POST /desktop/agent-cli/install-shim``
- Privacy-by-Default Guardrails & Storage Quota Auto-Prune:
  - ``GET /desktop/privacy-guard``
  - ``PUT /desktop/privacy-guard``
  - ``POST /desktop/privacy-guard/prune``
- Verifiable Evidence Inspector:
  - ``GET /desktop/evidence/{evidence_id}``
- Optional Local Audio & Meeting Memory:
  - ``GET /desktop/audio/status``
  - ``POST /desktop/audio/toggle``
  - ``POST /desktop/audio/import``
  - ``GET /desktop/audio/transcripts``
  - ``DELETE /desktop/audio/transcripts/{transcript_id}``

All routes inherit owner Bearer authentication and HTTP 403 rejection of scoped
``lv_agt_*`` visitor tokens from :class:`lavania.security.auth.LocalAPIAuthMiddleware`.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import sys
import tempfile
import time
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from .. import paths
from ..assistant.ask import get_evidence_context
from ..connectors import audio as audio_mod
from ..hardware.profiler import HardwareProfiler
from ..logger import get
from ..store import fts
from .models import ApiResponse

logger = get("lavania.api.wave3_polish")

wave3_polish_router = APIRouter(tags=["desktop-wave3"])

_SAFE_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,160}$")
_BYTES_PER_GIB = 1024**3

_DEFAULT_PRIVACY_GUARD: dict[str, Any] = {
    "exclude_private_browsing": True,
    "exclude_password_managers": True,
    "exclude_banking_finance": True,
    "excluded_apps": [],
    "excluded_domains": [],
    "max_storage_gb": 10.0,
    "retention_days": 30,
    "auto_prune_enabled": True,
}

_FALLBACK_PRESET_COUNTS: dict[str, int] = {
    "password_managers": 10,
    "banking_finance": 16,
    "private_browsing_patterns": 12,
}


# ── Request models ──────────────────────────────────────────────────────────


class OnboardingCompleteRequest(BaseModel):
    """Request body for marking zero-account onboarding complete."""

    skipped_cloud_setup: bool = Field(
        default=True,
        description="Whether the user completed setup purely locally without a cloud API key.",
    )
    first_ask_completed: bool = Field(
        default=False,
        description="Whether the user already ran their first Ask Lavania query during onboarding.",
    )


class AgentCliInstallShimRequest(BaseModel):
    """Optional request body for installing the ~/.local/bin/lavania agent CLI shim."""

    target_dir: str | None = Field(
        default=None,
        max_length=2048,
        description="Optional override directory for the executable shim (defaults to ~/.local/bin).",
    )


class PrivacyGuardUpdateRequest(BaseModel):
    """Request body for atomically updating [privacy_guard] settings in config.toml."""

    exclude_private_browsing: bool | None = None
    exclude_password_managers: bool | None = None
    exclude_banking_finance: bool | None = None
    excluded_apps: list[str] | None = Field(default=None, max_length=200)
    excluded_domains: list[str] | None = Field(default=None, max_length=200)
    max_storage_gb: float | None = Field(default=None, ge=0.5, le=250.0)
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    auto_prune_enabled: bool | None = None


class PrivacyGuardPruneRequest(BaseModel):
    """Request body for running a dry-run or live storage quota/retention prune."""

    dry_run: bool = Field(
        default=False,
        description="When true, preview deletable raw files and reclaimable bytes without deleting.",
    )


class AudioToggleRequest(BaseModel):
    """Request body for opting in/out of local audio capture and choosing an ASR engine."""

    enabled: bool = Field(..., description="Whether opt-in local audio capture is enabled.")
    engine: str | None = Field(
        default=None,
        max_length=32,
        description="Optional preferred local ASR engine: auto, apple_speech, sherpa_onnx, or mock.",
    )


class AudioImportRequest(BaseModel):
    """Request body for importing and locally transcribing an audio recording."""

    file_path: str | None = Field(
        default=None,
        max_length=2048,
        description="Local audio file path (.wav, .m4a, .mp3, etc.) to transcribe offline.",
    )
    title: str = Field(
        default="",
        max_length=256,
        description="Optional display title for the imported meeting or voice memo.",
    )
    source_kind: str = Field(
        default="file_import",
        max_length=32,
        description="Audio source kind: file_import, meeting_system, or microphone.",
    )
    mock_segments: list[dict[str, Any]] | None = Field(
        default=None,
        max_length=200,
        description="Deterministic segments accepted only when LAVANIA_AUDIO_MOCK=1.",
    )


# ── Internal helpers ────────────────────────────────────────────────────────


def _validate_resource_id(value: str, label: str) -> str:
    candidate = value.strip()
    if (
        not candidate
        or ".." in candidate
        or "/" in candidate
        or "\\" in candidate
        or not _SAFE_RESOURCE_ID_RE.match(candidate)
    ):
        raise HTTPException(status_code=400, detail=f"Invalid {label} identifier.")
    return candidate


def _onboarding_state_path() -> Path:
    return paths.root() / "onboarding_state.json"


def _default_onboarding_persisted() -> dict[str, Any]:
    return {
        "completed": False,
        "completed_at": None,
        "skipped_cloud_setup": True,
        "first_ask_completed": False,
        "shim_installed": False,
    }


def _load_onboarding_persisted() -> dict[str, Any]:
    state = _default_onboarding_persisted()
    target = _onboarding_state_path()
    if target.is_symlink() or not target.is_file():
        return state
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    if not isinstance(raw, dict):
        return state
    state["completed"] = bool(raw.get("completed", False))
    completed_at = raw.get("completed_at")
    state["completed_at"] = str(completed_at) if completed_at else None
    state["skipped_cloud_setup"] = bool(raw.get("skipped_cloud_setup", True))
    state["first_ask_completed"] = bool(raw.get("first_ask_completed", False))
    state["shim_installed"] = bool(raw.get("shim_installed", False))
    return state


def _save_onboarding_persisted(state: dict[str, Any]) -> dict[str, Any]:
    clean = {
        "completed": bool(state.get("completed", False)),
        "completed_at": str(state["completed_at"]) if state.get("completed_at") else None,
        "skipped_cloud_setup": bool(state.get("skipped_cloud_setup", True)),
        "first_ask_completed": bool(state.get("first_ask_completed", False)),
        "shim_installed": bool(state.get("shim_installed", False)),
    }
    target = _onboarding_state_path()
    if target.is_symlink():
        raise RuntimeError(f"Refusing to replace symlinked onboarding state file: {target}")
    paths.ensure_private_dir(target.parent)
    paths.atomic_write_private_text(
        target,
        json.dumps(clean, indent=2, ensure_ascii=False) + "\n",
    )
    return clean


def _build_onboarding_state_payload(persisted: dict[str, Any] | None = None) -> dict[str, Any]:
    base = persisted if persisted is not None else _load_onboarding_persisted()

    # Live hardware summary
    hardware_summary = "Local Hardware Ready"
    try:
        profiler = HardwareProfiler()
        profile = profiler.probe()
        plan = profiler.resolve_plan(profile)
        chip = profile.chip_brand or f"{profile.os_name} {profile.arch}"
        ram_str = f"{profile.total_ram_gb:.0f} GB RAM" if profile.total_ram_gb > 0 else "Local RAM"
        hardware_summary = f"{chip} · {ram_str} · Tier {plan.tier.value} ({plan.edge_model})"
    except Exception as exc:  # noqa: BLE001 - onboarding status degrades cleanly
        logger.debug("Hardware probe summary unavailable during onboarding state: %s", exc)

    accessibility_granted = False
    edge_ready = False
    capture_running = False
    try:
        from . import desktop as desktop_api

        cfg = desktop_api._get_cfg()
        perms = desktop_api._build_permissions_payload(cfg)
        accessibility_granted = bool(perms.get("accessibility", False))
        edge_status = desktop_api._build_edge_status_payload(cfg)
        edge_ready = bool(edge_status.get("healthy") or edge_status.get("weights_downloaded"))
        pid = desktop_api._read_pid()
        capture_running = bool(desktop_api._pid_alive(pid) and not paths.paused_flag().exists())
    except Exception as exc:  # noqa: BLE001 - safe standalone degradation
        logger.debug("Desktop live status unavailable during onboarding state: %s", exc)

    return {
        "completed": bool(base["completed"]),
        "completed_at": base["completed_at"],
        "skipped_cloud_setup": bool(base["skipped_cloud_setup"]),
        "first_ask_completed": bool(base["first_ask_completed"]),
        "shim_installed": bool(base["shim_installed"]),
        "hardware_summary": hardware_summary,
        "accessibility_granted": accessibility_granted,
        "edge_ready": edge_ready,
        "capture_running": capture_running,
    }


def _fallback_install_shim(target_dir: Path | None = None) -> dict[str, Any]:
    """Standalone atomic CLI shim installer used when lavania.agent_cli is not yet present."""
    bin_dir = (target_dir or (Path.home() / ".local" / "bin")).expanduser()
    bin_dir.mkdir(parents=True, exist_ok=True)
    shim_path = bin_dir / "lavania"
    if shim_path.is_symlink():
        raise RuntimeError(f"Refusing to overwrite symlinked CLI shim: {shim_path}")

    detected_cli = shutil.which("lavania")
    if detected_cli and Path(detected_cli).resolve() != shim_path.resolve():
        exec_line = f'exec {shlex.quote(detected_cli)} "$@"'
    else:
        exec_line = f'exec {shlex.quote(sys.executable)} -m lavania "$@"'

    script_body = f"#!/usr/bin/env bash\nset -euo pipefail\n{exec_line}\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".lavania-shim.", dir=bin_dir)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o755)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(script_body)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, shim_path)
        shim_path.chmod(0o755)
    finally:
        tmp_path.unlink(missing_ok=True)

    claude_md_snippet = (
        "## Local Context (Lavania)\n"
        '- Query recent local work context with: `lavania query "<question>" --since 2h --json`\n'
        "- Inspect recent activity timeline with: `lavania timeline --since 4h --json`\n"
        "- Verify exact evidence receipts with: `lavania evidence <evidence_id> --json`\n"
        "- Exit codes: `0 = ok`, `2 = policy denied`, `3 = knock timeout`."
    )
    cursor_rules_snippet = (
        "When you need local workspace or meeting context, run "
        '`lavania query "<keywords>" --since 2h --json` or '
        "`lavania timeline --since 4h --json` via the terminal. "
        "Respect Lavania's scoped access policies (exit 2 means denied)."
    )
    raycast_script = (
        "#!/bin/bash\n"
        "# Required parameters:\n"
        "# @raycast.schemaVersion 1\n"
        "# @raycast.title Ask Lavania\n"
        "# @raycast.mode fullOutput\n"
        "# @raycast.packageName Lavania\n"
        '# @raycast.argument1 { "type": "text", "placeholder": "Ask your local memory" }\n'
        "\n"
        f'{shlex.quote(str(shim_path))} query "$1" --json\n'
    )
    return {
        "installed": True,
        "shim_path": str(shim_path),
        "claude_md_snippet": claude_md_snippet,
        "cursor_rules_snippet": cursor_rules_snippet,
        "raycast_script": raycast_script,
    }


# ── Privacy Guard & Storage Quota helpers (with standalone fallback) ───────


@dataclass
class _FallbackPrivacyGuardCfg:
    exclude_private_browsing: bool = True
    exclude_password_managers: bool = True
    exclude_banking_finance: bool = True
    excluded_apps: list[str] | None = None
    excluded_domains: list[str] | None = None
    max_storage_gb: float = 10.0
    retention_days: int = 30
    auto_prune_enabled: bool = True


def _clean_string_list(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in values:
        text = str(item or "").strip()
        if not text:
            continue
        key = text.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(text)
    return cleaned


def _read_privacy_guard_settings(config_path: Path | None = None) -> dict[str, Any]:
    settings = {
        **_DEFAULT_PRIVACY_GUARD,
        "excluded_apps": [],
        "excluded_domains": [],
    }
    target = config_path or paths.config_file()
    if target.is_symlink() or not target.exists():
        return settings
    try:
        with open(target, "rb") as handle:
            raw = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return settings

    section = raw.get("privacy_guard")
    if not isinstance(section, dict):
        return settings

    if "exclude_private_browsing" in section:
        settings["exclude_private_browsing"] = bool(section["exclude_private_browsing"])
    if "exclude_password_managers" in section:
        settings["exclude_password_managers"] = bool(section["exclude_password_managers"])
    if "exclude_banking_finance" in section:
        settings["exclude_banking_finance"] = bool(section["exclude_banking_finance"])
    if "excluded_apps" in section:
        settings["excluded_apps"] = _clean_string_list(section["excluded_apps"])
    if "excluded_domains" in section:
        settings["excluded_domains"] = _clean_string_list(section["excluded_domains"])
    if "max_storage_gb" in section:
        with contextlib.suppress(TypeError, ValueError):
            settings["max_storage_gb"] = max(0.5, min(250.0, float(section["max_storage_gb"])))
    if "retention_days" in section:
        with contextlib.suppress(TypeError, ValueError):
            settings["retention_days"] = max(1, min(3650, int(section["retention_days"])))
    if "auto_prune_enabled" in section:
        settings["auto_prune_enabled"] = bool(section["auto_prune_enabled"])
    return settings


def _save_privacy_guard_settings(
    updates: dict[str, Any],
    config_path: Path | None = None,
) -> dict[str, Any]:
    import tomlkit
    from tomlkit.items import Table

    current = _read_privacy_guard_settings(config_path=config_path)
    merged = dict(current)
    for key, value in updates.items():
        if value is None:
            continue
        if key in {"excluded_apps", "excluded_domains"}:
            merged[key] = _clean_string_list(value)
        elif key == "max_storage_gb":
            merged[key] = max(0.5, min(250.0, float(value)))
        elif key == "retention_days":
            merged[key] = max(1, min(3650, int(value)))
        else:
            merged[key] = bool(value)

    target = config_path or paths.config_file()
    if target.is_symlink():
        raise RuntimeError(f"config file must not be a symlink: {target}")

    if target.exists():
        document = tomlkit.parse(target.read_text(encoding="utf-8"))
    else:
        document = tomlkit.document()

    pg_table = document.get("privacy_guard")
    if not isinstance(pg_table, Table):
        pg_table = tomlkit.table()
        document["privacy_guard"] = pg_table

    pg_table["exclude_private_browsing"] = bool(merged["exclude_private_browsing"])
    pg_table["exclude_password_managers"] = bool(merged["exclude_password_managers"])
    pg_table["exclude_banking_finance"] = bool(merged["exclude_banking_finance"])
    pg_table["excluded_apps"] = list(merged["excluded_apps"])
    pg_table["excluded_domains"] = list(merged["excluded_domains"])
    pg_table["max_storage_gb"] = float(merged["max_storage_gb"])
    pg_table["retention_days"] = int(merged["retention_days"])
    pg_table["auto_prune_enabled"] = bool(merged["auto_prune_enabled"])

    paths.ensure_private_dir(target.parent)
    paths.atomic_write_private_text(target, tomlkit.dumps(document))
    return merged


def _dir_bytes(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    total = 0
    for item in directory.rglob("*"):
        if item.is_file() and not item.is_symlink():
            try:
                total += item.stat().st_size
            except OSError:
                continue
    return total


def _fallback_inspect_storage(root_dir: Path, max_storage_gb: float) -> dict[str, Any]:
    captures_bytes = _dir_bytes(root_dir / "capture-buffer")
    screenshots_bytes = _dir_bytes(root_dir / "screenshots")
    audio_bytes = _dir_bytes(root_dir / "audio")
    memory_bytes = _dir_bytes(root_dir / "memory")
    models_bytes = _dir_bytes(root_dir / "models")

    index_db_bytes = 0
    for db_name in ("index.db", "index.db-wal", "index.db-shm"):
        candidate = root_dir / db_name
        if candidate.is_file() and not candidate.is_symlink():
            with contextlib.suppress(OSError):
                index_db_bytes += candidate.stat().st_size

    total_managed = captures_bytes + screenshots_bytes + audio_bytes + index_db_bytes + memory_bytes
    quota_bytes = int(round(max(0.5, float(max_storage_gb)) * _BYTES_PER_GIB))
    utilization_pct = (
        round((total_managed / float(quota_bytes)) * 100.0, 2) if quota_bytes > 0 else 0.0
    )
    return {
        "captures_bytes": captures_bytes,
        "screenshots_bytes": screenshots_bytes,
        "audio_bytes": audio_bytes,
        "index_db_bytes": index_db_bytes,
        "memory_bytes": memory_bytes,
        "models_bytes": models_bytes,
        "total_managed_bytes": total_managed,
        "quota_bytes": quota_bytes,
        "utilization_pct": utilization_pct,
    }


def _fallback_prune_storage(
    root_dir: Path,
    *,
    max_storage_gb: float,
    retention_days: int,
    dry_run: bool,
) -> dict[str, Any]:
    """Standalone prune fallback honoring the hard safety invariant."""
    now_ts = time.time()
    cutoff_ts = now_ts - (max(1, int(retention_days)) * 86_400)
    quota_bytes = int(round(max(0.5, float(max_storage_gb)) * _BYTES_PER_GIB))

    # Strict pruning order: raw screenshots -> raw audio -> raw capture buffer JSONs.
    # NEVER touches HUMAN.md, memory/**, config.toml, env, index.db*, or models/**.
    prunable_dirs = (
        root_dir / "screenshots",
        root_dir / "audio",
        root_dir / "capture-buffer",
    )

    candidates_by_bucket: list[list[tuple[float, int, Path]]] = []
    for directory in prunable_dirs:
        bucket: list[tuple[float, int, Path]] = []
        if directory.is_dir():
            for item in directory.rglob("*"):
                if item.is_file() and not item.is_symlink():
                    try:
                        st = item.stat()
                    except OSError:
                        continue
                    bucket.append((st.st_mtime, st.st_size, item))
        bucket.sort(key=lambda entry: entry[0])
        candidates_by_bucket.append(bucket)

    initial_report = _fallback_inspect_storage(root_dir, max_storage_gb)
    remaining_bytes = int(initial_report["total_managed_bytes"])
    deleted_paths: set[Path] = set()
    freed_bytes = 0

    # Phase A: Age-based retention prune
    for bucket in candidates_by_bucket:
        for mtime, size, file_path in bucket:
            if mtime < cutoff_ts and file_path not in deleted_paths:
                deleted_paths.add(file_path)
                freed_bytes += size
                remaining_bytes = max(0, remaining_bytes - size)

    # Phase B: Quota-based prune in strict priority order
    if remaining_bytes > quota_bytes:
        for bucket in candidates_by_bucket:
            for _mtime, size, file_path in bucket:
                if remaining_bytes <= quota_bytes:
                    break
                if file_path in deleted_paths:
                    continue
                deleted_paths.add(file_path)
                freed_bytes += size
                remaining_bytes = max(0, remaining_bytes - size)

    if not dry_run:
        for file_path in deleted_paths:
            try:
                file_path.unlink(missing_ok=True)
            except OSError:
                continue

    return {
        "dry_run": bool(dry_run),
        "deleted_files": len(deleted_paths),
        "freed_bytes": int(freed_bytes),
        "remaining_bytes": int(remaining_bytes),
    }


def _to_plain_dict(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return dict(obj)
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return dict(to_dict())
    if hasattr(obj, "__dict__"):
        return dict(vars(obj))
    return {}


def _build_privacy_guard_payload() -> dict[str, Any]:
    settings = _read_privacy_guard_settings()
    root_dir = paths.root()

    preset_counts = dict(_FALLBACK_PRESET_COUNTS)
    skip_stats: dict[str, int] = {
        "skipped_private_browsing": 0,
        "skipped_category": 0,
        "skipped_custom": 0,
        "total_skipped": 0,
    }
    storage: dict[str, Any] = _fallback_inspect_storage(root_dir, settings["max_storage_gb"])

    try:
        from ..privacy.capture_guard import CaptureGuard, StorageQuotaManager

        guard_cfg: Any = _FallbackPrivacyGuardCfg(**settings)
        try:
            from .. import config as config_mod

            loaded_cfg = config_mod.load(paths.config_file())
            guard_cfg = getattr(loaded_cfg, "privacy_guard", loaded_cfg)
        except Exception:  # noqa: BLE001
            pass

        guard = CaptureGuard(cfg=guard_cfg, root_dir=root_dir)
        preset_counts = _to_plain_dict(guard.preset_counts()) or preset_counts
        raw_stats = _to_plain_dict(guard.get_skip_stats())
        if raw_stats:
            skip_stats = {
                "skipped_private_browsing": int(raw_stats.get("skipped_private_browsing", 0)),
                "skipped_category": int(raw_stats.get("skipped_category", 0)),
                "skipped_custom": int(raw_stats.get("skipped_custom", 0)),
                "total_skipped": int(raw_stats.get("total_skipped", 0)),
            }
        quota_mgr = StorageQuotaManager()
        report = quota_mgr.inspect_storage(root_dir, cfg=guard_cfg)
        report_dict = _to_plain_dict(report)
        if report_dict:
            storage = report_dict
    except ImportError:
        # Standalone worktree fallback: also read privacy_guard_stats.json if present.
        stats_file = root_dir / "privacy_guard_stats.json"
        if stats_file.is_file() and not stats_file.is_symlink():
            try:
                parsed = json.loads(stats_file.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    pb = int(parsed.get("skipped_private_browsing", 0))
                    cat = int(parsed.get("skipped_category", 0))
                    cust = int(parsed.get("skipped_custom", 0))
                    skip_stats = {
                        "skipped_private_browsing": pb,
                        "skipped_category": cat,
                        "skipped_custom": cust,
                        "total_skipped": int(parsed.get("total_skipped", pb + cat + cust)),
                    }
            except (OSError, ValueError):
                pass
    except Exception as exc:  # noqa: BLE001 - degrade gracefully
        logger.warning("CaptureGuard or StorageQuotaManager inspection degraded: %s", exc)

    return {
        "exclude_private_browsing": bool(settings["exclude_private_browsing"]),
        "exclude_password_managers": bool(settings["exclude_password_managers"]),
        "exclude_banking_finance": bool(settings["exclude_banking_finance"]),
        "excluded_apps": list(settings["excluded_apps"]),
        "excluded_domains": list(settings["excluded_domains"]),
        "max_storage_gb": float(settings["max_storage_gb"]),
        "retention_days": int(settings["retention_days"]),
        "auto_prune_enabled": bool(settings["auto_prune_enabled"]),
        "preset_counts": preset_counts,
        "skip_stats": skip_stats,
        "storage": storage,
    }


# ── Pillar 2: Zero-Account Onboarding & Agent CLI Shim ─────────────────────


@wave3_polish_router.get(
    "/desktop/onboarding/state",
    response_model=ApiResponse,
    summary="Fetch zero-account onboarding progress and local readiness state",
)
def desktop_get_onboarding_state() -> ApiResponse:
    """Return persisted onboarding flags combined with live local readiness signals."""
    return ApiResponse(success=True, data=_build_onboarding_state_payload())


@wave3_polish_router.post(
    "/desktop/onboarding/complete",
    response_model=ApiResponse,
    summary="Mark zero-account local onboarding complete",
)
def desktop_complete_onboarding(
    body: OnboardingCompleteRequest | None = None,
) -> ApiResponse:
    """Persist onboarding completion locally in 0600 onboarding_state.json (zero cloud sync)."""
    req = body or OnboardingCompleteRequest()
    current = _load_onboarding_persisted()
    current["completed"] = True
    current["completed_at"] = datetime.now(UTC).isoformat(timespec="seconds")
    current["skipped_cloud_setup"] = bool(req.skipped_cloud_setup)
    current["first_ask_completed"] = bool(req.first_ask_completed)
    saved = _save_onboarding_persisted(current)
    return ApiResponse(success=True, data=_build_onboarding_state_payload(saved))


@wave3_polish_router.post(
    "/desktop/onboarding/reset",
    response_model=ApiResponse,
    summary="Reset onboarding state so Quick Setup can be run again",
)
def desktop_reset_onboarding() -> ApiResponse:
    """Reset the completed flag in local onboarding_state.json."""
    current = _load_onboarding_persisted()
    current["completed"] = False
    current["completed_at"] = None
    current["first_ask_completed"] = False
    saved = _save_onboarding_persisted(current)
    return ApiResponse(success=True, data=_build_onboarding_state_payload(saved))


@wave3_polish_router.post(
    "/desktop/agent-cli/install-shim",
    response_model=ApiResponse,
    summary="Install executable ~/.local/bin/lavania shim and return agent integration snippets",
)
def desktop_install_agent_cli_shim(
    body: AgentCliInstallShimRequest | None = None,
) -> ApiResponse:
    """Install the executable agent-CLI shim and mark shim_installed=True locally."""
    req = body or AgentCliInstallShimRequest()
    target_dir: Path | None = None
    if req.target_dir is not None:
        trimmed = req.target_dir.strip()
        if not trimmed or "\x00" in trimmed:
            raise HTTPException(status_code=400, detail="target_dir must not be empty.")
        target_dir = Path(trimmed).expanduser()

    try:
        try:
            from ..agent_cli.templates import install_shim

            raw_result = install_shim(target_dir=target_dir)
        except ImportError:
            raw_result = _fallback_install_shim(target_dir=target_dir)
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = {
        "installed": bool(raw_result.get("installed", True)),
        "shim_path": str(raw_result.get("shim_path", "")),
        "claude_md_snippet": str(raw_result.get("claude_md_snippet", "")),
        "cursor_rules_snippet": str(raw_result.get("cursor_rules_snippet", "")),
        "raycast_script": str(raw_result.get("raycast_script", "")),
    }

    if result["installed"]:
        state = _load_onboarding_persisted()
        state["shim_installed"] = True
        _save_onboarding_persisted(state)

    return ApiResponse(success=True, data=result)


# ── Pillar 3: Privacy-by-Default Guardrails & Storage Quota ────────────────


@wave3_polish_router.get(
    "/desktop/privacy-guard",
    response_model=ApiResponse,
    summary="Fetch privacy-by-default capture guardrails, skip counters, and storage usage",
)
def desktop_get_privacy_guard() -> ApiResponse:
    """Return active [privacy_guard] settings, preset counts, skipped stats, and disk usage."""
    return ApiResponse(success=True, data=_build_privacy_guard_payload())


@wave3_polish_router.put(
    "/desktop/privacy-guard",
    response_model=ApiResponse,
    summary="Atomically update [privacy_guard] toggles, exclusions, and storage quota in config.toml",
)
def desktop_update_privacy_guard(body: PrivacyGuardUpdateRequest) -> ApiResponse:
    """Persist [privacy_guard] settings atomically and return the updated state."""
    updates: dict[str, Any] = {}
    for field_name in (
        "exclude_private_browsing",
        "exclude_password_managers",
        "exclude_banking_finance",
        "excluded_apps",
        "excluded_domains",
        "max_storage_gb",
        "retention_days",
        "auto_prune_enabled",
    ):
        if field_name in body.model_fields_set:
            updates[field_name] = getattr(body, field_name)

    try:
        _save_privacy_guard_settings(updates)
    except (OSError, RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return ApiResponse(success=True, data=_build_privacy_guard_payload())


@wave3_polish_router.post(
    "/desktop/privacy-guard/prune",
    response_model=ApiResponse,
    summary="Preview or execute local storage retention and quota pruning",
)
def desktop_prune_privacy_guard_storage(
    body: PrivacyGuardPruneRequest | None = None,
) -> ApiResponse:
    """Run StorageQuotaManager.prune_to_policy with optional dry-run preview."""
    req = body or PrivacyGuardPruneRequest()
    settings = _read_privacy_guard_settings()
    root_dir = paths.root()

    try:
        from ..privacy.capture_guard import StorageQuotaManager

        guard_cfg: Any = _FallbackPrivacyGuardCfg(**settings)
        try:
            from .. import config as config_mod

            loaded_cfg = config_mod.load(paths.config_file())
            guard_cfg = getattr(loaded_cfg, "privacy_guard", loaded_cfg)
        except Exception:  # noqa: BLE001
            pass

        quota_mgr = StorageQuotaManager()
        prune_res = quota_mgr.prune_to_policy(root_dir, cfg=guard_cfg, dry_run=req.dry_run)
        raw_dict = _to_plain_dict(prune_res)
        payload = {
            "dry_run": bool(raw_dict.get("dry_run", req.dry_run)),
            "deleted_files": int(raw_dict.get("deleted_files", 0)),
            "freed_bytes": int(raw_dict.get("freed_bytes", 0)),
            "remaining_bytes": int(raw_dict.get("remaining_bytes", 0)),
        }
    except ImportError:
        payload = _fallback_prune_storage(
            root_dir,
            max_storage_gb=float(settings["max_storage_gb"]),
            retention_days=int(settings["retention_days"]),
            dry_run=req.dry_run,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return ApiResponse(success=True, data=payload)


# ── Pillar 4A: Verifiable Evidence Inspector ───────────────────────────────


@wave3_polish_router.get(
    "/desktop/evidence/{evidence_id:path}",
    response_model=ApiResponse,
    summary="Inspect a verifiable citation source and its surrounding timeline context",
)
def desktop_get_evidence(
    evidence_id: str,
    window_minutes: int = Query(
        default=5,
        ge=1,
        le=120,
        description="Context window in minutes before and after the evidence timestamp.",
    ),
) -> ApiResponse:
    """Resolve an evidence ID and return the L0-scrubbed record plus surrounding events."""
    cleaned = evidence_id.strip()
    if not cleaned or "\x00" in cleaned or ".." in Path(cleaned).parts:
        raise HTTPException(status_code=400, detail="Invalid evidence identifier.")

    record = get_evidence_context(cleaned, window_minutes=window_minutes)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=f"Evidence item '{cleaned}' not found.",
        )
    return ApiResponse(success=True, data=record)


# ── Pillar 4B: Opt-In Local Audio & Meeting Memory ─────────────────────────


@wave3_polish_router.get(
    "/desktop/audio/status",
    response_model=ApiResponse,
    summary="Fetch opt-in local audio status, recommended ASR model, and transcript stats",
)
def desktop_get_audio_status() -> ApiResponse:
    """Return local audio capture opt-in status, available engines, and transcript metrics."""
    with fts.cursor() as conn:
        status = audio_mod.get_audio_status(conn)
    return ApiResponse(success=True, data=status)


@wave3_polish_router.post(
    "/desktop/audio/toggle",
    response_model=ApiResponse,
    summary="Enable or disable opt-in local audio capture and choose preferred ASR engine",
)
def desktop_toggle_audio(body: AudioToggleRequest) -> ApiResponse:
    """Persist opt-in local audio capture settings in config.toml and return updated status."""
    try:
        audio_mod.save_audio_settings(enabled=body.enabled, engine=body.engine)
    except (ValueError, RuntimeError, OSError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    with fts.cursor() as conn:
        status = audio_mod.get_audio_status(conn)
    return ApiResponse(success=True, data=status)


@wave3_polish_router.post(
    "/desktop/audio/import",
    response_model=ApiResponse,
    summary="Transcribe a local audio recording offline, scrub via L0, and store locally",
)
def desktop_import_audio(body: AudioImportRequest) -> ApiResponse:
    """Import a local audio file (or deterministic mock segments) with mandatory L0 scrubbing."""
    try:
        with fts.cursor() as conn:
            result = audio_mod.import_audio_file(
                conn,
                file_path=body.file_path,
                title=body.title,
                source_kind=body.source_kind,
                mock_segments=body.mock_segments,
            )
    except (
        ValueError,
        FileNotFoundError,
        audio_mod.AudioTranscriberUnavailableError,
    ) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data=result)


@wave3_polish_router.get(
    "/desktop/audio/transcripts",
    response_model=ApiResponse,
    summary="List recent L0-scrubbed local audio transcripts",
)
def desktop_list_audio_transcripts(
    limit: int = Query(
        default=30,
        ge=1,
        le=200,
        description="Maximum number of recent transcripts to return.",
    ),
) -> ApiResponse:
    """Return recent local audio transcripts sorted newest first."""
    with fts.cursor() as conn:
        transcripts = audio_mod.list_transcripts(conn, limit=limit)
    return ApiResponse(success=True, data={"transcripts": transcripts})


@wave3_polish_router.delete(
    "/desktop/audio/transcripts/{transcript_id}",
    response_model=ApiResponse,
    summary="Delete a specific local audio transcript immediately",
)
def desktop_delete_audio_transcript(transcript_id: str) -> ApiResponse:
    """Delete an audio transcript by ID; return HTTP 404 when not found."""
    safe_id = _validate_resource_id(transcript_id, "audio transcript")
    with fts.cursor() as conn:
        deleted = audio_mod.delete_transcript(conn, safe_id)
    if not deleted:
        raise HTTPException(
            status_code=404,
            detail=f"Audio transcript '{safe_id}' not found.",
        )
    return ApiResponse(success=True, data={"deleted": True, "id": safe_id})
