"""Authenticated desktop control-plane REST API routes.

Exposes the loopback-only control plane consumed by the native Lavania macOS
desktop application (Menu Bar + Main Window):

- ``GET /desktop/overview`` — single aggregated status snapshot
- ``POST /desktop/model/build`` — trigger a bounded personal-model build
- ``GET /hardware/profile`` & ``POST /hardware/tier`` — hardware & tier control
- ``GET /edge/status``, ``POST /edge/start``, ``POST /edge/stop``, ``POST /edge/pull``
- ``GET /privacy/status``, ``POST /privacy/test``, ``POST /privacy/purge-vault``
- ``POST /capture/pause`` & ``POST /capture/resume``
- ``GET /mcp/clients`` & ``POST /mcp/clients/{client_id}/install``

All routes inherit the owner Bearer authentication and loopback Origin/Host
guards enforced by :func:`lavania.api.build_api_app`.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from .. import __version__, paths, runtime_pid
from ..capture import ax_capture, ocr_health, ocr_local, screen_recording
from ..config import Config
from ..edge.downloader import EdgeDownloadError, EdgePullResult, pull_edge_model
from ..edge.provider import EdgeProviderError, create_edge_provider
from ..edge.sidecar import (
    EDGE_MODEL_CATALOG,
    EdgeModelSpec,
    EdgeSidecarSupervisor,
    _default_rss_probe,
    get_active_supervisor,
    models_dir,
    read_persisted_sidecar_state,
    resolve_sidecar_config_from_hardware,
    set_active_supervisor,
    stop_active_sidecar,
    stop_persisted_sidecar,
    tier_model_specs,
)
from ..hardware.models import HardwareTier
from ..hardware.profiler import (
    HardwareProfiler,
    _normalize_tier_override,
    can_run_heavy_local_job,
    load_tier_override,
    save_tier_override,
)
from ..logger import get
from ..model import (
    ModelBuildBusy,
    ModelBuildCoordinator,
    ModelRecoveryIncomplete,
    build_live_snapshot,
    run_model_build,
)
from ..model.build import PipelineOutcome
from ..platform import MemorySecretStore, PlatformNotSupportedError, get_secret_store
from ..privacy.firewall import (
    _merge_deterministic_contacts,
    scrub_l0_hard_secrets,
)
from ..privacy.lfm_pii import LfmPiiExtractor
from ..privacy.vault import (
    _L0_HARD_SECRET_PATTERNS,
    SECRET_REDACTED_MASK,
    PseudonymVault,
    SecretStoreLike,
    VaultError,
)
from ..store import fts
from .models import ApiResponse

logger = get("lavania.api.desktop")

desktop_router = APIRouter()

MAX_PRIVACY_TEST_TEXT_CHARS = 64_000
_ALLOWED_MCP_CLIENTS: tuple[str, ...] = (
    "claude-code",
    "codex",
    "cursor-agent",
    "claude-desktop",
    "opencode",
)
_MCP_CLIENT_DISPLAY_NAMES: dict[str, str] = {
    "claude-code": "Claude Code",
    "codex": "OpenAI Codex",
    "cursor-agent": "Cursor Agent",
    "claude-desktop": "Claude Desktop",
    "opencode": "OpenCode",
}

_model_build_lock = threading.Lock()
_model_build_running = False


# ── Request models ──────────────────────────────────────────────────────────


class HardwareTierRequest(BaseModel):
    """Request body for persisting a manual hardware tier override."""

    tier: str = Field(
        ...,
        min_length=1,
        max_length=16,
        description="Target hardware tier override: auto, S, M, L, or XL.",
    )

    @field_validator("tier")
    @classmethod
    def _validate_tier(cls, value: str) -> str:
        return _normalize_tier_override(value)


class EdgePullRequest(BaseModel):
    """Request body for previewing or downloading local Liquid AI edge weights."""

    dry_run: bool = Field(
        default=True,
        description="When true, return the planned weight files without downloading.",
    )
    tier: str | None = Field(
        default=None,
        max_length=16,
        description="Optional hardware tier override (S, M, L, or XL).",
    )
    model_id: str | None = Field(
        default=None,
        max_length=128,
        description="Optional specific catalog model identifier to plan or pull.",
    )


class PrivacyTestRequest(BaseModel):
    """Request body for dry-running the 3-layer privacy firewall in an ephemeral vault."""

    text: str = Field(
        ...,
        max_length=MAX_PRIVACY_TEST_TEXT_CHARS,
        description="Sample text to evaluate through L0, L1, and an ephemeral L2 vault.",
    )


class PrivacyPurgeVaultRequest(BaseModel):
    """Request body for wiping the durable pseudonym vault and rotating keys."""

    confirm: bool = Field(
        default=False,
        description="Must be explicitly set to true to wipe the vault and rotate keys.",
    )


class OcrToggleRequest(BaseModel):
    """Request body for enabling or disabling local on-device OCR fallback."""

    enabled: bool = Field(
        ...,
        description="Whether to enable local on-device OCR fallback in capture settings.",
    )


# ── Internal helpers ────────────────────────────────────────────────────────


def _get_cfg() -> Config:
    from . import routes as api_routes

    return api_routes._get_cfg()


def _mock_mode_enabled() -> bool:
    return os.environ.get("LAVANIA_LLM_MOCK", "").strip().lower() in {"1", "true", "yes"}


def _read_pid() -> int | None:
    process = runtime_pid.resolve_recorded_process()
    return process.pid if process is not None else None


def _pid_alive(pid: int | None) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _resolve_secret_store(*, ephemeral: bool = False) -> tuple[SecretStoreLike, str]:
    """Resolve the active secret store and return a safe backend label."""
    if ephemeral or _mock_mode_enabled():
        return MemorySecretStore(), "memory"
    try:
        store = get_secret_store()
    except PlatformNotSupportedError:
        return MemorySecretStore(), "memory"
    cls_name = store.__class__.__name__
    if cls_name == "MacKeychainSecretStore":
        return store, "macos_keychain"
    if cls_name == "MemorySecretStore":
        return store, "memory"
    return store, cls_name.lower()


def _resolve_tier_override(cfg: Config, explicit_override: str | None = None) -> str:
    if explicit_override is not None:
        return _normalize_tier_override(explicit_override)
    if paths.config_file().exists():
        return load_tier_override()
    raw = str(getattr(cfg.hardware, "tier_override", "auto") or "auto")
    return _normalize_tier_override(raw)


def _build_hardware_profile_payload(
    cfg: Config | None = None,
    *,
    tier_override: str | None = None,
) -> dict[str, Any]:
    active_cfg = cfg or _get_cfg()
    profiler = HardwareProfiler()
    hw_profile = profiler.probe()
    effective_override = _resolve_tier_override(active_cfg, tier_override)
    plan = profiler.resolve_plan(hw_profile, tier_override=effective_override)

    required_ram_gb = round(plan.peak_ram_budget_mb / 1024.0, 2)
    heavy_decision = can_run_heavy_local_job(
        hw_profile,
        required_ram_gb=required_ram_gb,
        allow_cloud_overflow=bool(active_cfg.hardware.allow_cloud_overflow),
        is_24b_structural=(plan.tier == HardwareTier.XL),
    )

    return {
        "os_name": hw_profile.os_name,
        "arch": hw_profile.arch,
        "chip_brand": hw_profile.chip_brand,
        "total_ram_gb": hw_profile.total_ram_gb,
        "available_ram_gb": hw_profile.available_ram_gb,
        "disk_free_gb": hw_profile.disk_free_gb,
        "has_metal": hw_profile.has_metal,
        "has_cuda": hw_profile.has_cuda,
        "has_npu": hw_profile.has_npu,
        "on_ac_power": hw_profile.on_ac_power,
        "memory_pressure": hw_profile.memory_pressure,
        "tier": plan.tier.value,
        "tier_label": plan.label,
        "tier_override": plan.override_value,
        "edge_model": plan.edge_model,
        "edge_fast_pii_model": plan.fast_pii_model,
        "edge_backend": plan.backend,
        "embedding_model": plan.embedding_model if plan.embeddings_enabled else None,
        "tier2_default_mode": plan.tier2_strategy,
        "tier2_local_model": plan.tier2_local_model,
        "ram_resident_budget_mb": plan.resident_ram_budget_mb,
        "ram_batch_peak_budget_mb": plan.peak_ram_budget_mb,
        "heavy_job_allowed": heavy_decision.allowed,
        "heavy_job_action": heavy_decision.action,
        "heavy_job_reason": heavy_decision.reason,
    }


def _build_edge_catalog() -> list[dict[str, Any]]:
    target_dir = paths.root() / "models"
    items: list[dict[str, Any]] = []
    for spec in EDGE_MODEL_CATALOG.values():
        candidate = target_dir / spec.filename
        downloaded = candidate.exists()
        items.append(
            {
                "model_id": spec.model_id,
                "backend": spec.backend,
                "filename": spec.filename,
                "size_hint_mb": round(spec.approx_size_gb * 1024.0, 1),
                "downloaded": downloaded,
                "local_path": str(candidate) if downloaded else None,
            }
        )
    return items


def _build_edge_status_payload(cfg: Config | None = None) -> dict[str, Any]:
    active_cfg = cfg or _get_cfg()
    profiler = HardwareProfiler()
    hw_profile = profiler.probe()
    plan = profiler.resolve_plan(hw_profile, tier_override=_resolve_tier_override(active_cfg))
    default_cfg = resolve_sidecar_config_from_hardware(
        active_cfg.edge,
        plan,
        force_fake=_mock_mode_enabled(),
    )

    catalog = _build_edge_catalog()
    supervisor = get_active_supervisor()

    if supervisor is not None:
        st = supervisor.status()
        running = st.running
        healthy = st.healthy
        backend = st.backend
        model_id = st.model_id
        loopback_url = st.base_url
        pid = st.pid
        rss_mb = st.rss_mb
        latency_ms = st.latency_ms
        idle_evict_seconds: int | None = (
            int(supervisor.config.idle_evict_seconds)
            if supervisor.config.should_auto_evict
            else plan.idle_evict_seconds
        )
    else:
        persisted = read_persisted_sidecar_state() or {}
        loopback_url = str(persisted.get("base_url") or default_cfg.base_url)
        model_id = str(persisted.get("model_id") or default_cfg.model_id)
        backend = (
            "fake" if _mock_mode_enabled() else str(persisted.get("backend") or default_cfg.backend)
        )
        idle_evict_seconds = (
            int(default_cfg.idle_evict_seconds)
            if default_cfg.should_auto_evict
            else plan.idle_evict_seconds
        )
        raw_pid = persisted.get("pid")
        persisted_pid = int(raw_pid) if isinstance(raw_pid, int) and raw_pid > 0 else None
        running = False
        healthy = False
        pid = None
        rss_mb = None
        latency_ms = None

        if not _mock_mode_enabled():
            alive = _pid_alive(persisted_pid)
            if alive and persisted_pid is not None:
                pid = persisted_pid
                running = True
                rss_mb = _default_rss_probe(persisted_pid)
            provider = create_edge_provider(
                backend="mlx" if backend == "mlx" else "llama_server",
                base_url=loopback_url,
                model_id=model_id,
            )
            try:
                probe = provider.health(timeout_s=0.5)
                healthy = bool(probe.healthy)
                if healthy:
                    running = True
                    latency_ms = probe.latency_ms
            except Exception:  # noqa: BLE001 - status probe degrades cleanly
                healthy = False
            finally:
                provider.close()

    weights_downloaded = any(item["downloaded"] for item in catalog if item["model_id"] == model_id)
    if not weights_downloaded and model_id not in EDGE_MODEL_CATALOG:
        weights_downloaded = any(item["downloaded"] for item in catalog)

    return {
        "enabled": bool(active_cfg.edge.enabled),
        "running": running,
        "healthy": healthy,
        "backend": backend,
        "model_id": model_id,
        "loopback_url": loopback_url,
        "pid": pid,
        "rss_mb": rss_mb,
        "latency_ms": latency_ms,
        "idle_evict_seconds": idle_evict_seconds,
        "weights_downloaded": weights_downloaded,
        "catalog": catalog,
    }


def _pull_edge_spec(spec: EdgeModelSpec, target_dir: Path) -> EdgePullResult:
    """Download one edge model spec, avoiding remote network calls in mock mode."""
    if _mock_mode_enabled():
        destination = target_dir / spec.filename
        return EdgePullResult(
            model_id=spec.model_id,
            destination=destination,
            files=(),
            total_bytes=0,
            skipped_existing=destination.exists(),
        )
    return pull_edge_model(spec, target_dir=target_dir, show_progress=False)


def _build_privacy_status_payload(cfg: Config | None = None) -> dict[str, Any]:
    active_cfg = cfg or _get_cfg()
    secret_store, keychain_backend = _resolve_secret_store()
    total_entries = 0
    counts_by_category: dict[str, int] = {}
    counts_by_sensitivity: dict[str, int] = {}

    if paths.index_db().exists():
        try:
            with fts.cursor() as conn:
                vault = PseudonymVault(conn, secret_store, auto_create_table=True)
                stats = vault.stats()
                total_entries = stats.total_entries
                counts_by_category = dict(stats.by_category)
                counts_by_sensitivity = dict(stats.by_sensitivity)
        except Exception as exc:  # noqa: BLE001 - status degrades cleanly on uninitialized root
            logger.warning("Failed to inspect pseudonym vault stats: %s", exc)

    return {
        "l0_enabled": True,
        "l1_enabled": bool(active_cfg.privacy.l1_pii_enabled),
        "l2_enabled": True,
        "fail_closed": bool(active_cfg.privacy.fail_closed),
        "rehydrate_high_sensitivity": bool(active_cfg.privacy.rehydrate_high_sensitivity),
        "vault_total_entries": total_entries,
        "counts_by_category": counts_by_category,
        "counts_by_sensitivity": counts_by_sensitivity,
        "keychain_backend": keychain_backend,
    }


def _read_last_build_at() -> str | None:
    manifest_path = paths.model_build_manifest()
    if not manifest_path.is_file():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            completed = data.get("completed_at")
            return str(completed) if completed else None
    except (OSError, ValueError):
        return None
    return None


def _build_model_counts() -> dict[str, Any]:
    last_build_at = _read_last_build_at()
    if not paths.index_db().exists():
        return {
            "points": 0,
            "lines": 0,
            "faces": 0,
            "volumes": 0,
            "root": 0,
            "last_build_at": last_build_at,
        }
    try:
        with fts.canonical_read_cursor() as conn:
            snapshot = build_live_snapshot(conn, redact=False)
        stats = snapshot.get("stats") or {}
        build_meta = snapshot.get("build") or {}
        completed = build_meta.get("completed_at") or last_build_at
        return {
            "points": int(stats.get("points", 0)),
            "lines": int(stats.get("evolution_lines", 0)) + int(stats.get("relation_lines", 0)),
            "faces": int(stats.get("faces", 0)),
            "volumes": int(stats.get("volumes", 0)),
            "root": int(stats.get("roots", 0)),
            "last_build_at": str(completed) if completed else None,
        }
    except Exception as exc:  # noqa: BLE001 - overview degrades cleanly
        logger.warning("Failed to compute model counts for desktop overview: %s", exc)
        return {
            "points": 0,
            "lines": 0,
            "faces": 0,
            "volumes": 0,
            "root": 0,
            "last_build_at": last_build_at,
        }


def _build_permissions_payload(cfg: Config) -> dict[str, Any]:
    if cfg.capture.source == "ingest":
        accessibility = True
        screen_rec = True
    else:
        try:
            accessibility = bool(ax_capture.ax_trusted(include_watcher=cfg.capture.event_driven))
        except Exception:  # noqa: BLE001
            accessibility = False
        try:
            screen_rec = bool(screen_recording.has_screen_recording())
        except Exception:  # noqa: BLE001
            screen_rec = False

    ocr_info = ocr_health.inspect(cfg.capture)
    ocr_backend = ocr_local.runtime_backend() or "unavailable"
    return {
        "accessibility": accessibility,
        "screen_recording": screen_rec,
        "ocr_ready": bool(ocr_info.ready),
        "ocr_backend": str(ocr_backend),
        "ocr_state": str(ocr_info.state),
        "ocr_enabled": bool(ocr_info.enabled),
        "ocr_runtime_available": bool(ocr_info.runtime_available),
        "ocr_models_available": bool(ocr_info.models_available),
        "ocr_detail": str(ocr_info.detail or ""),
    }


# ── MCP Client detection & installation helpers ─────────────────────────────


def _stdio_mcp_command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "mcp"]
    shim = shutil.which("lavania")
    if shim:
        return [shim, "mcp"]
    return [sys.executable, "-m", "lavania", "mcp"]


def _write_private_json(path: Path, payload: dict[str, Any]) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to replace symlinked configuration file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
        path.chmod(0o600)
    finally:
        temporary.unlink(missing_ok=True)


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, ValueError):
        return None


def _claude_desktop_config_path() -> Path:
    if sys.platform == "darwin":
        return (
            Path.home()
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json"
        )
    if sys.platform.startswith("win"):
        appdata = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
        return appdata / "Claude" / "claude_desktop_config.json"
    return Path.home() / ".config" / "Claude" / "claude_desktop_config.json"


def _mcp_client_config_path(client_id: str) -> Path:
    if client_id == "claude-code":
        return Path.home() / ".claude.json"
    if client_id == "codex":
        return Path.home() / ".codex" / "config.toml"
    if client_id == "cursor-agent":
        return Path.home() / ".cursor" / "mcp.json"
    if client_id == "claude-desktop":
        return _claude_desktop_config_path()
    if client_id == "opencode":
        return Path.home() / ".config" / "opencode" / "opencode.json"
    raise ValueError(f"Unsupported MCP client: {client_id}")


def _detect_mcp_client(client_id: str, *, server_name: str = "lavania") -> dict[str, Any]:
    name = _MCP_CLIENT_DISPLAY_NAMES[client_id]
    cfg_path = _mcp_client_config_path(client_id)
    detected = False
    installed = False
    detail = "Not detected on this machine."

    if client_id == "claude-code":
        binary = shutil.which("claude")
        data = _read_json_dict(cfg_path)
        detected = bool(binary or cfg_path.exists())
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        installed = isinstance(servers, dict) and server_name in servers
        if installed:
            detail = "Connected via user-scope MCP configuration."
        elif binary:
            detail = "CLI detected; ready to connect."
        elif cfg_path.exists():
            detail = "Configuration file found; CLI not on PATH."
    elif client_id == "codex":
        binary = shutil.which("codex")
        detected = bool(binary or cfg_path.exists() or cfg_path.parent.exists())
        if cfg_path.is_file():
            with contextlib.suppress(OSError, tomllib.TOMLDecodeError):
                parsed = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
                servers = parsed.get("mcp_servers")
                installed = isinstance(servers, dict) and server_name in servers
        if installed:
            detail = "Connected in Codex MCP configuration."
        elif binary:
            detail = "CLI detected; ready to connect."
        elif detected:
            detail = "Configuration directory found; CLI not on PATH."
    elif client_id == "cursor-agent":
        binary = shutil.which("cursor-agent")
        data = _read_json_dict(cfg_path)
        detected = bool(binary or cfg_path.exists() or cfg_path.parent.exists())
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        installed = isinstance(servers, dict) and server_name in servers
        if installed:
            detail = "Connected in Cursor user MCP configuration."
        elif binary:
            detail = "Cursor Agent CLI detected; ready to connect."
        elif detected:
            detail = "Cursor configuration directory found; ready to connect."
    elif client_id == "claude-desktop":
        app_bundle = Path("/Applications/Claude.app")
        data = _read_json_dict(cfg_path)
        detected = bool(
            cfg_path.exists()
            or cfg_path.parent.exists()
            or (sys.platform == "darwin" and app_bundle.exists())
        )
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        installed = isinstance(servers, dict) and server_name in servers
        if installed:
            detail = "Connected in Claude Desktop config (restart app to reload)."
        elif detected:
            detail = "Claude Desktop detected; ready to connect."
    elif client_id == "opencode":
        binary = shutil.which("opencode")
        jsonc_path = cfg_path.with_suffix(".jsonc")
        data = _read_json_dict(cfg_path)
        detected = bool(
            binary or cfg_path.exists() or jsonc_path.exists() or cfg_path.parent.exists()
        )
        servers = data.get("mcp") if isinstance(data, dict) else None
        installed = isinstance(servers, dict) and server_name in servers
        if installed:
            detail = "Connected in OpenCode MCP configuration."
        elif jsonc_path.exists():
            detail = "Detected opencode.jsonc; manual edit required to preserve comments."
        elif detected:
            detail = "OpenCode detected; ready to connect."

    return {
        "id": client_id,
        "name": name,
        "detected": detected,
        "installed": installed,
        "config_path": str(cfg_path),
        "status_detail": detail,
    }


def _install_mcp_client(client_id: str, *, server_name: str = "lavania") -> dict[str, Any]:
    stdio_command = _stdio_mcp_command()
    cfg_path = _mcp_client_config_path(client_id)

    if client_id == "claude-code":
        claude_bin = shutil.which("claude")
        if not claude_bin:
            return {
                "client_id": client_id,
                "installed": False,
                "verified": False,
                "message": "The 'claude' CLI was not found on PATH. Install Claude Code first.",
                "config_path": str(cfg_path),
            }
        subprocess.run(
            [claude_bin, "mcp", "remove", "-s", "user", server_name],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        res = subprocess.run(
            [claude_bin, "mcp", "add", "-s", "user", server_name, "--", *stdio_command],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "Unknown error").strip()
            return {
                "client_id": client_id,
                "installed": False,
                "verified": False,
                "message": f"Failed to register Lavania in Claude Code: {err}",
                "config_path": str(cfg_path),
            }
        status = _detect_mcp_client(client_id, server_name=server_name)
        return {
            "client_id": client_id,
            "installed": True,
            "verified": bool(status["installed"]) or res.returncode == 0,
            "message": "Registered Lavania in Claude Code (user scope).",
            "config_path": str(cfg_path),
        }

    if client_id == "codex":
        codex_bin = shutil.which("codex")
        if not codex_bin:
            return {
                "client_id": client_id,
                "installed": False,
                "verified": False,
                "message": "The 'codex' CLI was not found on PATH. Install Codex CLI first.",
                "config_path": str(cfg_path),
            }
        subprocess.run(
            [codex_bin, "mcp", "remove", server_name],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        res = subprocess.run(
            [codex_bin, "mcp", "add", server_name, "--", *stdio_command],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "Unknown error").strip()
            return {
                "client_id": client_id,
                "installed": False,
                "verified": False,
                "message": f"Failed to register Lavania in Codex CLI: {err}",
                "config_path": str(cfg_path),
            }
        status = _detect_mcp_client(client_id, server_name=server_name)
        return {
            "client_id": client_id,
            "installed": True,
            "verified": bool(status["installed"]) or res.returncode == 0,
            "message": "Registered Lavania in Codex CLI.",
            "config_path": str(cfg_path),
        }

    if client_id in {"claude-desktop", "cursor-agent"}:
        if cfg_path.is_file():
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise HTTPException(
                    status_code=400,
                    detail=f"Could not parse existing MCP config at {cfg_path}: {exc}",
                ) from exc
            if not isinstance(data, dict):
                raise HTTPException(
                    status_code=400,
                    detail=f"Unexpected top-level JSON shape in {cfg_path}; expected an object.",
                )
        else:
            data = {}
        servers = data.setdefault("mcpServers", {})
        if not isinstance(servers, dict):
            raise HTTPException(
                status_code=400,
                detail=f"Field 'mcpServers' in {cfg_path} must be a JSON object.",
            )
        servers[server_name] = {
            "command": stdio_command[0],
            "args": stdio_command[1:],
        }
        try:
            _write_private_json(cfg_path, data)
        except (OSError, RuntimeError) as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to write MCP configuration to {cfg_path}: {exc}",
            ) from exc

        verified = bool(_detect_mcp_client(client_id, server_name=server_name)["installed"])
        display = _MCP_CLIENT_DISPLAY_NAMES[client_id]
        suffix = (
            " Quit and reopen Claude Desktop to apply changes."
            if client_id == "claude-desktop"
            else ""
        )
        return {
            "client_id": client_id,
            "installed": True,
            "verified": verified,
            "message": f"Registered Lavania in {display} configuration.{suffix}",
            "config_path": str(cfg_path),
        }

    if client_id == "opencode":
        jsonc_path = cfg_path.with_suffix(".jsonc")
        if jsonc_path.exists():
            return {
                "client_id": client_id,
                "installed": False,
                "verified": False,
                "message": (
                    f"Found {jsonc_path}; edit the 'mcp' section manually to preserve comments."
                ),
                "config_path": str(jsonc_path),
            }
        existed = cfg_path.is_file()
        if existed:
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise HTTPException(
                    status_code=400,
                    detail=f"Could not parse existing OpenCode config at {cfg_path}: {exc}",
                ) from exc
            if not isinstance(data, dict):
                raise HTTPException(
                    status_code=400,
                    detail=f"Unexpected top-level JSON shape in {cfg_path}; expected an object.",
                )
        else:
            data = {"$schema": "https://opencode.ai/config.json"}
        servers = data.setdefault("mcp", {})
        if not isinstance(servers, dict):
            raise HTTPException(
                status_code=400,
                detail=f"Field 'mcp' in {cfg_path} must be a JSON object.",
            )
        servers[server_name] = {
            "type": "local",
            "command": stdio_command,
            "enabled": True,
        }
        try:
            _write_private_json(cfg_path, data)
        except (OSError, RuntimeError) as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Failed to write OpenCode configuration to {cfg_path}: {exc}",
            ) from exc
        verified = bool(_detect_mcp_client(client_id, server_name=server_name)["installed"])
        return {
            "client_id": client_id,
            "installed": True,
            "verified": verified,
            "message": "Registered Lavania in OpenCode configuration.",
            "config_path": str(cfg_path),
        }

    raise HTTPException(status_code=404, detail=f"Unknown MCP client '{client_id}'.")


# ── Routes ──────────────────────────────────────────────────────────────────


@desktop_router.get("/desktop/overview", response_model=ApiResponse, tags=["desktop"])
def desktop_overview() -> ApiResponse:
    """Return the aggregated desktop dashboard and menu bar status payload."""
    cfg = _get_cfg()
    daemon_pid = _read_pid()
    daemon_running = daemon_pid is not None
    capture_paused = paths.paused_flag().exists()
    capture_state = "paused" if capture_paused else ("active" if daemon_running else "stopped")

    human_path = paths.human_file()
    human_exists = human_path.is_file()
    human_bytes = 0
    if human_exists:
        with contextlib.suppress(OSError):
            human_bytes = int(human_path.stat().st_size)

    return ApiResponse(
        data={
            "daemon_running": daemon_running,
            "daemon_pid": daemon_pid,
            "daemon_version": __version__,
            "capture_state": capture_state,
            "capture_paused": capture_paused,
            "hardware": _build_hardware_profile_payload(cfg),
            "edge": _build_edge_status_payload(cfg),
            "privacy": _build_privacy_status_payload(cfg),
            "model_counts": _build_model_counts(),
            "human_md_path": str(human_path),
            "human_md_exists": human_exists,
            "human_md_bytes": human_bytes,
            "permissions": _build_permissions_payload(cfg),
        }
    )


@desktop_router.get("/hardware/profile", response_model=ApiResponse, tags=["hardware"])
def get_hardware_profile() -> ApiResponse:
    """Return the live host hardware profile, resolved tier plan, and heavy-job guard."""
    return ApiResponse(data=_build_hardware_profile_payload())


@desktop_router.post("/hardware/tier", response_model=ApiResponse, tags=["hardware"])
def set_hardware_tier(body: HardwareTierRequest) -> ApiResponse:
    """Persist a hardware tier override to config.toml and return the updated profile."""
    try:
        saved = save_tier_override(body.tier)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    cfg = _get_cfg()
    cfg.hardware.tier_override = saved
    return ApiResponse(data=_build_hardware_profile_payload(cfg, tier_override=saved))


@desktop_router.get("/edge/status", response_model=ApiResponse, tags=["edge"])
def get_edge_status() -> ApiResponse:
    """Return local Liquid AI edge sidecar health, metrics, and model weight catalog."""
    return ApiResponse(data=_build_edge_status_payload())


@desktop_router.post("/edge/start", response_model=ApiResponse, tags=["edge"])
def start_edge_sidecar() -> ApiResponse:
    """Start the managed local edge inference sidecar and return its updated status."""
    cfg = _get_cfg()
    existing = get_active_supervisor()
    if existing is not None and existing.is_running():
        return ApiResponse(data=_build_edge_status_payload(cfg))

    profiler = HardwareProfiler()
    hw_profile = profiler.probe()
    plan = profiler.resolve_plan(hw_profile, tier_override=_resolve_tier_override(cfg))
    sidecar_cfg = resolve_sidecar_config_from_hardware(
        cfg.edge,
        plan,
        force_fake=_mock_mode_enabled(),
    )
    supervisor = EdgeSidecarSupervisor(sidecar_cfg, persist_state=True)
    try:
        supervisor.start(wait_ready=True)
    except EdgeProviderError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    set_active_supervisor(supervisor)
    return ApiResponse(data=_build_edge_status_payload(cfg))


@desktop_router.post("/edge/stop", response_model=ApiResponse, tags=["edge"])
def stop_edge_sidecar() -> ApiResponse:
    """Stop the managed local edge inference sidecar and return its updated status."""
    stop_active_sidecar()
    stop_persisted_sidecar()
    return ApiResponse(data=_build_edge_status_payload())


@desktop_router.post("/edge/pull", response_model=ApiResponse, tags=["edge"])
def pull_edge_weights(body: EdgePullRequest) -> ApiResponse:
    """Preview or download verified Liquid AI edge model weights for a tier or model."""
    cfg = _get_cfg()
    if body.tier is not None and body.tier.strip():
        try:
            resolved_tier = HardwareTier.from_str(body.tier).value
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        profiler = HardwareProfiler()
        hw_profile = profiler.probe()
        plan = profiler.resolve_plan(hw_profile, tier_override=_resolve_tier_override(cfg))
        resolved_tier = plan.tier.value

    if body.model_id is not None and body.model_id.strip():
        requested = body.model_id.strip()
        if requested not in EDGE_MODEL_CATALOG:
            available = ", ".join(sorted(EDGE_MODEL_CATALOG))
            raise HTTPException(
                status_code=400,
                detail=f"Unknown edge model '{requested}'. Available models: {available}.",
            )
        specs: tuple[EdgeModelSpec, ...] = (EDGE_MODEL_CATALOG[requested],)
    else:
        specs = tier_model_specs(resolved_tier)

    planned_files = [spec.filename for spec in specs]
    if body.dry_run:
        target_dir = paths.root() / "models"
        all_present = bool(specs) and all((target_dir / spec.filename).exists() for spec in specs)
        return ApiResponse(
            data={
                "dry_run": True,
                "tier": resolved_tier,
                "planned_files": planned_files,
                "downloaded_files": [],
                "verified": all_present,
                "message": (
                    f"Dry run planned {len(planned_files)} model artifact(s) for Tier {resolved_tier}."
                ),
            }
        )

    target_dir = models_dir()
    downloaded_files: list[str] = []
    verified = True
    for spec in specs:
        try:
            result = _pull_edge_spec(spec, target_dir)
        except EdgeDownloadError as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Failed to download edge model '{spec.model_id}': {exc}",
            ) from exc
        if result.files:
            if not all(item.verified for item in result.files):
                verified = False
            if not result.skipped_existing:
                downloaded_files.append(spec.filename)
        elif not result.skipped_existing and not _mock_mode_enabled():
            downloaded_files.append(spec.filename)

    if _mock_mode_enabled():
        message = f"Mock mode active; verified plan for {len(planned_files)} Tier {resolved_tier} artifact(s) without network download."
    else:
        message = (
            f"Verified {len(planned_files)} edge model artifact(s) for Tier {resolved_tier} "
            f"({len(downloaded_files)} newly downloaded)."
        )
    return ApiResponse(
        data={
            "dry_run": False,
            "tier": resolved_tier,
            "planned_files": planned_files,
            "downloaded_files": downloaded_files,
            "verified": verified,
            "message": message,
        }
    )


@desktop_router.get("/privacy/status", response_model=ApiResponse, tags=["privacy"])
def get_privacy_status() -> ApiResponse:
    """Return 3-layer privacy firewall policy flags and zero-PII vault counts."""
    return ApiResponse(data=_build_privacy_status_payload())


@desktop_router.post("/privacy/test", response_model=ApiResponse, tags=["privacy"])
def test_privacy_firewall(body: PrivacyTestRequest) -> ApiResponse:
    """Dry-run L0, L1, and L2 against sample text using an isolated ephemeral vault.

    Never reads from or writes to the durable ``pseudonym_vault`` table.
    """
    cfg = _get_cfg()
    raw_text = body.text
    if not raw_text:
        return ApiResponse(
            data={
                "l0_masked_text": "",
                "l0_redaction_count": 0,
                "l0_categories": [],
                "l1_spans": [],
                "l2_pseudonymized_text": "",
                "l2_tokens_assigned": [],
                "ephemeral_vault_only": True,
            }
        )

    l0_result = scrub_l0_hard_secrets(raw_text)
    l0_text = l0_result.scrubbed_text

    owned_provider = False
    supervisor = get_active_supervisor()
    if not _mock_mode_enabled() and supervisor is not None and supervisor.is_running():
        provider = supervisor.get_provider()
    else:
        provider = create_edge_provider()
        owned_provider = True

    mem_conn = sqlite3.connect(":memory:")
    try:
        if cfg.privacy.l1_pii_enabled:
            extractor = LfmPiiExtractor(provider)
            try:
                l1_result = extractor.extract(l0_text)
            except Exception as exc:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        f"Fail-Closed: Layer-1 local PII extraction failed ({exc.__class__.__name__})."
                    ),
                ) from exc
            entities = _merge_deterministic_contacts(
                l0_text,
                l1_result.entities,
                original_capture_id=None,
            )
        else:
            entities = []

        ephemeral_vault = PseudonymVault(mem_conn, MemorySecretStore())
        try:
            l2_result = ephemeral_vault.pseudonymize(l0_text, entities)
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    f"Fail-Closed: Layer-2 ephemeral pseudonymization failed ({exc.__class__.__name__})."
                ),
            ) from exc

        protected = l2_result.pseudonymized_text
        for _, rx in _L0_HARD_SECRET_PATTERNS:
            if rx.search(protected):
                protected = rx.sub(SECRET_REDACTED_MASK, protected)
    finally:
        mem_conn.close()
        if owned_provider:
            with contextlib.suppress(Exception):
                provider.close()

    l1_spans = [
        {
            "text_preview": (entity.text if len(entity.text) <= 64 else f"{entity.text[:61]}..."),
            "category": entity.category,
            "sensitivity": entity.sensitivity,
            "start": entity.start,
            "end": entity.end,
        }
        for entity in entities
    ]

    return ApiResponse(
        data={
            "l0_masked_text": l0_text,
            "l0_redaction_count": l0_result.redaction_count + l2_result.rejected_secret_count,
            "l0_categories": list(l0_result.hits),
            "l1_spans": l1_spans,
            "l2_pseudonymized_text": protected,
            "l2_tokens_assigned": list(l2_result.tokens_used),
            "ephemeral_vault_only": True,
        }
    )


@desktop_router.post("/privacy/purge-vault", response_model=ApiResponse, tags=["privacy"])
def purge_privacy_vault(body: PrivacyPurgeVaultRequest) -> ApiResponse:
    """Wipe all durable pseudonym_vault rows and rotate encryption and HMAC keys."""
    if body.confirm is not True:
        raise HTTPException(
            status_code=400,
            detail="Vault purge requires explicit confirmation (confirm=true).",
        )

    secret_store, _ = _resolve_secret_store()
    try:
        with fts.cursor() as conn:
            vault = PseudonymVault(conn, secret_store, auto_create_table=True)
            purged = vault.purge()
    except VaultError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    return ApiResponse(
        data={
            "purged_entries": purged,
            "keys_rotated": True,
            "message": f"Purged {purged} vault entries and rotated encryption and HMAC keys.",
        }
    )


@desktop_router.post("/capture/pause", response_model=ApiResponse, tags=["capture"])
def pause_capture() -> ApiResponse:
    """Pause live screen capture without stopping the Lavania daemon."""
    paths.ensure_private_dir(paths.root())
    paths.atomic_write_private_text(paths.paused_flag(), datetime.now(UTC).isoformat() + "\n")
    return ApiResponse(
        data={
            "capture_state": "paused",
            "capture_paused": True,
        }
    )


@desktop_router.post("/capture/resume", response_model=ApiResponse, tags=["capture"])
def resume_capture() -> ApiResponse:
    """Resume live screen capture by removing the private pause marker."""
    with contextlib.suppress(OSError):
        paths.paused_flag().unlink(missing_ok=True)
    return ApiResponse(
        data={
            "capture_state": "active",
            "capture_paused": False,
        }
    )


@desktop_router.get("/mcp/clients", response_model=ApiResponse, tags=["mcp"])
def list_mcp_clients() -> ApiResponse:
    """Detect supported local MCP clients and return generic stdio MCP JSON."""
    clients = [_detect_mcp_client(client_id) for client_id in _ALLOWED_MCP_CLIENTS]
    stdio_command = _stdio_mcp_command()
    generic_config = {
        "mcpServers": {
            "lavania": {
                "command": stdio_command[0],
                "args": stdio_command[1:],
            }
        }
    }
    return ApiResponse(
        data={
            "clients": clients,
            "generic_config_json": json.dumps(generic_config, indent=2),
        }
    )


@desktop_router.post("/mcp/clients/{client_id}/install", response_model=ApiResponse, tags=["mcp"])
def install_mcp_client(client_id: str) -> ApiResponse:
    """Install Lavania's local stdio MCP entry into an allowlisted client."""
    if client_id not in _ALLOWED_MCP_CLIENTS:
        supported = ", ".join(_ALLOWED_MCP_CLIENTS)
        raise HTTPException(
            status_code=404,
            detail=f"Unknown MCP client '{client_id}'. Supported clients: {supported}.",
        )
    return ApiResponse(data=_install_mcp_client(client_id))


@desktop_router.post("/desktop/ocr/toggle", response_model=ApiResponse, tags=["desktop"])
def toggle_desktop_ocr(body: OcrToggleRequest) -> ApiResponse:
    """Enable or disable local on-device OCR fallback in config.toml."""
    from .. import config as config_mod
    from .. import ocr_setup
    from . import routes as api_routes

    cfg = _get_cfg()
    tier = cfg.capture.ocr_tier if cfg.capture.ocr_tier in ocr_setup.VALID_TIERS else "tiny"
    ocr_setup.save_ocr_config(
        enabled=body.enabled,
        tier=tier,
        config_path=paths.config_file(),
        policy="enabled" if body.enabled else "disabled",
    )
    updated_cfg = config_mod.load()
    if api_routes._cfg is not None:  # noqa: SLF001 - keep live daemon config in sync
        api_routes._cfg.capture.enable_ocr_fallback = updated_cfg.capture.enable_ocr_fallback
        api_routes._cfg.capture.ocr_policy = updated_cfg.capture.ocr_policy
        api_routes._cfg.capture.ocr_tier = updated_cfg.capture.ocr_tier
    return ApiResponse(data=_build_permissions_payload(updated_cfg))


@desktop_router.post("/desktop/model/build", response_model=ApiResponse, tags=["desktop"])
def trigger_desktop_model_build() -> ApiResponse:
    """Trigger a single-flight personal-model build cleanly."""
    global _model_build_running
    cfg = _get_cfg()

    if (
        paths.integrity_recovery_pending().exists()
        or paths.integrity_config_recovery_pending().exists()
    ):
        return ApiResponse(
            data={
                "started": False,
                "message": (
                    "Database or config recovery is incomplete; repair before building the model."
                ),
            }
        )

    with _model_build_lock:
        if _model_build_running:
            return ApiResponse(
                data={
                    "started": False,
                    "message": "A personal model build is already in progress.",
                }
            )
        _model_build_running = True

    if _mock_mode_enabled():
        try:
            run_model_build(
                cfg,
                wait_seconds=0.0,
                trigger="desktop-api",
                pipeline_runner=lambda _cfg: PipelineOutcome(),
            )
        except ModelBuildBusy:
            return ApiResponse(
                data={
                    "started": False,
                    "message": "A personal model build is already in progress.",
                }
            )
        except ModelRecoveryIncomplete as exc:
            return ApiResponse(
                data={
                    "started": False,
                    "message": str(exc),
                }
            )
        finally:
            with _model_build_lock:
                _model_build_running = False
        return ApiResponse(
            data={
                "started": True,
                "message": "Personal model build completed in mock mode.",
            }
        )

    # Non-mock mode: verify the cross-process build lock is currently free before spawning.
    try:
        with ModelBuildCoordinator().acquire(wait_seconds=0.0):
            pass
    except ModelBuildBusy:
        with _model_build_lock:
            _model_build_running = False
        return ApiResponse(
            data={
                "started": False,
                "message": "A personal model build is already in progress.",
            }
        )

    def _run_background_build() -> None:
        global _model_build_running
        try:
            run_model_build(cfg, wait_seconds=0.0, trigger="desktop-api")
        except Exception as exc:  # noqa: BLE001 - background thread logs and releases guard
            logger.warning("Background desktop model build failed: %s", exc)
        finally:
            with _model_build_lock:
                _model_build_running = False

    thread = threading.Thread(
        target=_run_background_build,
        name="lavania-desktop-model-build",
        daemon=True,
    )
    thread.start()
    return ApiResponse(
        data={
            "started": True,
            "message": "Personal model build started in the background.",
        }
    )
