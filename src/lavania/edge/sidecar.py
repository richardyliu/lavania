"""Process-isolated local edge inference sidecar supervisor.

Manages the lifecycle of the Liquid AI (LFM2 / LFM2.5) edge inference sidecar
bound strictly to ``127.0.0.1:8743`` with an ephemeral per-launch 32-byte
Bearer token.

Security & reliability invariants:
- NEVER imports ``mlx``, ``mlx_lm``, or ``llama_cpp`` in-process.
- Rejects any non-loopback bind host before spawning a subprocess.
- Ephemeral Bearer token is generated per launch via ``secrets.token_hex(32)``,
  never written to disk, and never logged.
- Enforces Tier S 60-second idle auto-eviction via :meth:`check_idle_evict`.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .. import paths
from ..logger import get
from .mlx_auth_proxy import MlxAuthProxyServer, allocate_ephemeral_loopback_port
from .provider import (
    EDGE_DEFAULT_HOST,
    EDGE_DEFAULT_PORT,
    EdgeHealthStatus,
    EdgeModelProvider,
    EdgeSecurityError,
    EdgeUnavailableError,
    FakeEdgeProvider,
    LlamaServerEdgeProvider,
    MlxEdgeProvider,
    assert_loopback_url,
)

logger = get("lavania.edge.sidecar")

TIER_S_IDLE_EVICT_SECONDS = 60.0
SIDECAR_STATE_FILENAME = ".edge-sidecar.json"


@dataclass(frozen=True)
class EdgeModelSpec:
    """Curated edge model specification for a hardware tier."""

    model_id: str
    backend: Literal["llama_server", "mlx"]
    quantization: str
    approx_size_gb: float
    license_name: str
    filename: str
    download_url: str
    sha256: str = ""
    role: str = "tier1_edge"


EDGE_MODEL_CATALOG: dict[str, EdgeModelSpec] = {
    "LFM2-350M-Extract": EdgeModelSpec(
        model_id="LFM2-350M-Extract",
        backend="llama_server",
        quantization="Q4_K_M",
        approx_size_gb=0.25,
        license_name="LFM Open License v1.0",
        filename="LFM2-350M-Extract-Q4_K_M.gguf",
        download_url="https://huggingface.co/LiquidAI/LFM2-350M-Extract-GGUF",
        role="tier1_pii_extract",
    ),
    "LFM2.5-1.2B-Instruct": EdgeModelSpec(
        model_id="LFM2.5-1.2B-Instruct",
        backend="mlx",
        quantization="4bit",
        approx_size_gb=0.80,
        license_name="LFM Open License v1.0",
        filename="LFM2.5-1.2B-Instruct-4bit",
        download_url="https://huggingface.co/LiquidAI/LFM2.5-1.2B-Instruct-MLX-4bit",
        role="tier1_edge",
    ),
    "LFM2.5-Encoder-230M": EdgeModelSpec(
        model_id="LFM2.5-Encoder-230M",
        backend="llama_server",
        quantization="Q8_0",
        approx_size_gb=0.28,
        license_name="LFM Open License v1.0",
        filename="LFM2.5-Encoder-230M-Q8_0.gguf",
        download_url="https://huggingface.co/LiquidAI/LFM2.5-Encoder-230M-GGUF",
        role="embeddings",
    ),
    "LFM2.5-Encoder-350M": EdgeModelSpec(
        model_id="LFM2.5-Encoder-350M",
        backend="llama_server",
        quantization="Q8_0",
        approx_size_gb=0.40,
        license_name="LFM Open License v1.0",
        filename="LFM2.5-Encoder-350M-Q8_0.gguf",
        download_url="https://huggingface.co/LiquidAI/LFM2.5-Encoder-350M-GGUF",
        role="embeddings",
    ),
    "LFM2.5-8B-A1B": EdgeModelSpec(
        model_id="LFM2.5-8B-A1B",
        backend="mlx",
        quantization="4bit",
        approx_size_gb=5.0,
        license_name="LFM Open License v1.0",
        filename="LFM2.5-8B-A1B-4bit",
        download_url="https://huggingface.co/LiquidAI/LFM2.5-8B-A1B-MLX-4bit",
        role="tier2_sovereign_batch",
    ),
    "LFM2.5-24B-A2B": EdgeModelSpec(
        model_id="LFM2.5-24B-A2B",
        backend="mlx",
        quantization="4bit",
        approx_size_gb=14.0,
        license_name="LFM Open License v1.0",
        filename="LFM2.5-24B-A2B-4bit",
        download_url="https://huggingface.co/LiquidAI/LFM2.5-24B-A2B-MLX-4bit",
        role="tier2_sovereign_batch",
    ),
}

_TIER_MODEL_IDS: dict[str, tuple[str, ...]] = {
    "S": ("LFM2-350M-Extract",),
    "M": ("LFM2-350M-Extract", "LFM2.5-Encoder-230M"),
    "L": ("LFM2.5-1.2B-Instruct", "LFM2.5-Encoder-350M"),
    "XL": ("LFM2.5-1.2B-Instruct", "LFM2-350M-Extract", "LFM2.5-Encoder-350M", "LFM2.5-24B-A2B"),
}


def tier_model_specs(tier: str) -> tuple[EdgeModelSpec, ...]:
    """Return the curated Liquid AI model specs for hardware tier ``S/M/L/XL``."""
    normalized = tier.strip().upper()
    ids = _TIER_MODEL_IDS.get(normalized, _TIER_MODEL_IDS["M"])
    return tuple(EDGE_MODEL_CATALOG[model_id] for model_id in ids)


def models_dir() -> Path:
    """Owner-only directory storing downloaded edge model weights."""
    return paths.ensure_private_dir(paths.root() / "models")


def sidecar_state_file() -> Path:
    """Owner-only metadata file tracking the active sidecar PID (never stores tokens)."""
    return paths.root() / SIDECAR_STATE_FILENAME


def verify_file_sha256(path: Path, expected_sha256: str) -> bool:
    """Verify the SHA-256 digest of a downloaded weight file in streaming chunks."""
    expected = expected_sha256.strip().lower()
    if not expected:
        raise ValueError("Expected SHA-256 digest must not be empty.")
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest().lower() == expected


@dataclass(frozen=True)
class EdgeSidecarConfig:
    """Runtime configuration for :class:`EdgeSidecarSupervisor`."""

    host: str = EDGE_DEFAULT_HOST
    port: int = EDGE_DEFAULT_PORT
    backend: Literal["llama_server", "mlx", "fake"] = "llama_server"
    model_id: str = "LFM2-350M-Extract"
    model_path: Path | None = None
    executable: str = ""
    tier: str = "M"
    idle_evict_seconds: float = TIER_S_IDLE_EVICT_SECONDS
    auto_evict_on_idle: bool | None = None
    startup_timeout_s: float = 15.0
    shutdown_timeout_s: float = 5.0
    extra_args: tuple[str, ...] = ()

    @property
    def base_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return assert_loopback_url(f"http://{host}:{self.port}/v1")

    @property
    def should_auto_evict(self) -> bool:
        if self.auto_evict_on_idle is not None:
            return self.auto_evict_on_idle
        return self.tier.strip().upper() == "S"


@dataclass(frozen=True)
class EdgeSidecarStatus:
    """Point-in-time status snapshot of the local edge sidecar."""

    running: bool
    pid: int | None
    base_url: str
    backend: str
    model_id: str
    tier: str
    rss_mb: float | None
    idle_seconds: float
    auto_evict_on_idle: bool
    healthy: bool
    latency_ms: float | None
    evicted_count: int = 0
    detail: str = ""


def _default_rss_probe(pid: int) -> float | None:
    """Portable RSS probe in MiB using /proc on Linux or POSIX ``ps`` elsewhere."""
    proc_status = Path(f"/proc/{pid}/status")
    if proc_status.is_file():
        try:
            for line in proc_status.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return round(int(parts[1]) / 1024.0, 2)
        except (OSError, ValueError):
            pass
    try:
        completed = subprocess.run(
            ["ps", "-o", "rss=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        raw = completed.stdout.strip()
        if completed.returncode == 0 and raw.isdigit():
            return round(int(raw) / 1024.0, 2)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None


class EdgeSidecarSupervisor:
    """Process-isolated supervisor for the local Liquid AI edge inference sidecar."""

    def __init__(
        self,
        config: EdgeSidecarConfig | None = None,
        *,
        clock: Callable[[], float] | None = None,
        popen_factory: Callable[..., Any] | None = None,
        rss_probe: Callable[[int], float | None] | None = None,
        provider_factory: Callable[[EdgeSidecarConfig, str], EdgeModelProvider] | None = None,
        proxy_factory: Callable[[str, int, str, str], Any] | None = None,
        port_allocator: Callable[[str, int | None], int] | None = None,
        persist_state: bool = False,
    ) -> None:
        self._config = config or EdgeSidecarConfig()
        # Validate strict loopback immediately on construction.
        self._base_url = self._config.base_url
        self._clock = clock or time.monotonic
        self._popen_factory = popen_factory or subprocess.Popen
        self._rss_probe = rss_probe or _default_rss_probe
        self._provider_factory = provider_factory
        self._proxy_factory = proxy_factory
        self._port_allocator = port_allocator or (
            lambda host, exclude_port: allocate_ephemeral_loopback_port(
                host, exclude_port=exclude_port
            )
        )
        self._persist_state = persist_state

        self._lock = threading.RLock()
        self._proc: Any = None
        self._auth_proxy: Any = None
        self._internal_port: int | None = None
        self._fake_running: bool = False
        self._bearer_token: str = ""
        self._provider: EdgeModelProvider | None = None
        self._started_at: float | None = None
        self._last_activity: float | None = None
        self._evicted_count: int = 0

    @property
    def config(self) -> EdgeSidecarConfig:
        return self._config

    @property
    def base_url(self) -> str:
        return self._base_url

    @property
    def internal_port(self) -> int | None:
        """Internal ephemeral loopback port used by ``mlx_lm.server`` behind the auth proxy."""
        with self._lock:
            return self._internal_port

    @property
    def bearer_token(self) -> str:
        """Current ephemeral per-launch 32-byte hex Bearer token (in-memory only)."""
        with self._lock:
            return self._bearer_token

    @property
    def evicted_count(self) -> int:
        with self._lock:
            return self._evicted_count

    def is_running(self) -> bool:
        with self._lock:
            if self._config.backend == "fake":
                return self._fake_running
            proc_alive = self._proc is not None and self._proc.poll() is None
            if not proc_alive:
                return False
            if self._config.backend == "mlx" and self._auth_proxy is not None:
                return bool(self._auth_proxy.is_running())
            return True

    @staticmethod
    def _validate_llama_extra_args(extra_args: tuple[str, ...]) -> None:
        """Reject CLI API-key flags so ephemeral Bearer tokens stay env-only and never in argv."""
        for arg in extra_args:
            normalized = arg.strip()
            if normalized == "--api-key" or normalized.startswith("--api-key="):
                raise EdgeSecurityError(
                    "Do not pass --api-key in extra_args; Lavania enforces LLAMA_API_KEY via "
                    "an ephemeral per-launch environment variable."
                )

    def _build_launch_command(self, *, bind_port: int | None = None) -> list[str]:
        cfg = self._config
        assert_loopback_url(cfg.base_url)
        target_port = cfg.port if bind_port is None else bind_port
        if cfg.backend == "llama_server":
            self._validate_llama_extra_args(cfg.extra_args)
            exe = cfg.executable or shutil.which("llama-server") or "llama-server"
            cmd = [
                exe,
                "--host",
                cfg.host,
                "--port",
                str(target_port),
            ]
            if cfg.model_path is not None:
                cmd.extend(["--model", str(cfg.model_path)])
            cmd.extend(cfg.extra_args)
            return cmd
        if cfg.backend == "mlx":
            exe = cfg.executable or shutil.which("mlx_lm.server") or "mlx_lm.server"
            model_arg = str(cfg.model_path) if cfg.model_path is not None else cfg.model_id
            cmd = [
                exe,
                "--host",
                cfg.host,
                "--port",
                str(target_port),
                "--model",
                model_arg,
            ]
            cmd.extend(cfg.extra_args)
            return cmd
        raise EdgeSecurityError(f"Cannot build subprocess command for backend {cfg.backend!r}.")

    def _create_auth_proxy(self, *, upstream_port: int, token: str) -> Any:
        host = self._config.host
        formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        upstream_url = assert_loopback_url(f"http://{formatted_host}:{upstream_port}")
        if self._proxy_factory is not None:
            return self._proxy_factory(host, self._config.port, upstream_url, token)
        return MlxAuthProxyServer(
            listen_host=host,
            listen_port=self._config.port,
            upstream_url=upstream_url,
            bearer_token=token,
        )

    def _create_provider(self, token: str) -> EdgeModelProvider:
        if self._provider_factory is not None:
            return self._provider_factory(self._config, token)
        if self._config.backend == "fake":
            return FakeEdgeProvider(model_id=self._config.model_id, base_url=self._base_url)
        if self._config.backend == "mlx":
            wire_model_id = (
                str(self._config.model_path)
                if self._config.model_path is not None
                else self._config.model_id
            )
            return MlxEdgeProvider(
                base_url=self._base_url,
                model_id=wire_model_id,
                bearer_token=token,
            )
        return LlamaServerEdgeProvider(
            base_url=self._base_url,
            model_id=self._config.model_id,
            bearer_token=token,
        )

    def start(self, *, wait_ready: bool = True) -> EdgeSidecarStatus:
        """Start the isolated sidecar subprocess with a fresh 32-byte Bearer token."""
        with self._lock:
            if self.is_running():
                self.touch()
                return self.status()

            assert_loopback_url(self._config.base_url)
            token = secrets.token_hex(32)
            now = self._clock()

            if self._config.backend == "fake":
                self._bearer_token = token
                self._fake_running = True
                self._started_at = now
                self._last_activity = now
                self._provider = self._create_provider(token)
                self._write_state_file(pid=os.getpid())
                return self.status()

            internal_port: int | None = None
            if self._config.backend == "mlx":
                internal_port = self._port_allocator(self._config.host, self._config.port)
                cmd = self._build_launch_command(bind_port=internal_port)
            else:
                cmd = self._build_launch_command()

            child_env = dict(os.environ)
            # Deliver ephemeral Bearer token via environment so it never appears in process argv.
            # llama-server enforces LLAMA_API_KEY natively; MLX enforces it via MlxAuthProxyServer.
            child_env["LLAMA_API_KEY"] = token
            child_env["LAVANIA_EDGE_TOKEN"] = token

            try:
                proc = self._popen_factory(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=child_env,
                    start_new_session=True,
                )
            except OSError as exc:
                raise EdgeUnavailableError(
                    f"Failed to launch edge sidecar executable {cmd[0]!r}: {exc}"
                ) from exc

            self._proc = proc
            self._internal_port = internal_port
            self._bearer_token = token
            self._started_at = now
            self._last_activity = now

            if self._config.backend == "mlx":
                assert internal_port is not None
                proxy = self._create_auth_proxy(upstream_port=internal_port, token=token)
                try:
                    proxy.start(startup_timeout_s=min(5.0, self._config.startup_timeout_s))
                except BaseException:
                    self.stop()
                    raise
                self._auth_proxy = proxy

            self._provider = self._create_provider(token)
            self._write_state_file(pid=getattr(proc, "pid", None))

            if wait_ready:
                deadline = self._clock() + self._config.startup_timeout_s
                healthy = False
                while self._clock() <= deadline:
                    if proc.poll() is not None:
                        self.stop()
                        raise EdgeUnavailableError(
                            f"Edge sidecar exited prematurely with code {proc.returncode}."
                        )
                    probe = self._provider.health(timeout_s=1.0)
                    if probe.healthy:
                        healthy = True
                        break
                    time.sleep(0.05)
                if not healthy:
                    self.stop()
                    raise EdgeUnavailableError(
                        f"Edge sidecar failed readiness check on {self._base_url} "
                        f"within {self._config.startup_timeout_s:.1f}s."
                    )

            logger.info(
                "Edge sidecar started",
                extra={
                    "backend": self._config.backend,
                    "model_id": self._config.model_id,
                    "base_url": self._base_url,
                    "tier": self._config.tier,
                    "pid": getattr(proc, "pid", None),
                    "auth_proxy": self._auth_proxy is not None,
                },
            )
            return self.status()

    def stop(self) -> None:
        """Gracefully terminate the edge sidecar, auth proxy, and clear its ephemeral token."""
        with self._lock:
            if self._provider is not None:
                with contextlib.suppress(Exception):
                    self._provider.close()
                self._provider = None

            if self._auth_proxy is not None:
                proxy = self._auth_proxy
                self._auth_proxy = None
                with contextlib.suppress(Exception):
                    proxy.stop(timeout_s=self._config.shutdown_timeout_s)

            if self._config.backend == "fake":
                self._fake_running = False
            elif self._proc is not None:
                proc = self._proc
                self._proc = None
                if proc.poll() is None:
                    with contextlib.suppress(OSError):
                        proc.terminate()
                    try:
                        proc.wait(timeout=self._config.shutdown_timeout_s)
                    except subprocess.TimeoutExpired:
                        with contextlib.suppress(OSError):
                            proc.kill()
                        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                            proc.wait(timeout=2.0)

            self._internal_port = None
            self._bearer_token = ""
            self._started_at = None
            self._last_activity = None
            self._remove_state_file()

    def evict_for_pressure(self, *, reason: str = "critical_memory_pressure") -> bool:
        """Immediately stop the sidecar under critical memory pressure."""
        with self._lock:
            if not self.is_running():
                return False
            logger.warning(
                "Evicting edge sidecar due to memory pressure",
                extra={
                    "tier": self._config.tier,
                    "model_id": self._config.model_id,
                    "reason": reason,
                },
            )
            self.stop()
            self._evicted_count += 1
            return True

    def touch(self) -> None:
        """Record recent inference activity to reset the idle-eviction timer."""
        with self._lock:
            self._last_activity = self._clock()

    def idle_seconds(self) -> float:
        """Seconds elapsed since the last recorded edge inference call."""
        with self._lock:
            if not self.is_running() or self._last_activity is None:
                return 0.0
            return max(0.0, self._clock() - self._last_activity)

    def check_idle_evict(self) -> bool:
        """Evict the sidecar if auto-eviction is enabled (Tier S) and idle >= threshold.

        Returns True iff the sidecar was running and evicted by this call.
        """
        with self._lock:
            if not self.is_running():
                return False
            if not self._config.should_auto_evict:
                return False
            idle = self.idle_seconds()
            if idle < self._config.idle_evict_seconds:
                return False
            logger.info(
                "Evicting idle edge sidecar to reclaim memory",
                extra={
                    "tier": self._config.tier,
                    "model_id": self._config.model_id,
                    "idle_seconds": round(idle, 2),
                    "threshold_seconds": self._config.idle_evict_seconds,
                },
            )
            self.stop()
            self._evicted_count += 1
            return True

    def get_provider(self, *, auto_start: bool = False) -> EdgeModelProvider:
        """Return the active :class:`EdgeModelProvider` for this sidecar."""
        with self._lock:
            if not self.is_running():
                if auto_start:
                    self.start(wait_ready=True)
                else:
                    raise EdgeUnavailableError(
                        "Edge sidecar is not running. Start it with `lavania edge start`."
                    )
            self.touch()
            assert self._provider is not None
            return self._provider

    def probe_rss_mb(self) -> float | None:
        """Return resident memory usage (MiB) of the sidecar process, if available."""
        with self._lock:
            if not self.is_running():
                return None
            if self._config.backend == "fake":
                return 0.0
            pid = getattr(self._proc, "pid", None)
            if not isinstance(pid, int) or pid <= 0:
                return None
            return self._rss_probe(pid)

    def status(self) -> EdgeSidecarStatus:
        """Return a complete status snapshot including health and RSS memory."""
        with self._lock:
            running = self.is_running()
            pid: int | None = None
            if running:
                pid = (
                    os.getpid()
                    if self._config.backend == "fake"
                    else getattr(self._proc, "pid", None)
                )
            rss_mb = self.probe_rss_mb() if running else None
            idle = self.idle_seconds() if running else 0.0
            health_status: EdgeHealthStatus | None = None
            if running and self._provider is not None:
                health_status = self._provider.health(timeout_s=1.0)
            return EdgeSidecarStatus(
                running=running,
                pid=pid,
                base_url=self._base_url,
                backend=self._config.backend,
                model_id=self._config.model_id,
                tier=self._config.tier,
                rss_mb=rss_mb,
                idle_seconds=round(idle, 2),
                auto_evict_on_idle=self._config.should_auto_evict,
                healthy=bool(health_status.healthy) if health_status is not None else False,
                latency_ms=health_status.latency_ms if health_status is not None else None,
                evicted_count=self._evicted_count,
                detail=health_status.detail if health_status is not None else "stopped",
            )

    def _write_state_file(self, *, pid: int | None) -> None:
        if not self._persist_state:
            return
        paths.ensure_private_dir(paths.root())
        payload: dict[str, Any] = {
            "pid": pid,
            "base_url": self._base_url,
            "backend": self._config.backend,
            "model_id": self._config.model_id,
            "tier": self._config.tier,
        }
        if self._auth_proxy is not None:
            payload["auth_proxy"] = True
            payload["internal_port"] = self._internal_port
        state_path = sidecar_state_file()
        # Atomically write owner-only (0600) state file; never persist Bearer tokens.
        paths.atomic_write_private_text(state_path, json.dumps(payload, indent=2))

    def _remove_state_file(self) -> None:
        if not self._persist_state:
            return
        with contextlib.suppress(OSError):
            sidecar_state_file().unlink()


_ACTIVE_SUPERVISOR_LOCK = threading.RLock()
_active_supervisor: EdgeSidecarSupervisor | None = None


def get_active_supervisor() -> EdgeSidecarSupervisor | None:
    """Return the daemon-managed active :class:`EdgeSidecarSupervisor`, if any."""
    with _ACTIVE_SUPERVISOR_LOCK:
        return _active_supervisor


def set_active_supervisor(supervisor: EdgeSidecarSupervisor | None) -> None:
    """Register or clear the process-wide daemon-managed edge sidecar supervisor."""
    global _active_supervisor
    with _ACTIVE_SUPERVISOR_LOCK:
        _active_supervisor = supervisor


def stop_active_sidecar() -> None:
    """Best-effort stop of the registered daemon-managed edge sidecar."""
    with _ACTIVE_SUPERVISOR_LOCK:
        supervisor = _active_supervisor
        set_active_supervisor(None)
    if supervisor is not None:
        with contextlib.suppress(Exception):
            supervisor.stop()


def resolve_sidecar_config_from_hardware(
    edge_cfg: Any,
    plan: Any,
    *,
    force_fake: bool = False,
) -> EdgeSidecarConfig:
    """Build an :class:`EdgeSidecarConfig` from ``Config.edge`` and a ``TierExecutionPlan``."""
    configured_backend = str(getattr(edge_cfg, "backend", "auto") or "auto").strip().lower()
    if force_fake or configured_backend == "fake":
        backend: Literal["llama_server", "mlx", "fake"] = "fake"
    elif configured_backend == "auto":
        plan_backend = str(getattr(plan, "backend", "llama.cpp") or "llama.cpp").strip().lower()
        backend = "mlx" if plan_backend == "mlx" else "llama_server"
    elif configured_backend == "mlx":
        backend = "mlx"
    else:
        backend = "llama_server"

    tier_obj = getattr(plan, "tier", "M")
    tier_str = str(getattr(tier_obj, "value", tier_obj)).strip().upper()
    model_id = str(getattr(plan, "edge_model", "LFM2-350M-Extract") or "LFM2-350M-Extract")

    model_path: Path | None = None
    spec = EDGE_MODEL_CATALOG.get(model_id)
    if spec is not None:
        candidate = models_dir() / spec.filename
        if candidate.exists():
            model_path = candidate

    plan_resident = bool(getattr(plan, "edge_resident", tier_str != "S"))
    cfg_idle = float(getattr(edge_cfg, "idle_evict_seconds", TIER_S_IDLE_EVICT_SECONDS))
    plan_idle = getattr(plan, "idle_evict_seconds", None)
    idle_seconds = (
        float(plan_idle)
        if plan_idle is not None and cfg_idle <= 0
        else (cfg_idle if cfg_idle > 0 else TIER_S_IDLE_EVICT_SECONDS)
    )

    return EdgeSidecarConfig(
        host=str(getattr(edge_cfg, "host", EDGE_DEFAULT_HOST) or EDGE_DEFAULT_HOST),
        port=int(getattr(edge_cfg, "port", EDGE_DEFAULT_PORT)),
        backend=backend,
        model_id=model_id,
        model_path=model_path,
        tier=tier_str,
        idle_evict_seconds=idle_seconds,
        auto_evict_on_idle=not plan_resident,
    )


def read_persisted_sidecar_state() -> dict[str, Any] | None:
    """Read the persisted sidecar metadata file, returning None if absent or stale."""
    state_path = sidecar_state_file()
    if not state_path.is_file():
        return None
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def stop_persisted_sidecar() -> bool:
    """Send SIGTERM to a persisted sidecar PID and remove its state file."""
    state = read_persisted_sidecar_state()
    if not state:
        return False
    pid = state.get("pid")
    stopped = False
    if isinstance(pid, int) and pid > 0 and pid != os.getpid():
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.kill(pid, signal.SIGTERM)
            stopped = True
    with contextlib.suppress(OSError):
        sidecar_state_file().unlink()
    return stopped
