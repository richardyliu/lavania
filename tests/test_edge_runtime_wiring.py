"""Tests for P0 #2 edge runtime wiring:
- Daemon EdgeSidecarSupervisor lifecycle (Tier S lazy + 60s idle eviction vs
  Tier XL resident + critical memory-pressure eviction + graceful shutdown)
- MLX loopback Bearer-auth reverse proxy & llama-server LLAMA_API_KEY checks
- Tier 1 capture noise gate & OCR structuring hook with timeout passthrough
- Real streaming Hugging Face `lavania edge pull` downloader + SHA-256 verification
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
from typer.testing import CliRunner

from lavania import paths
from lavania.capture import scheduler as capture_scheduler
from lavania.config import CaptureConfig, Config, EdgeConfig, HardwareConfig
from lavania.daemon import (
    _build_task_registry,
    _edge_sidecar_loop,
    _hard_exit,
    _shutdown_tasks,
)
from lavania.edge import (
    EDGE_MODEL_CATALOG,
    EdgeChecksumMismatchError,
    EdgeModelSpec,
    EdgeSecurityError,
    EdgeSidecarConfig,
    EdgeSidecarSupervisor,
    EdgeUnavailableError,
    FakeEdgeProvider,
    LlamaServerEdgeProvider,
    MlxAuthProxyServer,
    MlxEdgeProvider,
    allocate_ephemeral_loopback_port,
    create_mlx_auth_proxy_app,
    download_file_verified,
    edge_app,
    get_active_supervisor,
    pull_edge_model,
    set_active_supervisor,
    verify_bearer_authorization,
)
from lavania.hardware.profiler import HardwareProfiler
from lavania.store import fts as fts_store


class _FakeProcess:
    """Minimal controllable subprocess stand-in for sidecar lifecycle tests."""

    def __init__(self, pid: int = 61001) -> None:
        self.pid = pid
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = 0

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class _ControllableHardwareProbe:
    """Mutable HardwareProbeAdapter double for daemon tier & pressure tests."""

    def __init__(
        self,
        *,
        total_ram_gb: float,
        available_ram_gb: float,
        disk_free_gb: float = 120.0,
        memory_pressure: str = "normal",
        os_name: str = "darwin",
        arch: str = "arm64",
        chip_brand: str = "Apple M4 Max",
    ) -> None:
        self.total_ram_gb = total_ram_gb
        self.available_ram_gb = available_ram_gb
        self.disk_free_gb = disk_free_gb
        self.memory_pressure = memory_pressure
        self.os_name = os_name
        self.arch = arch
        self.chip_brand = chip_brand
        self.on_ac_power = True

    def probe_signals(self, data_root: Path | None = None) -> dict[str, Any]:
        del data_root
        return {
            "os_name": self.os_name,
            "arch": self.arch,
            "chip_brand": self.chip_brand,
            "total_ram_gb": self.total_ram_gb,
            "available_ram_gb": self.available_ram_gb,
            "disk_free_gb": self.disk_free_gb,
            "has_metal": self.os_name == "darwin" and self.arch == "arm64",
            "has_cuda": False,
            "has_npu": False,
            "on_ac_power": self.on_ac_power,
            "memory_pressure": self.memory_pressure,
        }

    def probe_memory_pressure(self) -> Any:
        return self.memory_pressure

    def probe_available_ram_gb(self) -> float:
        return self.available_ram_gb

    def probe_on_ac_power(self) -> bool:
        return self.on_ac_power


# ---------------------------------------------------------------------------
# 1. Daemon EdgeSidecarSupervisor Lifecycle Tests
# ---------------------------------------------------------------------------


class TestDaemonEdgeSidecarLifecycle:
    def test_registry_honors_mock_mode_and_edge_enabled_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
        enabled_mock = {td.name for td in _build_task_registry() if td.enabled(Config(), False)}
        assert "edge-sidecar" not in enabled_mock

        monkeypatch.delenv("LAVANIA_LLM_MOCK", raising=False)
        enabled_real = {
            td.name
            for td in _build_task_registry()
            if td.enabled(Config(edge=EdgeConfig(enabled=True)), False)
        }
        assert "edge-sidecar" in enabled_real

        disabled_cfg = {
            td.name
            for td in _build_task_registry()
            if td.enabled(Config(edge=EdgeConfig(enabled=False)), False)
        }
        assert "edge-sidecar" not in disabled_cfg

    async def test_tier_s_lazy_launch_and_60s_idle_eviction(
        self, ac_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        del ac_root
        monkeypatch.delenv("LAVANIA_LLM_MOCK", raising=False)
        now = [1000.0]
        created: list[EdgeSidecarSupervisor] = []

        probe = _ControllableHardwareProbe(
            total_ram_gb=8.0,
            available_ram_gb=4.0,
            disk_free_gb=20.0,
            chip_brand="Apple M2",
        )
        profiler = HardwareProfiler(probe)

        def _make_supervisor(scfg: EdgeSidecarConfig) -> EdgeSidecarSupervisor:
            assert scfg.tier == "S"
            assert scfg.should_auto_evict is True
            # Force fake backend so no external binary is spawned.
            fake_cfg = EdgeSidecarConfig(
                host=scfg.host,
                port=scfg.port,
                backend="fake",
                model_id=scfg.model_id,
                tier=scfg.tier,
                idle_evict_seconds=60.0,
                auto_evict_on_idle=True,
            )
            sup = EdgeSidecarSupervisor(fake_cfg, clock=lambda: now[0], persist_state=True)
            created.append(sup)
            return sup

        cfg = Config(
            edge=EdgeConfig(enabled=True, backend="fake", idle_evict_seconds=60),
            hardware=HardwareConfig(tier_override="auto"),
        )
        task = asyncio.create_task(
            _edge_sidecar_loop(
                cfg,
                profiler=profiler,
                supervisor_factory=_make_supervisor,
                poll_interval_seconds=0.01,
            ),
            name="edge-sidecar",
        )
        try:
            for _ in range(50):
                if created:
                    break
                await asyncio.sleep(0.01)

            assert len(created) == 1
            sup = created[0]
            assert get_active_supervisor() is sup
            # Tier S MUST stay stopped at boot until an on-demand request arrives.
            assert sup.is_running() is False

            # On-demand launch via get_provider(auto_start=True).
            provider = sup.get_provider(auto_start=True)
            assert provider.health().healthy is True
            assert sup.is_running() is True

            # Advance clock 59s -> still running.
            now[0] += 59.0
            await asyncio.sleep(0.04)
            assert sup.is_running() is True

            # Advance past 60s idle -> monitor loop evicts cleanly.
            now[0] += 2.0
            for _ in range(50):
                if not sup.is_running():
                    break
                await asyncio.sleep(0.01)
            assert sup.is_running() is False
            assert sup.evicted_count == 1
        finally:
            await _shutdown_tasks([task], timeout=2.0)

        assert get_active_supervisor() is None
        assert created[0].is_running() is False

    async def test_tier_xl_resident_critical_pressure_eviction_and_shutdown(
        self, ac_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        del ac_root
        monkeypatch.delenv("LAVANIA_LLM_MOCK", raising=False)
        created: list[EdgeSidecarSupervisor] = []

        probe = _ControllableHardwareProbe(
            total_ram_gb=36.0,
            available_ram_gb=22.0,
            disk_free_gb=150.0,
            memory_pressure="normal",
        )
        profiler = HardwareProfiler(probe)

        def _make_supervisor(scfg: EdgeSidecarConfig) -> EdgeSidecarSupervisor:
            assert scfg.tier == "XL"
            assert scfg.should_auto_evict is False
            fake_cfg = EdgeSidecarConfig(
                host=scfg.host,
                port=scfg.port,
                backend="fake",
                model_id=scfg.model_id,
                tier=scfg.tier,
                auto_evict_on_idle=False,
            )
            sup = EdgeSidecarSupervisor(fake_cfg, persist_state=True)
            created.append(sup)
            return sup

        cfg = Config(
            edge=EdgeConfig(enabled=True, backend="fake"),
            hardware=HardwareConfig(tier_override="auto"),
        )
        task = asyncio.create_task(
            _edge_sidecar_loop(
                cfg,
                profiler=profiler,
                supervisor_factory=_make_supervisor,
                poll_interval_seconds=0.01,
            ),
            name="edge-sidecar",
        )
        try:
            for _ in range(50):
                if created and created[0].is_running():
                    break
                await asyncio.sleep(0.01)

            assert len(created) == 1
            sup = created[0]
            assert sup.is_running() is True

            # Verify persisted state file is 0600 and contains no Bearer token.
            state_file = paths.root() / ".edge-sidecar.json"
            assert state_file.is_file()
            assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
            raw_state = state_file.read_text(encoding="utf-8")
            assert sup.bearer_token not in raw_state

            # Trigger critical memory pressure -> supervisor must evict immediately.
            probe.memory_pressure = "critical"
            for _ in range(50):
                if not sup.is_running():
                    break
                await asyncio.sleep(0.01)
            assert sup.is_running() is False
            assert sup.evicted_count == 1

            # Pressure returns to normal -> resident Tier XL resumes cleanly.
            probe.memory_pressure = "normal"
            for _ in range(50):
                if sup.is_running():
                    break
                await asyncio.sleep(0.01)
            assert sup.is_running() is True
        finally:
            # Graceful shutdown via _shutdown_tasks must stop the sidecar and clear registry.
            await _shutdown_tasks([task], timeout=2.0)

        assert created[0].is_running() is False
        assert get_active_supervisor() is None
        assert not (paths.root() / ".edge-sidecar.json").exists()

    async def test_edge_disabled_exits_without_launching_sidecar(self, ac_root: Path) -> None:
        del ac_root
        called = False

        def _should_not_be_called(_scfg: EdgeSidecarConfig) -> EdgeSidecarSupervisor:
            nonlocal called
            called = True
            raise AssertionError("Sidecar supervisor must not be created when edge.enabled=False")

        cfg = Config(edge=EdgeConfig(enabled=False))
        await _edge_sidecar_loop(cfg, supervisor_factory=_should_not_be_called)
        assert called is False

    def test_hard_exit_stops_active_sidecar(
        self, ac_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        del ac_root
        sup = EdgeSidecarSupervisor(EdgeSidecarConfig(backend="fake", tier="M"))
        sup.start(wait_ready=True)
        set_active_supervisor(sup)
        exit_mock = MagicMock()
        monkeypatch.setattr("lavania.daemon.os._exit", exit_mock)

        _hard_exit(MagicMock())

        assert sup.is_running() is False
        assert get_active_supervisor() is None
        exit_mock.assert_called_once_with(0)


# ---------------------------------------------------------------------------
# 2. MLX Bearer-Auth Reverse Proxy & llama-server Security Tests
# ---------------------------------------------------------------------------


class _LoopbackUpstreamStub:
    """Real loopback HTTP server simulating an unauthenticated ``mlx_lm.server``."""

    def __init__(self) -> None:
        self.received_requests: list[dict[str, Any]] = []
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                del format, args

            def _record_and_respond(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                parent.received_requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body.decode("utf-8", errors="replace"),
                    }
                )
                if self.path == "/health" or self.path == "/v1/models":
                    payload = json.dumps({"status": "ok", "data": [{"id": "LFM2.5-1.2B-Instruct"}]})
                elif self.path == "/v1/chat/completions":
                    payload = json.dumps(
                        {
                            "choices": [
                                {
                                    "message": {
                                        "content": json.dumps(
                                            {
                                                "is_high_signal": True,
                                                "score": 0.92,
                                                "reason": "coding_session",
                                            }
                                        )
                                    }
                                }
                            ]
                        }
                    )
                else:
                    self.send_response(404)
                    self.end_headers()
                    return

                encoded = payload.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def do_GET(self) -> None:
                self._record_and_respond()

            def do_POST(self) -> None:
                self._record_and_respond()

        self._httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


class TestMlxAuthProxyAndSidecarAuth:
    def test_constant_time_bearer_header_validation(self) -> None:
        token = "a" * 64
        assert verify_bearer_authorization(f"Bearer {token}", token) is True
        assert verify_bearer_authorization(f"bearer {token}", token) is True
        assert verify_bearer_authorization(None, token) is False
        assert verify_bearer_authorization("", token) is False
        assert verify_bearer_authorization(f"Basic {token}", token) is False
        assert verify_bearer_authorization("Bearer ", token) is False
        assert verify_bearer_authorization(f"Bearer {'b' * 64}", token) is False
        assert verify_bearer_authorization(f"Bearer {token} ", token) is False

    def test_proxy_rejects_non_loopback_hosts(self) -> None:
        with pytest.raises(EdgeSecurityError):
            create_mlx_auth_proxy_app(
                upstream_url="http://10.0.0.5:9000",
                bearer_token="secret-token",
            )
        with pytest.raises(EdgeSecurityError):
            MlxAuthProxyServer(
                listen_host="0.0.0.0",
                listen_port=8743,
                upstream_url="http://127.0.0.1:9000",
                bearer_token="secret-token",
            )
        with pytest.raises(EdgeSecurityError):
            create_mlx_auth_proxy_app(
                upstream_url="http://127.0.0.1:9000",
                bearer_token="",
            )

    def test_mlx_sidecar_enforces_bearer_auth_on_live_loopback_proxy(
        self, ac_root: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        del ac_root
        upstream = _LoopbackUpstreamStub()
        upstream.start()
        proxy_port = allocate_ephemeral_loopback_port("127.0.0.1", exclude_port=upstream.port)
        spawned_cmds: list[list[str]] = []
        spawned_envs: list[dict[str, str]] = []
        procs: list[_FakeProcess] = []

        def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProcess:
            spawned_cmds.append(list(cmd))
            spawned_envs.append(dict(kwargs.get("env") or {}))
            proc = _FakeProcess(pid=72000 + len(procs))
            procs.append(proc)
            return proc

        supervisor = EdgeSidecarSupervisor(
            EdgeSidecarConfig(
                host="127.0.0.1",
                port=proxy_port,
                backend="mlx",
                model_id="LFM2.5-1.2B-Instruct",
                tier="XL",
            ),
            popen_factory=_fake_popen,
            port_allocator=lambda _host, _excl: upstream.port,
            persist_state=True,
        )

        try:
            with caplog.at_level(logging.DEBUG, logger="lavania"):
                status = supervisor.start(wait_ready=True)
                assert status.running is True
                assert status.healthy is True
                assert supervisor.internal_port == upstream.port

                # mlx_lm.server MUST be bound to the internal ephemeral port, NOT proxy_port.
                cmd_str = " ".join(spawned_cmds[0])
                assert f"--port {upstream.port}" in cmd_str
                assert f"--port {proxy_port}" not in cmd_str

                token = supervisor.bearer_token
                assert len(token) == 64
                assert token not in cmd_str

                # State file must be 0600 and never store the Bearer token.
                state_path = paths.root() / ".edge-sidecar.json"
                assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
                state_text = state_path.read_text(encoding="utf-8")
                assert token not in state_text
                assert json.loads(state_text)["auth_proxy"] is True

                before_unauth_count = len(upstream.received_requests)
                with httpx.Client(
                    base_url=f"http://127.0.0.1:{proxy_port}", trust_env=False
                ) as client:
                    # Missing Authorization -> 401
                    r_missing = client.get("/health")
                    assert r_missing.status_code == 401
                    assert r_missing.headers.get("www-authenticate") == "Bearer"

                    # Wrong Bearer token -> 401
                    r_wrong = client.post(
                        "/v1/chat/completions",
                        headers={"Authorization": f"Bearer {'0' * 64}"},
                        json={"model": "LFM2.5-1.2B-Instruct", "messages": []},
                    )
                    assert r_wrong.status_code == 401

                    # Wrong auth scheme -> 401
                    r_scheme = client.get(
                        "/v1/models",
                        headers={"Authorization": f"Basic {token}"},
                    )
                    assert r_scheme.status_code == 401

                    # None of the unauthorized requests ever reached the upstream mlx_lm.server!
                    assert len(upstream.received_requests) == before_unauth_count

                    # Valid Bearer token forwards cleanly via MlxEdgeProvider.
                    mlx_client = MlxEdgeProvider(
                        base_url=supervisor.base_url,
                        model_id="LFM2.5-1.2B-Instruct",
                        bearer_token=token,
                    )
                    try:
                        assert mlx_client.health().healthy is True
                        worth = mlx_client.classify_worthiness(
                            "Implementing MLX auth proxy and running unit tests."
                        )
                        assert worth.is_high_signal is True
                        assert worth.score == pytest.approx(0.92)
                    finally:
                        mlx_client.close()

                # Verify Authorization header was stripped before reaching upstream mlx_lm.server.
                assert upstream.received_requests
                assert all(
                    "authorization" not in req["headers"] for req in upstream.received_requests
                )

            # Bearer token must NEVER appear in logs.
            joined_logs = "\n".join(
                rec.getMessage() + " " + str(rec.__dict__) for rec in caplog.records
            )
            assert token not in joined_logs
        finally:
            supervisor.stop()
            upstream.stop()

        assert supervisor.is_running() is False
        assert supervisor.bearer_token == ""
        assert procs[0].terminated is True

    def test_llama_server_enforces_env_api_key_and_rejects_argv_override(
        self, ac_root: Path
    ) -> None:
        del ac_root
        bad_sup = EdgeSidecarSupervisor(
            EdgeSidecarConfig(
                backend="llama_server",
                extra_args=("--api-key", "leaked-cli-key"),
            )
        )
        with pytest.raises(EdgeSecurityError, match="LLAMA_API_KEY"):
            bad_sup.start(wait_ready=False)

        captured_cmds: list[list[str]] = []
        captured_envs: list[dict[str, str]] = []
        procs: list[_FakeProcess] = []

        def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProcess:
            captured_cmds.append(list(cmd))
            captured_envs.append(dict(kwargs.get("env") or {}))
            proc = _FakeProcess(pid=73000)
            procs.append(proc)
            return proc

        good_sup = EdgeSidecarSupervisor(
            EdgeSidecarConfig(backend="llama_server", tier="M"),
            popen_factory=_fake_popen,
            provider_factory=lambda cfg, _tok: FakeEdgeProvider(
                model_id=cfg.model_id, base_url=cfg.base_url
            ),
            persist_state=True,
        )
        try:
            st = good_sup.start(wait_ready=True)
            assert st.running is True
            tok = good_sup.bearer_token
            assert len(tok) == 64
            assert captured_envs[0]["LLAMA_API_KEY"] == tok
            assert captured_envs[0]["LAVANIA_EDGE_TOKEN"] == tok
            assert tok not in " ".join(captured_cmds[0])

            state_file = paths.root() / ".edge-sidecar.json"
            assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
            assert tok not in state_file.read_text(encoding="utf-8")
        finally:
            good_sup.stop()


# ---------------------------------------------------------------------------
# 3. Tier 1 Capture Noise Gate & OCR Structuring Hook Tests
# ---------------------------------------------------------------------------


class _SlowTimeoutEdgeProvider(FakeEdgeProvider):
    """Edge provider double whose classify/structure calls hang past the short timeout."""

    def classify_worthiness(self, text: str, **kwargs: Any) -> Any:
        del text, kwargs
        time.sleep(0.5)
        raise AssertionError("Should have timed out before returning")

    def structure_ocr(self, raw_ocr_text: str, **kwargs: Any) -> Any:
        del raw_ocr_text, kwargs
        time.sleep(0.5)
        raise AssertionError("Should have timed out before returning")


class _OcrTimeoutOnlyEdgeProvider(FakeEdgeProvider):
    """Worthiness succeeds quickly, but structure_ocr raises EdgeUnavailableError timeout."""

    def structure_ocr(self, raw_ocr_text: str, **kwargs: Any) -> Any:
        del raw_ocr_text, kwargs
        raise EdgeUnavailableError("Edge sidecar request timed out.")


class TestTier1CaptureHook:
    def test_provider_classify_worthiness_and_structure_ocr_over_http(self) -> None:
        def _handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            schema_props = body["json_schema"]["properties"]
            if "is_high_signal" in schema_props:
                content = json.dumps(
                    {"is_high_signal": True, "score": 0.88, "reason": "active_editor"}
                )
            else:
                content = json.dumps(
                    {"cleaned_text": "Sprint review notes: ship v1 Friday.", "confidence": 0.94}
                )
            return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

        provider = LlamaServerEdgeProvider(
            model_id="LFM2-350M-Extract",
            bearer_token="test-token",
            transport=httpx.MockTransport(_handler),
        )
        try:
            w = provider.classify_worthiness(
                "Sprint review notes: ship v1 Friday.",
                app_name="Notes",
                window_title="Roadmap",
            )
            assert w.is_high_signal is True
            assert w.score == pytest.approx(0.88)

            s = provider.structure_ocr(
                "Sprint   review   notes:  ship v1 Friday.",
                app_name="Notes",
                window_title="Roadmap",
            )
            assert s.cleaned_text == "Sprint review notes: ship v1 Friday."
            assert s.confidence == pytest.approx(0.94)
        finally:
            provider.close()

    def test_tier1_hook_structures_high_signal_ocr_and_preserves_on_timeout(self) -> None:
        noisy_ocr = "Alice   reviewed   the   Lavania   edge   architecture   spec."
        fake = FakeEdgeProvider()

        res = capture_scheduler.apply_tier1_edge_hook(
            noisy_ocr,
            meta={"app_name": "WeChat", "title": "Engineering"},
            is_ocr=True,
            edge_enabled=True,
            edge_provider=fake,
        )
        assert res.applied is True
        assert res.is_high_signal is True
        assert res.ocr_structured is True
        assert res.text == "Alice reviewed the Lavania edge architecture spec."
        assert res.raw_text == noisy_ocr

        # Hard wall-clock timeout on worthiness -> deterministic passthrough, NEVER drop!
        slow = _SlowTimeoutEdgeProvider()
        t0 = time.monotonic()
        timed_out = capture_scheduler.apply_tier1_edge_hook(
            noisy_ocr,
            meta={"app_name": "WeChat", "title": "Engineering"},
            is_ocr=True,
            edge_enabled=True,
            edge_provider=slow,
            worthiness_timeout_s=0.05,
            ocr_timeout_s=0.05,
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 0.35
        assert timed_out.applied is False
        assert timed_out.fallback_reason == "timeout"
        assert timed_out.is_high_signal is True
        assert timed_out.text == noisy_ocr

        # Timeout on structure_ocr alone -> preserves raw OCR text deterministically.
        ocr_timeout = capture_scheduler.apply_tier1_edge_hook(
            noisy_ocr,
            meta={"app_name": "WeChat", "title": "Engineering"},
            is_ocr=True,
            edge_enabled=True,
            edge_provider=_OcrTimeoutOnlyEdgeProvider(),
        )
        assert ocr_timeout.applied is True
        assert ocr_timeout.ocr_structured is False
        assert ocr_timeout.fallback_reason == "timeout"
        assert ocr_timeout.text == noisy_ocr

        # Disabled flag -> deterministic passthrough without calling provider.
        disabled = capture_scheduler.apply_tier1_edge_hook(
            noisy_ocr,
            is_ocr=True,
            edge_enabled=False,
            edge_provider=fake,
        )
        assert disabled.applied is False
        assert disabled.fallback_reason == "disabled"
        assert disabled.text == noisy_ocr

    def test_tier1_hook_in_finalize_and_ocr_backfill_preserves_receipt_provenance(
        self, ac_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        del ac_root
        base_capture = {
            "timestamp": "2026-12-12T10:15:00.000000+00:00",
            "schema_version": 2,
            "trigger": {"event_type": "AXFocusedWindowChanged", "app_name": "Slack"},
            "window_meta": {
                "app_name": "Slack",
                "title": "#lavania-core",
                "bundle_id": "com.tinyspeck.slackmacgap",
            },
            "ax_tree": {
                "apps": [
                    {
                        "name": "Slack",
                        "bundle_id": "com.tinyspeck.slackmacgap",
                        "is_frontmost": True,
                        "windows": [
                            {
                                "title": "#lavania-core",
                                "focused": True,
                                "elements": [
                                    {
                                        "role": "AXStaticText",
                                        "value": "Reviewed EdgeSidecarSupervisor PR and verified loopback auth.",
                                    }
                                ],
                            }
                        ],
                    }
                ]
            },
        }
        cfg = CaptureConfig(enable_ocr_fallback=False, suppress_secure_input=False)

        without_tier1 = capture_scheduler._finalize_capture(
            cfg,
            json.loads(json.dumps(base_capture)),
            ocr_jpeg_provider=lambda: None,
            edge_enabled=False,
        )
        with_tier1 = capture_scheduler._finalize_capture(
            cfg,
            json.loads(json.dumps(base_capture)),
            ocr_jpeg_provider=lambda: None,
            edge_enabled=True,
            edge_provider=FakeEdgeProvider(),
        )
        with_timeout = capture_scheduler._finalize_capture(
            cfg,
            json.loads(json.dumps(base_capture)),
            ocr_jpeg_provider=lambda: None,
            edge_enabled=True,
            edge_provider=_OcrTimeoutOnlyEdgeProvider(),
        )

        # Receipt provenance & content fingerprint remain 100% identical across all paths.
        fp_plain = capture_scheduler._content_fingerprint(without_tier1)
        fp_tier1 = capture_scheduler._content_fingerprint(with_tier1)
        fp_timeout = capture_scheduler._content_fingerprint(with_timeout)
        assert fp_tier1 == fp_plain
        assert fp_timeout == fp_plain
        assert with_tier1["visible_text"] == without_tier1["visible_text"]
        assert with_tier1["tier1_edge"]["is_high_signal"] is True

        # Verify _submit_ocr_async backfills Tier 1 structured OCR into SQLite captures table.
        with fts_store.cursor() as conn:
            fts_store.insert_capture(
                conn,
                id="cap-ocr-tier1",
                timestamp="2026-12-12T10:15:00.000000+00:00",
                app_name="WeChat",
                bundle_id="com.tencent.xinWeChat",
                window_title="Launch",
                focused_role="",
                focused_value="",
                visible_text="",
                url="",
            )

        monkeypatch.setattr(
            capture_scheduler.ocr_local,
            "recognize_detailed",
            lambda _img, _tier: (
                ["Lavania   v1   release   checklist   approved   today."],
                [[[0, 0], [100, 0], [100, 20], [0, 20]]],
                [0.99],
            ),
        )
        capture_scheduler._submit_ocr_async(
            b"fake-jpeg",
            "cap-ocr-tier1",
            "tiny",
            window_meta={"app_name": "WeChat", "title": "Launch"},
            structured=False,
            edge_enabled=True,
            edge_provider=FakeEdgeProvider(),
        )
        with fts_store.cursor() as conn:
            row = conn.execute(
                "SELECT visible_text FROM captures WHERE id = ?",
                ("cap-ocr-tier1",),
            ).fetchone()
        assert row is not None
        assert row[0] == "Lavania v1 release checklist approved today."


# ---------------------------------------------------------------------------
# 4. Real Streaming Hugging Face Downloader & `lavania edge pull` CLI Tests
# ---------------------------------------------------------------------------


class TestEdgePullDownloader:
    def test_streaming_download_atomic_0600_and_hf_redirect_sha256_pass(
        self, ac_root: Path
    ) -> None:
        del ac_root
        payload = b"GGUF" + b"\x01\x02\x03lavania-edge-weights" * 512
        expected_sha = hashlib.sha256(payload).hexdigest()
        seen_urls: list[str] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            if request.url.host == "huggingface.co":
                return httpx.Response(
                    302,
                    headers={
                        "Location": "https://cdn-lfs.hf.co/blobs/lfm2-350m.gguf",
                        "X-Linked-ETag": f'"{expected_sha}"',
                    },
                )
            return httpx.Response(
                200,
                headers={"Content-Length": str(len(payload))},
                content=payload,
            )

        spec = EDGE_MODEL_CATALOG["LFM2-350M-Extract"]
        target_dir = paths.root() / "models"
        result = pull_edge_model(
            spec,
            target_dir=target_dir,
            transport=httpx.MockTransport(_handler),
            show_progress=False,
        )

        assert result.model_id == "LFM2-350M-Extract"
        assert result.total_bytes == len(payload)
        assert result.destination == target_dir / spec.filename
        assert result.destination.read_bytes() == payload
        assert stat.S_IMODE(result.destination.stat().st_mode) == 0o600
        assert result.files[0].verified is True
        assert result.files[0].sha256 == expected_sha
        # No leftover *.part temporary files.
        assert list(target_dir.glob("*.part")) == []
        assert any("huggingface.co" in u for u in seen_urls)

    def test_corrupted_download_rejects_checksum_and_deletes_part_file(self, ac_root: Path) -> None:
        del ac_root
        good_payload = b"expected-weight-content"
        corrupted_payload = b"corrupted-tampered-bytes"
        expected_sha = hashlib.sha256(good_payload).hexdigest()

        def _handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={
                    "Content-Length": str(len(corrupted_payload)),
                    "X-LFS-SHA256": expected_sha,
                },
                content=corrupted_payload,
            )

        dest = paths.root() / "models" / "LFM2-350M-Extract-Q4_K_M.gguf"
        with pytest.raises(EdgeChecksumMismatchError, match="SHA-256 mismatch"):
            download_file_verified(
                "https://huggingface.co/LiquidAI/LFM2-350M-Extract-GGUF/resolve/main/LFM2-350M-Extract-Q4_K_M.gguf",
                dest,
                transport=httpx.MockTransport(_handler),
            )

        assert not dest.exists()
        assert list(dest.parent.glob("*.part")) == []

    def test_mlx_multifile_repo_pull_verifies_lfs_oid_digests(self, ac_root: Path) -> None:
        del ac_root
        config_bytes = b'{"model_type": "lfm2"}'
        weights_bytes = b"safetensors-binary-data" * 128
        weights_sha = hashlib.sha256(weights_bytes).hexdigest()

        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/models/LiquidAI/LFM2.5-1.2B-Instruct-MLX-4bit/tree/main":
                return httpx.Response(
                    200,
                    json=[
                        {"type": "file", "path": "config.json", "size": len(config_bytes)},
                        {
                            "type": "file",
                            "path": "model.safetensors",
                            "size": len(weights_bytes),
                            "lfs": {"oid": weights_sha, "size": len(weights_bytes)},
                        },
                    ],
                )
            if request.url.path.endswith("/config.json"):
                return httpx.Response(200, content=config_bytes)
            if request.url.path.endswith("/model.safetensors"):
                return httpx.Response(
                    200,
                    headers={"Content-Length": str(len(weights_bytes))},
                    content=weights_bytes,
                )
            return httpx.Response(404)

        spec = EDGE_MODEL_CATALOG["LFM2.5-1.2B-Instruct"]
        target_dir = paths.root() / "models"
        result = pull_edge_model(
            spec,
            target_dir=target_dir,
            transport=httpx.MockTransport(_handler),
            show_progress=False,
        )

        assert result.destination == target_dir / spec.filename
        assert (result.destination / "config.json").read_bytes() == config_bytes
        assert (result.destination / "model.safetensors").read_bytes() == weights_bytes
        assert stat.S_IMODE((result.destination / "model.safetensors").stat().st_mode) == 0o600
        assert any(f.verified and f.sha256 == weights_sha for f in result.files)

    def test_edge_pull_cli_supports_dry_run_and_real_download(
        self, ac_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        del ac_root
        runner = CliRunner()

        # --dry-run must NEVER trigger network downloads.
        def _fail_if_called(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("pull_edge_model must not run during --dry-run")

        monkeypatch.setattr("lavania.edge.cli.pull_edge_model", _fail_if_called)
        res_dry = runner.invoke(edge_app, ["pull", "--tier", "S", "--dry-run"])
        assert res_dry.exit_code == 0, res_dry.output
        assert "LFM2-350M-Extract" in res_dry.output
        assert "planned" in res_dry.output

        # Real --download / --no-dry-run path uses pull_edge_model with mocked transport.
        payload = b"verified-gguf-payload"
        expected_sha = hashlib.sha256(payload).hexdigest()

        def _mock_transport_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={
                    "Content-Length": str(len(payload)),
                    "X-Linked-ETag": f'"{expected_sha}"',
                },
                content=payload,
            )

        def _mocked_pull(spec: EdgeModelSpec, **kwargs: Any) -> Any:
            kwargs["transport"] = httpx.MockTransport(_mock_transport_handler)
            return pull_edge_model(spec, **kwargs)

        monkeypatch.setattr("lavania.edge.cli.pull_edge_model", _mocked_pull)
        res_dl = runner.invoke(edge_app, ["pull", "--model", "LFM2-350M-Extract", "--download"])
        assert res_dl.exit_code == 0, res_dl.output
        assert "Downloaded and verified" in res_dl.output
        dest = paths.root() / "models" / "LFM2-350M-Extract-Q4_K_M.gguf"
        assert dest.read_bytes() == payload
        assert stat.S_IMODE(dest.stat().st_mode) == 0o600

        # Checksum mismatch exits non-zero cleanly in English.
        def _corrupt_pull(spec: EdgeModelSpec, **kwargs: Any) -> Any:
            def _bad(_req: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    headers={"X-LFS-SHA256": "0" * 64},
                    content=b"corrupt",
                )

            kwargs["transport"] = httpx.MockTransport(_bad)
            return pull_edge_model(spec, **kwargs)

        monkeypatch.setattr("lavania.edge.cli.pull_edge_model", _corrupt_pull)
        res_bad = runner.invoke(
            edge_app,
            ["pull", "--model", "LFM2-350M-Extract", "--no-dry-run", "--overwrite"],
        )
        assert res_bad.exit_code == 1
        assert "SHA-256 mismatch" in res_bad.output
