"""Unit and loopback-HTTP integration tests for ``scripts/verify_e2e_lavania.py``."""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from lavania.edge.provider import FakeEdgeProvider
from lavania.hardware.models import HardwareProfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "verify_e2e_lavania.py"


def _load_verify_module() -> Any:
    """Import ``scripts/verify_e2e_lavania.py`` cleanly as a Python module."""
    spec = importlib.util.spec_from_file_location("verify_e2e_lavania", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_e2e_lavania"] = module
    spec.loader.exec_module(module)
    return module


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _synthetic_m4_max_profile() -> HardwareProfile:
    """Deterministic 36 GB M4 Max hardware profile so CLI tests are portable across CI OSes."""
    return HardwareProfile(
        os_name="darwin",
        arch="arm64",
        chip_brand="Apple M4 Max",
        total_ram_gb=36.0,
        available_ram_gb=20.0,
        disk_free_gb=250.0,
        has_metal=True,
        has_cuda=False,
        has_npu=True,
        on_ac_power=True,
        memory_pressure="normal",
    )


def _patch_portable_hardware_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    from lavania.hardware.profiler import HardwareProfiler

    profile = _synthetic_m4_max_profile()
    monkeypatch.setattr(HardwareProfiler, "probe", lambda self, data_root=None: profile)


class _LoopbackEdgeStubServer:
    """In-process loopback HTTP server emulating ``llama-server`` or ``mlx_lm.server``."""

    def __init__(
        self,
        *,
        expected_token: str = "",
        serve_health_endpoint: bool = True,
        inject_hallucination_once: bool = False,
        per_request_delay_s: float = 0.002,
    ) -> None:
        self.expected_token = expected_token
        self.serve_health_endpoint = serve_health_endpoint
        self.inject_hallucination_once = inject_hallucination_once
        self.per_request_delay_s = per_request_delay_s
        self.requests: list[dict[str, Any]] = []
        self._hallucination_injected = False
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/v1"

    def __enter__(self) -> _LoopbackEdgeStubServer:
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def _check_auth(self) -> bool:
                if not stub.expected_token:
                    return True
                auth = self.headers.get("Authorization", "")
                if auth == f"Bearer {stub.expected_token}":
                    return True
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return False

            def do_GET(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                if self.path == "/health":
                    if stub.serve_health_endpoint:
                        body = json.dumps({"status": "ok"}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        self.send_response(404)
                        self.end_headers()
                    return
                if self.path == "/v1/models":
                    body = json.dumps({"object": "list", "data": [{"id": "stub-model"}]}).encode(
                        "utf-8"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_auth():
                    return
                if self.path != "/v1/chat/completions":
                    self.send_response(404)
                    self.end_headers()
                    return

                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                payload = json.loads(raw_body.decode("utf-8"))

                if stub.per_request_delay_s > 0:
                    time.sleep(stub.per_request_delay_s)

                messages = payload.get("messages", [])
                user_text = ""
                for msg in messages:
                    if isinstance(msg, dict) and msg.get("role") == "user":
                        user_text = str(msg.get("content", ""))

                entities = FakeEdgeProvider._detect_pii_entities(user_text)  # noqa: SLF001
                with stub._lock:
                    stub.requests.append(
                        {
                            "path": self.path,
                            "auth": self.headers.get("Authorization", ""),
                            "payload": payload,
                        }
                    )
                    if stub.inject_hallucination_once and not stub._hallucination_injected:
                        stub._hallucination_injected = True
                        entities.append(
                            {
                                "text": "Fabricated Hallucinated Entity XYZ",
                                "category": "PERSON",
                                "sensitivity": "medium",
                            }
                        )

                resp_obj = {
                    "id": "chatcmpl-stub",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps({"entities": entities}, ensure_ascii=False),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                }
                encoded = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)


def test_cli_arg_parsing_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    mod = _load_verify_module()
    parser = mod.build_arg_parser()

    defaults = parser.parse_args([])
    assert defaults.live_edge is False
    assert defaults.edge_backend == "auto"
    assert defaults.edge_model is None
    assert defaults.edge_url is None
    assert defaults.edge_token == ""
    assert defaults.json_only is False

    parsed = parser.parse_args(
        [
            "--live-edge",
            "--edge-backend",
            "llama-server",
            "--edge-model",
            "/tmp/LFM2-350M-Extract-Q4_K_M.gguf",
            "--edge-url",
            "http://127.0.0.1:18743/v1",
            "--edge-token",
            "bench-token",
            "--json",
        ]
    )
    assert parsed.live_edge is True
    assert parsed.edge_backend == "llama-server"
    assert parsed.edge_model == "/tmp/LFM2-350M-Extract-Q4_K_M.gguf"
    assert parsed.edge_url == "http://127.0.0.1:18743/v1"
    assert parsed.edge_token == "bench-token"
    assert parsed.json_only is True

    with pytest.raises(SystemExit) as help_exit:
        parser.parse_args(["--help"])
    assert help_exit.value.code == 0
    help_text = capsys.readouterr().out
    for flag in (
        "--live-edge",
        "--edge-backend",
        "--edge-model",
        "--edge-url",
        "--edge-token",
        "--json",
    ):
        assert flag in help_text

    with pytest.raises(SystemExit) as bad_backend_exit:
        parser.parse_args(["--edge-backend", "unsupported-backend"])
    assert bad_backend_exit.value.code == 2


def test_percentile_helper() -> None:
    mod = _load_verify_module()
    assert mod._percentile([], 50.0) == 0.0
    assert mod._percentile([12.34], 95.0) == 12.34
    samples = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0]
    assert mod._percentile(samples, 50.0) == 55.0
    assert mod._percentile(samples, 95.0) == 95.5


def test_default_mock_mode_json_report_schema(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_verify_module()
    _patch_portable_hardware_probe(monkeypatch)

    rc = mod.main(["--json"])
    captured = capsys.readouterr()
    assert rc == 0

    report = json.loads(captured.out)
    assert report["suite"] == "lavania-live-m4-max-e2e"
    assert report["edge_mode"] == "mock"
    assert report["overall_status"] == "PASSED"
    assert report["isolated_root_used"] is True
    assert report["home_lavania_untouched"] is True
    assert report["live_benchmark"] is None

    assert report["hardware"]["plan"]["tier"] == "XL"
    assert report["privacy_firewall_and_router"]["edge_mode"] == "mock"
    assert report["privacy_firewall_and_router"]["l0_secrets_in_vault"] == 0
    assert report["privacy_firewall_and_router"]["outbound_secret_leaks"] == 0
    assert report["privacy_firewall_and_router"]["outbound_pii_leaks"] == 0
    assert report["privacy_firewall_and_router"]["fail_closed_blocked"] is True
    assert report["storage_modeling_human_mcp"]["permissions"]["index_db"] == "0o600"
    assert report["storage_modeling_human_mcp"]["permissions"]["human_md"] == "0o600"
    assert report["storage_modeling_human_mcp"]["mcp_get_model_snapshot"]["cap_bytes"] == 65536


def test_live_edge_missing_backend_exits_cleanly_with_english_guidance(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_verify_module()
    unused_port = _free_loopback_port()
    empty_models = tmp_path / "empty-models"
    empty_models.mkdir()

    monkeypatch.setattr(mod.shutil, "which", lambda name: None)
    monkeypatch.setattr(mod, "_collect_weight_search_dirs", lambda prev_root: [empty_models])

    # Human-readable English setup guidance on stderr, zero traceback.
    rc = mod.main(["--live-edge", "--edge-url", f"http://127.0.0.1:{unused_port}/v1"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "Traceback" not in captured.err
    assert "PREREQUISITES MISSING" in captured.err
    assert "llama-server" in captured.err
    assert "mlx-lm" in captured.err
    assert "lavania edge pull" in captured.err

    # Structured JSON guidance when --json is passed.
    rc_json = mod.main(
        ["--live-edge", "--edge-url", f"http://127.0.0.1:{unused_port}/v1", "--json"]
    )
    captured_json = capsys.readouterr()
    assert rc_json == 2
    payload = json.loads(captured_json.out)
    assert payload["edge_mode"] == "live"
    assert payload["overall_status"] == "PREREQUISITES_MISSING"
    assert payload["checks"]["llama_server_binary"] is None
    assert payload["checks"]["mlx_server_binary"] is None
    assert len(payload["setup_instructions"]) >= 3
    assert any("lavania edge pull" in step for step in payload["setup_instructions"])


def test_live_edge_rejects_non_loopback_url_cleanly(
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_verify_module()
    rc = mod.main(["--live-edge", "--edge-url", "https://api.example.com/v1", "--json"])
    captured = capsys.readouterr()
    assert rc == 2
    payload = json.loads(captured.out)
    assert payload["edge_mode"] == "live"
    assert payload["overall_status"] == "ERROR"
    assert payload["error_type"] == "EdgeSecurityError"
    assert "loopback" in payload["error"].lower()


def test_live_edge_with_loopback_llama_server_stub_exercises_real_provider(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_verify_module()
    _patch_portable_hardware_probe(monkeypatch)
    auth_token = "loopback-bench-secret-token"

    with _LoopbackEdgeStubServer(
        expected_token=auth_token,
        serve_health_endpoint=True,
        inject_hallucination_once=True,
        per_request_delay_s=0.002,
    ) as stub:
        rc = mod.main(
            [
                "--live-edge",
                "--edge-backend",
                "llama-server",
                "--edge-model",
                "LFM2-350M-Extract",
                "--edge-url",
                stub.base_url,
                "--edge-token",
                auth_token,
                "--json",
            ]
        )
        captured = capsys.readouterr()
        assert rc == 0, f"Unexpected failure: stderr={captured.err}"

        report = json.loads(captured.out)
        assert report["edge_mode"] == "live"
        assert report["overall_status"] == "PASSED"

        live = report["live_benchmark"]
        assert live is not None
        assert live["status"] == "passed"
        assert live["edge_mode"] == "live"
        assert live["backend"] == "llama-server"
        assert live["provider"] == "llama_server"
        assert live["model_id"] == "LFM2-350M-Extract"
        assert live["connection_mode"] == "attached"
        assert live["prompts_run"] >= 10
        assert len(live["prompt_results"]) == live["prompts_run"]
        assert live["min_ms"] > 0.0
        assert live["min_ms"] <= live["p50_ms"] <= live["p95_ms"] <= live["max_ms"]
        assert live["total_entities_extracted"] > 0
        assert live["verbatim_violations"] == 0
        assert live["verbatim_pass_rate"] == 1.0
        assert live["l1_rejected_hallucinations"] >= 1
        assert live["l0_secrets_in_vault"] == 0
        assert live["outbound_secret_leaks"] == 0
        assert live["l0_redactions_total"] >= 5
        assert live["vault_entries_created"] > 0

        if live["sidecar_pid"] is not None:
            assert isinstance(live["rss_mb"], float)
            assert live["rss_mb"] > 0.0

        # Confirm real LlamaServerEdgeProvider HTTP requests hit the loopback stub.
        assert len(stub.requests) == live["prompts_run"]
        for req in stub.requests:
            assert req["auth"] == f"Bearer {auth_token}"
            payload = req["payload"]
            assert payload["model"] == "LFM2-350M-Extract"
            assert payload["temperature"] == 0.0
            assert payload["top_k"] == 1
            assert payload["response_format"]["type"] == "json_schema"
            assert "json_schema" in payload

        # Confirm latency_summary_ms surfaces real live P50 / P95 metrics.
        lat = report["latency_summary_ms"]
        assert lat["live_edge_p50_ms"] == live["p50_ms"]
        assert lat["live_edge_p95_ms"] == live["p95_ms"]
        assert lat["live_edge_total_ms"] == live["total_benchmark_ms"]


def test_live_edge_with_loopback_mlx_stub_falls_back_to_v1_models_health(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_verify_module()
    _patch_portable_hardware_probe(monkeypatch)

    with _LoopbackEdgeStubServer(
        serve_health_endpoint=False,
        per_request_delay_s=0.001,
    ) as stub:
        rc = mod.main(
            [
                "--live-edge",
                "--edge-backend",
                "mlx",
                "--edge-model",
                "LFM2.5-1.2B-Instruct",
                "--edge-url",
                stub.base_url,
                "--json",
            ]
        )
        captured = capsys.readouterr()
        assert rc == 0, f"Unexpected failure: stderr={captured.err}"

        report = json.loads(captured.out)
        assert report["edge_mode"] == "live"
        live = report["live_benchmark"]
        assert live["backend"] == "mlx"
        assert live["provider"] == "mlx_server"
        assert live["model_id"] == "LFM2.5-1.2B-Instruct"
        assert live["prompts_run"] >= 10
        assert live["verbatim_pass_rate"] == 1.0
        assert live["l0_secrets_in_vault"] == 0

        # MlxEdgeProvider uses OpenAI response_format without llama-server top-level json_schema.
        assert len(stub.requests) == live["prompts_run"]
        assert "json_schema" not in stub.requests[0]["payload"]


def test_live_edge_auto_launches_subprocess_measures_real_rss_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify auto-launch sidecar path spawns an isolated child process, measures RSS, and stops it."""
    mod = _load_verify_module()
    _patch_portable_hardware_probe(monkeypatch)

    models_dir = tmp_path / "models"
    models_dir.mkdir()
    fake_gguf = models_dir / "LFM2-350M-Extract-Q4_K_M.gguf"
    fake_gguf.write_bytes(b"GGUF-BENCH-STUB")

    fake_bin = tmp_path / "fake-llama-server"
    fake_bin.write_text(
        f"""#!{sys.executable}
import argparse
import json
import os
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer

parser = argparse.ArgumentParser()
parser.add_argument("--host", default="127.0.0.1")
parser.add_argument("--port", type=int, required=True)
parser.add_argument("--model", default="")
args, _ = parser.parse_known_args()
expected_token = os.environ.get("LLAMA_API_KEY", "")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *a):
        return None
    def _auth_ok(self):
        if not expected_token:
            return True
        if self.headers.get("Authorization", "") == f"Bearer {{expected_token}}":
            return True
        self.send_response(401)
        self.end_headers()
        return False
    def do_GET(self):
        if not self._auth_ok():
            return
        if self.path == "/health":
            body = b'{{"status":"ok"}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()
    def do_POST(self):
        if not self._auth_ok():
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        user_text = ""
        for m in payload.get("messages", []):
            if m.get("role") == "user":
                user_text = str(m.get("content", ""))
        entities = []
        if "Alice Chen" in user_text:
            entities.append({{"text": "Alice Chen", "category": "PERSON", "sensitivity": "medium"}})
        if "Acme Corp" in user_text:
            entities.append({{"text": "Acme Corp", "category": "ORG", "sensitivity": "medium"}})
        body = json.dumps({{
            "choices": [{{
                "message": {{"role": "assistant", "content": json.dumps({{"entities": entities}})}}
            }}]
        }}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class _FastThreadingHTTPServer(ThreadingHTTPServer):
    def server_bind(self):
        TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port

server = _FastThreadingHTTPServer((args.host, args.port), Handler)
def _stop(signum, frame):
    raise SystemExit(0)
signal.signal(signal.SIGTERM, _stop)
try:
    server.serve_forever()
except (KeyboardInterrupt, SystemExit):
    server.server_close()
""",
        encoding="utf-8",
    )
    fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

    port = _free_loopback_port()
    orig_which = mod.shutil.which

    def _fake_which(name: str) -> str | None:
        if name == "llama-server":
            return str(fake_bin)
        if name == "mlx_lm.server":
            return None
        return orig_which(name)

    monkeypatch.setattr(mod.shutil, "which", _fake_which)
    monkeypatch.setattr(mod, "_collect_weight_search_dirs", lambda prev_root: [models_dir])

    report = mod.run_e2e_verification(
        live_edge=True,
        live_options=mod.LiveEdgeOptions(
            edge_backend="auto",
            edge_model=str(fake_gguf),
            edge_url=f"http://127.0.0.1:{port}/v1",
            startup_timeout_s=20.0,
            request_timeout_s=10.0,
        ),
    )

    assert report["edge_mode"] == "live"
    live = report["live_benchmark"]
    assert live["connection_mode"] == "auto_launched"
    assert live["backend"] == "llama-server"
    assert live["prompts_run"] >= 10
    assert live["verbatim_pass_rate"] == 1.0
    assert live["l0_secrets_in_vault"] == 0
    assert isinstance(live["sidecar_pid"], int)
    assert live["sidecar_pid"] != os.getpid()
    assert isinstance(live["rss_mb"], float)
    assert live["rss_mb"] > 0.0

    # Confirm subprocess was cleanly terminated after verification.
    child_pid = live["sidecar_pid"]
    time.sleep(0.05)
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)
