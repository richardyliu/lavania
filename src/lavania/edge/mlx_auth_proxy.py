"""Loopback-only Bearer-auth reverse proxy for process-isolated ``mlx_lm.server``.

Because ``mlx_lm.server`` does not natively enforce ``LLAMA_API_KEY`` /
``LAVANIA_EDGE_TOKEN`` Bearer authentication, Lavania binds ``mlx_lm.server``
to an ephemeral internal loopback port and exposes the configured edge port
(default ``127.0.0.1:8743``) exclusively through this ASGI reverse proxy.

Security invariants:
- NEVER imports ``mlx``, ``mlx_lm``, or ``llama_cpp`` in-process.
- Rejects any non-loopback listen host or upstream URL before starting.
- Enforces constant-time ``hmac.compare_digest`` validation of
  ``Authorization: Bearer <ephemeral_token>`` on EVERY incoming HTTP request.
- Never logs the Bearer token, Authorization header, prompts, or completions.
"""

from __future__ import annotations

import contextlib
import hmac
import socket
import threading
import time
from collections.abc import AsyncIterator

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ..logger import get
from .provider import EdgeSecurityError, EdgeUnavailableError, assert_loopback_url

logger = get("lavania.edge.mlx_auth_proxy")

_HOP_BY_HOP_REQUEST_HEADERS = frozenset(
    {
        "authorization",
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

_HOP_BY_HOP_RESPONSE_HEADERS = frozenset(
    {
        "connection",
        "content-encoding",
        "content-length",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

_ALL_HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def allocate_ephemeral_loopback_port(
    host: str = "127.0.0.1", *, exclude_port: int | None = None
) -> int:
    """Reserve and release an unused ephemeral port strictly on a loopback host."""
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    assert_loopback_url(f"http://{formatted_host}:80")
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for _ in range(16):
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.bind((host, 0))
            port = int(sock.getsockname()[1])
        if exclude_port is None or port != exclude_port:
            return port
    raise EdgeUnavailableError("Failed to allocate a distinct ephemeral loopback port.")


def verify_bearer_authorization(auth_header: str | None, expected_token: str) -> bool:
    """Validate an ``Authorization: Bearer <token>`` header in constant time."""
    if not auth_header or not expected_token:
        return False
    scheme, separator, provided = auth_header.partition(" ")
    if not separator or scheme.lower() != "bearer" or not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected_token.encode("utf-8"))


def create_mlx_auth_proxy_app(
    *,
    upstream_url: str,
    bearer_token: str,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    request_timeout_s: float = 120.0,
) -> Starlette:
    """Build a Starlette ASGI reverse proxy enforcing Bearer auth on every route."""
    clean_upstream = assert_loopback_url(upstream_url)
    if not bearer_token or not isinstance(bearer_token, str):
        raise EdgeSecurityError("MLX auth proxy requires a non-empty ephemeral Bearer token.")

    def _build_client() -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=clean_upstream,
            follow_redirects=False,
            trust_env=False,
            timeout=request_timeout_s,
            transport=upstream_transport,
        )

    @contextlib.asynccontextmanager
    async def _lifespan(app: Starlette) -> AsyncIterator[None]:
        client = _build_client()
        app.state.upstream_client = client
        try:
            yield
        finally:
            await client.aclose()
            app.state.upstream_client = None

    async def _proxy_request(request: Request) -> Response:
        if not verify_bearer_authorization(request.headers.get("authorization"), bearer_token):
            return JSONResponse(
                status_code=401,
                content={
                    "error": {
                        "message": "Unauthorized: valid Bearer token required.",
                        "type": "authentication_error",
                    }
                },
                headers={"WWW-Authenticate": "Bearer"},
            )

        client: httpx.AsyncClient | None = getattr(request.app.state, "upstream_client", None)
        ephemeral_client = False
        if client is None:
            client = _build_client()
            ephemeral_client = True

        target = request.url.path or "/"
        if request.url.query:
            target = f"{target}?{request.url.query}"

        forward_headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in _HOP_BY_HOP_REQUEST_HEADERS
        }
        body = await request.body()

        try:
            upstream_resp = await client.request(
                method=request.method,
                url=target,
                headers=forward_headers,
                content=body,
            )
        except httpx.TimeoutException:
            return JSONResponse(
                status_code=504,
                content={
                    "error": {
                        "message": "Upstream local MLX sidecar timed out.",
                        "type": "timeout_error",
                    }
                },
            )
        except httpx.HTTPError:
            return JSONResponse(
                status_code=502,
                content={
                    "error": {
                        "message": "Upstream local MLX sidecar is unavailable.",
                        "type": "upstream_unavailable",
                    }
                },
            )
        finally:
            if ephemeral_client:
                await client.aclose()

        response_headers = {
            key: value
            for key, value in upstream_resp.headers.items()
            if key.lower() not in _HOP_BY_HOP_RESPONSE_HEADERS
        }
        return Response(
            content=upstream_resp.content,
            status_code=upstream_resp.status_code,
            headers=response_headers,
        )

    routes = [
        Route("/", _proxy_request, methods=_ALL_HTTP_METHODS),
        Route("/{path:path}", _proxy_request, methods=_ALL_HTTP_METHODS),
    ]
    return Starlette(routes=routes, lifespan=_lifespan)


class MlxAuthProxyServer:
    """Thread-hosted loopback Uvicorn server wrapping :func:`create_mlx_auth_proxy_app`."""

    def __init__(
        self,
        *,
        listen_host: str,
        listen_port: int,
        upstream_url: str,
        bearer_token: str,
        upstream_transport: httpx.AsyncBaseTransport | None = None,
        request_timeout_s: float = 120.0,
    ) -> None:
        formatted_host = (
            f"[{listen_host}]"
            if ":" in listen_host and not listen_host.startswith("[")
            else listen_host
        )
        # Validate loopback even when listen_port == 0 (ephemeral test bind).
        check_port = listen_port if listen_port > 0 else 8743
        assert_loopback_url(f"http://{formatted_host}:{check_port}/v1")
        self._upstream_url = assert_loopback_url(upstream_url)
        if not bearer_token:
            raise EdgeSecurityError("MLX auth proxy requires a non-empty ephemeral Bearer token.")

        self._listen_host = listen_host
        self._listen_port = listen_port
        self._bound_port: int | None = None
        self._app = create_mlx_auth_proxy_app(
            upstream_url=self._upstream_url,
            bearer_token=bearer_token,
            upstream_transport=upstream_transport,
            request_timeout_s=request_timeout_s,
        )
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self._startup_error: BaseException | None = None
        self._lock = threading.RLock()

    @property
    def listen_host(self) -> str:
        return self._listen_host

    @property
    def bound_port(self) -> int:
        if self._bound_port is not None:
            return self._bound_port
        return self._listen_port

    @property
    def upstream_url(self) -> str:
        return self._upstream_url

    @property
    def base_url(self) -> str:
        host = (
            f"[{self._listen_host}]"
            if ":" in self._listen_host and not self._listen_host.startswith("[")
            else self._listen_host
        )
        return f"http://{host}:{self.bound_port}/v1"

    def is_running(self) -> bool:
        with self._lock:
            return (
                self._thread is not None
                and self._thread.is_alive()
                and self._server is not None
                and bool(self._server.started)
                and not bool(self._server.should_exit)
            )

    def start(self, *, startup_timeout_s: float = 5.0) -> None:
        """Start the loopback Bearer-auth proxy server on a background daemon thread."""
        with self._lock:
            if self.is_running():
                return

            config = uvicorn.Config(
                app=self._app,
                host=self._listen_host,
                port=self._listen_port,
                log_level="warning",
                access_log=False,
                lifespan="on",
            )
            server = uvicorn.Server(config)
            # Runs on a daemon thread; never override process-wide signal handlers.
            server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
            self._server = server
            self._startup_error = None

            def _serve() -> None:
                try:
                    server.run()
                except BaseException as exc:  # noqa: BLE001
                    self._startup_error = exc

            thread = threading.Thread(
                target=_serve,
                name="lavania-mlx-auth-proxy",
                daemon=True,
            )
            self._thread = thread
            thread.start()

            deadline = time.monotonic() + startup_timeout_s
            while time.monotonic() <= deadline:
                if server.started:
                    servers = getattr(server, "servers", None) or []
                    for srv in servers:
                        sockets = getattr(srv, "sockets", None) or []
                        if sockets:
                            self._bound_port = int(sockets[0].getsockname()[1])
                            break
                    logger.info(
                        "MLX Bearer-auth proxy started",
                        extra={
                            "listen_host": self._listen_host,
                            "listen_port": self.bound_port,
                            "upstream_url": self._upstream_url,
                        },
                    )
                    return
                if not thread.is_alive():
                    break
                time.sleep(0.02)

            err = self._startup_error
            self.stop(timeout_s=2.0)
            detail = f": {err}" if err is not None else ""
            raise EdgeUnavailableError(
                f"MLX Bearer-auth proxy failed to bind {self._listen_host}:{self._listen_port}{detail}"
            )

    def stop(self, *, timeout_s: float = 5.0) -> None:
        """Stop the loopback Bearer-auth proxy server cleanly."""
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
            self._bound_port = None

        if server is not None:
            server.should_exit = True
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout_s)
