"""Streaming Hugging Face edge weight downloader with atomic 0600 writes and SHA-256 verification.

Security & reliability invariants:
- Streams downloads into a sibling ``*.part`` temporary file created with mode
  ``0600`` and ``O_NOFOLLOW``, then atomically replaces the destination only
  after SHA-256 verification succeeds.
- Deletes corrupted or partial ``*.part`` files immediately on checksum mismatch,
  HTTP error, or cancellation.
- Verifies SHA-256 against the catalog/manifest digest first, falling back to
  Hugging Face LFS / ETag SHA-256 headers (including redirect responses).
- 100% mockable for offline tests via injectable ``httpx.Client`` /
  ``httpx.BaseTransport``.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from rich.console import Console
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)

from .. import paths
from ..logger import get
from .provider import EdgeProviderError, is_loopback_url
from .sidecar import EdgeModelSpec, models_dir, verify_file_sha256

logger = get("lavania.edge.downloader")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_HEADER_NAMES: tuple[str, ...] = (
    "x-linked-etag",
    "x-lfs-sha256",
    "x-sha256",
    "etag",
)
_WEIGHT_BINARY_SUFFIXES: tuple[str, ...] = (".gguf", ".safetensors", ".bin", ".npz", ".onnx")
_DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_ALLOWED_HF_HOSTS = frozenset({"huggingface.co", "hf.co"})


class EdgeDownloadError(EdgeProviderError):
    """Raised when downloading an edge model weight fails."""


class EdgeChecksumMismatchError(EdgeDownloadError):
    """Raised when a downloaded weight file fails SHA-256 verification."""


@dataclass(frozen=True)
class DownloadedFileResult:
    """Outcome of a single verified atomic file download."""

    url: str
    destination: Path
    bytes_downloaded: int
    sha256: str
    expected_sha256: str | None
    verified: bool
    skipped_existing: bool = False


@dataclass(frozen=True)
class EdgePullResult:
    """Outcome of pulling one :class:`EdgeModelSpec` into the local models directory."""

    model_id: str
    destination: Path
    files: tuple[DownloadedFileResult, ...]
    total_bytes: int
    skipped_existing: bool = False


def _normalize_sha256_candidate(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if cleaned.startswith(("W/", "w/")):
        cleaned = cleaned[2:].strip()
    cleaned = cleaned.strip('"').strip("'").strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :].strip()
    if _SHA256_HEX_RE.match(cleaned):
        return cleaned
    return None


def extract_expected_sha256(
    *,
    catalog_sha256: str = "",
    headers: Mapping[str, str] | None = None,
    history_headers: tuple[Mapping[str, str], ...] = (),
) -> str | None:
    """Resolve an expected SHA-256 hex digest from catalog metadata or HF HTTP headers."""
    if catalog_sha256 and catalog_sha256.strip():
        normalized = _normalize_sha256_candidate(catalog_sha256)
        if normalized is None:
            raise ValueError(
                "Catalog or manifest SHA-256 digest must be a 64-character hex string."
            )
        return normalized

    header_sets: list[Mapping[str, str]] = []
    if headers is not None:
        header_sets.append(headers)
    header_sets.extend(history_headers)

    lowered_sets = [{k.lower(): v for k, v in header_map.items()} for header_map in header_sets]
    # Prefer authoritative LFS/SHA-256 headers across the full redirect chain before
    # falling back to generic `etag` (which HF Xet CDN populates with the Xet hash).
    for header_name in _SHA256_HEADER_NAMES:
        for lowered in lowered_sets:
            candidate = _normalize_sha256_candidate(lowered.get(header_name))
            if candidate is not None:
                return candidate
    return None


def _validate_download_url(url: str) -> str:
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme == "https" and parsed.netloc:
        return cleaned
    if parsed.scheme == "http" and is_loopback_url(cleaned):
        return cleaned
    raise EdgeDownloadError(
        f"Edge weight download URL must use HTTPS (or local loopback for testing): {cleaned!r}"
    )


def _extract_hf_repo_id(download_url: str) -> str | None:
    parsed = urlparse(download_url.strip())
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_HF_HOSTS:
        return None
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) >= 2 and parts[0] not in {"api", "models", "datasets", "spaces"}:
        return f"{parts[0]}/{parts[1]}"
    return None


def resolve_spec_download_url(spec: EdgeModelSpec) -> str:
    """Resolve the direct Hugging Face download URL for a single-file edge model spec."""
    base = spec.download_url.strip().rstrip("/")
    if "/resolve/" in base:
        return _validate_download_url(base)
    return _validate_download_url(f"{base}/resolve/main/{spec.filename}")


def _is_multi_file_spec(spec: EdgeModelSpec) -> bool:
    if "/resolve/" in spec.download_url:
        return False
    return spec.backend == "mlx" and not spec.filename.lower().endswith(_WEIGHT_BINARY_SUFFIXES)


def _safe_relative_repo_path(raw_path: str) -> Path:
    rel = Path(raw_path)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise EdgeDownloadError(
            f"Unsafe repository file path returned by remote manifest: {raw_path!r}"
        )
    return rel


def _build_http_client(
    *,
    transport: httpx.BaseTransport | None = None,
    timeout_s: float = 60.0,
) -> httpx.Client:
    headers = {"User-Agent": "lavania-edge-downloader/1.0"}
    return httpx.Client(
        headers=headers,
        follow_redirects=True,
        timeout=httpx.Timeout(connect=15.0, read=timeout_s, write=30.0, pool=15.0),
        transport=transport,
    )


def _request_headers_for_url(url: str) -> dict[str, str]:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    token = os.environ.get("HF_TOKEN", "").strip()
    if token and host in _ALLOWED_HF_HOSTS:
        return {"Authorization": f"Bearer {token}"}
    return {}


def _compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(_DEFAULT_CHUNK_SIZE), b""):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def download_file_verified(
    url: str,
    destination: Path,
    *,
    expected_sha256: str = "",
    client: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
    progress_callback: Callable[[int, int | None], None] | None = None,
    chunk_size: int = _DEFAULT_CHUNK_SIZE,
    timeout_s: float = 60.0,
    require_sha256: bool = True,
    overwrite: bool = False,
) -> DownloadedFileResult:
    """Stream-download ``url`` to ``destination`` atomically (``*.part`` -> rename, mode 0600).

    Verifies the SHA-256 digest against ``expected_sha256`` or Hugging Face
    response/redirect headers (``X-Linked-ETag``, ``X-LFS-SHA256``, ``X-SHA256``,
    ``ETag``). Deletes the temporary ``*.part`` file immediately on any error or
    checksum mismatch.
    """
    validated_url = _validate_download_url(url)
    if destination.is_symlink():
        raise EdgeDownloadError(f"Refusing to overwrite symlink destination: {destination}")

    paths.ensure_private_dir(destination.parent)

    catalog_digest = extract_expected_sha256(catalog_sha256=expected_sha256)
    if destination.exists() and not overwrite:
        if catalog_digest is not None:
            if verify_file_sha256(destination, catalog_digest):
                paths.ensure_private_file(destination)
                size = destination.stat().st_size
                return DownloadedFileResult(
                    url=validated_url,
                    destination=destination,
                    bytes_downloaded=size,
                    sha256=catalog_digest,
                    expected_sha256=catalog_digest,
                    verified=True,
                    skipped_existing=True,
                )
        else:
            paths.ensure_private_file(destination)
            size = destination.stat().st_size
            existing_sha = _compute_file_sha256(destination)
            return DownloadedFileResult(
                url=validated_url,
                destination=destination,
                bytes_downloaded=size,
                sha256=existing_sha,
                expected_sha256=None,
                verified=False,
                skipped_existing=True,
            )

    owns_client = client is None
    http_client = client or _build_http_client(transport=transport, timeout_s=timeout_s)
    part_path = destination.parent / f".{destination.name}.{secrets.token_hex(6)}.part"
    part_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

    bytes_written = 0
    hasher = hashlib.sha256()
    resolved_expected: str | None = catalog_digest

    try:
        fd = os.open(part_path, part_flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            raise

        with os.fdopen(fd, "wb") as handle:
            req_headers = _request_headers_for_url(validated_url)
            try:
                with http_client.stream("GET", validated_url, headers=req_headers) as response:
                    if response.status_code != 200:
                        raise EdgeDownloadError(
                            f"Download failed with HTTP {response.status_code} for {validated_url}."
                        )
                    history_headers = tuple(hist.headers for hist in response.history)
                    resolved_expected = extract_expected_sha256(
                        catalog_sha256=expected_sha256,
                        headers=response.headers,
                        history_headers=history_headers,
                    )
                    total_bytes: int | None = None
                    raw_len = response.headers.get("content-length")
                    if raw_len and raw_len.isdigit():
                        total_bytes = int(raw_len)
                    if progress_callback is not None:
                        progress_callback(0, total_bytes)
                    for chunk in response.iter_bytes(chunk_size=chunk_size):
                        if not chunk:
                            continue
                        handle.write(chunk)
                        hasher.update(chunk)
                        bytes_written += len(chunk)
                        if progress_callback is not None:
                            progress_callback(bytes_written, total_bytes)
            except httpx.HTTPError as exc:
                raise EdgeDownloadError(
                    f"Network error while downloading {validated_url}: {exc}"
                ) from exc

            handle.flush()
            os.fsync(handle.fileno())

        actual_sha256 = hasher.hexdigest().lower()
        if resolved_expected is not None:
            if not hmac.compare_digest(actual_sha256, resolved_expected):
                part_path.unlink(missing_ok=True)
                raise EdgeChecksumMismatchError(
                    f"SHA-256 mismatch for {destination.name}: "
                    f"expected {resolved_expected}, got {actual_sha256}. "
                    "Deleted corrupted partial download."
                )
            verified = True
        elif require_sha256:
            part_path.unlink(missing_ok=True)
            raise EdgeChecksumMismatchError(
                f"Cannot verify SHA-256 for {destination.name}: "
                "no catalog digest or Hugging Face LFS/ETag SHA-256 header was present."
            )
        else:
            verified = False

        os.replace(part_path, destination)
        paths.ensure_private_file(destination)
        logger.info(
            "Downloaded and verified edge weight file",
            extra={
                "weight_file": destination.name,
                "bytes": bytes_written,
                "verified": verified,
            },
        )
        return DownloadedFileResult(
            url=validated_url,
            destination=destination,
            bytes_downloaded=bytes_written,
            sha256=actual_sha256,
            expected_sha256=resolved_expected,
            verified=verified,
            skipped_existing=False,
        )
    except BaseException:
        with contextlib.suppress(OSError):
            part_path.unlink(missing_ok=True)
        raise
    finally:
        if owns_client:
            http_client.close()


def _list_hf_repo_files(
    repo_id: str,
    http_client: httpx.Client,
) -> list[tuple[str, str]]:
    """List files and optional LFS SHA-256 digests in a Hugging Face model repository."""
    api_url = f"https://huggingface.co/api/models/{repo_id}/tree/main"
    req_headers = _request_headers_for_url(api_url)
    try:
        resp = http_client.get(api_url, headers=req_headers)
    except httpx.HTTPError as exc:
        raise EdgeDownloadError(
            f"Failed to fetch Hugging Face repository manifest for {repo_id}: {exc}"
        ) from exc
    if resp.status_code != 200:
        raise EdgeDownloadError(
            f"Hugging Face repository manifest returned HTTP {resp.status_code} for {repo_id}."
        )
    try:
        entries: Any = resp.json()
    except ValueError as exc:
        raise EdgeDownloadError(
            f"Hugging Face repository manifest returned invalid JSON for {repo_id}."
        ) from exc
    if not isinstance(entries, list):
        raise EdgeDownloadError(f"Unexpected repository manifest format for {repo_id}.")

    files: list[tuple[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("type") != "file":
            continue
        raw_path = str(entry.get("path") or "").strip()
        if not raw_path:
            continue
        _safe_relative_repo_path(raw_path)
        lfs = entry.get("lfs")
        sha256 = ""
        if isinstance(lfs, dict):
            sha256 = str(lfs.get("oid") or lfs.get("sha256") or "").strip()
        files.append((raw_path, sha256))
    if not files:
        raise EdgeDownloadError(f"No downloadable files found in repository {repo_id}.")
    return files


def pull_edge_model(
    spec: EdgeModelSpec,
    *,
    target_dir: Path | None = None,
    manifest_sha256: Mapping[str, str] | None = None,
    client: httpx.Client | None = None,
    transport: httpx.BaseTransport | None = None,
    console: Console | None = None,
    show_progress: bool = True,
    overwrite: bool = False,
    require_sha256: bool = True,
    timeout_s: float = 60.0,
) -> EdgePullResult:
    """Download and verify all weight files for ``spec`` into ``~/.lavania/models``."""
    base_dir = paths.ensure_private_dir(target_dir or models_dir())
    owns_client = client is None
    http_client = client or _build_http_client(transport=transport, timeout_s=timeout_s)
    manifest = manifest_sha256 or {}

    try:
        if _is_multi_file_spec(spec):
            repo_id = _extract_hf_repo_id(spec.download_url)
            if repo_id is None:
                raise EdgeDownloadError(
                    f"Cannot resolve multi-file repository URL for {spec.model_id}: {spec.download_url}"
                )
            model_dir = paths.ensure_private_dir(base_dir / spec.filename)
            repo_files = _list_hf_repo_files(repo_id, http_client)
            download_plan: list[tuple[str, Path, str, bool]] = []
            for rel_path_str, lfs_sha in repo_files:
                rel_path = _safe_relative_repo_path(rel_path_str)
                dest = model_dir / rel_path
                url = f"{spec.download_url.rstrip('/')}/resolve/main/{rel_path_str}"
                expected = manifest.get(f"{spec.model_id}/{rel_path_str}") or lfs_sha
                is_weight_blob = rel_path.suffix.lower() in _WEIGHT_BINARY_SUFFIXES
                download_plan.append(
                    (url, dest, expected, require_sha256 if (is_weight_blob or expected) else False)
                )
            destination_root = model_dir
        else:
            dest = base_dir / spec.filename
            url = resolve_spec_download_url(spec)
            expected = manifest.get(spec.model_id) or manifest.get(spec.filename) or spec.sha256
            download_plan = [(url, dest, expected, require_sha256)]
            destination_root = dest

        results: list[DownloadedFileResult] = []
        if show_progress:
            progress = Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeRemainingColumn(),
                console=console,
                transient=False,
            )
            with progress:
                for url, dest, expected, file_require_sha in download_plan:
                    task_id = progress.add_task(f"Downloading {dest.name}", total=None)

                    def _on_progress(
                        downloaded: int, total: int | None, tid: Any = task_id
                    ) -> None:
                        progress.update(tid, total=total, completed=downloaded)

                    res = download_file_verified(
                        url,
                        dest,
                        expected_sha256=expected,
                        client=http_client,
                        progress_callback=_on_progress,
                        timeout_s=timeout_s,
                        require_sha256=file_require_sha,
                        overwrite=overwrite,
                    )
                    if res.skipped_existing:
                        progress.update(
                            task_id,
                            description=f"Verified existing {dest.name}",
                            total=res.bytes_downloaded,
                            completed=res.bytes_downloaded,
                        )
                    else:
                        progress.update(
                            task_id,
                            description=f"Verified {dest.name}",
                            total=res.bytes_downloaded,
                            completed=res.bytes_downloaded,
                        )
                    results.append(res)
        else:
            for url, dest, expected, file_require_sha in download_plan:
                res = download_file_verified(
                    url,
                    dest,
                    expected_sha256=expected,
                    client=http_client,
                    timeout_s=timeout_s,
                    require_sha256=file_require_sha,
                    overwrite=overwrite,
                )
                results.append(res)

        total_bytes = sum(item.bytes_downloaded for item in results)
        all_skipped = bool(results) and all(item.skipped_existing for item in results)
        return EdgePullResult(
            model_id=spec.model_id,
            destination=destination_root,
            files=tuple(results),
            total_bytes=total_bytes,
            skipped_existing=all_skipped,
        )
    finally:
        if owns_client:
            http_client.close()
