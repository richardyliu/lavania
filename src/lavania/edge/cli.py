"""CLI subcommands for managing the local Liquid AI edge inference sidecar."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Annotated, Literal

import typer
from rich.console import Console
from rich.table import Table

from .downloader import EdgeDownloadError, pull_edge_model
from .provider import (
    EDGE_DEFAULT_HOST,
    EDGE_DEFAULT_PORT,
    EdgeProviderError,
    create_edge_provider,
)
from .sidecar import (
    EDGE_MODEL_CATALOG,
    EdgeSidecarConfig,
    EdgeSidecarSupervisor,
    models_dir,
    read_persisted_sidecar_state,
    stop_persisted_sidecar,
    tier_model_specs,
)

edge_app = typer.Typer(
    name="edge",
    help="Manage the process-isolated local Liquid AI edge inference sidecar.",
    no_args_is_help=True,
)
console = Console()


def _mock_mode_enabled() -> bool:
    return os.environ.get("LAVANIA_LLM_MOCK", "").strip().lower() in {"1", "true", "yes"}


@edge_app.command("status")
def edge_status(
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit sidecar status as JSON.")
    ] = False,
    port: Annotated[
        int, typer.Option("--port", help="Loopback port of the local edge sidecar.")
    ] = EDGE_DEFAULT_PORT,
) -> None:
    """Display local edge sidecar status, active model, health latency, and memory usage."""
    persisted = read_persisted_sidecar_state() or {}
    base_url = str(persisted.get("base_url") or f"http://{EDGE_DEFAULT_HOST}:{port}/v1")
    model_id = str(persisted.get("model_id") or "LFM2-350M-Extract")
    backend = "fake" if _mock_mode_enabled() else str(persisted.get("backend") or "llama_server")

    provider = create_edge_provider(
        backend="fake" if backend == "fake" else ("mlx" if backend == "mlx" else "llama_server"),
        base_url=base_url,
        model_id=model_id,
    )
    try:
        health = provider.health(timeout_s=1.5)
    finally:
        provider.close()

    payload = {
        "running": health.healthy or bool(persisted.get("pid")),
        "healthy": health.healthy,
        "pid": persisted.get("pid"),
        "base_url": health.base_url,
        "backend": backend,
        "model_id": health.model_id,
        "tier": persisted.get("tier", "auto"),
        "latency_ms": health.latency_ms,
        "detail": health.detail,
    }
    if json_output:
        console.print_json(json.dumps(payload))
        return

    table = Table(title="Lavania Edge Sidecar Status")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Endpoint", payload["base_url"])
    table.add_row("Backend", str(payload["backend"]))
    table.add_row("Model", str(payload["model_id"]))
    table.add_row("Healthy", "yes" if payload["healthy"] else "no")
    table.add_row("Latency", f"{payload['latency_ms']:.2f} ms")
    table.add_row("PID", str(payload["pid"] or "not managed"))
    table.add_row("Detail", str(payload["detail"]))
    console.print(table)


@edge_app.command("start")
def edge_start(
    backend: Annotated[
        Literal["llama_server", "mlx", "fake"],
        typer.Option("--backend", help="Sidecar backend: llama_server, mlx, or fake."),
    ] = "llama_server",
    model: Annotated[
        str,
        typer.Option("--model", help="Edge model identifier (for example, LFM2-350M-Extract)."),
    ] = "LFM2-350M-Extract",
    model_path: Annotated[
        Path | None,
        typer.Option("--model-path", help="Local path to GGUF or MLX weight directory."),
    ] = None,
    port: Annotated[
        int,
        typer.Option("--port", help="Loopback port to bind (default 8743)."),
    ] = EDGE_DEFAULT_PORT,
    tier: Annotated[
        str,
        typer.Option("--tier", help="Hardware tier policy (S, M, L, or XL)."),
    ] = "M",
) -> None:
    """Start the isolated local edge inference sidecar on 127.0.0.1."""
    effective_backend: Literal["llama_server", "mlx", "fake"] = (
        "fake" if _mock_mode_enabled() else backend
    )
    config = EdgeSidecarConfig(
        host=EDGE_DEFAULT_HOST,
        port=port,
        backend=effective_backend,
        model_id=model,
        model_path=model_path,
        tier=tier.upper(),
    )
    supervisor = EdgeSidecarSupervisor(config, persist_state=True)
    try:
        status = supervisor.start(wait_ready=True)
    except EdgeProviderError as exc:
        console.print(f"[red]Failed to start edge sidecar: {exc}[/red]")
        raise typer.Exit(1) from exc

    console.print(
        f"[green]Edge sidecar ready[/green] at {status.base_url} "
        f"(backend={status.backend}, model={status.model_id}, tier={status.tier})."
    )


@edge_app.command("stop")
def edge_stop() -> None:
    """Stop the local edge inference sidecar if running."""
    stopped = stop_persisted_sidecar()
    if stopped:
        console.print("[green]Edge sidecar stopped.[/green]")
    else:
        console.print("No running managed edge sidecar was found.")


@edge_app.command("pull")
def edge_pull(
    tier: Annotated[
        str,
        typer.Option("--tier", help="Target hardware tier (S, M, L, or XL)."),
    ] = "M",
    model: Annotated[
        str | None,
        typer.Option("--model", help="Specific model ID from the edge catalog."),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Preview planned model weights and license notice without downloading.",
        ),
    ] = False,
    download: Annotated[
        bool,
        typer.Option(
            "--download",
            help="Download and SHA-256 verify weights from Hugging Face.",
        ),
    ] = False,
    overwrite: Annotated[
        bool,
        typer.Option(
            "--overwrite",
            help="Re-download weights even if already present locally.",
        ),
    ] = False,
) -> None:
    """Download and checksum-verify tier-matched Liquid AI edge weights under ~/.lavania/models."""
    if model:
        if model not in EDGE_MODEL_CATALOG:
            available = ", ".join(sorted(EDGE_MODEL_CATALOG))
            console.print(f"[red]Unknown edge model '{model}'. Available: {available}[/red]")
            raise typer.Exit(1)
        specs = (EDGE_MODEL_CATALOG[model],)
    else:
        specs = tier_model_specs(tier)

    should_download = download or not dry_run
    target_dir = models_dir()
    table = Table(title=f"Lavania Edge Weight Plan (Tier {tier.upper()})")
    table.add_column("Model ID", style="cyan", no_wrap=True)
    table.add_column("Backend")
    table.add_column("Quant")
    table.add_column("Size (GB)", justify="right")
    table.add_column("License")
    table.add_column("Status")

    for spec in specs:
        local_path = target_dir / spec.filename
        present = local_path.exists()
        status_label = "installed" if present else ("planned" if not should_download else "pending")
        table.add_row(
            spec.model_id,
            spec.backend,
            spec.quantization,
            f"{spec.approx_size_gb:.2f}",
            spec.license_name,
            status_label,
        )

    console.print(table)
    console.print(
        f"Weight directory: {target_dir} (mode 0700). "
        "Notice: Liquid AI models are licensed under LFM Open License v1.0 "
        "(free commercial use under $10M annual revenue)."
    )
    if not should_download:
        return

    for spec in specs:
        try:
            result = pull_edge_model(
                spec,
                target_dir=target_dir,
                console=console,
                show_progress=True,
                overwrite=overwrite,
            )
        except EdgeDownloadError as exc:
            console.print(f"[red]Failed to download {spec.model_id}: {exc}[/red]")
            raise typer.Exit(1) from exc

        if result.skipped_existing:
            console.print(
                f"[green]Verified existing[/green] {result.model_id} at {result.destination}."
            )
        else:
            console.print(
                f"[green]Downloaded and verified[/green] {result.model_id} "
                f"({result.total_bytes:,} bytes) -> {result.destination}."
            )
