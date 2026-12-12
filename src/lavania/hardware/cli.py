"""Typer CLI sub-application for ``lavania hardware``."""

from __future__ import annotations

import json
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from .models import HardwareProfile, TierExecutionPlan
from .profiler import HardwareProfiler, save_tier_override

hardware_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Inspect detected hardware capabilities and manage execution tiers.",
)
console = Console()


def _format_accelerators(profile: HardwareProfile) -> str:
    flags: list[str] = []
    if profile.has_metal:
        flags.append("Metal")
    if profile.has_npu:
        flags.append("Apple Neural Engine")
    if profile.has_cuda:
        flags.append("CUDA")
    return ", ".join(flags) if flags else "CPU only"


def _render_profile_and_plan(profile: HardwareProfile, plan: TierExecutionPlan) -> None:
    hw_table = Table(title="Lavania Hardware Profile", show_header=True)
    hw_table.add_column("Signal", style="bold cyan")
    hw_table.add_column("Value")
    hw_table.add_row("Platform", f"{profile.os_name} / {profile.arch}")
    hw_table.add_row("Chip", profile.chip_brand)
    hw_table.add_row("Physical RAM", f"{profile.total_ram_gb:.2f} GB")
    hw_table.add_row("Available Headroom", f"{profile.available_ram_gb:.2f} GB")
    hw_table.add_row("Free Disk Space", f"{profile.disk_free_gb:.2f} GB")
    hw_table.add_row("Accelerators", _format_accelerators(profile))
    hw_table.add_row("Power Source", "AC Power" if profile.on_ac_power else "Battery Power")
    hw_table.add_row("Memory Pressure", profile.memory_pressure)
    console.print(hw_table)

    plan_table = Table(title="Resolved Tier Execution Plan", show_header=True)
    plan_table.add_column("Setting", style="bold green")
    plan_table.add_column("Value")
    tier_text = f"Tier {plan.tier.value} ({plan.label})"
    if plan.is_overridden:
        tier_text += f" [manual override; detected Tier {plan.detected_tier.value}]"
    plan_table.add_row("Active Tier", tier_text)
    plan_table.add_row("Edge Backend", plan.backend)
    residency = (
        "resident"
        if plan.edge_resident
        else f"on-demand (auto-evict after {plan.idle_evict_seconds}s idle)"
    )
    plan_table.add_row(
        "Tier 1 Edge Model",
        f"{plan.edge_model} ({plan.edge_model_quant}, {residency})",
    )
    if plan.fast_pii_model:
        plan_table.add_row("Fast PII Model", plan.fast_pii_model)
    if plan.embeddings_enabled and plan.embedding_model:
        emb_note = " (optional)" if plan.embeddings_optional else ""
        plan_table.add_row("Local Embeddings", f"{plan.embedding_model}{emb_note}")
    else:
        plan_table.add_row("Local Embeddings", "Disabled (FTS5 lexical only)")

    tier2_text = plan.tier2_strategy
    if plan.tier2_local_model:
        ac_note = " on AC power" if plan.tier2_requires_ac_power else ""
        tier2_text = f"{plan.tier2_strategy} ({plan.tier2_local_model}{ac_note})"
    plan_table.add_row("Tier 2 Reasoning", tier2_text)
    plan_table.add_row(
        "RAM Budget",
        f"Resident < {plan.resident_ram_budget_mb} MB; Peak < {plan.peak_ram_budget_mb} MB",
    )
    plan_table.add_row("Minimum Free Disk", f">= {plan.min_disk_free_gb:.0f} GB")
    console.print(plan_table)

    for reason in plan.downgrade_reasons:
        console.print(f"[yellow]Downgrade:[/yellow] {reason}")
    for warning in plan.warnings:
        console.print(f"[bold yellow]Warning:[/bold yellow] {warning}")


@hardware_app.command("profile")
def profile_cmd(
    as_json: Annotated[
        bool,
        typer.Option("--json", help="Emit hardware profile and tier execution plan as JSON."),
    ] = False,
) -> None:
    """Probe host hardware and print the resolved tier execution plan."""
    profiler = HardwareProfiler()
    hw_profile = profiler.probe()
    plan = profiler.resolve_plan(hw_profile)

    if as_json:
        payload = {
            "profile": hw_profile.to_dict(),
            "plan": plan.to_dict(),
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    _render_profile_and_plan(hw_profile, plan)


@hardware_app.command("set-tier")
def set_tier_cmd(
    tier: Annotated[
        str,
        typer.Argument(
            help="Execution tier override (S, M, L, XL) or 'auto' for automatic detection."
        ),
    ],
) -> None:
    """Persist a manual hardware tier override or restore automatic detection."""
    try:
        saved = save_tier_override(tier)
    except (ValueError, RuntimeError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    profiler = HardwareProfiler()
    hw_profile = profiler.probe()
    plan = profiler.resolve_plan(hw_profile, tier_override=saved)

    if saved == "auto":
        console.print(
            f"[green]Restored automatic hardware tiering.[/green] "
            f"Active tier: Tier {plan.tier.value} ({plan.label})."
        )
    else:
        console.print(
            f"[green]Saved hardware tier override:[/green] Tier {plan.tier.value} ({plan.label})."
        )
    for warning in plan.warnings:
        console.print(f"[bold yellow]Warning:[/bold yellow] {warning}")
