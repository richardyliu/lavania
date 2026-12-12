"""CLI subcommands for inspecting and testing Lavania's 3-layer privacy firewall."""

from __future__ import annotations

import importlib
import json
import os
import sqlite3
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from .. import paths
from ..edge.provider import create_edge_provider
from .firewall import PrivacyFailClosedError, PrivacyFirewall
from .lfm_pii import LfmPiiExtractor
from .vault import EphemeralMemorySecretStore, PseudonymVault, SecretStoreLike

privacy_app = typer.Typer(
    name="privacy",
    help="Inspect, dry-run, and manage the 3-layer zero-leak privacy firewall.",
    no_args_is_help=True,
)
console = Console()


def _resolve_secret_store(*, ephemeral: bool = False) -> SecretStoreLike:
    """Resolve the platform secret store when available, or use an ephemeral store."""
    mock_mode = os.environ.get("LAVANIA_LLM_MOCK", "").strip().lower() in {"1", "true", "yes"}
    if ephemeral or mock_mode:
        return EphemeralMemorySecretStore()
    try:
        platform_mod = importlib.import_module("lavania.platform")
        getter = getattr(platform_mod, "get_secret_store", None)
        if callable(getter):
            store = getter()
            if isinstance(store, SecretStoreLike):
                return store
    except Exception:
        pass
    return EphemeralMemorySecretStore()


def _open_vault_connection() -> sqlite3.Connection:
    paths.ensure_private_dir(paths.root())
    db_path = paths.index_db()
    conn = sqlite3.connect(str(db_path))
    if db_path.exists():
        paths.ensure_private_file(db_path)
    return conn


@privacy_app.command("status")
def privacy_status(
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit firewall status as JSON.")
    ] = False,
) -> None:
    """Display Layer 0/1/2 privacy firewall health, vault counts, and policy."""
    conn = _open_vault_connection()
    provider = create_edge_provider()
    try:
        vault = PseudonymVault(conn, _resolve_secret_store())
        firewall = PrivacyFirewall(extractor=LfmPiiExtractor(provider), vault=vault)
        st = firewall.status()
    finally:
        provider.close()
        conn.close()

    payload = {
        "fail_closed_policy": st.fail_closed_policy,
        "l0_active": st.l0_active,
        "l1_healthy": st.l1_healthy,
        "l1_provider": st.l1_provider,
        "l1_model_id": st.l1_model_id,
        "vault_total_entries": st.l2_stats.total_entries,
        "vault_by_category": st.l2_stats.by_category,
        "vault_by_sensitivity": st.l2_stats.by_sensitivity,
        "blocked_apps": list(st.blocked_apps),
    }
    if json_output:
        console.print_json(json.dumps(payload))
        return

    table = Table(title="Lavania 3-Layer Privacy Firewall Status")
    table.add_column("Layer / Metric", style="cyan")
    table.add_column("Value")
    table.add_row("Policy", "Strict Fail-Closed (non-loopback blocked on L1/L2 error)")
    table.add_row("L0 Hard Secret Scrubber", "active")
    table.add_row(
        "L1 Local PII Extractor",
        f"{'healthy' if st.l1_healthy else 'unavailable'} ({st.l1_model_id})",
    )
    table.add_row("L2 Vault Entries", str(st.l2_stats.total_entries))
    table.add_row(
        "Vault By Sensitivity",
        json.dumps(st.l2_stats.by_sensitivity, sort_keys=True),
    )
    table.add_row(
        "Vault By Category",
        json.dumps(st.l2_stats.by_category, sort_keys=True),
    )
    table.add_row(
        "Blocked Apps",
        ", ".join(st.blocked_apps) if st.blocked_apps else "none",
    )
    console.print(table)


@privacy_app.command("test")
def privacy_test(
    text: Annotated[str, typer.Argument(help="Sample text to dry-run through L0 -> L1 -> L2.")],
    rehydrate: Annotated[
        bool, typer.Option("--rehydrate", help="Also show selective local rehydration output.")
    ] = False,
    export: Annotated[
        bool, typer.Option("--export", help="Also show irreversible MCP/export redaction output.")
    ] = False,
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit dry-run result as JSON.")
    ] = False,
) -> None:
    """Dry-run the 3-layer firewall using an isolated in-memory vault."""
    conn = sqlite3.connect(":memory:")
    provider = create_edge_provider()
    try:
        vault = PseudonymVault(conn, EphemeralMemorySecretStore())
        firewall = PrivacyFirewall(extractor=LfmPiiExtractor(provider), vault=vault)
        try:
            result = firewall.protect_outbound(text)
        except PrivacyFailClosedError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(1) from exc

        rehydrated = firewall.rehydrate_local(result.protected_text) if rehydrate else None
        exported = firewall.redact_for_export(result.protected_text) if export else None
    finally:
        provider.close()
        conn.close()

    payload = {
        "protected_text": result.protected_text,
        "l0_hits": list(result.l0_hits),
        "l0_redaction_count": result.l0_redaction_count,
        "l1_entity_count": result.l1_entity_count,
        "l1_rejected_hallucinations": result.l1_rejected_hallucinations,
        "l2_token_count": result.l2_token_count,
        "tokens_used": list(result.tokens_used),
    }
    if rehydrated is not None:
        payload["rehydrated_text"] = rehydrated
    if exported is not None:
        payload["export_redacted_text"] = exported

    if json_output:
        console.print_json(json.dumps(payload))
        return

    table = Table(title="Lavania Privacy Firewall Dry-Run")
    table.add_column("Stage", style="cyan")
    table.add_column("Output")
    table.add_row("Outbound Protected", result.protected_text)
    table.add_row("L0 Hard Secret Hits", ", ".join(result.l0_hits) or "none")
    table.add_row("L1 Verified Entities", str(result.l1_entity_count))
    table.add_row("L2 Vault Tokens", ", ".join(result.tokens_used) or "none")
    if rehydrated is not None:
        table.add_row("Local Selective Rehydration", rehydrated)
    if exported is not None:
        table.add_row("Irreversible Export", exported)
    console.print(table)


@privacy_app.command("purge-vault")
def privacy_purge_vault(
    yes: Annotated[
        bool,
        typer.Option(
            "--yes", "-y", help="Confirm vault deletion and key rotation without prompting."
        ),
    ] = False,
) -> None:
    """Wipe all pseudonym_vault rows and rotate Keychain encryption/HMAC keys."""
    if not yes:
        confirmed = typer.confirm(
            "Delete all pseudonym_vault mappings and rotate encryption/HMAC keys?",
            default=False,
        )
        if not confirmed:
            console.print("Vault purge cancelled.")
            raise typer.Exit(0)

    conn = _open_vault_connection()
    try:
        vault = PseudonymVault(conn, _resolve_secret_store())
        deleted = vault.purge()
    finally:
        conn.close()

    console.print(
        f"[green]Purged {deleted} vault entries and rotated encryption and HMAC keys.[/green]"
    )
