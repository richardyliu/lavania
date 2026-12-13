"""CLI subcommands for Lavania portable encrypted vaults and readable folder export."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from .vault_bundle import (
    MIN_PASSPHRASE_LENGTH,
    VaultBundleAuthError,
    VaultBundleError,
    VaultBundleIntegrityError,
    export_encrypted_vault,
    export_readable_folder,
    restore_encrypted_vault,
    verify_encrypted_vault,
)

vault_app = typer.Typer(
    name="vault",
    help="Export, verify, and restore encrypted .lavania-vault backups and readable folders.",
    no_args_is_help=True,
)
console = Console()


def _obtain_passphrase(
    passphrase_env: str | None,
    *,
    confirm: bool = False,
) -> str:
    """Resolve passphrase from an environment variable or a secure interactive prompt."""
    if passphrase_env is not None:
        env_name = passphrase_env.strip()
        if not env_name:
            console.print("[red]Error: --passphrase-env must name an environment variable.[/red]")
            raise typer.Exit(1)
        value = os.environ.get(env_name)
        if not value:
            console.print(f"[red]Error: Environment variable {env_name!r} is unset or empty.[/red]")
            raise typer.Exit(1)
        return value

    prompt_label = (
        f"Enter vault passphrase (minimum {MIN_PASSPHRASE_LENGTH} characters)"
        if confirm
        else "Enter vault passphrase"
    )
    return str(
        typer.prompt(
            prompt_label,
            hide_input=True,
            confirmation_prompt="Confirm vault passphrase" if confirm else False,
        )
    )


@vault_app.command("export")
def vault_export(
    destination: Annotated[
        Path,
        typer.Argument(help="Destination path for the encrypted .lavania-vault bundle."),
    ],
    passphrase_env: Annotated[
        str | None,
        typer.Option(
            "--passphrase-env",
            help="Read the encryption passphrase from the named environment variable.",
        ),
    ] = None,
    source_root: Annotated[
        Path | None,
        typer.Option(
            "--source-root",
            help="Optional Lavania data root to export (defaults to LAVANIA_ROOT or ~/.lavania).",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit export summary as JSON."),
    ] = False,
) -> None:
    """Export an encrypted, passphrase-protected .lavania-vault backup."""
    passphrase = _obtain_passphrase(passphrase_env, confirm=True)
    try:
        result = export_encrypted_vault(
            destination,
            passphrase,
            source_root=source_root,
        )
    except (ValueError, OSError, VaultBundleError) as exc:
        console.print(f"[red]Vault export failed: {exc}[/red]")
        raise typer.Exit(1) from exc

    if json_output:
        console.print_json(json.dumps(result))
        return

    table = Table(title="Lavania Encrypted Vault Export")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Bundle Path", result["bundle_path"])
    table.add_row("Size (bytes)", str(result["bytes"]))
    table.add_row("SHA-256", result["sha256"])
    table.add_row("Archived Files", str(result["file_count"]))
    table.add_row("Vault Keys Included", "yes" if result["includes_vault_keys"] else "no")
    table.add_row("Excluded Secrets", ", ".join(result["excluded_secrets"]))
    table.add_row("Created At", result["created_at"])
    console.print(table)


@vault_app.command("verify")
def vault_verify(
    bundle: Annotated[
        Path,
        typer.Argument(help="Path to the .lavania-vault bundle to verify."),
    ],
    passphrase_env: Annotated[
        str | None,
        typer.Option(
            "--passphrase-env",
            help="Read the decryption passphrase from the named environment variable.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit verification result as JSON."),
    ] = False,
) -> None:
    """Verify authenticity and file integrity of a .lavania-vault bundle without mutating data."""
    passphrase = _obtain_passphrase(passphrase_env, confirm=False)
    try:
        result = verify_encrypted_vault(bundle, passphrase)
    except (
        ValueError,
        FileNotFoundError,
        OSError,
        VaultBundleAuthError,
        VaultBundleIntegrityError,
        VaultBundleError,
    ) as exc:
        console.print(f"[red]Vault verification failed: {exc}[/red]")
        raise typer.Exit(1) from exc

    if json_output:
        console.print_json(json.dumps(result))
        return

    table = Table(title="Lavania Vault Verification")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Status", "[green]VALID[/green]")
    table.add_row("Bundle Path", result["bundle_path"])
    table.add_row("Schema Version", str(result["schema_version"]))
    table.add_row("Lavania Version", result["lavania_version"])
    table.add_row("Created At", result["created_at"])
    table.add_row("Verified Files", str(result["file_count"]))
    table.add_row("Vault Keys Included", "yes" if result["includes_vault_keys"] else "no")
    console.print(table)


@vault_app.command("restore")
def vault_restore(
    bundle: Annotated[
        Path,
        typer.Argument(help="Path to the .lavania-vault bundle to restore."),
    ],
    target_root: Annotated[
        Path | None,
        typer.Option(
            "--target-root",
            help="Target Lavania data directory (defaults to LAVANIA_ROOT or ~/.lavania).",
        ),
    ] = None,
    overwrite: Annotated[
        bool,
        typer.Option(
            "--overwrite",
            help="Allow restoring into a non-empty directory after creating a 0700 safety backup.",
        ),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option(
            "--yes",
            "-y",
            help="Skip interactive confirmation when --overwrite is set.",
        ),
    ] = False,
    passphrase_env: Annotated[
        str | None,
        typer.Option(
            "--passphrase-env",
            help="Read the decryption passphrase from the named environment variable.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit restore summary as JSON."),
    ] = False,
) -> None:
    """Verify and restore an encrypted .lavania-vault bundle and its Keychain keys."""
    if overwrite and not yes:
        confirmed = typer.confirm(
            "Overwrite existing data after moving current files to a 0700 safety backup?",
            default=False,
        )
        if not confirmed:
            console.print("Vault restore cancelled.")
            raise typer.Exit(0)

    passphrase = _obtain_passphrase(passphrase_env, confirm=False)
    try:
        result = restore_encrypted_vault(
            bundle,
            passphrase,
            target_root=target_root,
            overwrite=overwrite,
        )
    except (
        ValueError,
        FileNotFoundError,
        FileExistsError,
        OSError,
        VaultBundleAuthError,
        VaultBundleIntegrityError,
        VaultBundleError,
    ) as exc:
        console.print(f"[red]Vault restore failed: {exc}[/red]")
        raise typer.Exit(1) from exc

    if json_output:
        console.print_json(json.dumps(result))
        return

    table = Table(title="Lavania Vault Restore")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Status", "[green]RESTORED[/green]")
    table.add_row("Target Root", result["target_root"])
    table.add_row("Restored Files", str(result["file_count"]))
    table.add_row("Vault Keys Restored", "yes" if result["vault_keys_restored"] else "no")
    table.add_row("Pseudonym Rows Verified", str(result["pseudonym_rows_verified"]))
    table.add_row("Safety Backup", result["backup_path"] or "none")
    console.print(table)


@vault_app.command("export-folder")
def vault_export_folder(
    destination: Annotated[
        Path,
        typer.Argument(help="Destination folder for USB-friendly scrubbed readable export."),
    ],
    source_root: Annotated[
        Path | None,
        typer.Option(
            "--source-root",
            help="Optional Lavania data root to export (defaults to LAVANIA_ROOT or ~/.lavania).",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit folder export summary as JSON."),
    ] = False,
) -> None:
    """Export a USB-friendly, scrubbed, human-readable folder with zero secrets."""
    try:
        result = export_readable_folder(destination, source_root=source_root)
    except (ValueError, OSError) as exc:
        console.print(f"[red]Readable folder export failed: {exc}[/red]")
        raise typer.Exit(1) from exc

    if json_output:
        console.print_json(json.dumps(result))
        return

    table = Table(title="Lavania Readable Folder Export")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Destination Folder", result["destination_dir"])
    table.add_row("Exported Files", str(result["file_count"]))
    table.add_row("Playbooks Exported", str(result["playbooks_exported"]))
    table.add_row("Redactions Applied", str(result["redactions_applied"]))
    console.print(table)
