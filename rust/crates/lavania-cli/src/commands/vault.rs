//! `lavania-rs vault` — Portable encrypted `.lavania-vault` export, verification, and restore.

use lavania_privacy::portable_vault;

use crate::cli::VaultCommand;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::output::{format_bytes, print_json};

/// Dispatch `lavania-rs vault <subcommand>`.
pub fn run_vault(ctx: &RunContext<'_>, command: &VaultCommand) -> Result<(), CliError> {
    match command {
        VaultCommand::Export(args) => {
            let passphrase = resolve_passphrase(args.passphrase.as_deref())?;
            let report = portable_vault::export_vault(ctx.data_dir, &args.out, &passphrase)?;
            emit_vault_report(ctx, "Exported", &report)
        }
        VaultCommand::Verify(args) => {
            let passphrase = resolve_passphrase(args.passphrase.as_deref())?;
            let report = portable_vault::verify_vault(&args.archive, &passphrase)?;
            emit_vault_report(ctx, "Verified", &report)
        }
        VaultCommand::Restore(args) => {
            let passphrase = resolve_passphrase(args.passphrase.as_deref())?;
            let report = portable_vault::restore_vault(&args.archive, &args.target, &passphrase)?;
            emit_vault_report(ctx, "Restored", &report)
        }
    }
}

fn resolve_passphrase(cli_passphrase: Option<&str>) -> Result<String, CliError> {
    if let Some(raw) = cli_passphrase {
        if raw.trim().is_empty() {
            return Err(CliError::InvalidInput(
                "vault passphrase must not be empty".to_string(),
            ));
        }
        return Ok(raw.to_string());
    }
    if let Ok(env_val) = std::env::var("LAVANIA_VAULT_PASSPHRASE") {
        if !env_val.trim().is_empty() {
            return Ok(env_val);
        }
    }
    Err(CliError::InvalidInput(
        "missing --passphrase (or set LAVANIA_VAULT_PASSPHRASE)".to_string(),
    ))
}

fn emit_vault_report(
    ctx: &RunContext<'_>,
    verb: &str,
    report: &lavania_privacy::VaultArchiveReport,
) -> Result<(), CliError> {
    if ctx.json {
        return print_json(report);
    }

    println!("Vault {verb}: {}", report.archive_path.display());
    println!("  Verified         : {}", report.verified);
    println!("  Files            : {}", report.file_count);
    println!("  Total Size       : {}", format_bytes(report.total_bytes));
    if !report.excluded_secrets.is_empty() {
        println!(
            "  Excluded Secrets : {}",
            report.excluded_secrets.join(", ")
        );
    }
    Ok(())
}
