//! `lavania-rs privacy` — CaptureGuard checks, L0 scrubbing, and storage quota management.

use lavania_privacy::{
    CaptureGuard, PrivacyGuardConfig, PruneResult, StorageQuotaManager, StorageUsageReport,
};
use serde::Serialize;

use crate::cli::{PrivacyCheckArgs, PrivacyCommand, PrivacyScrubArgs, PrivacyStorageArgs};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::output::{format_bytes, print_json};

/// Dispatch `lavania-rs privacy <subcommand>`.
pub fn run_privacy(ctx: &RunContext<'_>, command: &PrivacyCommand) -> Result<(), CliError> {
    match command {
        PrivacyCommand::Check(args) => run_check(ctx, args),
        PrivacyCommand::Scrub(args) => run_scrub(ctx, args),
        PrivacyCommand::Storage(args) => run_storage(ctx, args),
    }
}

fn run_check(ctx: &RunContext<'_>, args: &PrivacyCheckArgs) -> Result<(), CliError> {
    let guard = CaptureGuard::new(PrivacyGuardConfig::default());
    let decision = guard.evaluate(
        &args.app,
        &args.bundle_id,
        &args.window,
        &args.domain,
        args.private,
    );

    if ctx.json {
        return print_json(&decision);
    }

    let verdict = if decision.allowed {
        "ALLOWED"
    } else {
        "BLOCKED"
    };
    println!("CaptureGuard Decision: {verdict}");
    println!("  Reason   : {}", decision.reason);
    if let Some(category) = &decision.category {
        println!("  Category : {category}");
    }
    Ok(())
}

fn run_scrub(ctx: &RunContext<'_>, args: &PrivacyScrubArgs) -> Result<(), CliError> {
    let result = lavania_privacy::scrub_l0(&args.text);

    if ctx.json {
        return print_json(&result);
    }

    println!("{}", result.scrubbed_text);
    if result.hit_count > 0 {
        eprintln!(
            "Scrubbed {} hit(s): {}",
            result.hit_count,
            result.matched_rules.join(", ")
        );
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct StoragePruneEnvelope {
    #[serde(flatten)]
    prune: PruneResult,
    usage: StorageUsageReport,
}

fn run_storage(ctx: &RunContext<'_>, args: &PrivacyStorageArgs) -> Result<(), CliError> {
    let mut cfg = PrivacyGuardConfig::default();

    if let Some(max_gb) = args.max_storage_gb {
        if !max_gb.is_finite() || max_gb <= 0.0 {
            return Err(CliError::InvalidInput(format!(
                "--max-storage-gb must be a positive finite number (got {max_gb})"
            )));
        }
        cfg.max_storage_gb = max_gb;
    }

    if let Some(days) = args.retention_days {
        if days == 0 {
            return Err(CliError::InvalidInput(
                "--retention-days must be at least 1".to_string(),
            ));
        }
        cfg.retention_days = days;
    }

    let should_prune = args.prune || args.dry_run;
    if should_prune {
        let prune = StorageQuotaManager::prune_to_policy(ctx.data_dir, &cfg, args.dry_run)?;
        let usage = StorageQuotaManager::inspect_storage(ctx.data_dir, &cfg)?;

        if ctx.json {
            return print_json(&StoragePruneEnvelope { prune, usage });
        }

        let mode = if prune.dry_run { "DRY RUN" } else { "APPLIED" };
        println!("Lavania Storage Prune ({mode})");
        println!("  Data Dir         : {}", ctx.data_dir.display());
        println!("  Deleted Files    : {}", prune.deleted_files);
        println!("  Freed            : {}", format_bytes(prune.freed_bytes));
        println!(
            "  Remaining        : {}",
            format_bytes(prune.remaining_bytes)
        );
        println!(
            "  Quota Usage      : {} / {} ({:.1}%)",
            format_bytes(usage.total_managed_bytes),
            format_bytes(usage.quota_bytes),
            usage.utilization_pct
        );
        return Ok(());
    }

    let usage = StorageQuotaManager::inspect_storage(ctx.data_dir, &cfg)?;
    if ctx.json {
        return print_json(&usage);
    }

    println!("Lavania Storage Usage ({})", ctx.data_dir.display());
    println!(
        "  Captures         : {}",
        format_bytes(usage.captures_bytes)
    );
    println!(
        "  Screenshots      : {}",
        format_bytes(usage.screenshots_bytes)
    );
    println!("  Audio            : {}", format_bytes(usage.audio_bytes));
    println!(
        "  SQLite Index     : {}",
        format_bytes(usage.index_db_bytes)
    );
    println!("  Memory Markdown  : {}", format_bytes(usage.memory_bytes));
    println!("  Models (exempt)  : {}", format_bytes(usage.models_bytes));
    println!(
        "  Managed Total    : {} / {} ({:.1}%)",
        format_bytes(usage.total_managed_bytes),
        format_bytes(usage.quota_bytes),
        usage.utilization_pct
    );
    Ok(())
}
