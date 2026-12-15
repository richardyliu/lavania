//! `lavania-rs hardware` — Host hardware capability probe and engine profile recommendations.

use crate::commands::RunContext;
use crate::error::CliError;
use crate::output::print_json;

/// Execute `lavania-rs hardware`.
pub fn run_hardware(ctx: &RunContext<'_>) -> Result<(), CliError> {
    let profile = lavania_edge::detect_hardware();

    if ctx.json {
        return print_json(&profile);
    }

    println!("Lavania Hardware Profile");
    println!("  Platform         : {} / {}", profile.os, profile.arch);
    println!(
        "  CPU              : {} ({} cores)",
        profile.cpu_brand, profile.cpu_cores
    );
    println!(
        "  Memory           : {:.1} GB (Tier {:?})",
        profile.total_ram_gb, profile.tier
    );
    println!(
        "  Edge Model       : {} ({})",
        profile.recommended_edge_model, profile.recommended_edge_backend
    );
    println!("  SQLite Cache     : {} MB", profile.search_cache_mb);
    println!("  Local ASR        : {}", profile.recommended_asr);
    Ok(())
}
