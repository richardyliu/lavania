//! `lavania-rs index` — Local SQLite FTS5 hybrid search index status, snapshots, and optimization.

use lavania_store::LocalSearchIndex;
use serde::Serialize;

use crate::cli::IndexCommand;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::output::print_json;

#[derive(Debug, Serialize)]
struct IndexSnapshotResponse {
    source_namespace: String,
    destination_namespace: String,
    snapshotted: bool,
}

#[derive(Debug, Serialize)]
struct IndexOptimizeResponse {
    namespace: String,
    optimized: bool,
}

/// Open the local SQLite FTS5 hybrid search index rooted at `ctx.data_dir`.
pub(crate) fn open_search_index(ctx: &RunContext<'_>) -> Result<LocalSearchIndex, CliError> {
    let hw = lavania_edge::detect_hardware();
    Ok(LocalSearchIndex::open(ctx.data_dir, hw.search_cache_mb)?)
}

/// Dispatch `lavania-rs index <subcommand>`.
pub async fn run_index(ctx: &RunContext<'_>, command: &IndexCommand) -> Result<(), CliError> {
    match command {
        IndexCommand::Status => run_status(ctx),
        IndexCommand::Snapshot { src, dst } => run_snapshot(ctx, src, dst).await,
        IndexCommand::Optimize { namespace } => run_optimize(ctx, namespace).await,
    }
}

fn run_status(ctx: &RunContext<'_>) -> Result<(), CliError> {
    let store = open_search_index(ctx)?;
    let status = store.status()?;

    if ctx.json {
        return print_json(&status);
    }

    println!("Local Search Index Status");
    println!("  Backend          : {}", status.backend);
    println!("  Database         : {}", status.db_path);
    println!("  Documents        : {}", status.document_count);
    if status.namespaces.is_empty() {
        println!("  Namespaces       : (none)");
    } else {
        println!("  Namespaces       : {}", status.namespaces.join(", "));
    }
    println!("  Cache Budget     : {} MB", status.cache_budget_mb);
    Ok(())
}

async fn run_snapshot(ctx: &RunContext<'_>, src: &str, dst: &str) -> Result<(), CliError> {
    let src = src.trim();
    let dst = dst.trim();
    if src.is_empty() || dst.is_empty() {
        return Err(CliError::InvalidInput(
            "both source and destination namespaces must be non-empty".to_string(),
        ));
    }
    if src == dst {
        return Err(CliError::InvalidInput(format!(
            "source and destination namespaces must differ ('{src}')"
        )));
    }

    let store = open_search_index(ctx)?;
    store.snapshot_namespace(src, dst).await?;

    let response = IndexSnapshotResponse {
        source_namespace: src.to_string(),
        destination_namespace: dst.to_string(),
        snapshotted: true,
    };

    if ctx.json {
        return print_json(&response);
    }

    println!(
        "Created local search namespace snapshot '{}' -> '{}'.",
        response.source_namespace, response.destination_namespace
    );
    Ok(())
}

async fn run_optimize(ctx: &RunContext<'_>, namespace: &str) -> Result<(), CliError> {
    let namespace = namespace.trim();
    if namespace.is_empty() {
        return Err(CliError::InvalidInput(
            "namespace must not be empty".to_string(),
        ));
    }

    let store = open_search_index(ctx)?;
    let optimized = store.optimize_namespace(namespace).await?;

    let response = IndexOptimizeResponse {
        namespace: namespace.to_string(),
        optimized,
    };

    if ctx.json {
        return print_json(&response);
    }

    println!("Optimized local FTS5 index for '{}'.", response.namespace);
    Ok(())
}
