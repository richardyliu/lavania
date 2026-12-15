//! `lavania-rs model build` and `lavania-rs brief` handlers backed directly by `lavania-memory`
//! (`MemoryCompactor`, `MemoryProjector`, and `BriefAndAutoListEngine`).

use std::fs;
use std::sync::Arc;

use chrono::{NaiveDate, Utc};
use lavania_edge::detect_hardware;
use lavania_memory::brief::{BriefAndAutoListEngine, DailyBrief};
use lavania_memory::compactor::{CompactionConfig, MemoryCompactor};
use lavania_memory::projector::MemoryProjector;
use lavania_server::state::{atomic_write_private, ensure_private_dir, ControlPlaneSettings};
use lavania_store::{LegacyIndexReader, LocalSearchIndex, SqliteStore};
use serde::Serialize;

use crate::cli::{BriefArgs, ModelBuildArgs, ModelCommand};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::output::print_json;

#[derive(Debug, Serialize)]
struct ModelBuildReport {
    built: bool,
    execution_path: String,
    events_processed: usize,
    audio_processed: usize,
    memories_inserted: usize,
    memories_deduplicated: usize,
    memories_superseded: usize,
    indexed_documents_upserted: usize,
    points: usize,
    lines: usize,
    faces: usize,
    volumes: usize,
    root: usize,
    human_md_path: String,
    human_md_exists: bool,
    domain_files: Vec<String>,
    built_at: String,
    message: String,
}

/// Dispatch `lavania-rs model <subcommand>`.
pub async fn run_model(ctx: &RunContext<'_>, command: &ModelCommand) -> Result<(), CliError> {
    match command {
        ModelCommand::Build(args) => run_model_build(ctx, args).await,
    }
}

/// Execute `lavania-rs model build` via Stage 2 `MemoryCompactor` + Stage 3 `MemoryProjector`.
pub async fn run_model_build(ctx: &RunContext<'_>, _args: &ModelBuildArgs) -> Result<(), CliError> {
    ensure_private_dir(ctx.data_dir).map_err(|e| CliError::Unavailable(e.to_string()))?;

    let sqlite = Arc::new(SqliteStore::open(&ctx.data_dir.join("lavania.db"))?);
    let hw = detect_hardware();
    let search_index = Arc::new(LocalSearchIndex::open(ctx.data_dir, hw.search_cache_mb)?);

    let compactor = MemoryCompactor::new(
        Arc::clone(&sqlite),
        Some(Arc::clone(&search_index)),
        CompactionConfig::default(),
    )?;
    let compaction = compactor.run_once().await?;
    let projection = MemoryProjector::project_all(ctx.data_dir, &sqlite, &())?;

    // Persist build timestamp in `control_plane_settings.json` for `/desktop/overview`.
    let settings_path = ctx.data_dir.join("control_plane_settings.json");
    let mut settings: ControlPlaneSettings = fs::read_to_string(&settings_path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    settings.model_last_build_at = Some(projection.last_build_at.clone());
    let settings_bytes = serde_json::to_vec_pretty(&settings)?;
    atomic_write_private(&settings_path, &settings_bytes)
        .map_err(|e| CliError::Unavailable(e.to_string()))?;

    let human_md_exists = projection.human_md_path.is_file();
    let domain_files: Vec<String> = projection
        .domain_files
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    let report = ModelBuildReport {
        built: true,
        execution_path: compaction.execution_path,
        events_processed: compaction.events_processed,
        audio_processed: compaction.audio_processed,
        memories_inserted: compaction.memories_inserted,
        memories_deduplicated: compaction.memories_deduplicated,
        memories_superseded: compaction.memories_superseded,
        indexed_documents_upserted: compaction.indexed_documents_upserted,
        points: projection.points,
        lines: projection.lines,
        faces: projection.faces,
        volumes: projection.volumes,
        root: projection.root_count,
        human_md_path: projection.human_md_path.display().to_string(),
        human_md_exists,
        domain_files,
        built_at: projection.last_build_at,
        message: format!(
            "Personal model rebuilt locally ({} points, {} lines, {} faces, {} volumes; {} event(s) compacted).",
            projection.points,
            projection.lines,
            projection.faces,
            projection.volumes,
            compaction.events_processed,
        ),
    };

    if ctx.json {
        return print_json(&report);
    }

    println!("{}", report.message);
    println!("  HUMAN.md : {}", report.human_md_path);
    Ok(())
}

/// Execute `lavania-rs brief [--generate] [--date ...] [--period daily|weekly]`
/// via `BriefAndAutoListEngine`.
pub async fn run_brief(ctx: &RunContext<'_>, args: &BriefArgs) -> Result<(), CliError> {
    let period_kind = args.period.trim().to_ascii_lowercase();
    if !matches!(period_kind.as_str(), "daily" | "weekly") {
        return Err(CliError::InvalidInput(format!(
            "invalid --period '{}': expected 'daily' or 'weekly'",
            args.period
        )));
    }

    let period_key = match args
        .date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            if period_kind == "daily" && NaiveDate::parse_from_str(raw, "%Y-%m-%d").is_err() {
                return Err(CliError::InvalidInput(format!(
                    "invalid --date '{raw}' for daily brief: expected YYYY-MM-DD"
                )));
            }
            raw.to_string()
        }
        None => {
            if period_kind == "weekly" {
                Utc::now().format("%G-W%V").to_string()
            } else {
                Utc::now().format("%Y-%m-%d").to_string()
            }
        }
    };

    ensure_private_dir(ctx.data_dir).map_err(|e| CliError::Unavailable(e.to_string()))?;
    let sqlite = Arc::new(SqliteStore::open(&ctx.data_dir.join("lavania.db"))?);
    let engine = BriefAndAutoListEngine::new(Arc::clone(&sqlite))?;

    if !args.generate {
        if let Some(existing) = engine.get_brief_for_period(&period_kind, &period_key)? {
            return emit_brief(ctx, &existing);
        }
    }

    let hw = detect_hardware();
    let search_index = LocalSearchIndex::open(ctx.data_dir, hw.search_cache_mb).ok();
    let legacy_path = ctx.data_dir.join("index.db");
    let legacy = if legacy_path.is_file() {
        LegacyIndexReader::open_readonly(&legacy_path).ok()
    } else {
        None
    };

    let brief = engine
        .generate_period_brief(
            &period_kind,
            &period_key,
            search_index.as_ref(),
            legacy.as_ref(),
            None,
        )
        .await?;

    emit_brief(ctx, &brief)
}

fn emit_brief(ctx: &RunContext<'_>, brief: &DailyBrief) -> Result<(), CliError> {
    if ctx.json {
        return print_json(brief);
    }
    println!("{}", brief.markdown);
    Ok(())
}
