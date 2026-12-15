//! Local storage accounting and strict-priority age/quota pruning (`StorageQuotaManager`).
//!
//! Hard safety invariant:
//! NEVER deletes `HUMAN.md`, `memory/**`, `config.toml`, `env`, `.env`,
//! `index.db` / `lavania.db` (and `-wal` / `-shm` / `-journal` companions),
//! `models/**`, or symlinks.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use tracing::warn;

use crate::types::{PrivacyError, PrivacyGuardConfig, PruneResult, StorageUsageReport};

const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;

const SCREENSHOT_EXTENSIONS: &[&str] = &["jpg", "jpeg", "png", "webp", "heic", "bmp", "enc"];

const PROTECTED_ROOT_FILES: &[&str] = &[
    "HUMAN.md",
    "config.toml",
    "env",
    ".env",
    "index.db",
    "index.db-wal",
    "index.db-shm",
    "index.db-journal",
    "lavania.db",
    "lavania.db-wal",
    "lavania.db-shm",
    "lavania.db-journal",
    "search_index.db",
    "search_index.db-wal",
    "search_index.db-shm",
    "search_index.db-journal",
    "privacy_guard_stats.json",
    "onboarding_state.json",
    ".onboarding-state.json",
];

const PROTECTED_ROOT_DIRS: &[&str] = &["memory", "models", "backup", "logs", "exports", "native"];

#[derive(Debug, Clone)]
struct PrunableFile {
    mtime: SystemTime,
    size: u64,
    path: PathBuf,
}

/// Inspects local storage usage under `~/.lavania` and enforces age/quota pruning.
pub struct StorageQuotaManager;

impl StorageQuotaManager {
    /// Inspect byte usage across managed storage pools and downloaded edge models.
    ///
    /// `models_bytes` is reported transparently and strictly excluded from
    /// `total_managed_bytes` and quota pruning.
    pub fn inspect_storage(
        root_dir: &Path,
        cfg: &PrivacyGuardConfig,
    ) -> Result<StorageUsageReport, PrivacyError> {
        if !root_dir.exists() {
            let quota_bytes = compute_quota_bytes(cfg.max_storage_gb);
            return Ok(StorageUsageReport {
                quota_bytes,
                ..StorageUsageReport::default()
            });
        }

        let (screenshots, audio, captures) = collect_prunable_pools(root_dir);
        let screenshots_bytes: u64 = screenshots.iter().map(|f| f.size).sum();
        let audio_bytes: u64 = audio.iter().map(|f| f.size).sum();
        let captures_bytes: u64 = captures.iter().map(|f| f.size).sum();

        let index_db_bytes: u64 = [
            "index.db",
            "index.db-wal",
            "index.db-shm",
            "lavania.db",
            "lavania.db-wal",
            "lavania.db-shm",
            "search_index.db",
            "search_index.db-wal",
            "search_index.db-shm",
        ]
        .iter()
        .map(|name| safe_file_size(&root_dir.join(name)))
        .sum();

        let memory_bytes: u64 = iter_regular_files(&root_dir.join("memory"))
            .iter()
            .map(|p| safe_file_size(p))
            .sum::<u64>()
            + safe_file_size(&root_dir.join("HUMAN.md"));

        let models_bytes: u64 = iter_regular_files(&root_dir.join("models"))
            .iter()
            .map(|p| safe_file_size(p))
            .sum();

        let total_managed_bytes =
            captures_bytes + screenshots_bytes + audio_bytes + index_db_bytes + memory_bytes;

        let quota_bytes = compute_quota_bytes(cfg.max_storage_gb);
        let utilization_pct = if quota_bytes > 0 {
            ((total_managed_bytes as f64 / quota_bytes as f64) * 10_000.0).round() / 100.0
        } else {
            0.0
        };

        Ok(StorageUsageReport {
            captures_bytes,
            screenshots_bytes,
            audio_bytes,
            index_db_bytes,
            memory_bytes,
            models_bytes,
            total_managed_bytes,
            quota_bytes,
            utilization_pct,
        })
    }

    /// Enforce retention age (Phase A) and quota ceiling (Phase B).
    ///
    /// - **Phase A**: Prunes raw screenshots, raw audio, and raw capture buffer
    ///   files older than `cfg.retention_days`.
    /// - **Phase B**: While `total_managed_bytes > quota_bytes`, prunes in strict
    ///   priority order: oldest raw screenshots -> oldest raw audio -> oldest
    ///   stale raw capture buffers.
    /// - **Hard-Protected**: NEVER deletes `HUMAN.md`, `memory/**`, `config.toml`,
    ///   `env`, `.env`, `index.db`, `lavania.db`, `search_index.db` (+ WAL/SHM/journal),
    ///   `models/**`, or any symlink.
    pub fn prune_to_policy(
        root_dir: &Path,
        cfg: &PrivacyGuardConfig,
        dry_run: bool,
    ) -> Result<PruneResult, PrivacyError> {
        if !root_dir.exists() {
            return Ok(PruneResult {
                dry_run,
                deleted_files: 0,
                freed_bytes: 0,
                remaining_bytes: 0,
            });
        }

        let initial_report = Self::inspect_storage(root_dir, cfg)?;
        let (screenshots, audio, captures) = collect_prunable_pools(root_dir);

        let retention_days = u64::from(cfg.retention_days.max(1));
        let now = SystemTime::now();
        let age_cutoff = now
            .checked_sub(Duration::from_secs(retention_days * 86_400))
            .unwrap_or(SystemTime::UNIX_EPOCH);

        let mut to_delete: Vec<(PathBuf, u64)> = Vec::new();
        let mut selected: HashSet<PathBuf> = HashSet::new();
        let mut projected_managed = initial_report.total_managed_bytes;

        // Phase A: Age-based pruning across screenshots, audio, and capture buffers.
        for pool in [&screenshots, &audio, &captures] {
            for item in pool {
                if item.mtime < age_cutoff && !selected.contains(&item.path) {
                    if is_protected_path(&item.path, root_dir) {
                        continue;
                    }
                    selected.insert(item.path.clone());
                    to_delete.push((item.path.clone(), item.size));
                    projected_managed = projected_managed.saturating_sub(item.size);
                }
            }
        }

        // Phase B: Quota-based pruning in strict priority order:
        // 1) oldest raw screenshots -> 2) oldest raw audio -> 3) oldest raw capture buffers.
        let quota_bytes = initial_report.quota_bytes;
        if projected_managed > quota_bytes {
            'outer: for pool in [&screenshots, &audio, &captures] {
                for item in pool {
                    if projected_managed <= quota_bytes {
                        break 'outer;
                    }
                    if selected.contains(&item.path) || is_protected_path(&item.path, root_dir) {
                        continue;
                    }
                    selected.insert(item.path.clone());
                    to_delete.push((item.path.clone(), item.size));
                    projected_managed = projected_managed.saturating_sub(item.size);
                }
            }
        }

        if dry_run {
            let freed: u64 = to_delete.iter().map(|(_, sz)| *sz).sum();
            return Ok(PruneResult {
                dry_run: true,
                deleted_files: to_delete.len(),
                freed_bytes: freed,
                remaining_bytes: initial_report.total_managed_bytes.saturating_sub(freed),
            });
        }

        let mut deleted_files = 0usize;
        let mut freed_bytes = 0u64;

        for (path, size) in to_delete {
            // Re-verify hard-protection & symlink invariants right before unlinking.
            if is_protected_path(&path, root_dir) || is_symlink(&path) {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => {
                    deleted_files += 1;
                    freed_bytes += size;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    warn!(error = %err, "failed to prune raw file");
                }
            }
        }

        let post_report = Self::inspect_storage(root_dir, cfg)?;
        Ok(PruneResult {
            dry_run: false,
            deleted_files,
            freed_bytes,
            remaining_bytes: post_report.total_managed_bytes,
        })
    }

    /// Defense-in-depth invariant check returning `true` if `candidate` MUST NEVER be pruned.
    pub fn is_protected_path(candidate: &Path, root_dir: &Path) -> bool {
        is_protected_path(candidate, root_dir)
    }
}

fn compute_quota_bytes(max_storage_gb: f64) -> u64 {
    if !max_storage_gb.is_finite() || max_storage_gb <= 0.0 {
        return 0;
    }
    (max_storage_gb * BYTES_PER_GIB).round() as u64
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn safe_file_size(path: &Path) -> u64 {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => meta.len(),
        _ => 0,
    }
}

fn iter_regular_files(directory: &Path) -> Vec<PathBuf> {
    let meta = match fs::symlink_metadata(directory) {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Vec::new();
    }

    let mut files = Vec::new();
    let mut stack = vec![directory.to_path_buf()];

    while let Some(current) = stack.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let entry_meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if entry_meta.file_type().is_symlink() {
                continue;
            }
            if entry_meta.is_dir() {
                stack.push(path);
            } else if entry_meta.is_file() {
                files.push(path);
            }
        }
    }

    files
}

fn is_protected_path(candidate: &Path, root_dir: &Path) -> bool {
    if is_symlink(candidate) {
        return true;
    }

    let resolved_root = match fs::canonicalize(root_dir) {
        Ok(r) => r,
        Err(_) => return true,
    };
    let resolved_candidate = match fs::canonicalize(candidate) {
        Ok(c) => c,
        Err(_) => return true,
    };

    let rel = match resolved_candidate.strip_prefix(&resolved_root) {
        Ok(r) => r,
        Err(_) => return true,
    };

    let mut components = rel.components();
    let first = match components.next() {
        Some(Component::Normal(s)) => s.to_string_lossy(),
        _ => return true,
    };

    if PROTECTED_ROOT_DIRS.iter().any(|&dir| dir == first) {
        return true;
    }

    let is_top_level = components.next().is_none();
    if is_top_level && PROTECTED_ROOT_FILES.iter().any(|&f| f == first) {
        return true;
    }

    if let Some(name) = candidate.file_name().and_then(|n| n.to_str()) {
        if PROTECTED_ROOT_FILES.contains(&name) {
            return true;
        }
    }

    false
}

fn collect_prunable_pools(
    root_dir: &Path,
) -> (Vec<PrunableFile>, Vec<PrunableFile>, Vec<PrunableFile>) {
    let mut screenshots = Vec::new();
    let mut audio = Vec::new();
    let mut captures = Vec::new();

    // 1. Dedicated screenshots directory
    for path in iter_regular_files(&root_dir.join("screenshots")) {
        if is_protected_path(&path, root_dir) {
            continue;
        }
        if let Some(item) = stat_prunable(path) {
            screenshots.push(item);
        }
    }

    // 2. Dedicated audio directories
    for dir_name in ["audio", "audio-recordings"] {
        for path in iter_regular_files(&root_dir.join(dir_name)) {
            if is_protected_path(&path, root_dir) {
                continue;
            }
            if let Some(item) = stat_prunable(path) {
                audio.push(item);
            }
        }
    }

    // 3. Capture buffer directory (standalone screenshot files vs JSON/JSONL capture buffers)
    for path in iter_regular_files(&root_dir.join("capture-buffer")) {
        if is_protected_path(&path, root_dir) {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if SCREENSHOT_EXTENSIONS.iter().any(|&s| s == ext) {
            if let Some(item) = stat_prunable(path) {
                screenshots.push(item);
            }
        } else if ext == "json" || ext == "jsonl" {
            if let Some(item) = stat_prunable(path) {
                captures.push(item);
            }
        }
    }

    let sort_oldest_first = |a: &PrunableFile, b: &PrunableFile| {
        a.mtime.cmp(&b.mtime).then_with(|| a.path.cmp(&b.path))
    };
    screenshots.sort_by(sort_oldest_first);
    audio.sort_by(sort_oldest_first);
    captures.sort_by(sort_oldest_first);

    (screenshots, audio, captures)
}

fn stat_prunable(path: PathBuf) -> Option<PrunableFile> {
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    Some(PrunableFile {
        mtime,
        size: meta.len(),
        path,
    })
}
