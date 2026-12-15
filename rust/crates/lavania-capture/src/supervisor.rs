//! Event-driven [`CaptureSupervisor`] with mandatory `CaptureGuard`, L0 secret
//! scrubbing, SQLite + local SQLite FTS5 dual-write, and periodic storage quota pruning.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use lavania_privacy::{
    scrub_l0, CaptureGuard, PrivacyGuardConfig, PruneResult, SkipStats, StorageQuotaManager,
    StorageUsageReport,
};
use lavania_store::{EventRecord, LavaniaDoc, LocalSearchIndex, SqliteStore, NAMESPACE_EVENTS};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, warn};
use ulid::Ulid;

use crate::traits::CaptureSource;
use crate::{CaptureError, CaptureStatus, RawCaptureEvent};

const CAPTURE_CHANNEL_CAPACITY: usize = 256;

/// Outcome of processing a single [`RawCaptureEvent`] through [`CaptureSupervisor::ingest_event`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestOutcome {
    /// Capture is paused; the event was dropped immediately without persistence.
    Paused,
    /// Event was blocked by [`CaptureGuard`] before any SQLite or SQLite FTS5 write.
    Blocked { category: String, reason: String },
    /// Event passed `CaptureGuard`, was L0-scrubbed, and dual-written to SQLite and SQLite FTS5.
    Ingested {
        event_id: String,
        domain: String,
        l0_redactions: usize,
    },
}

/// Event-driven supervisor orchestrating capture ingestion, privacy guardrails,
/// dual persistence (`SqliteStore` + `LocalSearchIndex`), and quota maintenance.
#[derive(Clone)]
pub struct CaptureSupervisor {
    data_root: PathBuf,
    sqlite: Arc<SqliteStore>,
    search_index: Arc<LocalSearchIndex>,
    guard: Arc<RwLock<CaptureGuard>>,
    guard_cfg: Arc<RwLock<PrivacyGuardConfig>>,
    running: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
    ocr_enabled: Arc<AtomicBool>,
    ingested_count: Arc<AtomicU64>,
    skipped_count: Arc<AtomicU64>,
    shutdown_tx: Arc<watch::Sender<bool>>,
}

impl std::fmt::Debug for CaptureSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureSupervisor")
            .field("data_root", &self.data_root)
            .field("status", &self.status())
            .finish()
    }
}

impl CaptureSupervisor {
    /// Construct a production [`CaptureSupervisor`] wired to SQLite, local SQLite FTS5,
    /// and a live [`CaptureGuard`] initialized from `guard_cfg`.
    pub fn new(
        data_root: PathBuf,
        sqlite: Arc<SqliteStore>,
        search_index: Arc<LocalSearchIndex>,
        guard_cfg: PrivacyGuardConfig,
    ) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        let guard = CaptureGuard::new(guard_cfg.clone());
        Self {
            data_root,
            sqlite,
            search_index,
            guard: Arc::new(RwLock::new(guard)),
            guard_cfg: Arc::new(RwLock::new(guard_cfg)),
            running: Arc::new(AtomicBool::new(false)),
            paused: Arc::new(AtomicBool::new(false)),
            ocr_enabled: Arc::new(AtomicBool::new(false)),
            ingested_count: Arc::new(AtomicU64::new(0)),
            skipped_count: Arc::new(AtomicU64::new(0)),
            shutdown_tx: Arc::new(shutdown_tx),
        }
    }

    /// Return the configured Lavania data root directory.
    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    /// Return a shared handle to the underlying v1 SQLite OLTP store.
    pub fn sqlite(&self) -> &Arc<SqliteStore> {
        &self.sqlite
    }

    /// Return a shared handle to the underlying local SQLite FTS5 store.
    pub fn search_index(&self) -> &Arc<LocalSearchIndex> {
        &self.search_index
    }

    /// Execute the strict privacy-first ingestion pipeline on a single [`RawCaptureEvent`]:
    ///
    /// 1. Drop immediately if paused ([`IngestOutcome::Paused`]).
    /// 2. Evaluate [`CaptureGuard::evaluate`]; if blocked, increment counters and
    ///    `privacy_guard_stats` and drop BEFORE any `events` or SQLite FTS5 write.
    /// 3. Scrub extracted text, window title, and URL via [`lavania_privacy::scrub_l0`].
    /// 4. Dual-write the scrubbed record into SQLite `events` and local SQLite FTS5
    ///    (`lavania_events`), marking `indexed_in_search = true`.
    pub async fn ingest_event(
        &self,
        event: RawCaptureEvent,
    ) -> Result<IngestOutcome, CaptureError> {
        // Step 1: Drop immediately while paused.
        if self.paused.load(Ordering::SeqCst) {
            return Ok(IngestOutcome::Paused);
        }

        // Step 2: Enforce CaptureGuard before any persistence or indexing.
        let decision = {
            let guard = self.guard.read();
            guard.evaluate(
                &event.app_name,
                &event.bundle_id,
                &event.window_title,
                &event.url_domain,
                event.is_private_window,
            )
        };

        if !decision.allowed {
            let category = decision
                .category
                .clone()
                .unwrap_or_else(|| "blocked".to_string());
            self.skipped_count.fetch_add(1, Ordering::SeqCst);
            self.sqlite.increment_guard_stat(&category, 1)?;
            debug!(
                category = %category,
                reason = %decision.reason,
                "capture event dropped by CaptureGuard"
            );
            return Ok(IngestOutcome::Blocked {
                category,
                reason: decision.reason,
            });
        }

        // Step 3: Mandatory L0 deterministic secret scrubbing over text, title, and URL.
        let scrubbed_text = scrub_l0(&event.raw_text);
        let scrubbed_title = scrub_l0(&event.window_title);
        let scrubbed_url = scrub_l0(&event.url_domain);
        let l0_redactions =
            scrubbed_text.hit_count + scrubbed_title.hit_count + scrubbed_url.hit_count;

        let event_id = Ulid::generate().to_string();
        let (ts, ts_epoch) = resolve_event_timestamp(event.timestamp.as_deref());
        let source_type = normalize_source_type(&event.source_type);
        let domain = classify_domain(
            &source_type,
            &event.app_name,
            &event.bundle_id,
            &scrubbed_url.scrubbed_text,
        );

        let app_name_opt = non_empty_trimmed(&event.app_name);
        let window_title_opt = non_empty_trimmed(&scrubbed_title.scrubbed_text);
        let url_domain_opt = non_empty_trimmed(&scrubbed_url.scrubbed_text);

        let clean_text = if !scrubbed_text.scrubbed_text.trim().is_empty() {
            scrubbed_text.scrubbed_text.trim().to_string()
        } else if let Some(ref title) = window_title_opt {
            title.clone()
        } else {
            event.app_name.trim().to_string()
        };

        let metadata_json = json!({
            "bundle_id": event.bundle_id,
            "l0_redactions": l0_redactions,
            "ocr_enabled": self.ocr_enabled.load(Ordering::SeqCst),
        });

        let record = EventRecord {
            id: event_id.clone(),
            ts: ts.clone(),
            ts_epoch,
            source_type: source_type.clone(),
            domain: domain.clone(),
            app_name: app_name_opt.clone(),
            window_title: window_title_opt.clone(),
            url_domain: url_domain_opt.clone(),
            speaker: None,
            text_scrubbed: clean_text.clone(),
            metadata_json: metadata_json.clone(),
            indexed_in_search: false,
        };

        // Step 4: Dual-write to SQLite `events` and local SQLite FTS5 `lavania_events`.
        self.sqlite.insert_event(&record)?;

        let index_text = match &window_title_opt {
            Some(title) if !clean_text.contains(title.as_str()) => {
                format!("{title}\n{clean_text}")
            }
            _ => clean_text,
        };

        let index_doc = LavaniaDoc {
            id: event_id.clone(),
            text: index_text,
            vector: None,
            domain: domain.clone(),
            source_type,
            app_name: app_name_opt.unwrap_or_default(),
            ts_epoch,
            payload_json: json!({
                "event_id": event_id,
                "ts": ts,
                "window_title": window_title_opt,
                "url_domain": url_domain_opt,
                "metadata": metadata_json,
            }),
        };

        self.search_index
            .upsert_document(NAMESPACE_EVENTS, index_doc)
            .await?;
        self.sqlite.mark_event_indexed(&event_id)?;

        self.ingested_count.fetch_add(1, Ordering::SeqCst);

        Ok(IngestOutcome::Ingested {
            event_id,
            domain,
            l0_redactions,
        })
    }

    /// Spawn an event-driven Tokio loop draining `source` through [`Self::ingest_event`]
    /// until the source closes or [`Self::shutdown`] is invoked.
    pub fn spawn_with_source(&self, source: Arc<dyn CaptureSource>) -> JoinHandle<()> {
        let supervisor = self.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let (tx, mut rx) = mpsc::channel::<RawCaptureEvent>(CAPTURE_CHANNEL_CAPACITY);
        self.running.store(true, Ordering::SeqCst);

        tokio::spawn(async move {
            let source_for_task = Arc::clone(&source);
            let mut source_handle = tokio::spawn(async move {
                if let Err(err) = source_for_task.start(tx).await {
                    warn!(
                        source = source_for_task.name(),
                        error = %err,
                        "capture source terminated with error"
                    );
                }
            });

            loop {
                if *shutdown_rx.borrow() {
                    let _ = source.stop().await;
                    source_handle.abort();
                    break;
                }

                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            let _ = source.stop().await;
                            source_handle.abort();
                            break;
                        }
                    }
                    maybe_event = rx.recv() => {
                        match maybe_event {
                            Some(event) => {
                                if let Err(err) = supervisor.ingest_event(event).await {
                                    warn!(error = %err, "failed to ingest capture event");
                                }
                            }
                            None => {
                                break;
                            }
                        }
                    }
                }
            }

            let _ = (&mut source_handle).await;
            supervisor.running.store(false, Ordering::SeqCst);
        })
    }

    /// Spawn a periodic maintenance task enforcing [`StorageQuotaManager::prune_to_policy`]
    /// whenever `auto_prune_enabled` is `true` in the active [`PrivacyGuardConfig`].
    pub fn spawn_quota_maintenance(&self, interval: Duration) -> JoinHandle<()> {
        let supervisor = self.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let safe_interval = if interval.is_zero() {
            Duration::from_millis(10)
        } else {
            interval
        };

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(safe_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let cfg = supervisor.guard_config();
                        if !cfg.auto_prune_enabled {
                            continue;
                        }
                        let root = supervisor.data_root.clone();
                        match tokio::task::spawn_blocking(move || {
                            StorageQuotaManager::prune_to_policy(&root, &cfg, false)
                        }).await {
                            Ok(Ok(res)) => {
                                if res.deleted_files > 0 {
                                    debug!(
                                        deleted_files = res.deleted_files,
                                        freed_bytes = res.freed_bytes,
                                        remaining_bytes = res.remaining_bytes,
                                        "storage quota maintenance pruned old files"
                                    );
                                }
                            }
                            Ok(Err(err)) => {
                                warn!(error = %err, "storage quota maintenance prune error");
                            }
                            Err(err) => {
                                warn!(error = %err, "storage quota maintenance task join error");
                            }
                        }
                    }
                }
            }
        })
    }

    /// Inspect current managed storage usage against the active [`PrivacyGuardConfig`].
    pub fn inspect_storage(&self) -> Result<StorageUsageReport, CaptureError> {
        let cfg = self.guard_config();
        Ok(StorageQuotaManager::inspect_storage(&self.data_root, &cfg)?)
    }

    /// Run an on-demand storage quota prune (`dry_run = true` previews without deleting).
    pub fn run_quota_prune(&self, dry_run: bool) -> Result<PruneResult, CaptureError> {
        let cfg = self.guard_config();
        Ok(StorageQuotaManager::prune_to_policy(
            &self.data_root,
            &cfg,
            dry_run,
        )?)
    }

    /// Pause capture ingestion (incoming events are dropped immediately).
    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    /// Resume capture ingestion.
    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }

    /// Toggle local OCR processing state.
    pub fn set_ocr_enabled(&self, enabled: bool) {
        self.ocr_enabled.store(enabled, Ordering::SeqCst);
    }

    /// Atomically replace the active [`PrivacyGuardConfig`], preserving skip counters.
    pub fn update_guard_config(&self, cfg: PrivacyGuardConfig) {
        *self.guard_cfg.write() = cfg.clone();
        self.guard.write().config = cfg;
    }

    /// Return a clone of the currently active [`PrivacyGuardConfig`].
    pub fn guard_config(&self) -> PrivacyGuardConfig {
        self.guard_cfg.read().clone()
    }

    /// Return a snapshot of in-memory [`CaptureGuard`] skip statistics.
    pub fn skip_stats(&self) -> SkipStats {
        self.guard.read().get_skip_stats()
    }

    /// Return a live snapshot of runtime capture state and counters.
    pub fn status(&self) -> CaptureStatus {
        CaptureStatus {
            running: self.running.load(Ordering::SeqCst),
            paused: self.paused.load(Ordering::SeqCst),
            ocr_enabled: self.ocr_enabled.load(Ordering::SeqCst),
            ingested_count: self.ingested_count.load(Ordering::SeqCst),
            skipped_count: self.skipped_count.load(Ordering::SeqCst),
        }
    }

    /// Signal all spawned capture sources and quota maintenance tasks to terminate cleanly.
    pub fn shutdown(&self) {
        self.running.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
    }
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn normalize_source_type(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "ax".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn resolve_event_timestamp(raw: Option<&str>) -> (String, i64) {
    if let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(dt) = DateTime::parse_from_rfc3339(text) {
            let utc = dt.with_timezone(&Utc);
            return (utc.to_rfc3339(), utc.timestamp());
        }
        for fmt in [
            "%Y-%m-%dT%H:%M:%S%.f",
            "%Y-%m-%d %H:%M:%S%.f",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
        ] {
            if let Ok(naive) = NaiveDateTime::parse_from_str(text, fmt) {
                let utc = Utc.from_utc_datetime(&naive);
                return (utc.to_rfc3339(), utc.timestamp());
            }
        }
        if let Ok(epoch) = text.parse::<i64>() {
            let utc = DateTime::<Utc>::from_timestamp(epoch, 0).unwrap_or_else(Utc::now);
            return (utc.to_rfc3339(), epoch);
        }
    }
    let now = Utc::now();
    (now.to_rfc3339(), now.timestamp())
}

fn classify_domain(source_type: &str, app_name: &str, bundle_id: &str, url_domain: &str) -> String {
    let app_l = app_name.to_ascii_lowercase();
    let bundle_l = bundle_id.to_ascii_lowercase();
    let url_l = url_domain.to_ascii_lowercase();

    if source_type == "calendar" || app_l.contains("calendar") || bundle_l.contains("ical") {
        return "work".to_string();
    }

    if app_l.contains("code")
        || app_l.contains("cursor")
        || app_l.contains("xcode")
        || app_l.contains("terminal")
        || app_l.contains("iterm")
        || app_l.contains("ghostty")
        || app_l.contains("warp")
        || app_l.contains("intellij")
        || app_l.contains("slack")
        || app_l.contains("linear")
        || app_l.contains("notion")
        || app_l.contains("obsidian")
        || bundle_l.contains("vscode")
        || bundle_l.contains("cursor")
        || bundle_l.contains("jetbrains")
        || url_l.contains("github.com")
        || url_l.contains("docs.rs")
        || url_l.contains("linear.app")
    {
        return "work".to_string();
    }

    if app_l.contains("music")
        || app_l.contains("photos")
        || app_l.contains("messages")
        || bundle_l.contains("com.apple.music")
        || bundle_l.contains("com.apple.photos")
    {
        return "personal".to_string();
    }

    "work".to_string()
}
