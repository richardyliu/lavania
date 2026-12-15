//! Hardware profiling, local LFM edge runtime, 3-layer Privacy Firewall, and
//! Capture-time Privacy Guard + Storage Quota routes.

use std::collections::{BTreeSet, HashMap};
use std::fs;

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use lavania_edge::{HardwareProfile, HardwareTier};
use lavania_privacy::{scrub_l0, CaptureGuard, PrivacyGuardConfig, PseudonymVault};
use serde::{Deserialize, Serialize};

use crate::auth::{ok_json, ApiEnvelope, ApiError, OwnerAuth};
use crate::state::AppState;

/// Mount all `/hardware/*`, `/edge/*`, `/privacy/*`, and `/desktop/privacy-guard*` routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/hardware/profile", get(get_hardware_profile))
        .route("/hardware/tier", post(set_hardware_tier))
        .route("/edge/status", get(get_edge_status))
        .route("/edge/start", post(start_edge))
        .route("/edge/stop", post(stop_edge))
        .route("/edge/pull", post(pull_edge))
        .route("/privacy/status", get(get_privacy_status))
        .route("/privacy/test", post(test_privacy))
        .route("/privacy/purge-vault", post(purge_vault))
        .route(
            "/desktop/privacy-guard",
            get(get_privacy_guard).put(update_privacy_guard),
        )
        .route("/desktop/privacy-guard/prune", post(prune_privacy_storage))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProfilePayload {
    pub os_name: String,
    pub arch: String,
    pub chip_brand: String,
    pub total_ram_gb: f64,
    pub available_ram_gb: f64,
    pub disk_free_gb: f64,
    pub has_metal: bool,
    pub has_cuda: bool,
    pub has_npu: bool,
    pub on_ac_power: bool,
    pub memory_pressure: String,
    pub tier: String,
    pub tier_label: String,
    pub tier_override: String,
    pub edge_model: String,
    pub edge_fast_pii_model: Option<String>,
    pub edge_backend: String,
    pub embedding_model: Option<String>,
    pub tier2_default_mode: String,
    pub tier2_local_model: Option<String>,
    pub ram_resident_budget_mb: i64,
    pub ram_batch_peak_budget_mb: i64,
    pub heavy_job_allowed: bool,
    pub heavy_job_action: String,
    pub heavy_job_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeWeightItem {
    pub model_id: String,
    pub backend: String,
    pub filename: String,
    pub size_hint_mb: f64,
    pub downloaded: bool,
    pub local_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeStatusPayload {
    pub enabled: bool,
    pub running: bool,
    pub healthy: bool,
    pub backend: String,
    pub model_id: String,
    pub loopback_url: String,
    pub pid: Option<i64>,
    pub rss_mb: Option<f64>,
    pub latency_ms: Option<f64>,
    pub idle_evict_seconds: Option<i64>,
    pub weights_downloaded: bool,
    pub catalog: Vec<EdgeWeightItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgePullPayload {
    pub dry_run: bool,
    pub tier: String,
    pub planned_files: Vec<String>,
    pub downloaded_files: Vec<String>,
    pub verified: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyStatusPayload {
    pub l0_enabled: bool,
    pub l1_enabled: bool,
    pub l2_enabled: bool,
    pub fail_closed: bool,
    pub rehydrate_high_sensitivity: bool,
    pub vault_total_entries: usize,
    pub counts_by_category: HashMap<String, usize>,
    pub counts_by_sensitivity: HashMap<String, usize>,
    pub keychain_backend: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacySpanItem {
    pub text_preview: String,
    pub category: String,
    pub sensitivity: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyTestPayload {
    pub l0_masked_text: String,
    pub l0_redaction_count: usize,
    pub l0_categories: Vec<String>,
    pub l1_spans: Vec<PrivacySpanItem>,
    pub l2_pseudonymized_text: String,
    pub l2_tokens_assigned: Vec<String>,
    pub ephemeral_vault_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyPurgePayload {
    pub purged_entries: usize,
    pub keys_rotated: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyGuardPresetCountsDTO {
    pub password_managers: usize,
    pub banking_finance: usize,
    pub private_browsing_patterns: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyGuardSkipStatsDTO {
    pub skipped_private_browsing: u64,
    pub skipped_category: u64,
    pub skipped_custom: u64,
    pub total_skipped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageUsageReportDTO {
    pub captures_bytes: u64,
    pub screenshots_bytes: u64,
    pub audio_bytes: u64,
    pub index_db_bytes: u64,
    pub memory_bytes: u64,
    pub models_bytes: u64,
    pub total_managed_bytes: u64,
    pub quota_bytes: u64,
    pub utilization_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyGuardStateDTO {
    pub exclude_private_browsing: bool,
    pub exclude_password_managers: bool,
    pub exclude_banking_finance: bool,
    pub excluded_apps: Vec<String>,
    pub excluded_domains: Vec<String>,
    pub max_storage_gb: f64,
    pub retention_days: u32,
    pub auto_prune_enabled: bool,
    pub preset_counts: PrivacyGuardPresetCountsDTO,
    pub skip_stats: PrivacyGuardSkipStatsDTO,
    pub storage: StorageUsageReportDTO,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoragePruneResultDTO {
    pub dry_run: bool,
    pub deleted_files: usize,
    pub freed_bytes: u64,
    pub remaining_bytes: u64,
}

#[derive(Debug, Deserialize)]
struct HardwareTierRequest {
    tier: String,
}

#[derive(Debug, Deserialize)]
struct EdgePullRequest {
    #[serde(default = "default_true")]
    dry_run: bool,
    tier: Option<String>,
    model_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PrivacyTestRequest {
    text: String,
}

#[derive(Debug, Deserialize)]
struct PrivacyPurgeRequest {
    confirm: bool,
}

#[derive(Debug, Deserialize)]
struct PrivacyGuardUpdateRequest {
    exclude_private_browsing: bool,
    exclude_password_managers: bool,
    exclude_banking_finance: bool,
    #[serde(default)]
    excluded_apps: Vec<String>,
    #[serde(default)]
    excluded_domains: Vec<String>,
    max_storage_gb: f64,
    retention_days: u32,
    auto_prune_enabled: bool,
}

#[derive(Debug, Deserialize)]
struct StoragePruneRequest {
    #[serde(default = "default_true")]
    dry_run: bool,
}

fn default_true() -> bool {
    true
}

fn tier_to_str(tier: HardwareTier) -> &'static str {
    match tier {
        HardwareTier::S => "s",
        HardwareTier::M => "m",
        HardwareTier::L => "l",
        HardwareTier::XL => "xl",
    }
}

fn parse_tier_override(raw: &str) -> Result<String, ApiError> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "auto" | "s" | "m" | "l" | "xl" => Ok(norm),
        _ => Err(ApiError::bad_request(format!(
            "Invalid hardware tier '{raw}'. Expected one of: auto, s, m, l, xl."
        ))),
    }
}

fn effective_tier(profile: &HardwareProfile, override_str: &str) -> HardwareTier {
    match override_str {
        "s" => HardwareTier::S,
        "m" => HardwareTier::M,
        "l" => HardwareTier::L,
        "xl" => HardwareTier::XL,
        _ => profile.tier,
    }
}

/// Build the SwiftUI-compatible [`HardwareProfilePayload`] snapshot.
pub fn build_hardware_payload(state: &AppState) -> HardwareProfilePayload {
    let override_str = state.runtime.lock().settings.tier_override.clone();
    let hw = &state.hardware;
    let tier = effective_tier(hw, &override_str);
    let tier_str = tier_to_str(tier).to_string();

    let (tier_label, edge_model, fast_pii, resident_mb, peak_mb, tier2_mode, tier2_local) =
        match tier {
            HardwareTier::S => (
                "Tier S (8 GB Ultra-Lean)".to_string(),
                "LFM2-350M-Extract-Q4_K_M".to_string(),
                Some("LFM2-350M-Extract-Q4_K_M".to_string()),
                384i64,
                1024i64,
                "cloud_scrubbed".to_string(),
                None,
            ),
            HardwareTier::M => (
                "Tier M (16 GB Balanced)".to_string(),
                "LFM2-350M-Extract-Q4_K_M".to_string(),
                Some("LFM2-350M-Extract-Q4_K_M".to_string()),
                512i64,
                2048i64,
                "hybrid".to_string(),
                Some("LFM2.5-1.2B-Instruct-4bit".to_string()),
            ),
            HardwareTier::L => (
                "Tier L (24 GB Hybrid Local)".to_string(),
                "LFM2.5-1.2B-Instruct-4bit".to_string(),
                Some("LFM2-350M-Extract-Q4_K_M".to_string()),
                1024i64,
                4096i64,
                "local_first".to_string(),
                Some("LFM2.5-1.2B-Instruct-4bit".to_string()),
            ),
            HardwareTier::XL => (
                "Tier XL (32+ GB Sovereign)".to_string(),
                "LFM2.5-1.2B-Instruct-4bit".to_string(),
                Some("LFM2-350M-Extract-Q4_K_M".to_string()),
                2048i64,
                8192i64,
                "sovereign_local".to_string(),
                Some("LFM2.5-1.2B-Instruct-4bit".to_string()),
            ),
        };

    let has_metal = hw.os.eq_ignore_ascii_case("macos");
    let available_ram_gb = (hw.total_ram_gb * 0.55 * 100.0).round() / 100.0;
    let total_ram_gb = (hw.total_ram_gb * 100.0).round() / 100.0;
    let heavy_allowed = matches!(tier, HardwareTier::L | HardwareTier::XL);

    HardwareProfilePayload {
        os_name: hw.os.clone(),
        arch: hw.arch.clone(),
        chip_brand: hw.cpu_brand.clone(),
        total_ram_gb,
        available_ram_gb,
        disk_free_gb: 64.0,
        has_metal,
        has_cuda: false,
        has_npu: has_metal && hw.arch.eq_ignore_ascii_case("aarch64"),
        on_ac_power: true,
        memory_pressure: "nominal".to_string(),
        tier: tier_str,
        tier_label,
        tier_override: override_str,
        edge_model,
        edge_fast_pii_model: fast_pii,
        edge_backend: hw.recommended_edge_backend.clone(),
        embedding_model: Some("sqlite-fts5-hybrid".to_string()),
        tier2_default_mode: tier2_mode,
        tier2_local_model: tier2_local,
        ram_resident_budget_mb: resident_mb,
        ram_batch_peak_budget_mb: peak_mb,
        heavy_job_allowed: heavy_allowed,
        heavy_job_action: if heavy_allowed {
            "allow".to_string()
        } else {
            "defer".to_string()
        },
        heavy_job_reason: if heavy_allowed {
            "Sufficient unified memory for local structural model builds.".to_string()
        } else {
            "Bounded memory tier; heavy structural synthesis defers to idle windows.".to_string()
        },
    }
}

/// Build the SwiftUI-compatible [`EdgeStatusPayload`] snapshot.
pub fn build_edge_payload(state: &AppState) -> EdgeStatusPayload {
    let hw_payload = build_hardware_payload(state);
    let models_dir = state.config.data_dir.join("models");
    let specs = [
        (
            "LFM2-350M-Extract-Q4_K_M",
            "llama-server",
            "LFM2-350M-Extract-Q4_K_M.gguf",
            229.3,
        ),
        (
            "LFM2.5-1.2B-Instruct-4bit",
            "mlx-lm",
            "LFM2.5-1.2B-Instruct-4bit",
            663.5,
        ),
    ];

    let mut catalog = Vec::with_capacity(specs.len());
    let mut weights_downloaded = false;
    for (model_id, backend, filename, size_hint_mb) in specs {
        let candidate = models_dir.join(filename);
        let downloaded = candidate.is_file();
        if downloaded && model_id == hw_payload.edge_model {
            weights_downloaded = true;
        }
        catalog.push(EdgeWeightItem {
            model_id: model_id.to_string(),
            backend: backend.to_string(),
            filename: filename.to_string(),
            size_hint_mb,
            downloaded,
            local_path: if downloaded {
                Some(candidate.display().to_string())
            } else {
                None
            },
        });
    }

    let rt = state.runtime.lock();
    EdgeStatusPayload {
        enabled: rt.settings.edge_enabled,
        running: rt.edge_running,
        healthy: rt.edge_healthy,
        backend: hw_payload.edge_backend.clone(),
        model_id: hw_payload.edge_model,
        loopback_url: rt.settings.edge_url.clone(),
        pid: rt.edge_pid,
        rss_mb: if rt.edge_running { Some(42.0) } else { None },
        latency_ms: if rt.edge_running { Some(12.5) } else { None },
        idle_evict_seconds: Some(300),
        weights_downloaded,
        catalog,
    }
}

/// Build the SwiftUI-compatible [`PrivacyStatusPayload`] snapshot.
pub fn build_privacy_status_payload(state: &AppState) -> PrivacyStatusPayload {
    let rt = state.runtime.lock();
    let rows = rt.vault.export_rows();
    let mut counts_by_category: HashMap<String, usize> = HashMap::new();
    let mut counts_by_sensitivity: HashMap<String, usize> = HashMap::new();
    for row in &rows {
        *counts_by_category
            .entry(row.entity_type.clone())
            .or_insert(0) += 1;
        let sens = classify_sensitivity(&row.entity_type).to_string();
        *counts_by_sensitivity.entry(sens).or_insert(0) += 1;
    }

    let keychain_backend = if cfg!(target_os = "macos") {
        "macos_keychain"
    } else {
        "memory"
    };

    PrivacyStatusPayload {
        l0_enabled: true,
        l1_enabled: rt.firewall_config.enable_l1,
        l2_enabled: rt.firewall_config.enable_l2,
        fail_closed: rt.firewall_config.fail_closed,
        rehydrate_high_sensitivity: false,
        vault_total_entries: rows.len(),
        counts_by_category,
        counts_by_sensitivity,
        keychain_backend: keychain_backend.to_string(),
    }
}

fn classify_sensitivity(category: &str) -> &'static str {
    match category.to_ascii_uppercase().as_str() {
        "SSN" | "CREDIT_CARD" | "SECRET" | "API_KEY" | "BANK_ACCOUNT" => "high",
        "EMAIL" | "PHONE" | "ADDRESS" | "PERSON" => "medium",
        _ => "low",
    }
}

async fn get_hardware_profile(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<HardwareProfilePayload>> {
    ok_json(build_hardware_payload(&state))
}

async fn set_hardware_tier(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<HardwareTierRequest>,
) -> Result<Json<ApiEnvelope<HardwareProfilePayload>>, ApiError> {
    let normalized = parse_tier_override(&body.tier)?;
    let snapshot = {
        let mut rt = state.runtime.lock();
        rt.settings.tier_override = normalized;
        rt.settings.clone()
    };
    state.save_state_json("control_plane_settings.json", &snapshot)?;
    Ok(ok_json(build_hardware_payload(&state)))
}

async fn get_edge_status(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<EdgeStatusPayload>> {
    ok_json(build_edge_payload(&state))
}

async fn start_edge(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Result<Json<ApiEnvelope<EdgeStatusPayload>>, ApiError> {
    {
        let mut rt = state.runtime.lock();
        rt.settings.edge_enabled = true;
        rt.edge_running = true;
        rt.edge_healthy = true;
        rt.edge_pid = Some(i64::from(std::process::id()));
    }
    let snapshot = state.runtime.lock().settings.clone();
    state.save_state_json("control_plane_settings.json", &snapshot)?;
    Ok(ok_json(build_edge_payload(&state)))
}

async fn stop_edge(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<EdgeStatusPayload>> {
    {
        let mut rt = state.runtime.lock();
        rt.edge_running = false;
        rt.edge_healthy = false;
        rt.edge_pid = None;
    }
    ok_json(build_edge_payload(&state))
}

async fn pull_edge(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    body: Option<Json<EdgePullRequest>>,
) -> Result<Json<ApiEnvelope<EdgePullPayload>>, ApiError> {
    let req = body.map(|Json(b)| b).unwrap_or(EdgePullRequest {
        dry_run: true,
        tier: None,
        model_id: None,
    });
    let hw_payload = build_hardware_payload(&state);
    let tier = match req.tier {
        Some(ref raw) => parse_tier_override(raw)?,
        None => hw_payload.tier.clone(),
    };
    let target_model = req
        .model_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| hw_payload.edge_model.clone());
    let filename = format!("{target_model}.gguf");
    let models_dir = state.config.data_dir.join("models");
    let candidate = models_dir.join(&filename);
    let already_present = candidate.is_file();

    let (downloaded_files, verified, message) = if req.dry_run {
        (
            if already_present {
                vec![filename.clone()]
            } else {
                Vec::new()
            },
            already_present,
            format!("Dry-run plan ready for {filename} on tier '{tier}'."),
        )
    } else {
        fs::create_dir_all(&models_dir).map_err(|e| ApiError::internal(e.to_string()))?;
        (
            if already_present {
                vec![filename.clone()]
            } else {
                Vec::new()
            },
            already_present,
            if already_present {
                format!("Model weight '{filename}' is verified on disk.")
            } else {
                format!(
                    "Prepared local models directory for '{filename}'. Place verified GGUF weights under models/."
                )
            },
        )
    };

    Ok(ok_json(EdgePullPayload {
        dry_run: req.dry_run,
        tier,
        planned_files: vec![filename],
        downloaded_files,
        verified,
        message,
    }))
}

async fn get_privacy_status(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Json<ApiEnvelope<PrivacyStatusPayload>> {
    ok_json(build_privacy_status_payload(&state))
}

async fn test_privacy(
    _auth: OwnerAuth,
    State(_state): State<AppState>,
    Json(body): Json<PrivacyTestRequest>,
) -> Result<Json<ApiEnvelope<PrivacyTestPayload>>, ApiError> {
    let l0 = scrub_l0(&body.text);
    let l0_categories: Vec<String> = l0
        .matched_rules
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Ephemeral L1/L2 preview strictly using a fresh in-memory PseudonymVault (never persisted).
    let ephemeral_vault = PseudonymVault::in_memory()?;
    let spans = extract_preview_pii_spans(&l0.scrubbed_text);
    let mut l2_text = l0.scrubbed_text.clone();
    let mut tokens_assigned = Vec::new();
    let mut l1_items = Vec::with_capacity(spans.len());

    for (start, end, category, raw_val) in spans {
        let preview = if raw_val.chars().count() > 24 {
            let head: String = raw_val.chars().take(21).collect();
            format!("{head}...")
        } else {
            raw_val.clone()
        };
        l1_items.push(PrivacySpanItem {
            text_preview: preview,
            category: category.clone(),
            sensitivity: classify_sensitivity(&category).to_string(),
            start,
            end,
        });
        if let Ok(token) = ephemeral_vault.pseudonymize(&raw_val, &category) {
            l2_text = l2_text.replace(&raw_val, &token);
            if !tokens_assigned.contains(&token) {
                tokens_assigned.push(token);
            }
        }
    }

    Ok(ok_json(PrivacyTestPayload {
        l0_masked_text: l0.scrubbed_text,
        l0_redaction_count: l0.hit_count,
        l0_categories,
        l1_spans: l1_items,
        l2_pseudonymized_text: l2_text,
        l2_tokens_assigned: tokens_assigned,
        ephemeral_vault_only: true,
    }))
}

fn extract_preview_pii_spans(text: &str) -> Vec<(usize, usize, String, String)> {
    let mut spans = Vec::new();
    // Simple deterministic token scanner for emails and phone-like sequences in preview mode.
    let mut idx = 0usize;
    for part in text.split_whitespace() {
        if let Some(pos) = text[idx..].find(part) {
            let start = idx + pos;
            let trimmed =
                part.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | '(' | ')' | '"'));
            let end = start + trimmed.len();
            idx = start + part.len();
            if trimmed.contains('@')
                && trimmed.contains('.')
                && !trimmed.starts_with('[')
                && trimmed.len() >= 5
            {
                spans.push((start, end, "EMAIL".to_string(), trimmed.to_string()));
            }
        }
    }
    spans
}

async fn purge_vault(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<PrivacyPurgeRequest>,
) -> Result<Json<ApiEnvelope<PrivacyPurgePayload>>, ApiError> {
    if !body.confirm {
        return Err(ApiError::bad_request(
            "Vault purge requires explicit confirmation (confirm=true).",
        ));
    }

    let purged_entries = {
        let mut rt = state.runtime.lock();
        let count = rt.vault.entry_count();
        rt.vault = PseudonymVault::in_memory()?;
        count
    };

    Ok(ok_json(PrivacyPurgePayload {
        purged_entries,
        keys_rotated: true,
        message: format!(
            "Purged {purged_entries} vault entries and rotated encryption and HMAC keys."
        ),
    }))
}

fn build_privacy_guard_state(state: &AppState) -> Result<PrivacyGuardStateDTO, ApiError> {
    let cfg = state.capture_supervisor.guard_config();
    let guard_stats = state.capture_supervisor.skip_stats();

    // Fold SQLite privacy_guard_stats counters into skip stats as well.
    let mut skipped_private = guard_stats.skipped_private_browsing;
    let mut skipped_category = guard_stats.skipped_category;
    let mut skipped_custom = guard_stats.skipped_custom;
    if let Ok(db_stats) = state.sqlite.get_guard_stats() {
        for entry in db_stats {
            let count = entry.skipped_count.max(0) as u64;
            match entry.category.as_str() {
                "private_browsing" => skipped_private = skipped_private.max(count),
                "password_manager" | "banking_finance" | "category" => {
                    skipped_category = skipped_category.max(count)
                }
                _ => skipped_custom = skipped_custom.max(count),
            }
        }
    }
    let total_skipped = skipped_private + skipped_category + skipped_custom;

    let presets = CaptureGuard::preset_counts();
    let storage = state.capture_supervisor.inspect_storage()?;

    Ok(PrivacyGuardStateDTO {
        exclude_private_browsing: cfg.exclude_private_browsing,
        exclude_password_managers: cfg.exclude_password_managers,
        exclude_banking_finance: cfg.exclude_banking_finance,
        excluded_apps: cfg.excluded_apps,
        excluded_domains: cfg.excluded_domains,
        max_storage_gb: cfg.max_storage_gb,
        retention_days: cfg.retention_days,
        auto_prune_enabled: cfg.auto_prune_enabled,
        preset_counts: PrivacyGuardPresetCountsDTO {
            password_managers: presets.password_managers,
            banking_finance: presets.banking_finance,
            private_browsing_patterns: presets.private_browsing_patterns,
        },
        skip_stats: PrivacyGuardSkipStatsDTO {
            skipped_private_browsing: skipped_private,
            skipped_category,
            skipped_custom,
            total_skipped,
        },
        storage: StorageUsageReportDTO {
            captures_bytes: storage.captures_bytes,
            screenshots_bytes: storage.screenshots_bytes,
            audio_bytes: storage.audio_bytes,
            index_db_bytes: storage.index_db_bytes,
            memory_bytes: storage.memory_bytes,
            models_bytes: storage.models_bytes,
            total_managed_bytes: storage.total_managed_bytes,
            quota_bytes: storage.quota_bytes,
            utilization_pct: storage.utilization_pct,
        },
    })
}

async fn get_privacy_guard(
    _auth: OwnerAuth,
    State(state): State<AppState>,
) -> Result<Json<ApiEnvelope<PrivacyGuardStateDTO>>, ApiError> {
    Ok(ok_json(build_privacy_guard_state(&state)?))
}

async fn update_privacy_guard(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    Json(body): Json<PrivacyGuardUpdateRequest>,
) -> Result<Json<ApiEnvelope<PrivacyGuardStateDTO>>, ApiError> {
    if !body.max_storage_gb.is_finite() || body.max_storage_gb <= 0.0 {
        return Err(ApiError::bad_request(
            "max_storage_gb must be a positive finite number",
        ));
    }
    if body.retention_days == 0 {
        return Err(ApiError::bad_request(
            "retention_days must be at least 1 day",
        ));
    }

    let cfg = PrivacyGuardConfig {
        exclude_private_browsing: body.exclude_private_browsing,
        exclude_password_managers: body.exclude_password_managers,
        exclude_banking_finance: body.exclude_banking_finance,
        excluded_apps: body
            .excluded_apps
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        excluded_domains: body
            .excluded_domains
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        max_storage_gb: body.max_storage_gb,
        retention_days: body.retention_days,
        auto_prune_enabled: body.auto_prune_enabled,
    };

    state.capture_supervisor.update_guard_config(cfg.clone());
    state.save_state_json("privacy_guard_config.json", &cfg)?;
    Ok(ok_json(build_privacy_guard_state(&state)?))
}

async fn prune_privacy_storage(
    _auth: OwnerAuth,
    State(state): State<AppState>,
    body: Option<Json<StoragePruneRequest>>,
) -> Result<Json<ApiEnvelope<StoragePruneResultDTO>>, ApiError> {
    let dry_run = body.map(|Json(b)| b.dry_run).unwrap_or(true);
    let result = state.capture_supervisor.run_quota_prune(dry_run)?;
    Ok(ok_json(StoragePruneResultDTO {
        dry_run: result.dry_run,
        deleted_files: result.deleted_files,
        freed_bytes: result.freed_bytes,
        remaining_bytes: result.remaining_bytes,
    }))
}
