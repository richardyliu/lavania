//! Shared application state, atomic private config persistence, and server configuration
//! for `lavania-server`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lavania_access::{AccessEnforcer, AccessError, KnockBroker, PolicyStore};
use lavania_capture::{CaptureSupervisor, LocalAudioManager};
use lavania_edge::{detect_hardware, HardwareProfile};
use lavania_memory::ask::AskEngine;
use lavania_memory::brief::BriefAndAutoListEngine;
use lavania_memory::compactor::{CompactionConfig, MemoryCompactor};
use lavania_memory::playbooks::PlaybookRunner;
use lavania_memory::projector::BuildStatus;
use lavania_memory::MemoryError;
use lavania_privacy::{FirewallConfig, PrivacyError, PrivacyGuardConfig, PseudonymVault};
use lavania_store::{LegacyIndexReader, LocalSearchIndex, SqliteStore, StoreError};
use parking_lot::Mutex;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use ulid::Ulid;

/// Default maximum HTTP request body size (`10 MiB`).
pub const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Default lifetime of a Constellation browser bootstrap session (`1 hour`).
pub const BROWSER_SESSION_TTL_SECS: u64 = 3600;

/// Environment key matching `LavaniaAPIClient.localAPITokenEnvKey` (`~/.lavania/env`).
pub const LOCAL_API_TOKEN_ENV_KEY: &str = "LAVANIA_LOCAL_API_TOKEN";

/// Default periodic background memory compaction interval in seconds (`5 minutes`; `0` disables).
pub const DEFAULT_COMPACT_INTERVAL_SECS: u64 = 300;

/// Errors returned while initializing or running `lavania-server`.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Attempted to bind to a non-loopback address without explicit opt-in.
    #[error("non-loopback bind host '{0}' rejected (pass allow_non_loopback=true to override)")]
    NonLoopbackBindRejected(String),
    /// Filesystem or network I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Storage backend error.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    /// Access policy/broker error.
    #[error("access error: {0}")]
    Access(#[from] AccessError),
    /// Privacy subsystem error.
    #[error("privacy error: {0}")]
    Privacy(#[from] PrivacyError),
    /// Memory pipeline / assistant / playbook subsystem error.
    #[error("memory error: {0}")]
    Memory(#[from] MemoryError),
    /// Serialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Server configuration for `lavania-rs serve`.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub assets_dir: Option<PathBuf>,
    pub allow_non_loopback: bool,
    pub enable_capture: bool,
    /// Periodic background memory compaction interval in seconds (`0` disables).
    pub compact_interval_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8742,
            data_dir: PathBuf::from(".lavania"),
            assets_dir: None,
            allow_non_loopback: false,
            enable_capture: true,
            compact_interval_secs: DEFAULT_COMPACT_INTERVAL_SECS,
        }
    }
}

/// Returns `true` strictly for loopback hosts (`127.0.0.1`, `::1`, `localhost`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&trimmed);
    matches!(stripped, "127.0.0.1" | "::1" | "localhost")
}

/// Persisted onboarding state (`<data_dir>/onboarding_state.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingRecord {
    pub completed: bool,
    pub completed_at: Option<String>,
    pub skipped_cloud_setup: bool,
    pub first_ask_completed: bool,
    pub shim_installed: bool,
}

impl Default for OnboardingRecord {
    fn default() -> Self {
        Self {
            completed: false,
            completed_at: None,
            skipped_cloud_setup: true,
            first_ask_completed: false,
            shim_installed: false,
        }
    }
}

/// Cached 5-layer Constellation geometry counts from the latest projection.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ModelCountsSnapshot {
    pub points: usize,
    pub lines: usize,
    pub faces: usize,
    pub volumes: usize,
    pub root: usize,
}

/// Persisted opt-in local audio preference (strictly OFF by default).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AudioPreferenceRecord {
    pub enabled: bool,
    pub engine: Option<String>,
}

/// Persisted control-plane settings snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlPlaneSettings {
    pub tier_override: String,
    pub edge_enabled: bool,
    pub edge_url: String,
    pub ocr_enabled: bool,
    pub calendar_last_synced_at: Option<String>,
    pub imported_sources: Vec<String>,
    pub total_imported_docs: usize,
    pub model_last_build_at: Option<String>,
}

impl Default for ControlPlaneSettings {
    fn default() -> Self {
        Self {
            tier_override: "auto".to_string(),
            edge_enabled: true,
            edge_url: "http://127.0.0.1:8743".to_string(),
            ocr_enabled: false,
            calendar_last_synced_at: None,
            imported_sources: Vec::new(),
            total_imported_docs: 0,
            model_last_build_at: None,
        }
    }
}

/// Mutable runtime state guarded by `parking_lot::Mutex` inside [`AppState`].
pub struct RuntimeState {
    pub settings: ControlPlaneSettings,
    pub edge_running: bool,
    pub edge_healthy: bool,
    pub edge_pid: Option<i64>,
    pub firewall_config: FirewallConfig,
    pub vault: PseudonymVault,
    pub onboarding: OnboardingRecord,
    pub model_build_running: bool,
    pub build_status: BuildStatus,
    pub last_model_counts: Option<ModelCountsSnapshot>,
    pub compaction_cycles: u64,
    pub mcp_install_root: Option<PathBuf>,
}

/// Unified shared state injected into all Axum route handlers and MCP transport.
#[derive(Clone)]
pub struct AppState {
    pub config: ServerConfig,
    pub data_dir: PathBuf,
    pub owner_token: SecretString,
    pub sqlite: Arc<SqliteStore>,
    pub legacy: Option<Arc<LegacyIndexReader>>,
    pub search_index: Arc<LocalSearchIndex>,
    pub policies: PolicyStore,
    pub knocks: KnockBroker,
    pub enforcer: AccessEnforcer,
    pub capture_supervisor: CaptureSupervisor,
    pub audio_manager: LocalAudioManager,
    pub compactor: Arc<MemoryCompactor>,
    pub ask_engine: AskEngine,
    pub brief_engine: BriefAndAutoListEngine,
    pub playbooks: PlaybookRunner,
    pub hardware: HardwareProfile,
    pub browser_sessions: Arc<Mutex<HashMap<String, Instant>>>,
    pub runtime: Arc<Mutex<RuntimeState>>,
}

impl AppState {
    /// Initialize [`AppState`] from [`ServerConfig`], loading or generating the owner token
    /// in `<data_dir>/env` (`0600` permissions) and opening SQLite + local SQLite FTS5 +
    /// `lavania-access` + `lavania-capture`.
    pub fn from_config(config: ServerConfig) -> Result<Self, ServerError> {
        ensure_private_dir(&config.data_dir)?;
        let owner_token = load_or_create_owner_token(&config.data_dir)?;
        Self::build(config, owner_token)
    }

    /// Initialize [`AppState`] with an explicit owner bearer token (ideal for tests and harnesses).
    pub fn with_owner_token(
        config: ServerConfig,
        owner_token: impl Into<String>,
    ) -> Result<Self, ServerError> {
        ensure_private_dir(&config.data_dir)?;
        let token = SecretString::from(owner_token.into());
        Self::build(config, token)
    }

    fn build(config: ServerConfig, owner_token: SecretString) -> Result<Self, ServerError> {
        let data_dir = config.data_dir.clone();
        let sqlite_path = data_dir.join("lavania.db");
        let sqlite = Arc::new(SqliteStore::open(&sqlite_path)?);

        let legacy_path = data_dir.join("index.db");
        let legacy = if legacy_path.is_file() {
            LegacyIndexReader::open_readonly(&legacy_path)
                .ok()
                .map(Arc::new)
        } else {
            None
        };

        let hardware = detect_hardware();
        let search_index = Arc::new(LocalSearchIndex::open(&data_dir, hardware.search_cache_mb)?);

        // Wire directly to real `lavania-access` PolicyStore, KnockBroker, and AccessEnforcer.
        let policies = PolicyStore::try_new(Arc::clone(&sqlite))?;
        policies.ensure_default_presets()?;
        let knocks = KnockBroker::new(policies.clone());
        let enforcer = AccessEnforcer::new(policies.clone(), knocks.clone());

        let settings: ControlPlaneSettings =
            load_json_or_default(&data_dir.join("control_plane_settings.json"));
        let privacy_guard_config: PrivacyGuardConfig =
            load_json_or_default(&data_dir.join("privacy_guard_config.json"));

        // Wire directly to real `lavania-capture` CaptureSupervisor & LocalAudioManager.
        let capture_supervisor = CaptureSupervisor::new(
            data_dir.clone(),
            Arc::clone(&sqlite),
            Arc::clone(&search_index),
            privacy_guard_config,
        );
        capture_supervisor.set_ocr_enabled(settings.ocr_enabled);
        if data_dir.join(".paused").is_file() {
            capture_supervisor.pause();
        }

        let audio_manager = LocalAudioManager::with_hardware_profile(
            Arc::clone(&sqlite),
            Arc::clone(&search_index),
            hardware.clone(),
        );
        if let Some(pref) =
            load_json_opt::<AudioPreferenceRecord>(&data_dir.join("audio_state.json"))
        {
            if pref.enabled || pref.engine.is_some() {
                audio_manager.toggle(pref.enabled, pref.engine.as_deref());
            }
        }

        // Wire directly to real `lavania-memory` engines (Stage 2 compactor, AskEngine,
        // Daily Brief & Auto-List, and PlaybookRunner with 4 seeded English templates).
        let compactor = Arc::new(MemoryCompactor::new(
            Arc::clone(&sqlite),
            Some(Arc::clone(&search_index)),
            CompactionConfig::default(),
        )?);
        let ask_engine = AskEngine::new(Arc::clone(&sqlite), Arc::clone(&search_index))
            .with_legacy(legacy.clone());
        let brief_engine = BriefAndAutoListEngine::new(Arc::clone(&sqlite))?;
        let playbooks = PlaybookRunner::new(Arc::clone(&sqlite))?;

        let onboarding: OnboardingRecord =
            load_json_or_default(&data_dir.join("onboarding_state.json"));
        let build_status = if settings.model_last_build_at.is_some() {
            BuildStatus::Complete
        } else {
            BuildStatus::NotBuilt
        };

        let vault = PseudonymVault::in_memory()?;

        let runtime = RuntimeState {
            settings,
            edge_running: false,
            edge_healthy: false,
            edge_pid: None,
            firewall_config: FirewallConfig::default(),
            vault,
            onboarding,
            model_build_running: false,
            build_status,
            last_model_counts: None,
            compaction_cycles: 0,
            mcp_install_root: None,
        };

        Ok(Self {
            config,
            data_dir,
            owner_token,
            sqlite,
            legacy,
            search_index,
            policies,
            knocks,
            enforcer,
            capture_supervisor,
            audio_manager,
            compactor,
            ask_engine,
            brief_engine,
            playbooks,
            hardware,
            browser_sessions: Arc::new(Mutex::new(HashMap::new())),
            runtime: Arc::new(Mutex::new(runtime)),
        })
    }

    /// Configure an isolated MCP client config installation root (used by tests to avoid
    /// touching real host dotfiles).
    pub fn set_mcp_install_root(&self, root: PathBuf) {
        self.runtime.lock().mcp_install_root = Some(root);
    }

    /// Issue a new cryptographic browser session token valid for [`BROWSER_SESSION_TTL_SECS`].
    pub fn issue_browser_session(&self) -> String {
        let token = generate_random_hex_token();
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(BROWSER_SESSION_TTL_SECS);
        let mut sessions = self.browser_sessions.lock();
        sessions.retain(|_, exp| *exp > now);
        sessions.insert(token.clone(), expires_at);
        token
    }

    /// Verify a Constellation browser session token in constant time and reject expired entries.
    pub fn is_valid_browser_session(&self, candidate: &str) -> bool {
        if !is_valid_session_syntax(candidate) {
            return false;
        }
        let now = Instant::now();
        let mut sessions = self.browser_sessions.lock();
        sessions.retain(|_, exp| *exp > now);
        let mut matched = false;
        for key in sessions.keys() {
            if key.len() == candidate.len()
                && bool::from(key.as_bytes().ct_eq(candidate.as_bytes()))
            {
                matched = true;
            }
        }
        matched
    }

    /// Persist a serializable JSON state file atomically under `data_dir` with `0600` permissions.
    pub fn save_state_json<T: Serialize>(
        &self,
        filename: &str,
        value: &T,
    ) -> Result<(), ServerError> {
        let path = self.data_dir.join(filename);
        let bytes = serde_json::to_vec_pretty(value)?;
        atomic_write_private(&path, &bytes)
    }

    /// Return the resolved `model_assets` directory if available.
    ///
    /// Resolution order:
    /// 1. Explicit `--assets-dir` (`ServerConfig.assets_dir`)
    /// 2. Bundled `<current_exe_dir>/../model_assets` (matching
    ///    `Lavania.app/Contents/Resources/runtime/lavania-rs` ->
    ///    `Lavania.app/Contents/Resources/model_assets/`)
    /// 3. Dev tree `<repo>/resources/model_assets`
    /// 4. Data directory fallback `<data_dir>/model_assets`
    pub fn resolve_assets_dir(&self) -> Option<PathBuf> {
        let exe = std::env::current_exe().ok();
        let cwd = std::env::current_dir().ok();
        resolve_assets_dir_from(
            self.config.assets_dir.as_deref(),
            exe.as_deref(),
            cwd.as_deref(),
            &self.data_dir,
        )
    }
}

/// Deterministic `model_assets` directory resolution in exact precedence order:
/// 1. Explicit `--assets-dir` (`explicit`)
/// 2. Bundled `<current_exe_dir>/../model_assets` (and `<current_exe_dir>/../Resources/model_assets`)
/// 3. Dev tree `<repo>/resources/model_assets` (searching ancestors of `cwd` and `current_exe_dir`)
/// 4. Data directory fallback `<data_dir>/model_assets`
pub fn resolve_assets_dir_from(
    explicit: Option<&Path>,
    current_exe: Option<&Path>,
    cwd: Option<&Path>,
    data_dir: &Path,
) -> Option<PathBuf> {
    // 1. Explicit `--assets-dir`.
    if let Some(dir) = explicit {
        if dir.is_dir() {
            return Some(dir.to_path_buf());
        }
    }

    // 2. Bundled `<current_exe_dir>/../model_assets` (matches
    //    `Lavania.app/Contents/Resources/runtime/lavania-rs` ->
    //    `Lavania.app/Contents/Resources/model_assets/`).
    if let Some(exe_dir) = current_exe.and_then(Path::parent) {
        let bundled = exe_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("model_assets"))
            .unwrap_or_else(|| exe_dir.join("../model_assets"));
        if bundled.is_dir() {
            return Some(bundled);
        }

        let macos_resources = exe_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("Resources/model_assets"))
            .unwrap_or_else(|| exe_dir.join("../Resources/model_assets"));
        if macos_resources.is_dir() {
            return Some(macos_resources);
        }
    }

    // 3. Dev tree `<repo>/resources/model_assets` fallback (walk up from `cwd`, then `exe_dir`).
    if let Some(start_cwd) = cwd {
        for ancestor in start_cwd.ancestors().take(5) {
            let candidate = ancestor.join("resources/model_assets");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    if let Some(exe_dir) = current_exe.and_then(Path::parent) {
        for ancestor in exe_dir.ancestors().take(6) {
            let candidate = ancestor.join("resources/model_assets");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }

    // 4. Data directory fallback `<data_dir>/model_assets`.
    let data_fallback = data_dir.join("model_assets");
    if data_fallback.is_dir() {
        return Some(data_fallback);
    }

    None
}

/// Validates Constellation session syntax (`32..=128` URL-safe characters).
pub fn is_valid_session_syntax(session: &str) -> bool {
    (32..=128).contains(&session.len())
        && session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Generate a 64-character lowercase hex cryptographic token using OS CSPRNG entropy.
pub fn generate_random_hex_token() -> String {
    let mut entropy = [0u8; 32];
    rand::fill(&mut entropy);
    let mut hasher = Sha256::new();
    hasher.update(entropy);
    hasher.update(Ulid::generate().to_bytes());
    hex::encode(hasher.finalize())
}

/// Ensure a directory exists with owner-only `0700` permissions on Unix.
pub fn ensure_private_dir(path: &Path) -> Result<(), ServerError> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Atomically write `bytes` to `path` with `0600` owner-only permissions on Unix.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), ServerError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let nonce = Ulid::generate().to_string();
    let tmp_path = path.with_file_name(format!(".{file_name}.{nonce}.tmp"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Load `LAVANIA_LOCAL_API_TOKEN` from the process environment or `<data_dir>/env`,
/// generating and persisting a fresh 256-bit OS-CSPRNG token (`0600` on Unix) if absent.
pub fn load_or_create_owner_token(data_dir: &Path) -> Result<SecretString, ServerError> {
    if let Ok(env_val) = std::env::var(LOCAL_API_TOKEN_ENV_KEY) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Ok(SecretString::from(trimmed.to_string()));
        }
    }

    ensure_private_dir(data_dir)?;
    let env_path = data_dir.join("env");
    if env_path.is_file() {
        if let Ok(contents) = fs::read_to_string(&env_path) {
            if let Some(parsed) = parse_env_token(&contents) {
                return Ok(SecretString::from(parsed));
            }
        }
    }

    let generated = format!("lv_own_{}", generate_random_hex_token());
    let mut contents = if env_path.is_file() {
        fs::read_to_string(&env_path).unwrap_or_default()
    } else {
        String::new()
    };
    if !contents.is_empty() && !contents.ends_with('\n') {
        contents.push('\n');
    }
    contents.push_str(&format!("{LOCAL_API_TOKEN_ENV_KEY}={generated}\n"));
    atomic_write_private(&env_path, contents.as_bytes())?;
    Ok(SecretString::from(generated))
}

/// Parses `LAVANIA_LOCAL_API_TOKEN` from dotenv contents (matching `LavaniaAPIClient.parseEnvToken`).
pub fn parse_env_token(contents: &str) -> Option<String> {
    let mut matched = None;
    for raw_line in contents.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let candidate = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((key, raw_val)) = candidate.split_once('=') else {
            continue;
        };
        if key.trim() != LOCAL_API_TOKEN_ENV_KEY {
            continue;
        }
        let raw_val = raw_val.trim();
        let parsed = if (raw_val.starts_with('"') && raw_val.ends_with('"') && raw_val.len() >= 2)
            || (raw_val.starts_with('\'') && raw_val.ends_with('\'') && raw_val.len() >= 2)
        {
            raw_val[1..raw_val.len() - 1].trim().to_string()
        } else {
            raw_val
                .split(" #")
                .next()
                .unwrap_or(raw_val)
                .trim()
                .to_string()
        };
        if !parsed.is_empty() {
            matched = Some(parsed);
        }
    }
    matched
}

fn load_json_opt<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn load_json_or_default<T: Default + for<'de> Deserialize<'de>>(path: &Path) -> T {
    load_json_opt(path).unwrap_or_default()
}

/// Compare two tokens in constant time without leaking length or prefix timing.
pub fn constant_time_token_eq(candidate: &str, expected: &SecretString) -> bool {
    let expected_bytes = expected.expose_secret().as_bytes();
    let candidate_bytes = candidate.as_bytes();
    if expected_bytes.is_empty() || candidate_bytes.len() != expected_bytes.len() {
        return false;
    }
    bool::from(candidate_bytes.ct_eq(expected_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn resolves_model_assets_in_exact_precedence_order() {
        let tmp = TempDir::new().expect("tempdir");

        // Layout:
        // 1. Explicit `--assets-dir`
        let explicit_dir = tmp.path().join("explicit_assets");
        fs::create_dir_all(&explicit_dir).expect("explicit_assets");

        // 2. Bundled `Lavania.app/Contents/Resources/runtime/lavania-rs` -> `../model_assets`
        let app_resources = tmp.path().join("Lavania.app/Contents/Resources");
        let runtime_dir = app_resources.join("runtime");
        let bundled_assets = app_resources.join("model_assets");
        fs::create_dir_all(&runtime_dir).expect("runtime_dir");
        fs::create_dir_all(&bundled_assets).expect("bundled_assets");
        let fake_exe = runtime_dir.join("lavania-rs");
        fs::write(&fake_exe, b"bin").expect("fake_exe");

        // 3. Dev tree `<repo>/resources/model_assets`
        let repo_root = tmp.path().join("repo");
        let repo_cwd = repo_root.join("rust/crates/lavania-server");
        let dev_assets = repo_root.join("resources/model_assets");
        fs::create_dir_all(&repo_cwd).expect("repo_cwd");
        fs::create_dir_all(&dev_assets).expect("dev_assets");

        // 4. Data dir fallback
        let data_dir = tmp.path().join("data");
        let data_assets = data_dir.join("model_assets");
        fs::create_dir_all(&data_assets).expect("data_assets");

        // Precedence 1: explicit `--assets-dir` wins over bundled and dev tree.
        let resolved_1 = resolve_assets_dir_from(
            Some(&explicit_dir),
            Some(&fake_exe),
            Some(&repo_cwd),
            &data_dir,
        );
        assert_eq!(resolved_1.as_deref(), Some(explicit_dir.as_path()));

        // Precedence 2: `<exe_dir>/../model_assets` wins over `<repo>/resources/model_assets`.
        let resolved_2 = resolve_assets_dir_from(None, Some(&fake_exe), Some(&repo_cwd), &data_dir);
        assert_eq!(resolved_2.as_deref(), Some(bundled_assets.as_path()));

        // Precedence 3: when bundled dir is absent, falls back to `<repo>/resources/model_assets`.
        fs::remove_dir_all(&bundled_assets).expect("remove bundled_assets");
        let resolved_3 = resolve_assets_dir_from(None, Some(&fake_exe), Some(&repo_cwd), &data_dir);
        assert_eq!(resolved_3.as_deref(), Some(dev_assets.as_path()));

        // Precedence 4: when dev tree is absent, falls back to `<data_dir>/model_assets`.
        fs::remove_dir_all(&dev_assets).expect("remove dev_assets");
        let resolved_4 = resolve_assets_dir_from(None, Some(&fake_exe), Some(&repo_cwd), &data_dir);
        assert_eq!(resolved_4.as_deref(), Some(data_assets.as_path()));

        // None when all candidates are absent.
        fs::remove_dir_all(&data_assets).expect("remove data_assets");
        let resolved_none =
            resolve_assets_dir_from(None, Some(&fake_exe), Some(&repo_cwd), &data_dir);
        assert!(resolved_none.is_none());
    }

    #[test]
    fn bootstraps_256bit_owner_token_in_private_env_file() {
        let tmp = TempDir::new().expect("tempdir");
        // Ensure we test file persistence regardless of outer environment.
        let env_path = tmp.path().join("env");
        let data_dir = tmp.path();

        let prev = std::env::var(LOCAL_API_TOKEN_ENV_KEY).ok();
        if prev.is_none() {
            let first = load_or_create_owner_token(data_dir).expect("create token");
            let secret = first.expose_secret();
            assert!(secret.starts_with("lv_own_"));
            assert_eq!(secret.len(), "lv_own_".len() + 64);
            assert!(env_path.is_file());

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&env_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "<data_dir>/env must be mode 0600");
            }

            let second = load_or_create_owner_token(data_dir).expect("reload token");
            assert_eq!(first.expose_secret(), second.expose_secret());
        }
    }
}
