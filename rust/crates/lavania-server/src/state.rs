//! Shared [`GuardState`] and configuration for Lavania Guard Security Proxy Gateway.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use lavania_access::{AccessEnforcer, KnockBroker, PolicyStore};
use lavania_edge::{
    detect_hardware, EdgeInferenceBackend, GuardSentinel, HardwareProfile, LocalEdgeHttpBackend,
    LocalLfmPiiExtractor,
};
use lavania_privacy::{
    ControlledWatchlist, FirewallConfig, LocalPiiExtractor, PrivacyFirewall, PseudonymVault,
    WatchlistEntry,
};
use lavania_store::{enforce_unix_mode_0600, SignedAuditLedger, SqliteStore};
use rand::Rng;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Configuration for starting a [`GuardState`] gateway instance.
#[derive(Debug, Clone)]
pub struct GuardConfig {
    /// Directory storing `guard.db`, `env`, `watchlist.json`, and `audit_signing.key`.
    pub data_dir: PathBuf,
    /// Bind host (defaults to `127.0.0.1`; non-loopback requires `allow_non_loopback = true`).
    pub host: String,
    /// Bind port (defaults to `8742`).
    pub port: u16,
    /// Explicitly allow binding on a non-loopback VPC interface (e.g. `0.0.0.0`).
    pub allow_non_loopback: bool,
    /// Optional upstream OpenAI-compatible base URL (e.g. `https://api.openai.com/v1`).
    /// When `None`, the proxy operates in deterministic local echo/mock mode for testing.
    pub openai_upstream: Option<String>,
    /// Optional upstream Anthropic API base URL (e.g. `https://api.anthropic.com`).
    pub anthropic_upstream: Option<String>,
    /// Optional loopback Liquid AI LFM sidecar URL (e.g. `http://127.0.0.1:8743/v1`).
    pub edge_url: Option<String>,
    /// Local LFM model identifier.
    pub edge_model: String,
    /// Fail-closed firewall configuration.
    pub firewall: FirewallConfig,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from(".lavania-guard"),
            host: "127.0.0.1".to_string(),
            port: 8742,
            allow_non_loopback: false,
            openai_upstream: None,
            anthropic_upstream: None,
            edge_url: None,
            edge_model: "LFM2-350M-Extract-Q4_K_M".to_string(),
            firewall: FirewallConfig {
                fail_closed: true,
                enable_l1: false,
                enable_l2: true,
            },
        }
    }
}

/// Shared, thread-safe runtime state for the Lavania Guard Axum server.
#[derive(Clone)]
pub struct GuardState {
    pub config: Arc<GuardConfig>,
    pub sqlite: SqliteStore,
    pub audit: SignedAuditLedger,
    pub policies: PolicyStore,
    pub knocks: KnockBroker,
    pub enforcer: AccessEnforcer,
    pub firewall: Arc<PrivacyFirewall>,
    pub sentinel: Arc<GuardSentinel>,
    pub pii_extractor: Option<Arc<dyn LocalPiiExtractor>>,
    pub http_client: reqwest::Client,
    pub hardware: Arc<HardwareProfile>,
    owner_token: Arc<SecretString>,
    owner_token_sha256: Arc<String>,
}

impl GuardState {
    /// Initialize a durable file-backed [`GuardState`] under `config.data_dir`.
    pub fn init(config: GuardConfig) -> Result<Self, String> {
        fs::create_dir_all(&config.data_dir)
            .map_err(|e| format!("failed to create data_dir: {e}"))?;

        let db_path = config.data_dir.join("guard.db");
        let sqlite = SqliteStore::open(&db_path).map_err(|e| format!("open guard.db: {e}"))?;

        let key_path = config.data_dir.join("audit_signing.key");
        let audit = SignedAuditLedger::open_or_init_key(sqlite.clone(), &key_path)
            .map_err(|e| format!("init audit signing key: {e}"))?;

        let owner_token = load_or_init_owner_token(&config.data_dir)?;
        let policies = PolicyStore::try_new(Arc::new(sqlite.clone()))
            .map_err(|e| format!("policy store: {e}"))?;
        let knocks = KnockBroker::new(policies.clone());
        let enforcer = AccessEnforcer::new(policies.clone(), knocks.clone());

        let vault = PseudonymVault::in_memory().map_err(|e| format!("vault init: {e}"))?;
        let mut firewall = PrivacyFirewall::new(config.firewall, vault);

        let watchlist_path = config.data_dir.join("watchlist.json");
        if watchlist_path.exists() {
            if let Ok(raw) = fs::read_to_string(&watchlist_path) {
                if let Ok(entries) = serde_json::from_str::<Vec<WatchlistEntry>>(&raw) {
                    if let Ok(compiled) = ControlledWatchlist::compile(entries) {
                        firewall = firewall.with_watchlist(compiled);
                    }
                }
            }
        }

        let (sentinel, pii_extractor): (GuardSentinel, Option<Arc<dyn LocalPiiExtractor>>) =
            if let Some(ref url) = config.edge_url {
                let http_backend = LocalEdgeHttpBackend::new(url, &config.edge_model)
                    .map_err(|e| format!("local edge backend: {e}"))?;
                let pii: Arc<dyn LocalPiiExtractor> =
                    Arc::new(LocalLfmPiiExtractor::new(http_backend.clone()));
                let backend_arc: Arc<dyn EdgeInferenceBackend> = Arc::new(http_backend);
                let sent =
                    GuardSentinel::with_lfm_backend(backend_arc, config.firewall.fail_closed);
                (sent, Some(pii))
            } else {
                (GuardSentinel::deterministic_only(), None)
            };

        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| format!("http client: {e}"))?;

        let owner_token_sha256 = sha256_hex(owner_token.expose_secret().as_bytes());
        let hardware = Arc::new(detect_hardware());

        Ok(Self {
            config: Arc::new(config),
            sqlite,
            audit,
            policies,
            knocks,
            enforcer,
            firewall: Arc::new(firewall),
            sentinel: Arc::new(sentinel),
            pii_extractor,
            http_client,
            hardware,
            owner_token: Arc::new(owner_token),
            owner_token_sha256: Arc::new(owner_token_sha256),
        })
    }

    /// Construct a custom [`GuardState`] with an explicit L1 extractor & sentinel (for tests).
    pub fn with_overrides(
        mut self,
        pii_extractor: Option<Arc<dyn LocalPiiExtractor>>,
        sentinel: Arc<GuardSentinel>,
    ) -> Self {
        self.pii_extractor = pii_extractor;
        self.sentinel = sentinel;
        self
    }

    /// Return the owner bearer token (for CLI bootstrap and tests).
    pub fn owner_token(&self) -> &str {
        self.owner_token.expose_secret()
    }

    /// Constant-time verification of a candidate bearer token against the owner token.
    pub fn verify_owner_token(&self, candidate: &str) -> bool {
        let digest = sha256_hex(candidate.trim().as_bytes());
        bool::from(digest.as_bytes().ct_eq(self.owner_token_sha256.as_bytes()))
    }

    /// Persist active watchlist entries to `<data_dir>/watchlist.json` (`0600`).
    pub fn persist_watchlist(&self, entries: &[WatchlistEntry]) -> Result<(), String> {
        let path = self.config.data_dir.join("watchlist.json");
        let serialized = serde_json::to_string_pretty(entries)
            .map_err(|e| format!("serialize watchlist: {e}"))?;
        fs::write(&path, serialized).map_err(|e| format!("write watchlist.json: {e}"))?;
        enforce_unix_mode_0600(&path).map_err(|e| format!("chmod watchlist.json: {e}"))?;
        Ok(())
    }
}

/// Load or generate a 256-bit owner bearer token in `<data_dir>/env` (mode `0600`).
pub fn load_or_init_owner_token(data_dir: &Path) -> Result<SecretString, String> {
    let env_path = data_dir.join("env");
    if env_path.exists() {
        let content = fs::read_to_string(&env_path).map_err(|e| format!("read env: {e}"))?;
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed
                .strip_prefix("LAVANIA_GUARD_TOKEN=")
                .or_else(|| trimmed.strip_prefix("LAVANIA_TOKEN="))
            {
                let clean = val.trim().trim_matches('"').trim_matches('\'');
                if !clean.is_empty() {
                    return Ok(SecretString::from(clean.to_string()));
                }
            }
        }
    }

    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let token = format!("lv_own_{}", hex::encode(bytes));
    fs::write(&env_path, format!("LAVANIA_GUARD_TOKEN={token}\n"))
        .map_err(|e| format!("write env: {e}"))?;
    enforce_unix_mode_0600(&env_path).map_err(|e| format!("chmod env: {e}"))?;
    Ok(SecretString::from(token))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Standard JSON API envelope returned by control-plane routes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiEnvelope<T> {
    pub ok: bool,
    pub data: T,
}
