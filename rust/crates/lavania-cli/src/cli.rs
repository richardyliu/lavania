//! Command-line argument definitions (`clap` v4 derive) for `lavania-rs`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Native `<15ms` Agent-First CLI for Lavania Rust Core.
#[derive(Debug, Parser)]
#[command(
    name = "lavania-rs",
    version,
    about = "Native agent-first CLI for Lavania's local personal database, privacy firewall, and local SQLite FTS5 hybrid index.",
    long_about = "Lavania Rust Core (`lavania-rs`) provides fast, deterministic, privacy-firewalled access to local personal memory, timeline events, verifiable evidence, portable encrypted vaults, hardware diagnostics, and local SQLite FTS5 index management.\n\nExit codes:\n  0  Success\n  2  Scoped agent access policy denied\n  3  Error (invalid arguments, I/O, storage, or privacy failure)",
    after_help = "Examples:\n  lavania-rs query \"quarterly roadmap\" --since 2h --limit 10 --json\n  lavania-rs timeline --since 4h --app \"Visual Studio Code\" --json\n  lavania-rs evidence evt_01J... --window-minutes 5 --json\n  lavania-rs privacy check --app 1Password --json\n  lavania-rs privacy scrub --text \"key sk-proj-abc123...\" --json\n  lavania-rs privacy storage --prune --dry-run --json\n  lavania-rs vault export --out backup.lavania-vault --passphrase \"...\" --json\n  lavania-rs hardware --json\n  lavania-rs index status --json"
)]
pub struct Cli {
    /// Override Lavania data directory (defaults to `$LAVANIA_DATA_DIR`, then `$LAVANIA_ROOT`, then `~/.lavania`).
    #[arg(long, global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Emit strict machine-readable JSON on stdout (all diagnostics go to stderr).
    #[arg(long, global = true)]
    pub json: bool,

    /// Enable verbose diagnostic logging on stderr.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Resolve the effective Lavania data directory
    /// (`--data-dir` > `$LAVANIA_DATA_DIR` > `$LAVANIA_ROOT` > `~/.lavania`).
    pub fn resolve_data_dir(&self) -> PathBuf {
        if let Some(dir) = &self.data_dir {
            return expand_tilde_path(dir);
        }
        if let Some(env_dir) = resolve_non_empty_env_path("LAVANIA_DATA_DIR") {
            return env_dir;
        }
        if let Some(root_dir) = resolve_non_empty_env_path("LAVANIA_ROOT") {
            return root_dir;
        }
        default_data_dir()
    }
}

fn resolve_non_empty_env_path(key: &str) -> Option<PathBuf> {
    let raw = std::env::var(key).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(expand_tilde_path(&PathBuf::from(trimmed)))
}

fn expand_tilde_path(path: &std::path::Path) -> PathBuf {
    if let Some(raw) = path.to_str() {
        if raw == "~" {
            if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
            {
                return PathBuf::from(home);
            }
        } else if let Some(rest) = raw.strip_prefix("~/") {
            if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))
            {
                return PathBuf::from(home).join(rest);
            }
        }
    }
    path.to_path_buf()
}

/// Resolve an optional CLI flag with an environment variable fallback.
pub fn resolve_opt_env(cli_value: Option<&str>, env_var: &str) -> Option<String> {
    if let Some(v) = cli_value.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(v.to_string());
    }
    std::env::var(env_var)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Resolve the default Lavania data directory (`~/.lavania`).
pub fn default_data_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(home).join(".lavania");
    }
    PathBuf::from(".lavania")
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Hybrid semantic + keyword search across personal events and memories.
    #[command(
        after_help = "Examples:\n  lavania-rs query \"architecture decision\" --since 7d --json\n  lavania-rs query \"sprint review\" --sources calendar,audio --limit 5 --agent-id cursor --token lv_agt_..."
    )]
    Query(QueryArgs),

    /// List chronological timeline events with optional recency, app, and source filters.
    #[command(
        after_help = "Examples:\n  lavania-rs timeline --since 4h --limit 30 --json\n  lavania-rs timeline --since 2026-12-14 --app Safari --source ax"
    )]
    Timeline(TimelineArgs),

    /// Inspect a verifiable evidence record and its surrounding timeline context.
    #[command(
        after_help = "Examples:\n  lavania-rs evidence evt_01J... --window-minutes 5 --json\n  lavania-rs evidence capture:42 --window-minutes 10 --agent-id claude --token lv_agt_..."
    )]
    Evidence(EvidenceArgs),

    /// Privacy firewall checks, L0 secret scrubbing, and storage quota management.
    Privacy {
        #[command(subcommand)]
        command: PrivacyCommand,
    },

    /// Portable encrypted `.lavania-vault` export, verification, and restore.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },

    /// Probe host hardware capabilities and recommended Liquid AI LFM / SQLite FTS5 / ASR profiles.
    #[command(after_help = "Example:\n  lavania-rs hardware --json")]
    Hardware,

    /// Local SQLite FTS5 hybrid index status, namespace snapshots, and optimization.
    Index {
        #[command(subcommand)]
        command: IndexCommand,
    },

    /// Run the loopback HTTP control plane and Scoped MCP server (`POST /mcp`).
    #[command(
        after_help = "Examples:\n  lavania-rs serve --port 8742\n  lavania-rs serve --host 127.0.0.1 --port 8742 --no-capture --compact-interval-secs 300"
    )]
    Serve(ServeArgs),

    /// Run the Scoped MCP JSON-RPC 2.0 server over stdio (`stdin`/`stdout`).
    #[command(
        after_help = "Examples:\n  lavania-rs mcp\n  lavania-rs mcp --agent-id claude-code --token lv_agt_..."
    )]
    Mcp(McpArgs),

    /// Start the background `lavania-rs` daemon (top-level alias for `daemon start`).
    #[command(
        after_help = "Examples:\n  lavania-rs start\n  lavania-rs start --port 8742 --no-capture --json"
    )]
    Start(DaemonStartArgs),

    /// Stop the running background `lavania-rs` daemon (top-level alias for `daemon stop`).
    #[command(after_help = "Examples:\n  lavania-rs stop\n  lavania-rs stop --json")]
    Stop(DaemonStopArgs),

    /// Report live status of the background `lavania-rs` daemon (top-level alias for `daemon status`).
    #[command(after_help = "Examples:\n  lavania-rs status\n  lavania-rs status --json")]
    Status(DaemonStatusArgs),

    /// Manage the background `lavania-rs` daemon via `<data_dir>/lavania-rs.pid`.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },

    /// Build or maintain the 5-layer local personal model and `HUMAN.md` projection.
    Model {
        #[command(subcommand)]
        command: ModelCommand,
    },

    /// Read or generate a local Daily/Weekly Brief from captured activity and memories.
    #[command(
        after_help = "Examples:\n  lavania-rs brief --json\n  lavania-rs brief --generate --date 2026-12-15 --json"
    )]
    Brief(BriefArgs),
}

/// Arguments for `lavania-rs query`.
#[derive(Debug, Args)]
pub struct QueryArgs {
    /// Natural-language or keyword query string.
    #[arg(value_name = "TEXT")]
    pub text: String,

    /// Lower time bound as a relative duration (`30m`, `2h`, `7d`) or ISO-8601 date/timestamp.
    #[arg(long, value_name = "SINCE")]
    pub since: Option<String>,

    /// Restrict search to specific source types (comma-separated or repeatable: `ax,ocr,calendar,audio,memory`).
    #[arg(long, value_delimiter = ',', value_name = "SOURCES")]
    pub sources: Vec<String>,

    /// Maximum number of ranked hits to return.
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub limit: usize,

    /// Scoped agent identifier for policy enforcement and audit logging (fallback: `$LAVANIA_AGENT_ID`).
    #[arg(long, value_name = "AGENT_ID")]
    pub agent_id: Option<String>,

    /// Scoped visitor access token (`lv_agt_*`; fallback: `$LAVANIA_AGENT_TOKEN`).
    #[arg(long, value_name = "TOKEN")]
    pub token: Option<String>,
}

impl QueryArgs {
    /// Effective agent ID (`--agent-id` or `$LAVANIA_AGENT_ID`).
    pub fn effective_agent_id(&self) -> Option<String> {
        resolve_opt_env(self.agent_id.as_deref(), "LAVANIA_AGENT_ID")
    }

    /// Effective visitor token (`--token` or `$LAVANIA_AGENT_TOKEN`).
    pub fn effective_token(&self) -> Option<String> {
        resolve_opt_env(self.token.as_deref(), "LAVANIA_AGENT_TOKEN")
    }
}

/// Arguments for `lavania-rs timeline`.
#[derive(Debug, Args)]
pub struct TimelineArgs {
    /// Lower time bound as a relative duration (`30m`, `4h`, `7d`) or ISO-8601 date/timestamp.
    #[arg(long, value_name = "SINCE")]
    pub since: Option<String>,

    /// Maximum number of timeline items to return.
    #[arg(long, default_value_t = 30, value_name = "N")]
    pub limit: usize,

    /// Filter events by application name (case-insensitive substring or exact match).
    #[arg(long, value_name = "APP")]
    pub app: Option<String>,

    /// Filter events by source type (e.g. `ax`, `ocr`, `calendar`, `audio`, `file`).
    #[arg(long, value_name = "SOURCE")]
    pub source: Option<String>,

    /// Scoped agent identifier for policy enforcement and audit logging (fallback: `$LAVANIA_AGENT_ID`).
    #[arg(long, value_name = "AGENT_ID")]
    pub agent_id: Option<String>,

    /// Scoped visitor access token (`lv_agt_*`; fallback: `$LAVANIA_AGENT_TOKEN`).
    #[arg(long, value_name = "TOKEN")]
    pub token: Option<String>,
}

impl TimelineArgs {
    /// Effective agent ID (`--agent-id` or `$LAVANIA_AGENT_ID`).
    pub fn effective_agent_id(&self) -> Option<String> {
        resolve_opt_env(self.agent_id.as_deref(), "LAVANIA_AGENT_ID")
    }

    /// Effective visitor token (`--token` or `$LAVANIA_AGENT_TOKEN`).
    pub fn effective_token(&self) -> Option<String> {
        resolve_opt_env(self.token.as_deref(), "LAVANIA_AGENT_TOKEN")
    }
}

/// Arguments for `lavania-rs evidence`.
#[derive(Debug, Args)]
pub struct EvidenceArgs {
    /// Evidence or event identifier to inspect.
    #[arg(value_name = "EVIDENCE_ID")]
    pub evidence_id: String,

    /// Half-width window in minutes for surrounding timeline context (default `±5` min).
    #[arg(long, default_value_t = 5, value_name = "MINUTES")]
    pub window_minutes: i64,

    /// Scoped agent identifier for policy enforcement and audit logging (fallback: `$LAVANIA_AGENT_ID`).
    #[arg(long, value_name = "AGENT_ID")]
    pub agent_id: Option<String>,

    /// Scoped visitor access token (`lv_agt_*`; fallback: `$LAVANIA_AGENT_TOKEN`).
    #[arg(long, value_name = "TOKEN")]
    pub token: Option<String>,
}

impl EvidenceArgs {
    /// Effective agent ID (`--agent-id` or `$LAVANIA_AGENT_ID`).
    pub fn effective_agent_id(&self) -> Option<String> {
        resolve_opt_env(self.agent_id.as_deref(), "LAVANIA_AGENT_ID")
    }

    /// Effective visitor token (`--token` or `$LAVANIA_AGENT_TOKEN`).
    pub fn effective_token(&self) -> Option<String> {
        resolve_opt_env(self.token.as_deref(), "LAVANIA_AGENT_TOKEN")
    }
}

/// Subcommands under `lavania-rs privacy`.
#[derive(Debug, Subcommand)]
pub enum PrivacyCommand {
    /// Evaluate whether `CaptureGuard` allows or blocks capturing a window/domain.
    #[command(
        after_help = "Examples:\n  lavania-rs privacy check --app \"1Password\" --json\n  lavania-rs privacy check --app Safari --window \"Private Browsing\" --private --json\n  lavania-rs privacy check --app Chrome --domain chase.com --json"
    )]
    Check(PrivacyCheckArgs),

    /// Run deterministic L0 secret and PII scrubbing over input text.
    #[command(
        after_help = "Example:\n  lavania-rs privacy scrub --text \"Contact alice@example.com with Bearer <sample-token>\" --json"
    )]
    Scrub(PrivacyScrubArgs),

    /// Inspect Lavania storage usage and optionally prune raw captures under quota/retention policy.
    #[command(
        after_help = "Examples:\n  lavania-rs privacy storage --json\n  lavania-rs privacy storage --prune --dry-run --max-storage-gb 5 --retention-days 14 --json"
    )]
    Storage(PrivacyStorageArgs),
}

/// Arguments for `lavania-rs privacy check`.
#[derive(Debug, Args)]
pub struct PrivacyCheckArgs {
    /// Application display name (e.g., `Safari`, `1Password`, `Visual Studio Code`).
    #[arg(long, default_value = "", value_name = "APP")]
    pub app: String,

    /// Optional macOS bundle identifier (e.g., `com.1password.1password`).
    #[arg(long, default_value = "", value_name = "BUNDLE_ID")]
    pub bundle_id: String,

    /// Optional window title to inspect for private browsing or sensitive indicators.
    #[arg(long, default_value = "", value_name = "TITLE")]
    pub window: String,

    /// Optional URL hostname/domain (e.g., `chase.com`, `docs.rs`).
    #[arg(long, default_value = "", value_name = "DOMAIN")]
    pub domain: String,

    /// Mark the window explicitly as a private / incognito browsing window.
    #[arg(long)]
    pub private: bool,
}

/// Arguments for `lavania-rs privacy scrub`.
#[derive(Debug, Args)]
pub struct PrivacyScrubArgs {
    /// Input text to scrub through the deterministic L0 secret & PII engine.
    #[arg(long, value_name = "TEXT")]
    pub text: String,
}

/// Arguments for `lavania-rs privacy storage`.
#[derive(Debug, Args)]
pub struct PrivacyStorageArgs {
    /// Prune raw screenshots, audio, and stale capture buffers according to policy.
    #[arg(long)]
    pub prune: bool,

    /// Preview what `--prune` would delete without mutating any files on disk.
    #[arg(long)]
    pub dry_run: bool,

    /// Override maximum managed storage quota in GiB (default `10.0`).
    #[arg(long, value_name = "GB")]
    pub max_storage_gb: Option<f64>,

    /// Override raw capture retention horizon in days (default `30`).
    #[arg(long, value_name = "DAYS")]
    pub retention_days: Option<u32>,
}

/// Subcommands under `lavania-rs vault`.
#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Export Lavania data into an authenticated, encrypted `.lavania-vault` archive (excluding `env`).
    #[command(
        after_help = "Example:\n  lavania-rs vault export --out ~/Desktop/backup.lavania-vault --passphrase \"strong-passphrase\" --json"
    )]
    Export(VaultExportArgs),

    /// Verify cryptographic integrity and manifest SHA-256 checksums of a `.lavania-vault` archive.
    #[command(
        after_help = "Example:\n  lavania-rs vault verify --archive ~/Desktop/backup.lavania-vault --passphrase \"strong-passphrase\" --json"
    )]
    Verify(VaultVerifyArgs),

    /// Verify and atomically restore a `.lavania-vault` archive into a target directory.
    #[command(
        after_help = "Example:\n  lavania-rs vault restore --archive backup.lavania-vault --target /tmp/lavania-restored --passphrase \"strong-passphrase\" --json"
    )]
    Restore(VaultRestoreArgs),
}

/// Arguments for `lavania-rs vault export`.
#[derive(Debug, Args)]
pub struct VaultExportArgs {
    /// Output `.lavania-vault` archive file path.
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,

    /// Encryption passphrase (or set `$LAVANIA_VAULT_PASSPHRASE`).
    #[arg(long, value_name = "PASSPHRASE")]
    pub passphrase: Option<String>,
}

/// Arguments for `lavania-rs vault verify`.
#[derive(Debug, Args)]
pub struct VaultVerifyArgs {
    /// Path to an existing `.lavania-vault` archive.
    #[arg(long, value_name = "PATH")]
    pub archive: PathBuf,

    /// Decryption passphrase (or set `$LAVANIA_VAULT_PASSPHRASE`).
    #[arg(long, value_name = "PASSPHRASE")]
    pub passphrase: Option<String>,
}

/// Arguments for `lavania-rs vault restore`.
#[derive(Debug, Args)]
pub struct VaultRestoreArgs {
    /// Path to an existing `.lavania-vault` archive.
    #[arg(long, value_name = "PATH")]
    pub archive: PathBuf,

    /// Destination directory where verified vault contents will be restored.
    #[arg(long, value_name = "DIR")]
    pub target: PathBuf,

    /// Decryption passphrase (or set `$LAVANIA_VAULT_PASSPHRASE`).
    #[arg(long, value_name = "PASSPHRASE")]
    pub passphrase: Option<String>,
}

/// Subcommands under `lavania-rs index`.
#[derive(Debug, Subcommand)]
pub enum IndexCommand {
    /// Display local SQLite FTS5 index path, namespaces, document count, and cache budget.
    #[command(after_help = "Example:\n  lavania-rs index status --json")]
    Status,

    /// Create an isolated snapshot copy from a source namespace to a destination namespace.
    #[command(
        after_help = "Example:\n  lavania-rs index snapshot lavania_events lavania_events_sandbox --json"
    )]
    Snapshot {
        /// Existing source namespace.
        #[arg(value_name = "SRC")]
        src: String,
        /// New destination namespace.
        #[arg(value_name = "DST")]
        dst: String,
    },

    /// Optimize the local SQLite FTS5 index and checkpoint WAL.
    #[command(after_help = "Example:\n  lavania-rs index optimize lavania_events --json")]
    Optimize {
        /// Target namespace to optimize.
        #[arg(value_name = "NAMESPACE")]
        namespace: String,
    },
}

/// Arguments for `lavania-rs serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Interface address to bind (loopback-only by default unless `--allow-non-loopback` is set).
    #[arg(long, default_value = "127.0.0.1", value_name = "HOST")]
    pub host: String,

    /// TCP port to listen on (default `8742`).
    #[arg(long, default_value_t = 8742, value_name = "PORT")]
    pub port: u16,

    /// Optional static assets directory for the Constellation 3D viewer.
    #[arg(long, value_name = "PATH")]
    pub assets_dir: Option<PathBuf>,

    /// Disable live screen/AX capture supervisor when running the HTTP server.
    #[arg(long)]
    pub no_capture: bool,

    /// Periodic background memory compaction interval in seconds (`0` disables; default `300`).
    #[arg(long, default_value_t = lavania_server::DEFAULT_COMPACT_INTERVAL_SECS, value_name = "SECS")]
    pub compact_interval_secs: u64,

    /// Explicitly allow binding to a non-loopback address (e.g. `0.0.0.0`).
    #[arg(long)]
    pub allow_non_loopback: bool,
}

/// Arguments for `lavania-rs mcp`.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Scoped agent identifier for policy enforcement (fallback: `$LAVANIA_AGENT_ID`).
    #[arg(long, value_name = "AGENT_ID")]
    pub agent_id: Option<String>,

    /// Scoped visitor access token (`lv_agt_*`; fallback: `$LAVANIA_AGENT_TOKEN`).
    #[arg(long, value_name = "TOKEN")]
    pub token: Option<String>,
}

impl McpArgs {
    /// Effective agent ID (`--agent-id` or `$LAVANIA_AGENT_ID`).
    pub fn effective_agent_id(&self) -> Option<String> {
        resolve_opt_env(self.agent_id.as_deref(), "LAVANIA_AGENT_ID")
    }

    /// Effective visitor token (`--token` or `$LAVANIA_AGENT_TOKEN`).
    pub fn effective_token(&self) -> Option<String> {
        resolve_opt_env(self.token.as_deref(), "LAVANIA_AGENT_TOKEN")
    }
}

/// Subcommands under `lavania-rs daemon`.
#[derive(Debug, Subcommand)]
pub enum DaemonCommand {
    /// Start the background `lavania-rs serve` daemon and record `<data_dir>/lavania-rs.pid`.
    #[command(after_help = "Example:\n  lavania-rs daemon start --port 8742 --no-capture --json")]
    Start(DaemonStartArgs),

    /// Stop the running background `lavania-rs` daemon tracked by `<data_dir>/lavania-rs.pid`.
    #[command(after_help = "Example:\n  lavania-rs daemon stop --json")]
    Stop(DaemonStopArgs),

    /// Report live process status of the background `lavania-rs` daemon.
    #[command(after_help = "Example:\n  lavania-rs daemon status --json")]
    Status(DaemonStatusArgs),
}

/// Arguments for `lavania-rs daemon start`.
#[derive(Debug, Args)]
pub struct DaemonStartArgs {
    /// Interface address to bind (loopback-only by default).
    #[arg(long, default_value = "127.0.0.1", value_name = "HOST")]
    pub host: String,

    /// TCP port for the background daemon (default `8742`).
    #[arg(long, default_value_t = 8742, value_name = "PORT")]
    pub port: u16,

    /// Optional static assets directory for the Constellation 3D viewer.
    #[arg(long, value_name = "PATH")]
    pub assets_dir: Option<PathBuf>,

    /// Disable live screen/AX capture supervisor in the background daemon.
    #[arg(long)]
    pub no_capture: bool,

    /// Periodic background memory compaction interval in seconds (`0` disables; default `300`).
    #[arg(long, default_value_t = lavania_server::DEFAULT_COMPACT_INTERVAL_SECS, value_name = "SECS")]
    pub compact_interval_secs: u64,

    /// Explicitly allow binding to a non-loopback address.
    #[arg(long)]
    pub allow_non_loopback: bool,
}

/// Arguments for `lavania-rs daemon stop`.
#[derive(Debug, Args)]
pub struct DaemonStopArgs {
    /// Expected daemon port (optional metadata).
    #[arg(long, default_value_t = 8742, value_name = "PORT")]
    pub port: u16,
}

/// Arguments for `lavania-rs daemon status`.
#[derive(Debug, Args)]
pub struct DaemonStatusArgs {
    /// Expected daemon port (default `8742`).
    #[arg(long, default_value_t = 8742, value_name = "PORT")]
    pub port: u16,
}

/// Subcommands under `lavania-rs model`.
#[derive(Debug, Subcommand)]
pub enum ModelCommand {
    /// Run memory compaction and rebuild `HUMAN.md`, `memory/**/*.md`, and SQLite FTS5 memories.
    #[command(after_help = "Example:\n  lavania-rs model build --json")]
    Build(ModelBuildArgs),
}

/// Arguments for `lavania-rs model build`.
#[derive(Debug, Args)]
pub struct ModelBuildArgs {}

/// Arguments for `lavania-rs brief`.
#[derive(Debug, Args)]
pub struct BriefArgs {
    /// Generate and persist a fresh brief instead of returning a cached one.
    #[arg(long)]
    pub generate: bool,

    /// Target date or period key (e.g. `2026-12-15` for daily or `2026-W51` for weekly).
    #[arg(long, value_name = "DATE")]
    pub date: Option<String>,

    /// Brief period kind (`daily` or `weekly`; default `daily`).
    #[arg(long, default_value = "daily", value_name = "KIND")]
    pub period: String,
}
