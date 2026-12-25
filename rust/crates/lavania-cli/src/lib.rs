//! Native CLI entrypoint (`lavania-guard`) for Lavania Guard MCP & Agent Egress Security Gateway.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use lavania_access::{PolicyStore, PolicyUpsert};
use lavania_edge::{detect_hardware, GuardSentinel};
use lavania_privacy::portable_vault::{export_vault, restore_vault, verify_vault};
use lavania_privacy::{scrub_l0, FirewallConfig};
use lavania_server::{serve, validate_bind_addr, GuardConfig};
use lavania_store::{SignedAuditLedger, SqliteStore};
use serde_json::json;

/// Exit codes: 0 = ok, 2 = security block / policy denied / audit tamper, 3 = operational error.
pub const EXIT_OK: u8 = 0;
pub const EXIT_SECURITY_BLOCK: u8 = 2;
pub const EXIT_ERROR: u8 = 3;

#[derive(Debug, Parser)]
#[command(
    name = "lavania-guard",
    version,
    about = "Local/VPC MCP & Agent Egress Security Proxy Gateway (L0/L1/L2 Fail-Closed DLP + Signed Audit)"
)]
pub struct Cli {
    /// Data directory storing guard.db, env, watchlist.json, and audit_signing.key.
    #[arg(long, global = true, env = "LAVANIA_GUARD_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the Lavania Guard HTTP/MCP security proxy gateway.
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8742)]
        port: u16,
        /// Required to bind on a non-loopback VPC interface (e.g. 0.0.0.0).
        #[arg(long)]
        allow_non_loopback: bool,
        /// Upstream OpenAI-compatible base URL (e.g. https://api.openai.com/v1).
        #[arg(long, env = "LAVANIA_OPENAI_UPSTREAM")]
        openai_upstream: Option<String>,
        /// Upstream Anthropic API base URL (e.g. https://api.anthropic.com).
        #[arg(long, env = "LAVANIA_ANTHROPIC_UPSTREAM")]
        anthropic_upstream: Option<String>,
        /// Loopback Liquid AI LFM sidecar base URL (e.g. http://127.0.0.1:8743/v1).
        #[arg(long, env = "LAVANIA_EDGE_URL")]
        edge_url: Option<String>,
        /// Local Liquid AI LFM model identifier.
        #[arg(long, default_value = "LFM2-350M-Extract-Q4_K_M")]
        edge_model: String,
        /// Enable L1 local semantic PII/MNPI extraction via --edge-url.
        #[arg(long)]
        enable_l1: bool,
        /// Disable fail-closed egress blocking on L1 errors (not recommended in production).
        #[arg(long)]
        fail_open: bool,
    },
    /// Deterministically scrub hard secrets (L0) from input text.
    Scrub {
        /// Text to scrub.
        text: String,
    },
    /// Scan text for indirect prompt injection, exfiltration directives, and Base64/Hex secrets.
    Scan {
        /// Untrusted text or MCP tool output to scan.
        text: String,
    },
    /// Manage scoped `lv_agt_*` agent access policies.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Inspect or cryptographically verify the tamper-evident SHA-256 + Ed25519 audit ledger.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Export, verify, or restore encrypted `.lavania-vault` (`LVVAULT1`) configuration archives.
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
    /// Print detected host hardware profile and recommended local LFM tier.
    Hardware,
}

#[derive(Debug, Subcommand)]
pub enum PolicyAction {
    /// List all configured agent policies.
    List,
    /// Create or update an agent access policy.
    Create {
        agent_id: String,
        #[arg(long)]
        display_name: Option<String>,
        /// Comma-separated allowed domains (e.g. work,calendar).
        #[arg(long, default_value = "work")]
        domains: String,
        #[arg(long, default_value = "knock")]
        knock_policy: String,
        #[arg(long)]
        allow_writes: bool,
        #[arg(long)]
        max_lookback_days: Option<i64>,
    },
    /// Issue a fresh `lv_agt_*` scoped token for an existing policy.
    IssueToken { agent_id: String },
    /// Immediately revoke an agent's scoped token.
    Revoke { agent_id: String },
}

#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// List recent signed audit receipts.
    List {
        #[arg(long, default_value_t = 25)]
        limit: usize,
        #[arg(long)]
        actor: Option<String>,
    },
    /// Cryptographically verify every SHA-256 hash link and Ed25519 signature in guard.db.
    Verify,
}

#[derive(Debug, Subcommand)]
pub enum VaultAction {
    /// Export durable Guard files (excluding secrets/private keys) into an encrypted LVVAULT1 archive.
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, env = "LAVANIA_VAULT_PASSPHRASE")]
        passphrase: String,
    },
    /// Verify AEAD integrity and per-file SHA-256 digests of an encrypted LVVAULT1 archive.
    Verify {
        archive: PathBuf,
        #[arg(long, env = "LAVANIA_VAULT_PASSPHRASE")]
        passphrase: String,
    },
    /// Restore an encrypted LVVAULT1 archive into --target.
    Restore {
        archive: PathBuf,
        #[arg(long)]
        target: PathBuf,
        #[arg(long, env = "LAVANIA_VAULT_PASSPHRASE")]
        passphrase: String,
    },
}

fn resolve_data_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".lavania-guard");
    }
    PathBuf::from(".lavania-guard")
}

/// Execute the parsed [`Cli`] command and return the POSIX exit code.
pub async fn run(cli: Cli) -> ExitCode {
    let data_dir = resolve_data_dir(cli.data_dir);
    let as_json = cli.json;

    match cli.command {
        Command::Serve {
            host,
            port,
            allow_non_loopback,
            openai_upstream,
            anthropic_upstream,
            edge_url,
            edge_model,
            enable_l1,
            fail_open,
        } => {
            if let Err(err) = validate_bind_addr(&host, port, allow_non_loopback) {
                eprintln!("error: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
            let cfg = GuardConfig {
                data_dir,
                host,
                port,
                allow_non_loopback,
                openai_upstream,
                anthropic_upstream,
                edge_url,
                edge_model,
                firewall: FirewallConfig {
                    fail_closed: !fail_open,
                    enable_l1,
                    enable_l2: true,
                },
            };
            if let Err(err) = serve(cfg).await {
                eprintln!("error: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
            ExitCode::from(EXIT_OK)
        }
        Command::Scrub { text } => {
            let res = scrub_l0(&text);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else {
                println!("{}", res.scrubbed_text);
            }
            ExitCode::from(EXIT_OK)
        }
        Command::Scan { text } => {
            let sentinel = GuardSentinel::deterministic_only();
            let res = sentinel.scan_deterministic(&text);
            if as_json {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else {
                println!(
                    "verdict={} confidence={:.2} signals={:?}",
                    res.verdict.as_str(),
                    res.confidence,
                    res.matched_signals
                );
            }
            if res.verdict.is_blocked() {
                ExitCode::from(EXIT_SECURITY_BLOCK)
            } else {
                ExitCode::from(EXIT_OK)
            }
        }
        Command::Policy { action } => handle_policy(&data_dir, as_json, action),
        Command::Audit { action } => handle_audit(&data_dir, as_json, action),
        Command::Vault { action } => handle_vault(&data_dir, as_json, action),
        Command::Hardware => {
            let hw = detect_hardware();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&hw).unwrap_or_default());
            } else {
                println!(
                    "tier={:?} ram={:.1}GB edge_backend={} edge_model={}",
                    hw.tier,
                    hw.total_ram_gb,
                    hw.recommended_edge_backend,
                    hw.recommended_edge_model
                );
            }
            ExitCode::from(EXIT_OK)
        }
    }
}

fn open_guard_db(data_dir: &Path) -> Result<SqliteStore, String> {
    SqliteStore::open(data_dir.join("guard.db")).map_err(|e| format!("open guard.db: {e}"))
}

fn handle_policy(data_dir: &Path, as_json: bool, action: PolicyAction) -> ExitCode {
    let sqlite = match open_guard_db(data_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let store = match PolicyStore::try_new(Arc::new(sqlite)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    match action {
        PolicyAction::List => match store.list_policies() {
            Ok(list) => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&list).unwrap_or_default()
                    );
                } else {
                    for p in list {
                        println!(
                            "{} status={} domains={:?} knock={}",
                            p.agent_id, p.status, p.allowed_domains, p.knock_policy
                        );
                    }
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(EXIT_ERROR)
            }
        },
        PolicyAction::Create {
            agent_id,
            display_name,
            domains,
            knock_policy,
            allow_writes,
            max_lookback_days,
        } => {
            let allowed_domains: Vec<String> = domains
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let upsert = PolicyUpsert {
                agent_id: agent_id.clone(),
                display_name: Some(display_name.unwrap_or(agent_id)),
                status: Some("active".to_string()),
                allowed_domains: Some(allowed_domains),
                allow_receipts: Some(true),
                allow_writes: Some(allow_writes),
                max_lookback_days: Some(max_lookback_days),
                knock_policy: Some(knock_policy),
                expires_at: None,
            };
            match store.upsert_policy(upsert) {
                Ok(rec) => {
                    println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
                    ExitCode::from(EXIT_OK)
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(EXIT_ERROR)
                }
            }
        }
        PolicyAction::IssueToken { agent_id } => match store.issue_scoped_token(&agent_id) {
            Ok(issued) => {
                let payload = json!({
                    "agent_id": issued.agent_id,
                    "token": issued.expose_raw(),
                    "token_prefix": issued.token_prefix,
                    "created_at": issued.created_at,
                });
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_default()
                    );
                } else {
                    println!("{}", issued.expose_raw());
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(EXIT_ERROR)
            }
        },
        PolicyAction::Revoke { agent_id } => match store.revoke_scoped_token(&agent_id) {
            Ok(rec) => {
                println!("{}", serde_json::to_string_pretty(&rec).unwrap_or_default());
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(EXIT_ERROR)
            }
        },
    }
}

fn handle_audit(data_dir: &Path, as_json: bool, action: AuditAction) -> ExitCode {
    let sqlite = match open_guard_db(data_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let ledger =
        match SignedAuditLedger::open_or_init_key(sqlite, &data_dir.join("audit_signing.key")) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(EXIT_ERROR);
            }
        };

    match action {
        AuditAction::List { limit, actor } => match ledger.list_recent(limit, actor.as_deref()) {
            Ok(rows) => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rows).unwrap_or_default()
                    );
                } else {
                    for r in rows {
                        println!(
                            "#{} [{}] actor={} action={} target={} decision={} hash={}",
                            r.seq,
                            r.timestamp,
                            r.actor_id,
                            r.action,
                            r.target,
                            r.decision,
                            &r.entry_hash[..12]
                        );
                    }
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(EXIT_ERROR)
            }
        },
        AuditAction::Verify => match ledger.verify_chain() {
            Ok(report) => {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                } else {
                    println!(
                        "verified={} total_entries={} head_hash={}",
                        report.verified, report.total_entries, report.head_hash
                    );
                }
                if report.verified {
                    ExitCode::from(EXIT_OK)
                } else {
                    ExitCode::from(EXIT_SECURITY_BLOCK)
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(EXIT_ERROR)
            }
        },
    }
}

fn handle_vault(data_dir: &Path, _as_json: bool, action: VaultAction) -> ExitCode {
    let res = match action {
        VaultAction::Export { out, passphrase } => export_vault(data_dir, &out, &passphrase),
        VaultAction::Verify {
            archive,
            passphrase,
        } => verify_vault(&archive, &passphrase),
        VaultAction::Restore {
            archive,
            target,
            passphrase,
        } => restore_vault(&archive, &target, &passphrase),
    };
    match res {
        Ok(report) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}
