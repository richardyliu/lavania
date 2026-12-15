//! Scoped MCP/CLI agent access policies, constant-time bearer & `lv_agt_*`
//! visitor token verification, and `agent_access_audit` persistence.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};
use lavania_store::{AccessAuditEntry, AgentAccessPolicy, SqliteStore};
use parking_lot::Mutex;
use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use secrecy::SecretString;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::{debug, info};

use crate::{AccessError, AuthIdentity, IssuedToken};

/// Mandatory prefix for Lavania scoped agent visitor tokens.
pub const TOKEN_PREFIX: &str = "lv_agt_";

/// Canonical access-control domains recognized by Lavania.
pub const VALID_DOMAINS: &[&str] = &[
    "work",
    "personal",
    "calendar",
    "health",
    "playbooks",
    "raw_captures",
];

/// Valid policy lifecycle statuses.
pub const VALID_STATUSES: &[&str] = &["active", "paused", "revoked"];

/// Valid knock-on-out-of-scope-domain policies.
pub const VALID_KNOCK_POLICIES: &[&str] = &["knock", "auto_deny", "auto_allow"];

/// Maximum characters persisted in `agent_access_audit.detail`.
pub const MAX_AUDIT_DETAIL_CHARS: usize = 400;

const ACCESS_SCHEMA_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS agent_access_policies (
    agent_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    token_hash TEXT UNIQUE,
    token_prefix TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    allowed_domains_json TEXT NOT NULL DEFAULT '[]',
    allow_receipts INTEGER NOT NULL DEFAULT 1,
    allow_writes INTEGER NOT NULL DEFAULT 0,
    max_lookback_days INTEGER,
    knock_policy TEXT NOT NULL DEFAULT 'knock',
    expires_at TEXT,
    last_used_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knock_requests (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    requested_domain TEXT NOT NULL,
    query_preview TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_knock_requests_status ON knock_requests(status, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_access_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    domain TEXT NOT NULL,
    decision TEXT NOT NULL,
    knock_id TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_agent_access_audit_ts ON agent_access_audit(timestamp DESC);
"#;

const POLICY_SELECT_COLUMNS: &str = "agent_id, display_name, token_hash, token_prefix, status, \
    allowed_domains_json, allow_receipts, allow_writes, max_lookback_days, knock_policy, \
    expires_at, last_used_at, created_at, updated_at";

struct DefaultPreset {
    agent_id: &'static str,
    display_name: &'static str,
    allowed_domains: &'static [&'static str],
    allow_receipts: bool,
    allow_writes: bool,
    max_lookback_days: Option<i64>,
    knock_policy: &'static str,
    status: &'static str,
}

const DEFAULT_PRESETS: &[DefaultPreset] = &[
    DefaultPreset {
        agent_id: "claude-code",
        display_name: "Claude Code",
        allowed_domains: &["work", "playbooks", "raw_captures"],
        allow_receipts: true,
        allow_writes: true,
        max_lookback_days: Some(30),
        knock_policy: "knock",
        status: "active",
    },
    DefaultPreset {
        agent_id: "codex",
        display_name: "Codex",
        allowed_domains: &["work", "playbooks", "raw_captures"],
        allow_receipts: true,
        allow_writes: true,
        max_lookback_days: Some(30),
        knock_policy: "knock",
        status: "active",
    },
    DefaultPreset {
        agent_id: "cursor-agent",
        display_name: "Cursor Agent",
        allowed_domains: &["work", "playbooks"],
        allow_receipts: true,
        allow_writes: false,
        max_lookback_days: Some(14),
        knock_policy: "knock",
        status: "active",
    },
    DefaultPreset {
        agent_id: "claude-desktop",
        display_name: "Claude Desktop",
        allowed_domains: &["work", "personal", "calendar", "playbooks"],
        allow_receipts: true,
        allow_writes: false,
        max_lookback_days: Some(90),
        knock_policy: "knock",
        status: "active",
    },
    DefaultPreset {
        agent_id: "opencode",
        display_name: "OpenCode",
        allowed_domains: &["work", "playbooks"],
        allow_receipts: true,
        allow_writes: false,
        max_lookback_days: Some(30),
        knock_policy: "knock",
        status: "active",
    },
];

/// Full typed view of a persisted agent access policy (never exposes raw token or hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub agent_id: String,
    pub display_name: String,
    pub has_token: bool,
    pub token_prefix: Option<String>,
    pub status: String,
    pub allowed_domains: Vec<String>,
    pub allow_receipts: bool,
    pub allow_writes: bool,
    pub max_lookback_days: Option<i64>,
    pub knock_policy: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl PolicyRecord {
    /// Returns `true` when `expires_at` is set and is not in the future (or unparseable).
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Utc::now())
    }

    /// Returns `true` when `expires_at` is set and is at or before `now`.
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        let Some(ref raw) = self.expires_at else {
            return false;
        };
        let Some(exp) = parse_iso_timestamp(raw) else {
            return true;
        };
        exp <= now
    }

    /// Returns `true` iff `status == "active"` and the policy is not expired.
    pub fn is_active(&self) -> bool {
        self.is_active_at(Utc::now())
    }

    /// Returns `true` iff `status == "active"` and not expired at `now`.
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.status.eq_ignore_ascii_case("active") && !self.is_expired_at(now)
    }

    /// Converts this full record into the compact [`AgentAccessPolicy`] stored inside [`AuthIdentity::Visitor`].
    pub fn to_store_policy(&self) -> AgentAccessPolicy {
        AgentAccessPolicy {
            agent_id: self.agent_id.clone(),
            display_name: self.display_name.clone(),
            allowed_domains: self.allowed_domains.clone(),
            allow_receipts: self.allow_receipts,
            allow_writes: self.allow_writes,
            max_lookback_days: self.max_lookback_days,
            status: self.status.clone(),
        }
    }
}

/// Partial or full create/update payload for [`PolicyStore::upsert_policy`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyUpsert {
    pub agent_id: String,
    pub display_name: Option<String>,
    pub allowed_domains: Option<Vec<String>>,
    pub allow_receipts: Option<bool>,
    pub allow_writes: Option<bool>,
    /// `None` leaves existing value unchanged; `Some(None)` clears to unlimited; `Some(Some(days))` sets limit.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub max_lookback_days: Option<Option<i64>>,
    pub knock_policy: Option<String>,
    pub status: Option<String>,
    /// `None` leaves existing value unchanged; `Some(None)` clears expiration; `Some(Some(iso))` sets expiration.
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub expires_at: Option<Option<String>>,
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone)]
struct PolicyDbRow {
    record: PolicyRecord,
    token_hash: Option<String>,
}

/// Returns `true` if `token` carries the scoped visitor `lv_agt_` prefix.
pub fn is_scoped_visitor_token(token: &str) -> bool {
    token.trim().starts_with(TOKEN_PREFIX)
}

/// Computes the lowercase hex SHA-256 digest of a bearer token.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Returns the display name for a built-in preset agent ID, if known.
pub(crate) fn preset_display_name(agent_id: &str) -> Option<&'static str> {
    find_preset(agent_id).map(|p| p.display_name)
}

fn find_preset(agent_id: &str) -> Option<&'static DefaultPreset> {
    DEFAULT_PRESETS.iter().find(|p| p.agent_id == agent_id)
}

/// SQLite-backed policy CRUD, token lifecycle, constant-time authentication,
/// and access audit store.
#[derive(Clone)]
pub struct PolicyStore {
    sqlite: Arc<SqliteStore>,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for PolicyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyStore")
            .field("path", &self.sqlite.path())
            .finish()
    }
}

impl PolicyStore {
    /// Opens a [`PolicyStore`] sharing the underlying SQLite database file of `sqlite`
    /// (with WAL mode and automatic schema alignment), or an in-memory connection when
    /// `sqlite` is in-memory.
    pub fn new(sqlite: Arc<SqliteStore>) -> Self {
        Self::try_new(sqlite).expect("failed to initialize PolicyStore SQLite connection")
    }

    /// Fallible constructor equivalent to [`PolicyStore::new`].
    pub fn try_new(sqlite: Arc<SqliteStore>) -> Result<Self, AccessError> {
        let conn = match sqlite.path() {
            Some(path) => open_file_connection(path)?,
            None => open_memory_connection()?,
        };
        ensure_access_schema(&conn)?;
        debug!(path = ?sqlite.path(), "initialized PolicyStore");
        Ok(Self {
            sqlite,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Returns a reference to the underlying [`SqliteStore`].
    pub fn sqlite(&self) -> &Arc<SqliteStore> {
        &self.sqlite
    }

    /// Returns `true` when this store is backed by a file on disk.
    pub(crate) fn is_file_backed(&self) -> bool {
        self.sqlite.path().is_some()
    }

    /// Runs a read or write closure with exclusive access to the SQLite connection.
    pub(crate) fn with_conn<F, T>(&self, f: F) -> Result<T, AccessError>
    where
        F: FnOnce(&mut Connection) -> Result<T, AccessError>,
    {
        let mut guard = self.conn.lock();
        f(&mut guard)
    }

    /// Idempotently seeds the 5 built-in MCP client presets (`claude-code`, `codex`,
    /// `cursor-agent`, `claude-desktop`, `opencode`), returning the number of newly inserted rows.
    pub fn ensure_default_presets(&self) -> Result<usize, AccessError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut inserted = 0usize;
            for preset in DEFAULT_PRESETS {
                let domains_json = serde_json::to_string(&preset.allowed_domains)
                    .map_err(|e| AccessError::InvalidInput(e.to_string()))?;
                let rows = tx.execute(
                    r#"
                    INSERT OR IGNORE INTO agent_access_policies (
                        agent_id, display_name, token_hash, token_prefix, status,
                        allowed_domains_json, allow_receipts, allow_writes,
                        max_lookback_days, knock_policy, expires_at, last_used_at,
                        created_at, updated_at
                    )
                    VALUES (?1, ?2, NULL, NULL, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL, ?9, ?9)
                    "#,
                    params![
                        preset.agent_id,
                        preset.display_name,
                        preset.status,
                        domains_json,
                        bool_to_int(preset.allow_receipts),
                        bool_to_int(preset.allow_writes),
                        preset.max_lookback_days,
                        preset.knock_policy,
                        now,
                    ],
                )?;
                inserted += rows;
            }
            tx.commit()?;
            Ok(inserted)
        })
    }

    /// Lists all configured agent access policies ordered by `agent_id ASC`.
    pub fn list_policies(&self) -> Result<Vec<PolicyRecord>, AccessError> {
        let sql = format!(
            "SELECT {POLICY_SELECT_COLUMNS} FROM agent_access_policies ORDER BY agent_id ASC"
        );
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map([], parse_policy_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows.into_iter().map(|r| r.record).collect())
        })
    }

    /// Retrieves a single agent access policy by `agent_id`, returning `Ok(None)` if absent.
    pub fn get_policy(&self, agent_id: &str) -> Result<Option<PolicyRecord>, AccessError> {
        let cleaned = validate_agent_id(agent_id)?;
        let sql = format!(
            "SELECT {POLICY_SELECT_COLUMNS} FROM agent_access_policies WHERE agent_id = ?1"
        );
        self.with_conn(|conn| {
            let row = conn
                .query_row(&sql, params![cleaned], parse_policy_row)
                .optional()?;
            Ok(row.map(|r| r.record))
        })
    }

    /// Creates or updates an agent access policy, preserving any existing token hash & prefix.
    pub fn upsert_policy(&self, upsert: PolicyUpsert) -> Result<PolicyRecord, AccessError> {
        let cleaned_id = validate_agent_id(&upsert.agent_id)?;
        let now = Utc::now().to_rfc3339();
        let select_sql = format!(
            "SELECT {POLICY_SELECT_COLUMNS} FROM agent_access_policies WHERE agent_id = ?1"
        );

        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing = tx
                .query_row(&select_sql, params![cleaned_id], parse_policy_row)
                .optional()?
                .map(|r| r.record);

            if let Some(prev) = existing {
                let display_name = upsert
                    .display_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or(prev.display_name);
                let allowed_domains = match upsert.allowed_domains {
                    Some(domains) => validate_domains(&domains)?,
                    None => prev.allowed_domains,
                };
                let allow_receipts = upsert.allow_receipts.unwrap_or(prev.allow_receipts);
                let allow_writes = upsert.allow_writes.unwrap_or(prev.allow_writes);
                let max_lookback_days = match upsert.max_lookback_days {
                    Some(v) => validate_lookback_days(v)?,
                    None => prev.max_lookback_days,
                };
                let knock_policy = match upsert.knock_policy {
                    Some(ref kp) => validate_knock_policy(kp)?,
                    None => prev.knock_policy,
                };
                let status = match upsert.status {
                    Some(ref st) => validate_status(st)?,
                    None => prev.status,
                };
                let expires_at = match upsert.expires_at {
                    Some(v) => validate_expires_at(v.as_deref())?,
                    None => prev.expires_at,
                };
                let domains_json = serde_json::to_string(&allowed_domains)
                    .map_err(|e| AccessError::InvalidInput(e.to_string()))?;

                tx.execute(
                    r#"
                    UPDATE agent_access_policies
                       SET display_name = ?1,
                           status = ?2,
                           allowed_domains_json = ?3,
                           allow_receipts = ?4,
                           allow_writes = ?5,
                           max_lookback_days = ?6,
                           knock_policy = ?7,
                           expires_at = ?8,
                           updated_at = ?9
                     WHERE agent_id = ?10
                    "#,
                    params![
                        display_name,
                        status,
                        domains_json,
                        bool_to_int(allow_receipts),
                        bool_to_int(allow_writes),
                        max_lookback_days,
                        knock_policy,
                        expires_at,
                        now,
                        cleaned_id,
                    ],
                )?;
            } else {
                let preset = find_preset(&cleaned_id);
                let display_name = upsert
                    .display_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| {
                        preset
                            .map(|p| p.display_name.to_string())
                            .unwrap_or_else(|| cleaned_id.clone())
                    });
                let allowed_domains = match upsert.allowed_domains {
                    Some(domains) => validate_domains(&domains)?,
                    None => preset
                        .map(|p| p.allowed_domains.iter().map(|s| (*s).to_string()).collect())
                        .unwrap_or_else(|| vec!["work".to_string()]),
                };
                let allow_receipts = upsert
                    .allow_receipts
                    .unwrap_or_else(|| preset.map(|p| p.allow_receipts).unwrap_or(true));
                let allow_writes = upsert
                    .allow_writes
                    .unwrap_or_else(|| preset.map(|p| p.allow_writes).unwrap_or(false));
                let max_lookback_days = match upsert.max_lookback_days {
                    Some(v) => validate_lookback_days(v)?,
                    None => preset.and_then(|p| p.max_lookback_days),
                };
                let knock_policy = match upsert.knock_policy {
                    Some(ref kp) => validate_knock_policy(kp)?,
                    None => preset
                        .map(|p| p.knock_policy.to_string())
                        .unwrap_or_else(|| "knock".to_string()),
                };
                let status = match upsert.status {
                    Some(ref st) => validate_status(st)?,
                    None => preset
                        .map(|p| p.status.to_string())
                        .unwrap_or_else(|| "active".to_string()),
                };
                let expires_at = match upsert.expires_at {
                    Some(v) => validate_expires_at(v.as_deref())?,
                    None => None,
                };
                let domains_json = serde_json::to_string(&allowed_domains)
                    .map_err(|e| AccessError::InvalidInput(e.to_string()))?;

                tx.execute(
                    r#"
                    INSERT INTO agent_access_policies (
                        agent_id, display_name, token_hash, token_prefix, status,
                        allowed_domains_json, allow_receipts, allow_writes,
                        max_lookback_days, knock_policy, expires_at, last_used_at,
                        created_at, updated_at
                    )
                    VALUES (?1, ?2, NULL, NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?10)
                    "#,
                    params![
                        cleaned_id,
                        display_name,
                        status,
                        domains_json,
                        bool_to_int(allow_receipts),
                        bool_to_int(allow_writes),
                        max_lookback_days,
                        knock_policy,
                        expires_at,
                        now,
                    ],
                )?;
            }

            let updated = tx.query_row(&select_sql, params![cleaned_id], parse_policy_row)?;
            tx.commit()?;
            Ok(updated.record)
        })
    }

    /// Generates a new CSPRNG 32-byte scoped visitor token (`lv_agt_<64-hex>`),
    /// persists ONLY its SHA-256 hex digest and short prefix (`lv_agt_XXXX...`)
    /// in SQLite, reactivates the policy, and returns the one-time [`IssuedToken`].
    pub fn issue_scoped_token(&self, agent_id: &str) -> Result<IssuedToken, AccessError> {
        let cleaned_id = validate_agent_id(agent_id)?;
        if self.get_policy(&cleaned_id)?.is_none() {
            self.upsert_policy(PolicyUpsert {
                agent_id: cleaned_id.clone(),
                ..PolicyUpsert::default()
            })?;
        }

        let mut entropy = [0u8; 32];
        rand::rng().fill_bytes(&mut entropy);
        let hex_body = hex::encode(entropy);
        let raw_token = format!("{TOKEN_PREFIX}{hex_body}");
        let token_hash = sha256_hex(&raw_token);
        let token_prefix = format!("{TOKEN_PREFIX}{}...", &hex_body[..4]);
        let now = Utc::now().to_rfc3339();

        self.with_conn(|conn| {
            let updated = conn.execute(
                r#"
                UPDATE agent_access_policies
                   SET token_hash = ?1,
                       token_prefix = ?2,
                       status = 'active',
                       updated_at = ?3
                 WHERE agent_id = ?4
                "#,
                params![token_hash, token_prefix, now, cleaned_id],
            )?;
            if updated == 0 {
                return Err(AccessError::NotFound(format!(
                    "agent policy '{cleaned_id}' not found"
                )));
            }
            Ok(())
        })?;

        info!(
            agent_id = %cleaned_id,
            token_prefix = %token_prefix,
            "issued scoped visitor token"
        );

        Ok(IssuedToken {
            agent_id: cleaned_id,
            raw_token: SecretString::from(raw_token),
            token_prefix,
            created_at: now,
        })
    }

    /// Atomically clears the agent's stored token hash & prefix and marks `status = "revoked"`.
    pub fn revoke_scoped_token(&self, agent_id: &str) -> Result<PolicyRecord, AccessError> {
        let cleaned_id = validate_agent_id(agent_id)?;
        let now = Utc::now().to_rfc3339();
        let select_sql = format!(
            "SELECT {POLICY_SELECT_COLUMNS} FROM agent_access_policies WHERE agent_id = ?1"
        );

        let record = self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let updated = tx.execute(
                r#"
                UPDATE agent_access_policies
                   SET token_hash = NULL,
                       token_prefix = NULL,
                       status = 'revoked',
                       updated_at = ?1
                 WHERE agent_id = ?2
                "#,
                params![now, cleaned_id],
            )?;
            if updated == 0 {
                return Err(AccessError::NotFound(format!(
                    "agent policy '{cleaned_id}' not found"
                )));
            }
            let row = tx.query_row(&select_sql, params![cleaned_id], parse_policy_row)?;
            tx.commit()?;
            Ok(row.record)
        })?;

        info!(agent_id = %cleaned_id, "revoked scoped visitor token");
        Ok(record)
    }

    /// Authenticates an HTTP `Authorization: Bearer <token>` value against the local
    /// owner master token or persisted `lv_agt_*` visitor hashes using constant-time comparison.
    pub fn authenticate_bearer(
        &self,
        token: &str,
        owner_token: &str,
    ) -> Result<AuthIdentity, AccessError> {
        if token.is_empty() {
            return Err(AccessError::Unauthorized(
                "missing bearer token".to_string(),
            ));
        }

        if !owner_token.is_empty() && constant_time_str_eq(token, owner_token) {
            return Ok(AuthIdentity::Owner);
        }

        if !token.starts_with(TOKEN_PREFIX) {
            return Err(AccessError::Unauthorized(
                "invalid bearer token".to_string(),
            ));
        }

        let body = &token[TOKEN_PREFIX.len()..];
        if body.len() < 32 || body.len() > 256 || body.chars().any(char::is_whitespace) {
            return Err(AccessError::Unauthorized(
                "malformed scoped visitor token".to_string(),
            ));
        }

        let candidate_hash = sha256_hex(token);
        let select_sql = format!(
            "SELECT {POLICY_SELECT_COLUMNS} FROM agent_access_policies WHERE token_hash IS NOT NULL"
        );
        let now = Utc::now();
        let now_iso = now.to_rfc3339();

        let matched = self.with_conn(|conn| {
            let mut stmt = conn.prepare(&select_sql)?;
            let rows = stmt
                .query_map([], parse_policy_row)?
                .collect::<Result<Vec<_>, _>>()?;

            // Scan every stored digest without early exit so timing does not leak row position.
            let mut found: Option<PolicyRecord> = None;
            for row in rows {
                if let Some(ref stored_hash) = row.token_hash {
                    if constant_time_str_eq(stored_hash, &candidate_hash) {
                        found = Some(row.record);
                    }
                }
            }

            if let Some(ref policy) = found {
                if policy.is_active_at(now) {
                    conn.execute(
                        "UPDATE agent_access_policies SET last_used_at = ?1 WHERE agent_id = ?2",
                        params![now_iso, policy.agent_id],
                    )?;
                }
            }

            Ok(found)
        })?;

        let Some(policy) = matched else {
            return Err(AccessError::Unauthorized(
                "invalid or revoked scoped visitor token".to_string(),
            ));
        };

        if !policy.status.eq_ignore_ascii_case("active") {
            return Err(AccessError::Unauthorized(format!(
                "agent policy '{}' is {}",
                policy.agent_id, policy.status
            )));
        }

        if policy.is_expired_at(now) {
            return Err(AccessError::Unauthorized(format!(
                "agent policy '{}' has expired",
                policy.agent_id
            )));
        }

        Ok(AuthIdentity::Visitor(policy.to_store_policy()))
    }

    /// Resolves an active visitor [`AuthIdentity`] by `agent_id` for local CLI / stdio MCP sessions.
    pub fn authenticate_policy_by_id(&self, agent_id: &str) -> Result<AuthIdentity, AccessError> {
        let cleaned_id = validate_agent_id(agent_id)?;
        let now = Utc::now();
        let now_iso = now.to_rfc3339();

        let Some(policy) = self.get_policy(&cleaned_id)? else {
            return Err(AccessError::NotFound(format!(
                "agent policy '{cleaned_id}' not found"
            )));
        };

        if !policy.status.eq_ignore_ascii_case("active") {
            return Err(AccessError::Unauthorized(format!(
                "agent policy '{}' is {}",
                policy.agent_id, policy.status
            )));
        }

        if policy.is_expired_at(now) {
            return Err(AccessError::Unauthorized(format!(
                "agent policy '{}' has expired",
                policy.agent_id
            )));
        }

        self.with_conn(|conn| {
            conn.execute(
                "UPDATE agent_access_policies SET last_used_at = ?1 WHERE agent_id = ?2",
                params![now_iso, policy.agent_id],
            )?;
            Ok(())
        })?;

        Ok(AuthIdentity::Visitor(policy.to_store_policy()))
    }

    /// Appends one L0-scrubbed audit record to `agent_access_audit`.
    pub fn record_audit(
        &self,
        agent_id: &str,
        tool_name: &str,
        domain: &str,
        decision: &str,
        knock_id: Option<&str>,
        detail: Option<&str>,
    ) -> Result<i64, AccessError> {
        let ts = Utc::now().to_rfc3339();
        let safe_detail = detail
            .map(|raw| scrub_and_clip_text(raw, MAX_AUDIT_DETAIL_CHARS))
            .filter(|s| !s.is_empty());

        self.with_conn(|conn| {
            conn.execute(
                r#"
                INSERT INTO agent_access_audit (
                    timestamp, agent_id, tool_name, domain, decision, knock_id, detail
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                "#,
                params![
                    ts,
                    agent_id,
                    tool_name,
                    domain,
                    decision,
                    knock_id,
                    safe_detail
                ],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    /// Lists recent entries from `agent_access_audit` ordered newest-first.
    pub fn list_audit_entries(&self, limit: usize) -> Result<Vec<AccessAuditEntry>, AccessError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let bounded = limit.min(500) as i64;
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, timestamp, agent_id, tool_name, domain, decision, knock_id, detail
                  FROM agent_access_audit
                 ORDER BY id DESC
                 LIMIT ?1
                "#,
            )?;
            let rows = stmt
                .query_map(params![bounded], |row| {
                    Ok(AccessAuditEntry {
                        id: row.get(0)?,
                        timestamp: row.get(1)?,
                        agent_id: row.get(2)?,
                        tool_name: row.get(3)?,
                        domain: row.get(4)?,
                        decision: row.get(5)?,
                        knock_id: row.get(6)?,
                        detail: row.get(7)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }
}

/// Runs L0 hard-secret scrubbing (`lavania_privacy::scrub_l0`) and clips cleanly on UTF-8 char boundaries.
pub(crate) fn scrub_and_clip_text(raw: &str, max_chars: usize) -> String {
    let scrubbed = lavania_privacy::scrub_l0(raw).scrubbed_text;
    let collapsed = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    if max_chars <= 3 {
        return collapsed.chars().take(max_chars).collect();
    }
    let prefix: String = collapsed.chars().take(max_chars - 3).collect();
    format!("{}...", prefix.trim_end())
}

/// Constant-time string comparison using `subtle::ConstantTimeEq`.
pub(crate) fn constant_time_str_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() || left.is_empty() {
        return false;
    }
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

pub(crate) fn parse_iso_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        if let Some(naive) = date.and_hms_opt(0, 0, 0) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    None
}

pub(crate) fn validate_agent_id(agent_id: &str) -> Result<String, AccessError> {
    let cleaned = agent_id.trim();
    if cleaned.is_empty() || cleaned.len() > 64 {
        return Err(AccessError::InvalidInput(
            "agent_id must be 1-64 characters".to_string(),
        ));
    }
    let mut chars = cleaned.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_alphanumeric() {
        return Err(AccessError::InvalidInput(
            "agent_id must start with an ASCII letter or digit".to_string(),
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return Err(AccessError::InvalidInput(
            "agent_id may only contain ASCII letters, digits, '.', '_' or '-'".to_string(),
        ));
    }
    Ok(cleaned.to_string())
}

pub(crate) fn validate_domain_token(
    raw: &str,
    allow_wildcard: bool,
) -> Result<String, AccessError> {
    let cleaned = raw.trim().to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.len() > 64 {
        return Err(AccessError::InvalidInput(
            "domain must be 1-64 characters".to_string(),
        ));
    }
    if cleaned == "*" {
        if allow_wildcard {
            return Ok(cleaned);
        }
        return Err(AccessError::InvalidInput(
            "wildcard '*' is not valid for a concrete domain request".to_string(),
        ));
    }
    let mut chars = cleaned.chars();
    let first = chars.next().unwrap_or_default();
    if !first.is_ascii_alphanumeric()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(AccessError::InvalidInput(format!(
            "invalid domain '{raw}': must contain only ASCII letters, digits, '_' or '-'"
        )));
    }
    Ok(cleaned)
}

fn validate_domains(domains: &[String]) -> Result<Vec<String>, AccessError> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(domains.len());
    for raw in domains {
        let domain = validate_domain_token(raw, true)?;
        if seen.insert(domain.clone()) {
            normalized.push(domain);
        }
    }
    Ok(normalized)
}

fn validate_status(status: &str) -> Result<String, AccessError> {
    let cleaned = status.trim().to_ascii_lowercase();
    if !VALID_STATUSES.contains(&cleaned.as_str()) {
        return Err(AccessError::InvalidInput(format!(
            "invalid status '{status}'; expected one of {}",
            VALID_STATUSES.join(", ")
        )));
    }
    Ok(cleaned)
}

fn validate_knock_policy(knock_policy: &str) -> Result<String, AccessError> {
    let cleaned = knock_policy.trim().to_ascii_lowercase();
    if !VALID_KNOCK_POLICIES.contains(&cleaned.as_str()) {
        return Err(AccessError::InvalidInput(format!(
            "invalid knock_policy '{knock_policy}'; expected one of {}",
            VALID_KNOCK_POLICIES.join(", ")
        )));
    }
    Ok(cleaned)
}

fn validate_lookback_days(value: Option<i64>) -> Result<Option<i64>, AccessError> {
    match value {
        None => Ok(None),
        Some(days) if days >= 1 => Ok(Some(days)),
        Some(_) => Err(AccessError::InvalidInput(
            "max_lookback_days must be a positive integer or null".to_string(),
        )),
    }
}

fn validate_expires_at(value: Option<&str>) -> Result<Option<String>, AccessError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return Ok(None);
    }
    let parsed = parse_iso_timestamp(cleaned).ok_or_else(|| {
        AccessError::InvalidInput(format!(
            "expires_at must be a valid RFC-3339/ISO-8601 timestamp: '{raw}'"
        ))
    })?;
    Ok(Some(parsed.to_rfc3339()))
}

fn open_file_connection(path: &Path) -> Result<Connection, AccessError> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;
    Ok(conn)
}

fn open_memory_connection() -> Result<Connection, AccessError> {
    let conn = Connection::open_in_memory()?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;
    Ok(conn)
}

fn ensure_access_schema(conn: &Connection) -> Result<(), AccessError> {
    conn.execute_batch(ACCESS_SCHEMA_DDL)?;

    // Idempotently add Phase-2 columns if `agent_access_policies` was created by Phase-1 DDL.
    let mut stmt = conn.prepare("PRAGMA table_info(agent_access_policies)")?;
    let columns: HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<HashSet<_>, _>>()?;
    drop(stmt);

    if !columns.contains("knock_policy") {
        conn.execute(
            "ALTER TABLE agent_access_policies ADD COLUMN knock_policy TEXT NOT NULL DEFAULT 'knock'",
            [],
        )?;
    }
    if !columns.contains("token_prefix") {
        conn.execute(
            "ALTER TABLE agent_access_policies ADD COLUMN token_prefix TEXT",
            [],
        )?;
    }

    Ok(())
}

fn parse_policy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PolicyDbRow> {
    let agent_id: String = row.get(0)?;
    let display_name: String = row.get(1)?;
    let token_hash: Option<String> = row.get(2)?;
    let token_prefix: Option<String> = row.get(3)?;
    let status: String = row.get(4)?;
    let domains_json: String = row.get(5)?;
    let allow_receipts: i64 = row.get(6)?;
    let allow_writes: i64 = row.get(7)?;
    let max_lookback_days: Option<i64> = row.get(8)?;
    let knock_policy: String = row.get(9)?;
    let expires_at: Option<String> = row.get(10)?;
    let last_used_at: Option<String> = row.get(11)?;
    let created_at: String = row.get(12)?;
    let updated_at: String = row.get(13)?;

    let allowed_domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();

    Ok(PolicyDbRow {
        record: PolicyRecord {
            agent_id,
            display_name,
            has_token: token_hash.is_some(),
            token_prefix,
            status,
            allowed_domains,
            allow_receipts: allow_receipts != 0,
            allow_writes: allow_writes != 0,
            max_lookback_days,
            knock_policy,
            expires_at,
            last_used_at,
            created_at,
            updated_at,
        },
        token_hash,
    })
}

fn bool_to_int(v: bool) -> i64 {
    if v {
        1
    } else {
        0
    }
}
