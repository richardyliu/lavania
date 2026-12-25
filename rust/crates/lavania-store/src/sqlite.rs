//! Lavania Guard SQLite Security Store (`guard.db`).
//!
//! Stores strictly security-plane state with WAL mode, `foreign_keys = ON`,
//! and Unix `0600` file permissions:
//! - `agent_access_policies`
//! - `knock_requests`
//! - `agent_access_audit`
//! - `signed_audit_ledger` (SHA-256 hash chain + Ed25519 signatures)
//! - `pseudonym_vault` (L2 encrypted placeholder mappings)
//! - `controlled_watchlist` (MNPI / Matter / ITAR controlled terms)

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use rusqlite::Connection;

use crate::{enforce_unix_mode_0600, StoreError};

const GUARD_SCHEMA_DDL: &str = r#"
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

CREATE TABLE IF NOT EXISTS signed_audit_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    decision TEXT NOT NULL,
    l0_redactions INTEGER NOT NULL DEFAULT 0,
    l1_redactions INTEGER NOT NULL DEFAULT 0,
    watchlist_hits INTEGER NOT NULL DEFAULT 0,
    injection_verdict TEXT NOT NULL DEFAULT 'not_scanned',
    payload_sha256 TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signed_audit_ts ON signed_audit_ledger(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_signed_audit_actor ON signed_audit_ledger(actor_id, seq DESC);

CREATE TABLE IF NOT EXISTS pseudonym_vault (
    blind_index TEXT PRIMARY KEY,
    placeholder TEXT NOT NULL UNIQUE,
    entity_type TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS controlled_watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    term TEXT NOT NULL,
    category TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT 'pseudonymize',
    case_sensitive INTEGER NOT NULL DEFAULT 0,
    whole_word INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(term, case_sensitive)
);
"#;

/// Thread-safe handle to the Lavania Guard SQLite database.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore")
            .field("path", &self.path)
            .finish()
    }
}

impl SqliteStore {
    /// Open or create a file-backed Guard SQLite database with WAL mode and `0600` permissions.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&path)?;
        configure_connection(&conn, true)?;
        conn.execute_batch(GUARD_SCHEMA_DDL)?;
        enforce_unix_mode_0600(&path)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Some(path),
        })
    }

    /// Open an isolated in-memory Guard SQLite database (for deterministic unit/integration tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        conn.execute_batch(GUARD_SCHEMA_DDL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: None,
        })
    }

    /// Return the database file path (`None` for in-memory databases).
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Execute a closure with exclusive access to the underlying [`Connection`].
    pub fn with_conn<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        F: FnOnce(&mut Connection) -> Result<T, StoreError>,
    {
        let mut guard = self.conn.lock();
        f(&mut guard)
    }
}

fn configure_connection(conn: &Connection, file_backed: bool) -> Result<(), StoreError> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    if file_backed {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    Ok(())
}
