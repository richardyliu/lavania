//! Cryptographic Tamper-Evident Audit Ledger (SHA-256 Hash Chain + Ed25519 Signed Receipts).
//!
//! Every outbound LLM proxy request, MCP tool interception, Knock-to-Ask approval,
//! and indirect prompt-injection block is recorded as an immutable receipt:
//! ```text
//! entry_hash = SHA-256(seq || prev_hash || canonical_event_json)
//! signature  = Ed25519_Sign(signing_key, entry_hash)
//! ```
//! Any out-of-band SQLite edit, deletion, or reordering immediately breaks
//! [`SignedAuditLedger::verify_chain`] and reports the exact tampered sequence number.

use std::fs;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::Rng;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::sqlite::SqliteStore;
use crate::{enforce_unix_mode_0600, StoreError};

/// Return the 64-hex-zero genesis hash preceding sequence #1.
pub fn genesis_prev_hash() -> String {
    "0".repeat(64)
}

/// Input fields recorded into the tamper-evident audit ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventInput {
    pub actor_id: String,
    pub action: String,
    pub target: String,
    pub decision: String,
    pub l0_redactions: usize,
    pub l1_redactions: usize,
    pub watchlist_hits: usize,
    pub injection_verdict: String,
    pub payload_sha256: String,
    pub detail: String,
}

/// Persisted, hash-chained, Ed25519-signed audit receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAuditReceipt {
    pub seq: i64,
    pub event_id: String,
    pub timestamp: String,
    pub actor_id: String,
    pub action: String,
    pub target: String,
    pub decision: String,
    pub l0_redactions: usize,
    pub l1_redactions: usize,
    pub watchlist_hits: usize,
    pub injection_verdict: String,
    pub payload_sha256: String,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub signature_b64: String,
    pub public_key_b64: String,
}

/// Cryptographic chain verification result returned by [`SignedAuditLedger::verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub verified: bool,
    pub total_entries: usize,
    pub head_hash: String,
    pub public_key_b64: String,
    pub first_broken_seq: Option<i64>,
    pub failure_reason: Option<String>,
}

/// Append-only tamper-evident audit ledger backed by [`SqliteStore`] and an Ed25519 keypair.
#[derive(Clone)]
pub struct SignedAuditLedger {
    sqlite: SqliteStore,
    signing_key_bytes: Zeroizing<[u8; 32]>,
    public_key_b64: String,
}

impl std::fmt::Debug for SignedAuditLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedAuditLedger")
            .field("public_key_b64", &self.public_key_b64)
            .finish()
    }
}

impl SignedAuditLedger {
    /// Create a [`SignedAuditLedger`] with an ephemeral random Ed25519 signing key.
    pub fn with_ephemeral_key(sqlite: SqliteStore) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut seed[..]);
        Self::from_seed(sqlite, seed)
    }

    /// Load an Ed25519 32-byte seed from `key_path` (creating it with mode `0600` if absent)
    /// and publish the corresponding base64 public key beside it as `audit_signing.pub`.
    pub fn open_or_init_key(sqlite: SqliteStore, key_path: &Path) -> Result<Self, StoreError> {
        let seed = if key_path.exists() {
            let raw = fs::read_to_string(key_path)?;
            let decoded = BASE64.decode(raw.trim()).map_err(|e| {
                StoreError::Crypto(format!("invalid audit signing key base64: {e}"))
            })?;
            if decoded.len() != 32 {
                return Err(StoreError::Crypto(format!(
                    "audit signing key must decode to 32 bytes, got {}",
                    decoded.len()
                )));
            }
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&decoded);
            arr
        } else {
            if let Some(parent) = key_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let mut arr = Zeroizing::new([0u8; 32]);
            rand::rng().fill_bytes(&mut arr[..]);
            fs::write(key_path, BASE64.encode(&arr[..]))?;
            enforce_unix_mode_0600(key_path)?;
            arr
        };

        let ledger = Self::from_seed(sqlite, seed);
        if let Some(parent) = key_path.parent() {
            let pub_path = parent.join("audit_signing.pub");
            let _ = fs::write(&pub_path, format!("{}\n", ledger.public_key_b64));
        }
        Ok(ledger)
    }

    /// Construct a ledger from an explicit 32-byte Ed25519 seed.
    pub fn from_seed(sqlite: SqliteStore, seed: Zeroizing<[u8; 32]>) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let public_key_b64 = BASE64.encode(signing.verifying_key().to_bytes());
        Self {
            sqlite,
            signing_key_bytes: seed,
            public_key_b64,
        }
    }

    /// Base64-encoded Ed25519 public verifying key for independent offline verification.
    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }

    /// Compute lowercase hex SHA-256 digest of any payload bytes (never stores plaintext).
    pub fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex::encode(h.finalize())
    }

    /// Append a new tamper-evident, Ed25519-signed receipt to the ledger atomically.
    pub fn append(&self, event: AuditEventInput) -> Result<SignedAuditReceipt, StoreError> {
        let event_id = format!("aud_{}", Ulid::generate());
        let timestamp = Utc::now().to_rfc3339();
        let signing = SigningKey::from_bytes(&self.signing_key_bytes);
        let pub_b64 = self.public_key_b64.clone();

        self.sqlite.with_conn(|conn| {
            let tx = conn.transaction()?;

            let (next_seq, prev_hash): (i64, String) = tx
                .query_row(
                    "SELECT seq, entry_hash FROM signed_audit_ledger ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| Ok((row.get::<_, i64>(0)? + 1, row.get::<_, String>(1)?)),
                )
                .optional()?
                .unwrap_or_else(|| (1, genesis_prev_hash()));

            let entry_hash =
                compute_entry_hash(next_seq, &event_id, &timestamp, &event, &prev_hash);
            let sig = signing.sign(entry_hash.as_bytes());
            let signature_b64 = BASE64.encode(sig.to_bytes());

            tx.execute(
                r#"
                INSERT INTO signed_audit_ledger (
                    seq, event_id, timestamp, actor_id, action, target, decision,
                    l0_redactions, l1_redactions, watchlist_hits, injection_verdict,
                    payload_sha256, detail, prev_hash, entry_hash, signature_b64, public_key_b64
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                "#,
                params![
                    next_seq,
                    event_id,
                    timestamp,
                    event.actor_id,
                    event.action,
                    event.target,
                    event.decision,
                    event.l0_redactions as i64,
                    event.l1_redactions as i64,
                    event.watchlist_hits as i64,
                    event.injection_verdict,
                    event.payload_sha256,
                    event.detail,
                    prev_hash,
                    entry_hash,
                    signature_b64,
                    pub_b64,
                ],
            )?;

            tx.commit()?;

            Ok(SignedAuditReceipt {
                seq: next_seq,
                event_id,
                timestamp,
                actor_id: event.actor_id,
                action: event.action,
                target: event.target,
                decision: event.decision,
                l0_redactions: event.l0_redactions,
                l1_redactions: event.l1_redactions,
                watchlist_hits: event.watchlist_hits,
                injection_verdict: event.injection_verdict,
                payload_sha256: event.payload_sha256,
                detail: event.detail,
                prev_hash,
                entry_hash,
                signature_b64,
                public_key_b64: pub_b64,
            })
        })
    }

    /// List the most recent `limit` signed receipts (newest first).
    pub fn list_recent(
        &self,
        limit: usize,
        actor_filter: Option<&str>,
    ) -> Result<Vec<SignedAuditReceipt>, StoreError> {
        let limit = limit.clamp(1, 500) as i64;
        self.sqlite.with_conn(|conn| {
            let mut out = Vec::new();
            if let Some(actor) = actor_filter.filter(|s| !s.trim().is_empty()) {
                let mut stmt = conn.prepare(
                    "SELECT seq, event_id, timestamp, actor_id, action, target, decision,
                            l0_redactions, l1_redactions, watchlist_hits, injection_verdict,
                            payload_sha256, detail, prev_hash, entry_hash, signature_b64, public_key_b64
                     FROM signed_audit_ledger
                     WHERE actor_id = ?1
                     ORDER BY seq DESC
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![actor, limit], map_receipt_row)?;
                for row in rows {
                    out.push(row?);
                }
            } else {
                let mut stmt = conn.prepare(
                    "SELECT seq, event_id, timestamp, actor_id, action, target, decision,
                            l0_redactions, l1_redactions, watchlist_hits, injection_verdict,
                            payload_sha256, detail, prev_hash, entry_hash, signature_b64, public_key_b64
                     FROM signed_audit_ledger
                     ORDER BY seq DESC
                     LIMIT ?1",
                )?;
                let rows = stmt.query_map(params![limit], map_receipt_row)?;
                for row in rows {
                    out.push(row?);
                }
            }
            Ok(out)
        })
    }

    /// Walk the entire `signed_audit_ledger` from sequence #1 to HEAD, verifying:
    /// 1. Monotonic unbroken sequence numbers (`1, 2, ..., N`),
    /// 2. `prev_hash` linkage from [`GENESIS_PREV_HASH`],
    /// 3. Recomputed canonical SHA-256 `entry_hash`,
    /// 4. Ed25519 signature authenticity against this ledger's public verifying key.
    pub fn verify_chain(&self) -> Result<AuditChainVerification, StoreError> {
        let pub_bytes = BASE64
            .decode(&self.public_key_b64)
            .map_err(|e| StoreError::Crypto(format!("invalid verifying key base64: {e}")))?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| StoreError::Crypto("verifying key must be 32 bytes".to_string()))?;
        let verifying_key = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|e| StoreError::Crypto(format!("invalid Ed25519 verifying key: {e}")))?;

        self.sqlite.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT seq, event_id, timestamp, actor_id, action, target, decision,
                        l0_redactions, l1_redactions, watchlist_hits, injection_verdict,
                        payload_sha256, detail, prev_hash, entry_hash, signature_b64, public_key_b64
                 FROM signed_audit_ledger
                 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([], map_receipt_row)?;

            let mut expected_prev = genesis_prev_hash();
            let mut total = 0usize;

            for (expected_seq, row_res) in (1i64..).zip(rows) {
                let r = row_res?;
                total += 1;

                if r.seq != expected_seq {
                    return Ok(AuditChainVerification {
                        verified: false,
                        total_entries: total,
                        head_hash: expected_prev,
                        public_key_b64: self.public_key_b64.clone(),
                        first_broken_seq: Some(r.seq),
                        failure_reason: Some(format!(
                            "sequence gap detected: expected seq {expected_seq}, found {}",
                            r.seq
                        )),
                    });
                }

                if r.prev_hash != expected_prev {
                    return Ok(AuditChainVerification {
                        verified: false,
                        total_entries: total,
                        head_hash: expected_prev.clone(),
                        public_key_b64: self.public_key_b64.clone(),
                        first_broken_seq: Some(r.seq),
                        failure_reason: Some(format!(
                            "prev_hash mismatch at seq {}: expected {expected_prev}, found {}",
                            r.seq, r.prev_hash
                        )),
                    });
                }

                let ev = AuditEventInput {
                    actor_id: r.actor_id.clone(),
                    action: r.action.clone(),
                    target: r.target.clone(),
                    decision: r.decision.clone(),
                    l0_redactions: r.l0_redactions,
                    l1_redactions: r.l1_redactions,
                    watchlist_hits: r.watchlist_hits,
                    injection_verdict: r.injection_verdict.clone(),
                    payload_sha256: r.payload_sha256.clone(),
                    detail: r.detail.clone(),
                };
                let recomputed =
                    compute_entry_hash(r.seq, &r.event_id, &r.timestamp, &ev, &r.prev_hash);
                if recomputed != r.entry_hash {
                    return Ok(AuditChainVerification {
                        verified: false,
                        total_entries: total,
                        head_hash: expected_prev,
                        public_key_b64: self.public_key_b64.clone(),
                        first_broken_seq: Some(r.seq),
                        failure_reason: Some(format!(
                            "entry_hash tamper detected at seq {}",
                            r.seq
                        )),
                    });
                }

                let sig_bytes = match BASE64.decode(&r.signature_b64) {
                    Ok(b) => b,
                    Err(e) => {
                        return Ok(AuditChainVerification {
                            verified: false,
                            total_entries: total,
                            head_hash: expected_prev,
                            public_key_b64: self.public_key_b64.clone(),
                            first_broken_seq: Some(r.seq),
                            failure_reason: Some(format!(
                                "invalid signature base64 at seq {}: {e}",
                                r.seq
                            )),
                        });
                    }
                };
                let sig_arr: [u8; 64] = match sig_bytes.try_into() {
                    Ok(a) => a,
                    Err(_) => {
                        return Ok(AuditChainVerification {
                            verified: false,
                            total_entries: total,
                            head_hash: expected_prev,
                            public_key_b64: self.public_key_b64.clone(),
                            first_broken_seq: Some(r.seq),
                            failure_reason: Some(format!(
                                "invalid signature length at seq {}",
                                r.seq
                            )),
                        });
                    }
                };
                let signature = Signature::from_bytes(&sig_arr);
                if verifying_key
                    .verify(r.entry_hash.as_bytes(), &signature)
                    .is_err()
                {
                    return Ok(AuditChainVerification {
                        verified: false,
                        total_entries: total,
                        head_hash: expected_prev,
                        public_key_b64: self.public_key_b64.clone(),
                        first_broken_seq: Some(r.seq),
                        failure_reason: Some(format!(
                            "Ed25519 signature verification failed at seq {}",
                            r.seq
                        )),
                    });
                }

                expected_prev = r.entry_hash;
            }

            Ok(AuditChainVerification {
                verified: true,
                total_entries: total,
                head_hash: expected_prev,
                public_key_b64: self.public_key_b64.clone(),
                first_broken_seq: None,
                failure_reason: None,
            })
        })
    }
}

fn compute_entry_hash(
    seq: i64,
    event_id: &str,
    timestamp: &str,
    event: &AuditEventInput,
    prev_hash: &str,
) -> String {
    let canonical = serde_json::json!({
        "seq": seq,
        "event_id": event_id,
        "timestamp": timestamp,
        "actor_id": event.actor_id,
        "action": event.action,
        "target": event.target,
        "decision": event.decision,
        "l0_redactions": event.l0_redactions,
        "l1_redactions": event.l1_redactions,
        "watchlist_hits": event.watchlist_hits,
        "injection_verdict": event.injection_verdict,
        "payload_sha256": event.payload_sha256,
        "detail": event.detail,
        "prev_hash": prev_hash,
    });
    let mut h = Sha256::new();
    h.update(canonical.to_string().as_bytes());
    hex::encode(h.finalize())
}

fn map_receipt_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SignedAuditReceipt> {
    Ok(SignedAuditReceipt {
        seq: row.get(0)?,
        event_id: row.get(1)?,
        timestamp: row.get(2)?,
        actor_id: row.get(3)?,
        action: row.get(4)?,
        target: row.get(5)?,
        decision: row.get(6)?,
        l0_redactions: row.get::<_, i64>(7)?.max(0) as usize,
        l1_redactions: row.get::<_, i64>(8)?.max(0) as usize,
        watchlist_hits: row.get::<_, i64>(9)?.max(0) as usize,
        injection_verdict: row.get(10)?,
        payload_sha256: row.get(11)?,
        detail: row.get(12)?,
        prev_hash: row.get(13)?,
        entry_hash: row.get(14)?,
        signature_b64: row.get(15)?,
        public_key_b64: row.get(16)?,
    })
}
