//! Layer 2 (L2) reversible AES-256-GCM + HMAC-SHA256 `PseudonymVault`.
//!
//! Security invariants:
//! - Encryption and HMAC keys live strictly inside [`Zeroizing<[u8; 32]>`] so
//!   key material is deterministically wiped on drop.
//! - Keys, plaintext PII, and decryption outputs are never logged or included
//!   in [`fmt::Debug`] representations.
//! - Identical normalized `(entity_type, raw)` inputs map deterministically to
//!   the same `[ENTITY_N]` placeholder via an HMAC-SHA256 blind index.
//! - Each stored ciphertext uses AES-256-GCM with a fresh 96-bit [`OsRng`]
//!   nonce and AAD binding the ciphertext to its placeholder and entity type.
//! - L0 hard secrets are strictly rejected from entering the reversible vault.

use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::debug;
use zeroize::Zeroizing;

use crate::scrub::is_l0_hard_secret;
use crate::types::PrivacyError;

type HmacSha256 = Hmac<Sha256>;

/// Key purpose identifier for the AES-256-GCM vault encryption key.
pub const VAULT_ENC_KEY_PURPOSE: &str = "lavania.vault.aes256_gcm_key";
/// Key purpose identifier for the HMAC-SHA256 blind-index key.
pub const VAULT_HMAC_KEY_PURPOSE: &str = "lavania.vault.hmac_sha256_key";
/// Irreversible placeholder replacement mask for external/MCP exports.
pub const IRREVERSIBLE_REDACTED_MASK: &str = "[REDACTED]";

static PLACEHOLDER_RE: OnceLock<Regex> = OnceLock::new();

pub(crate) fn placeholder_regex() -> &'static Regex {
    PLACEHOLDER_RE.get_or_init(|| {
        Regex::new(r"\[[A-Z][A-Z0-9]*_\d+\]").expect("static placeholder regex must compile")
    })
}

/// Pluggable 256-bit key provider for [`PseudonymVault`].
pub trait KeyProvider: Send + Sync {
    /// Retrieve or provision a 32-byte key for `purpose`, wrapped in [`Zeroizing`].
    fn get_or_create_key(&self, purpose: &str) -> Result<Zeroizing<[u8; 32]>, PrivacyError>;
}

/// Thread-safe in-memory [`KeyProvider`] for deterministic tests and ephemeral vaults.
pub struct InMemoryKeyProvider {
    keys: Mutex<HashMap<String, Zeroizing<[u8; 32]>>>,
    seed: Option<Zeroizing<[u8; 32]>>,
}

impl Default for InMemoryKeyProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryKeyProvider {
    /// Create an empty in-memory key provider that generates random keys via [`OsRng`].
    pub fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            seed: None,
        }
    }

    /// Create a deterministic in-memory key provider deriving per-purpose keys from `seed`.
    pub fn with_deterministic_seed(seed: [u8; 32]) -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            seed: Some(Zeroizing::new(seed)),
        }
    }

    /// Explicitly insert a 32-byte key for `purpose`.
    pub fn set_key(&self, purpose: &str, key: [u8; 32]) {
        let mut guard = self.keys.lock();
        guard.insert(purpose.to_string(), Zeroizing::new(key));
    }
}

impl fmt::Debug for InMemoryKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.keys.lock().len();
        f.debug_struct("InMemoryKeyProvider")
            .field("stored_key_count", &count)
            .field("deterministic", &self.seed.is_some())
            .finish()
    }
}

impl KeyProvider for InMemoryKeyProvider {
    fn get_or_create_key(&self, purpose: &str) -> Result<Zeroizing<[u8; 32]>, PrivacyError> {
        if purpose.trim().is_empty() {
            return Err(PrivacyError::InvalidInput(
                "key purpose must not be empty".to_string(),
            ));
        }
        let mut guard = self.keys.lock();
        if let Some(existing) = guard.get(purpose) {
            return Ok(Zeroizing::new(**existing));
        }

        let mut raw = Zeroizing::new([0u8; 32]);
        if let Some(seed) = &self.seed {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(&seed[..])
                .map_err(|e| PrivacyError::VaultError(format!("HMAC init failed: {e}")))?;
            mac.update(purpose.as_bytes());
            let derived = mac.finalize().into_bytes();
            raw.copy_from_slice(&derived);
        } else {
            OsRng.fill_bytes(&mut raw[..]);
        }

        guard.insert(purpose.to_string(), Zeroizing::new(*raw));
        Ok(raw)
    }
}

/// macOS Keychain-backed [`KeyProvider`] using `/usr/bin/security`.
///
/// Key material is exchanged via stdin (`security -i`) on writes and parsed
/// into [`Zeroizing`] buffers on reads; raw keys are never logged.
#[derive(Debug, Clone)]
pub struct MacOsKeychainProvider {
    service: String,
}

impl Default for MacOsKeychainProvider {
    fn default() -> Self {
        Self::new("com.lavania.vault")
    }
}

impl MacOsKeychainProvider {
    /// Construct a Keychain provider scoped to `service` (e.g. `"com.lavania.vault"`).
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Return the configured Keychain service name.
    pub fn service(&self) -> &str {
        &self.service
    }

    fn validate_identifier(label: &str, value: &str) -> Result<(), PrivacyError> {
        if value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(PrivacyError::InvalidInput(format!(
                "invalid keychain {label}: must be non-empty ASCII [A-Za-z0-9._-]"
            )));
        }
        Ok(())
    }
}

impl KeyProvider for MacOsKeychainProvider {
    fn get_or_create_key(&self, purpose: &str) -> Result<Zeroizing<[u8; 32]>, PrivacyError> {
        Self::validate_identifier("service", &self.service)?;
        Self::validate_identifier("purpose", purpose)?;

        #[cfg(target_os = "macos")]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};

            let read_out = Command::new("/usr/bin/security")
                .args([
                    "find-generic-password",
                    "-s",
                    &self.service,
                    "-a",
                    purpose,
                    "-w",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output()
                .map_err(|e| {
                    PrivacyError::VaultError(format!("failed to invoke macOS security CLI: {e}"))
                })?;

            if read_out.status.success() {
                let encoded = Zeroizing::new(String::from_utf8(read_out.stdout).map_err(|_| {
                    PrivacyError::VaultError("keychain entry is not valid UTF-8".to_string())
                })?);
                let trimmed = encoded.trim();
                let decoded = Zeroizing::new(BASE64.decode(trimmed).map_err(|_| {
                    PrivacyError::VaultError("keychain entry is not valid base64".to_string())
                })?);
                if decoded.len() != 32 {
                    return Err(PrivacyError::VaultError(
                        "keychain entry has unexpected key length".to_string(),
                    ));
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&decoded);
                return Ok(key);
            }

            // Provision a fresh 256-bit key and write via `security -i` stdin so the
            // encoded key never appears in process command-line arguments.
            let mut key = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut key[..]);
            let encoded = Zeroizing::new(BASE64.encode(&key[..]));

            let mut child = Command::new("/usr/bin/security")
                .arg("-i")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| {
                    PrivacyError::VaultError(format!("failed to spawn macOS security CLI: {e}"))
                })?;

            if let Some(mut stdin) = child.stdin.take() {
                let cmd = Zeroizing::new(format!(
                    "add-generic-password -U -s {} -a {} -w {}\n",
                    self.service, purpose, *encoded
                ));
                stdin.write_all(cmd.as_bytes()).map_err(|e| {
                    PrivacyError::VaultError(format!("failed writing to macOS security CLI: {e}"))
                })?;
            }

            let status = child.wait().map_err(|e| {
                PrivacyError::VaultError(format!("failed waiting for macOS security CLI: {e}"))
            })?;
            if !status.success() {
                return Err(PrivacyError::VaultError(
                    "macOS Keychain rejected key storage".to_string(),
                ));
            }
            Ok(key)
        }

        #[cfg(not(target_os = "macos"))]
        {
            Err(PrivacyError::VaultError(
                "macOS Keychain provider is only supported on macOS".to_string(),
            ))
        }
    }
}

/// Encrypted vault entry suitable for durable SQLite persistence.
///
/// Contains zero plaintext PII: only the deterministic placeholder, entity
/// category, HMAC-SHA256 blind index, and AES-256-GCM nonce + ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVaultRow {
    pub placeholder: String,
    pub entity_type: String,
    pub blind_index: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub created_at: String,
}

#[derive(Default)]
struct VaultState {
    by_blind_index: HashMap<String, EncryptedVaultRow>,
    by_placeholder: HashMap<String, EncryptedVaultRow>,
    counters: HashMap<String, u64>,
}

/// Reversible L2 pseudonymization vault backed by AES-256-GCM and HMAC-SHA256.
pub struct PseudonymVault {
    enc_key: Zeroizing<[u8; 32]>,
    hmac_key: Zeroizing<[u8; 32]>,
    map_id: String,
    state: RwLock<VaultState>,
}

impl fmt::Debug for PseudonymVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PseudonymVault")
            .field("map_id", &self.map_id)
            .field("entry_count", &self.entry_count())
            .finish()
    }
}

impl PseudonymVault {
    /// Initialize a [`PseudonymVault`] using `provider` to obtain 256-bit AES and HMAC keys.
    pub fn new(provider: &dyn KeyProvider) -> Result<Self, PrivacyError> {
        let enc_key = provider.get_or_create_key(VAULT_ENC_KEY_PURPOSE)?;
        let hmac_key = provider.get_or_create_key(VAULT_HMAC_KEY_PURPOSE)?;

        let mut id_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut id_bytes);
        let map_id = format!("vault-{}", hex::encode(id_bytes));

        Ok(Self {
            enc_key,
            hmac_key,
            map_id,
            state: RwLock::new(VaultState::default()),
        })
    }

    /// Convenience constructor backed by a fresh [`InMemoryKeyProvider`].
    pub fn in_memory() -> Result<Self, PrivacyError> {
        let provider = InMemoryKeyProvider::new();
        Self::new(&provider)
    }

    /// Return this vault instance's identifier (safe for metadata / audit correlation).
    pub fn map_id(&self) -> &str {
        &self.map_id
    }

    /// Return the total number of distinct pseudonymized entries stored in this vault.
    pub fn entry_count(&self) -> usize {
        self.state.read().by_placeholder.len()
    }

    /// Purge all pseudonym mappings currently held in memory and return how many were removed.
    pub fn purge(&self) -> usize {
        let mut st = self.state.write();
        let removed = st.by_placeholder.len();
        st.by_blind_index.clear();
        st.by_placeholder.clear();
        st.counters.clear();
        removed
    }

    /// Deterministically map `raw` of category `entity_type` to a stable
    /// `[CATEGORY_N]` placeholder, encrypting `raw` under AES-256-GCM.
    pub fn pseudonymize(&self, raw: &str, entity_type: &str) -> Result<String, PrivacyError> {
        if raw.trim().is_empty() {
            return Err(PrivacyError::InvalidInput(
                "cannot pseudonymize empty text".to_string(),
            ));
        }
        if is_l0_hard_secret(raw) {
            return Err(PrivacyError::VaultError(
                "L0 hard secrets must never enter the reversible pseudonym vault".to_string(),
            ));
        }

        let norm_type = normalize_entity_type(entity_type)?;
        let blind_index = self.compute_blind_index(&norm_type, raw)?;

        {
            let guard = self.state.read();
            if let Some(existing) = guard.by_blind_index.get(&blind_index) {
                return Ok(existing.placeholder.clone());
            }
        }

        let mut guard = self.state.write();
        if let Some(existing) = guard.by_blind_index.get(&blind_index) {
            return Ok(existing.placeholder.clone());
        }

        let next_num = {
            let counter = guard.counters.entry(norm_type.clone()).or_insert(0);
            *counter += 1;
            *counter
        };
        let placeholder = format!("[{norm_type}_{next_num}]");

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(&self.enc_key[..])
            .map_err(|e| PrivacyError::VaultError(format!("AES-256-GCM init failed: {e}")))?;
        let aad = format!("{placeholder}|{norm_type}");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: raw.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| PrivacyError::VaultError("AES-256-GCM encryption failed".to_string()))?;

        let row = EncryptedVaultRow {
            placeholder: placeholder.clone(),
            entity_type: norm_type,
            blind_index: blind_index.clone(),
            nonce_b64: BASE64.encode(nonce_bytes),
            ciphertext_b64: BASE64.encode(ciphertext),
            created_at: Utc::now().to_rfc3339(),
        };

        guard.by_blind_index.insert(blind_index, row.clone());
        guard.by_placeholder.insert(placeholder.clone(), row);
        debug!(vault_map_id = %self.map_id, entry_count = guard.by_placeholder.len(), "stored pseudonym vault entry");
        Ok(placeholder)
    }

    /// Rehydrate any `[CATEGORY_N]` placeholders present in `text` back to their
    /// original local values. Unknown placeholders are preserved verbatim.
    pub fn rehydrate(&self, text: &str) -> Result<String, PrivacyError> {
        if text.is_empty() {
            return Ok(String::new());
        }

        let rx = placeholder_regex();
        if !rx.is_match(text) {
            return Ok(text.to_string());
        }

        let cipher = Aes256Gcm::new_from_slice(&self.enc_key[..])
            .map_err(|e| PrivacyError::VaultError(format!("AES-256-GCM init failed: {e}")))?;

        let guard = self.state.read();
        let mut out = String::with_capacity(text.len());
        let mut last_end = 0usize;

        for m in rx.find_iter(text) {
            out.push_str(&text[last_end..m.start()]);
            let token = m.as_str();
            if let Some(row) = guard.by_placeholder.get(token) {
                let decrypted = decrypt_row(&cipher, row)?;
                out.push_str(&decrypted);
            } else {
                out.push_str(token);
            }
            last_end = m.end();
        }
        out.push_str(&text[last_end..]);
        Ok(out)
    }

    /// Irreversibly replace all vault `[CATEGORY_N]` placeholders with `[REDACTED]`.
    pub fn redact_irreversible(&self, text: &str) -> String {
        redact_placeholders_irreversible(text)
    }

    /// Export all encrypted vault rows (ordered deterministically by placeholder)
    /// for SQLite persistence.
    pub fn export_rows(&self) -> Vec<EncryptedVaultRow> {
        let guard = self.state.read();
        let mut rows: Vec<EncryptedVaultRow> = guard.by_placeholder.values().cloned().collect();
        rows.sort_by(|a, b| a.placeholder.cmp(&b.placeholder));
        rows
    }

    /// Import previously persisted [`EncryptedVaultRow`] records into this vault.
    ///
    /// Validates nonce/ciphertext encoding and advances category counters so
    /// future allocations never collide with imported placeholders.
    pub fn import_rows(&self, rows: &[EncryptedVaultRow]) -> Result<usize, PrivacyError> {
        let mut guard = self.state.write();
        let mut imported = 0usize;

        for row in rows {
            if !placeholder_regex().is_match(&row.placeholder) {
                return Err(PrivacyError::InvalidInput(format!(
                    "invalid vault placeholder format: {}",
                    row.placeholder
                )));
            }
            let nonce = BASE64.decode(&row.nonce_b64).map_err(|_| {
                PrivacyError::VaultError("invalid base64 nonce in vault row".into())
            })?;
            if nonce.len() != 12 {
                return Err(PrivacyError::VaultError(
                    "vault row nonce must be 12 bytes".into(),
                ));
            }
            let ct = BASE64.decode(&row.ciphertext_b64).map_err(|_| {
                PrivacyError::VaultError("invalid base64 ciphertext in vault row".into())
            })?;
            if ct.len() < 16 {
                return Err(PrivacyError::VaultError(
                    "vault row ciphertext shorter than GCM tag".into(),
                ));
            }

            let norm_type = normalize_entity_type(&row.entity_type)?;
            if let Some(num) = parse_placeholder_number(&row.placeholder) {
                let entry = guard.counters.entry(norm_type).or_insert(0);
                if num > *entry {
                    *entry = num;
                }
            }

            guard
                .by_blind_index
                .insert(row.blind_index.clone(), row.clone());
            guard
                .by_placeholder
                .insert(row.placeholder.clone(), row.clone());
            imported += 1;
        }
        Ok(imported)
    }

    fn compute_blind_index(&self, norm_type: &str, raw: &str) -> Result<String, PrivacyError> {
        let normalized_raw = normalize_entity_text(raw);
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.hmac_key[..])
            .map_err(|e| PrivacyError::VaultError(format!("HMAC init failed: {e}")))?;
        mac.update(norm_type.as_bytes());
        mac.update(b":");
        mac.update(normalized_raw.as_bytes());
        Ok(hex::encode(mac.finalize().into_bytes()))
    }
}

/// Replace all `[CATEGORY_N]` pseudonym placeholders with `[REDACTED]`.
pub fn redact_placeholders_irreversible(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    placeholder_regex()
        .replace_all(text, IRREVERSIBLE_REDACTED_MASK)
        .into_owned()
}

fn decrypt_row(
    cipher: &Aes256Gcm,
    row: &EncryptedVaultRow,
) -> Result<Zeroizing<String>, PrivacyError> {
    let nonce_bytes = BASE64
        .decode(&row.nonce_b64)
        .map_err(|_| PrivacyError::VaultError("corrupted base64 nonce in vault row".into()))?;
    if nonce_bytes.len() != 12 {
        return Err(PrivacyError::VaultError(
            "corrupted nonce length in vault row".into(),
        ));
    }
    let ct_bytes = BASE64
        .decode(&row.ciphertext_b64)
        .map_err(|_| PrivacyError::VaultError("corrupted base64 ciphertext in vault row".into()))?;

    let aad = format!("{}|{}", row.placeholder, row.entity_type);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct_bytes,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                PrivacyError::VaultError(
                    "AES-256-GCM decryption failed (wrong key or tampered vault entry)".into(),
                )
            })?,
    );

    let utf8 = String::from_utf8(plaintext.to_vec())
        .map_err(|_| PrivacyError::VaultError("decrypted vault entry is not valid UTF-8".into()))?;
    Ok(Zeroizing::new(utf8))
}

fn normalize_entity_text(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn normalize_entity_type(entity_type: &str) -> Result<String, PrivacyError> {
    let cleaned: String = entity_type
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() || !cleaned.as_bytes()[0].is_ascii_alphabetic() {
        return Err(PrivacyError::InvalidInput(format!(
            "invalid entity_type for pseudonymization: {entity_type:?}"
        )));
    }
    Ok(cleaned)
}

fn parse_placeholder_number(placeholder: &str) -> Option<u64> {
    let inner = placeholder.strip_prefix('[')?.strip_suffix(']')?;
    let (_, num_str) = inner.rsplit_once('_')?;
    num_str.parse::<u64>().ok()
}
