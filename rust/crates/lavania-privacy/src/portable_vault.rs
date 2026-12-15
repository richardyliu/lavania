//! Portable encrypted `.lavania-vault` archive (`LVVAULT1` binary format).
//!
//! Binary envelope (44-byte header + authenticated AES-256-GCM ciphertext):
//! ```text
//! LVVAULT1 (8B) || version (1B=1) || kdf_id (1B=1 scrypt) || n_log2 (1B)
//! || r (1B) || p (1B) || reserved (3B=0) || salt (16B) || nonce (12B)
//! || AES-256-GCM(key, nonce, gzip(tar(manifest.json + files)), aad=header)
//! ```
//!
//! Security invariants:
//! - Derived 256-bit key lives strictly inside [`Zeroizing<[u8; 32]>`].
//! - `env` and `.env` secret files (plus WAL/SHM/locks/screenshots/raw images)
//!   are strictly excluded from export and rejected if ever encountered inside
//!   an archive.
//! - Every header field, GCM authentication tag, anti-path-traversal rule, and
//!   per-file SHA-256 digest (compared in constant time via [`ConstantTimeEq`])
//!   is verified in memory BEFORE `target_root` is mutated on restore.
//! - Archive exports and restored files are written atomically with `0600`
//!   permissions (`0700` for directories) on Unix.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::Utc;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use scrypt::{scrypt, Params as ScryptParams};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tar::{Archive, Builder, EntryType, Header as TarHeader};
use tracing::info;
use zeroize::Zeroizing;

use crate::types::{PrivacyError, VaultArchiveReport};

/// 8-byte binary magic prefix identifying a Lavania Portable Vault v1 file.
pub const BUNDLE_MAGIC: &[u8; 8] = b"LVVAULT1";
/// Portable vault schema version.
pub const SCHEMA_VERSION: u8 = 1;
/// KDF identifier (`1` = scrypt).
pub const KDF_SCRYPT: u8 = 1;
/// Default scrypt log2(N) cost parameter (`N = 2^15 = 32768`).
pub const DEFAULT_SCRYPT_N_LOG2: u8 = 15;
/// Default scrypt block size parameter `r`.
pub const DEFAULT_SCRYPT_R: u8 = 8;
/// Default scrypt parallelization parameter `p`.
pub const DEFAULT_SCRYPT_P: u8 = 1;

const MIN_PASSPHRASE_LEN: usize = 8;
const MIN_SCRYPT_N_LOG2: u8 = 10;
const MAX_SCRYPT_N_LOG2: u8 = 20;
const MAX_SCRYPT_R: u8 = 32;
const MAX_SCRYPT_P: u8 = 16;

const HEADER_LEN: usize = 44;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

const EXCLUDED_FILENAMES: &[&str] = &[
    "env",
    ".env",
    ".pid",
    ".daemon.lock",
    ".wal-checkpoint.lock",
    ".agent-funding-usage.lock",
    "model-build.lock",
    "session-model.lock",
    "mobile-event-ingest.lock",
];

const EXCLUDED_SUFFIXES: &[&str] = &[
    ".pid",
    ".lock",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".heic",
    ".bmp",
    ".tiff",
    ".tif",
    ".gif",
    ".raw",
];

const EXCLUDED_DIR_NAMES: &[&str] = &[
    "screenshots",
    "capture-buffer",
    "models",
    "audio",
    "audio-recordings",
];

/// Manifest embedded as `manifest.json` inside every `.lavania-vault` archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultManifest {
    pub schema_version: u8,
    pub lavania_version: String,
    pub created_at: String,
    pub sha256_files: BTreeMap<String, String>,
    pub includes_vault_keys: bool,
    pub excluded_secrets: Vec<String>,
}

/// Export durable Lavania data under `data_root` into an encrypted `.lavania-vault`
/// archive at `out_path` using default scrypt parameters (`N=2^15, r=8, p=1`).
pub fn export_vault(
    data_root: &Path,
    out_path: &Path,
    passphrase: &str,
) -> Result<VaultArchiveReport, PrivacyError> {
    export_vault_with_scrypt_log2(data_root, out_path, passphrase, DEFAULT_SCRYPT_N_LOG2)
}

/// Export an encrypted `.lavania-vault` archive with an explicit scrypt `log2(N)` cost (`10..=20`).
pub fn export_vault_with_scrypt_log2(
    data_root: &Path,
    out_path: &Path,
    passphrase: &str,
    scrypt_n_log2: u8,
) -> Result<VaultArchiveReport, PrivacyError> {
    validate_export_passphrase(passphrase)?;
    if !(MIN_SCRYPT_N_LOG2..=MAX_SCRYPT_N_LOG2).contains(&scrypt_n_log2) {
        return Err(PrivacyError::InvalidInput(format!(
            "scrypt log2(N) must be between {MIN_SCRYPT_N_LOG2} and {MAX_SCRYPT_N_LOG2}"
        )));
    }
    if !data_root.is_dir() {
        return Err(PrivacyError::PortableVaultError(format!(
            "data_root is not an existing directory: {}",
            data_root.display()
        )));
    }
    if out_path.exists() && out_path.is_dir() {
        return Err(PrivacyError::InvalidInput(format!(
            "archive destination must be a file, not a directory: {}",
            out_path.display()
        )));
    }

    let (files_to_archive, excluded_secrets) = collect_export_files(data_root)?;

    let mut sha256_files = BTreeMap::new();
    for (arcname, data) in &files_to_archive {
        sha256_files.insert(arcname.clone(), sha256_hex(data));
    }

    let manifest = VaultManifest {
        schema_version: SCHEMA_VERSION,
        lavania_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: Utc::now().to_rfc3339(),
        sha256_files,
        includes_vault_keys: false,
        excluded_secrets: excluded_secrets.clone(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
        PrivacyError::PortableVaultError(format!("failed to serialize vault manifest: {e}"))
    })?;

    let tar_gz_bytes = pack_tar_gz(&manifest_bytes, &files_to_archive)?;

    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let header = encode_header(
        scrypt_n_log2,
        DEFAULT_SCRYPT_R,
        DEFAULT_SCRYPT_P,
        &salt,
        &nonce,
    );
    let key = derive_key(
        passphrase.as_bytes(),
        &salt,
        scrypt_n_log2,
        DEFAULT_SCRYPT_R,
        DEFAULT_SCRYPT_P,
    )?;

    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|e| {
        PrivacyError::PortableVaultError(format!("AES-256-GCM initialization failed: {e}"))
    })?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &tar_gz_bytes,
                aad: &header,
            },
        )
        .map_err(|_| {
            PrivacyError::PortableVaultError("AES-256-GCM encryption failed".to_string())
        })?;

    let mut envelope = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    envelope.extend_from_slice(&header);
    envelope.extend_from_slice(&ciphertext);

    atomic_write_private(out_path, &envelope)?;

    info!(
        file_count = files_to_archive.len(),
        total_bytes = envelope.len(),
        "exported encrypted portable vault"
    );

    Ok(VaultArchiveReport {
        archive_path: out_path.to_path_buf(),
        file_count: files_to_archive.len(),
        total_bytes: envelope.len() as u64,
        verified: true,
        excluded_secrets,
    })
}

/// Cryptographically verify a `.lavania-vault` archive in memory without mutating disk.
///
/// Validates header, scrypt parameter bounds, AES-256-GCM authentication tag,
/// safe tar member paths, `manifest.json` 1-to-1 membership, and every file's
/// SHA-256 digest in constant time.
pub fn verify_vault(
    archive_path: &Path,
    passphrase: &str,
) -> Result<VaultArchiveReport, PrivacyError> {
    let (manifest, extracted, envelope_len) =
        decrypt_and_validate_bundle(archive_path, passphrase)?;
    Ok(VaultArchiveReport {
        archive_path: archive_path.to_path_buf(),
        file_count: extracted.len(),
        total_bytes: envelope_len,
        verified: true,
        excluded_secrets: manifest.excluded_secrets,
    })
}

/// Verify every cryptographic and SHA-256 invariant of `archive_path` in memory,
/// then atomically restore its contents into `target_root` with `0700`/`0600` modes.
///
/// If verification fails for ANY reason (wrong passphrase, tampered byte, bad
/// SHA-256 digest, forbidden file, or path traversal), `target_root` is NEVER touched.
pub fn restore_vault(
    archive_path: &Path,
    target_root: &Path,
    passphrase: &str,
) -> Result<VaultArchiveReport, PrivacyError> {
    // 1. Full in-memory decryption, tar safety check, and SHA-256 verification BEFORE any disk write.
    let (manifest, extracted, envelope_len) =
        decrypt_and_validate_bundle(archive_path, passphrase)?;

    if target_root.exists() && !target_root.is_dir() {
        return Err(PrivacyError::PortableVaultError(format!(
            "target_root exists and is not a directory: {}",
            target_root.display()
        )));
    }

    ensure_private_dir(target_root)?;
    let canonical_root = fs::canonicalize(target_root)?;

    let mut restored_count = 0usize;
    for (arcname, data) in &extracted {
        // Never write serialized Keychain vault keys as plaintext files on disk.
        if arcname == "vault_keys.json" {
            continue;
        }
        let dest_path = safe_join_under_root(target_root, &canonical_root, arcname)?;
        if let Some(parent) = dest_path.parent() {
            ensure_private_tree(target_root, parent)?;
        }
        atomic_write_private(&dest_path, data)?;
        restored_count += 1;
    }

    info!(
        restored_files = restored_count,
        "restored encrypted portable vault"
    );

    Ok(VaultArchiveReport {
        archive_path: archive_path.to_path_buf(),
        file_count: restored_count,
        total_bytes: envelope_len,
        verified: true,
        excluded_secrets: manifest.excluded_secrets,
    })
}

fn validate_export_passphrase(passphrase: &str) -> Result<(), PrivacyError> {
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(PrivacyError::InvalidInput(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} characters long"
        )));
    }
    if passphrase.trim().is_empty() {
        return Err(PrivacyError::InvalidInput(
            "passphrase must not be blank or whitespace-only".to_string(),
        ));
    }
    Ok(())
}

fn validate_decrypt_passphrase(passphrase: &str) -> Result<(), PrivacyError> {
    if passphrase.is_empty() {
        return Err(PrivacyError::InvalidInput(
            "passphrase must not be empty".to_string(),
        ));
    }
    Ok(())
}

fn encode_header(
    n_log2: u8,
    r: u8,
    p: u8,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0..8].copy_from_slice(BUNDLE_MAGIC);
    header[8] = SCHEMA_VERSION;
    header[9] = KDF_SCRYPT;
    header[10] = n_log2;
    header[11] = r;
    header[12] = p;
    // header[13..16] reserved = 0
    header[16..32].copy_from_slice(salt);
    header[32..44].copy_from_slice(nonce);
    header
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    n_log2: u8,
    r: u8,
    p: u8,
) -> Result<Zeroizing<[u8; 32]>, PrivacyError> {
    let params = ScryptParams::new(n_log2, u32::from(r), u32::from(p), 32)
        .map_err(|e| PrivacyError::PortableVaultError(format!("invalid scrypt parameters: {e}")))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt(passphrase, salt, &params, &mut key[..]).map_err(|e| {
        PrivacyError::PortableVaultError(format!("scrypt key derivation failed: {e}"))
    })?;
    Ok(key)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

type ArchiveEntries = BTreeMap<String, Vec<u8>>;
type CollectedExport = (ArchiveEntries, Vec<String>);
type ValidatedBundle = (VaultManifest, ArchiveEntries, u64);

fn collect_export_files(data_root: &Path) -> Result<CollectedExport, PrivacyError> {
    let mut files = BTreeMap::new();
    let mut excluded_secrets = BTreeSet::new();
    excluded_secrets.insert("env".to_string());

    // Record presence of `.env` as explicitly excluded if present on disk.
    if data_root.join(".env").exists() {
        excluded_secrets.insert(".env".to_string());
    }

    // 1. Durable top-level files (never follow symlinks, never archive env/.env).
    for filename in ["HUMAN.md", "config.toml", "index.db", "lavania.db"] {
        let candidate = data_root.join(filename);
        if is_regular_non_symlink(&candidate) {
            files.insert(filename.to_string(), fs::read(&candidate)?);
        }
    }

    // 2. Durable subtrees (`memory/**`, `playbooks/**`).
    for subdir in ["memory", "playbooks"] {
        let sub_root = data_root.join(subdir);
        if !is_dir_non_symlink(&sub_root) {
            continue;
        }
        collect_subtree(&sub_root, subdir, &mut files, &mut excluded_secrets)?;
    }

    Ok((files, excluded_secrets.into_iter().collect()))
}

fn collect_subtree(
    dir: &Path,
    prefix: &str,
    files: &mut BTreeMap<String, Vec<u8>>,
    excluded_secrets: &mut BTreeSet<String>,
) -> Result<(), PrivacyError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        let arcname = format!("{prefix}/{name}");
        let parts: Vec<&str> = arcname.split('/').collect();

        if meta.is_dir() {
            if EXCLUDED_DIR_NAMES
                .iter()
                .any(|&d| d.eq_ignore_ascii_case(name))
            {
                continue;
            }
            collect_subtree(&path, &arcname, files, excluded_secrets)?;
        } else if meta.is_file() {
            let lower_name = name.to_ascii_lowercase();
            if lower_name == "env" || lower_name == ".env" {
                excluded_secrets.insert(arcname);
                continue;
            }
            if is_excluded_relpath(&parts) {
                continue;
            }
            files.insert(arcname, fs::read(&path)?);
        }
    }
    Ok(())
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn is_dir_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

fn is_excluded_relpath(parts: &[&str]) -> bool {
    if parts.is_empty() {
        return true;
    }
    let lowered: Vec<String> = parts.iter().map(|p| p.to_ascii_lowercase()).collect();
    if lowered.len() >= 2 && lowered[0] == "captures" && lowered[1] == "images" {
        return true;
    }
    for dir in &lowered[..lowered.len() - 1] {
        if EXCLUDED_DIR_NAMES.iter().any(|&d| d == dir) {
            return true;
        }
    }
    let filename = &lowered[lowered.len() - 1];
    if EXCLUDED_FILENAMES.iter().any(|&f| f == filename) {
        return true;
    }
    EXCLUDED_SUFFIXES.iter().any(|&s| filename.ends_with(s))
}

fn validate_archive_member_path(name: &str) -> Result<String, PrivacyError> {
    if name.is_empty() || name.contains('\0') || name.contains('\\') || name.starts_with('/') {
        return Err(PrivacyError::PortableVaultError(format!(
            "unsafe archive member path rejected: {name:?}"
        )));
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts.is_empty() {
        return Err(PrivacyError::PortableVaultError(
            "empty archive member path".to_string(),
        ));
    }
    for &part in &parts {
        if part.is_empty() || part == "." || part == ".." || part.contains(':') {
            return Err(PrivacyError::PortableVaultError(format!(
                "path traversal archive member rejected: {name:?}"
            )));
        }
    }
    let normalized = parts.join("/");
    if normalized != "manifest.json"
        && normalized != "vault_keys.json"
        && is_excluded_relpath(&parts)
    {
        return Err(PrivacyError::PortableVaultError(format!(
            "archive contains forbidden secret or transient file: {normalized:?}"
        )));
    }
    Ok(normalized)
}

fn pack_tar_gz(
    manifest_bytes: &[u8],
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, PrivacyError> {
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = Builder::new(gz);
    let now_ts = Utc::now().timestamp().max(0) as u64;

    append_tar_entry(&mut builder, "manifest.json", manifest_bytes, now_ts)?;
    for (arcname, data) in files {
        append_tar_entry(&mut builder, arcname, data, now_ts)?;
    }

    let gz = builder.into_inner().map_err(|e| {
        PrivacyError::PortableVaultError(format!("failed finalizing tar archive: {e}"))
    })?;
    gz.finish().map_err(|e| {
        PrivacyError::PortableVaultError(format!("failed finalizing gzip stream: {e}"))
    })
}

fn append_tar_entry<W: Write>(
    builder: &mut Builder<W>,
    arcname: &str,
    data: &[u8],
    mtime: u64,
) -> Result<(), PrivacyError> {
    let mut header = TarHeader::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_mtime(mtime);
    header.set_uid(0);
    header.set_gid(0);
    header.set_entry_type(EntryType::Regular);
    builder
        .append_data(&mut header, arcname, Cursor::new(data))
        .map_err(|e| {
            PrivacyError::PortableVaultError(format!("failed adding {arcname} to tar archive: {e}"))
        })
}

fn decrypt_and_validate_bundle(
    archive_path: &Path,
    passphrase: &str,
) -> Result<ValidatedBundle, PrivacyError> {
    validate_decrypt_passphrase(passphrase)?;
    if !archive_path.is_file() {
        return Err(PrivacyError::PortableVaultError(format!(
            "vault archive not found: {}",
            archive_path.display()
        )));
    }

    let raw = fs::read(archive_path)?;
    if raw.len() < HEADER_LEN + GCM_TAG_LEN {
        return Err(PrivacyError::PortableVaultError(
            "vault archive is truncated or corrupted".to_string(),
        ));
    }

    let header = &raw[..HEADER_LEN];
    let ciphertext = &raw[HEADER_LEN..];

    if &header[0..8] != BUNDLE_MAGIC {
        return Err(PrivacyError::PortableVaultError(
            "invalid vault magic header; expected LVVAULT1".to_string(),
        ));
    }
    let version = header[8];
    let kdf_id = header[9];
    let n_log2 = header[10];
    let r = header[11];
    let p = header[12];
    let reserved = &header[13..16];

    if version != SCHEMA_VERSION {
        return Err(PrivacyError::PortableVaultError(format!(
            "unsupported vault schema version: {version}"
        )));
    }
    if kdf_id != KDF_SCRYPT || reserved != [0u8; 3] {
        return Err(PrivacyError::PortableVaultError(
            "unsupported or corrupted vault KDF header".to_string(),
        ));
    }
    if !(MIN_SCRYPT_N_LOG2..=MAX_SCRYPT_N_LOG2).contains(&n_log2)
        || !(1..=MAX_SCRYPT_R).contains(&r)
        || !(1..=MAX_SCRYPT_P).contains(&p)
    {
        return Err(PrivacyError::PortableVaultError(
            "vault KDF parameters are outside safe bounds".to_string(),
        ));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&header[16..32]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&header[32..44]);

    let key = derive_key(passphrase.as_bytes(), &salt, n_log2, r, p)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|e| {
        PrivacyError::PortableVaultError(format!("AES-256-GCM initialization failed: {e}"))
    })?;

    let tar_gz_bytes = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| {
            PrivacyError::PortableVaultError(
                "vault authentication failed: wrong passphrase or tampered archive".to_string(),
            )
        })?;

    let mut extracted = BTreeMap::new();
    let gz = GzDecoder::new(Cursor::new(tar_gz_bytes));
    let mut archive = Archive::new(gz);
    let entries = archive.entries().map_err(|e| {
        PrivacyError::PortableVaultError(format!("decrypted payload is not a valid tar.gz: {e}"))
    })?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| {
            PrivacyError::PortableVaultError(format!("corrupted tar entry in vault: {e}"))
        })?;
        let entry_type = entry.header().entry_type();
        let path_bytes = entry.path_bytes();
        let raw_name = std::str::from_utf8(&path_bytes).map_err(|_| {
            PrivacyError::PortableVaultError("archive member path is not valid UTF-8".to_string())
        })?;
        let normalized = validate_archive_member_path(raw_name)?;

        if entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
            return Err(PrivacyError::PortableVaultError(format!(
                "non-regular archive member rejected: {normalized:?}"
            )));
        }
        if extracted.contains_key(&normalized) {
            return Err(PrivacyError::PortableVaultError(format!(
                "duplicate archive member detected: {normalized:?}"
            )));
        }

        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).map_err(|e| {
            PrivacyError::PortableVaultError(format!(
                "failed reading archive member {normalized:?}: {e}"
            ))
        })?;
        extracted.insert(normalized, buf);
    }

    let manifest_raw = extracted.remove("manifest.json").ok_or_else(|| {
        PrivacyError::PortableVaultError("vault archive is missing manifest.json".to_string())
    })?;
    let manifest: VaultManifest = serde_json::from_slice(&manifest_raw).map_err(|e| {
        PrivacyError::PortableVaultError(format!("vault manifest.json is invalid JSON: {e}"))
    })?;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(PrivacyError::PortableVaultError(format!(
            "unsupported manifest schema_version: {}",
            manifest.schema_version
        )));
    }

    // Verify 1-to-1 membership between manifest.sha256_files and extracted entries.
    let expected_keys: BTreeSet<&String> = manifest.sha256_files.keys().collect();
    let actual_keys: BTreeSet<&String> = extracted.keys().collect();
    if expected_keys != actual_keys {
        return Err(PrivacyError::PortableVaultError(
            "vault manifest file list does not match archive contents".to_string(),
        ));
    }

    // Verify EVERY file's SHA-256 digest using constant-time byte equality.
    for (arcname, expected_hex) in &manifest.sha256_files {
        validate_archive_member_path(arcname)?;
        let expected_bytes = hex::decode(expected_hex).map_err(|_| {
            PrivacyError::PortableVaultError(format!(
                "invalid hex SHA-256 digest in manifest for {arcname}"
            ))
        })?;
        let actual_digest = Sha256::digest(&extracted[arcname]);
        if expected_bytes.len() != actual_digest.len()
            || !bool::from(actual_digest.as_slice().ct_eq(expected_bytes.as_slice()))
        {
            return Err(PrivacyError::PortableVaultError(format!(
                "SHA-256 integrity mismatch for archived file: {arcname}"
            )));
        }
    }

    Ok((manifest, extracted, raw.len() as u64))
}

fn safe_join_under_root(
    target_root: &Path,
    canonical_root: &Path,
    arcname: &str,
) -> Result<PathBuf, PrivacyError> {
    let mut joined = target_root.to_path_buf();
    for part in arcname.split('/') {
        let p = Path::new(part);
        let mut comps = p.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => joined.push(part),
            _ => {
                return Err(PrivacyError::PortableVaultError(format!(
                    "unsafe restore path component in {arcname:?}"
                )));
            }
        }
    }

    // Verify none of the existing ancestors escape `canonical_root` via symlinks.
    let mut cursor = canonical_root.to_path_buf();
    for part in arcname.split('/') {
        cursor.push(part);
        if fs::symlink_metadata(&cursor)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(PrivacyError::PortableVaultError(format!(
                "refusing to overwrite symlink during restore: {}",
                cursor.display()
            )));
        }
    }
    Ok(joined)
}

fn ensure_private_dir(dir: &Path) -> Result<(), PrivacyError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn ensure_private_tree(root: &Path, target: &Path) -> Result<(), PrivacyError> {
    ensure_private_dir(root)?;
    if let Ok(rel) = target.strip_prefix(root) {
        let mut current = root.to_path_buf();
        for comp in rel.components() {
            if let Component::Normal(part) = comp {
                current.push(part);
                ensure_private_dir(&current)?;
            }
        }
    } else {
        ensure_private_dir(target)?;
    }
    Ok(())
}

/// Atomically write `data` to `destination` with `0600` permissions on Unix.
pub(crate) fn atomic_write_private(destination: &Path, data: &[u8]) -> Result<(), PrivacyError> {
    if let Some(parent) = destination.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = destination
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault");

    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let part_path = parent.join(format!(".{file_name}.{}.part", hex::encode(rand_suffix)));

    let write_result = (|| -> Result<(), PrivacyError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&part_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&part_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&part_path, destination)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(destination, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&part_path);
    }
    write_result
}
