"""Portable encrypted ``.lavania-vault`` archive and USB-friendly folder export.

Provides Mac-to-Mac sovereign portability for a user's personal database,
durable memory, configuration, and Keychain-backed ``pseudonym_vault`` keys:

- **Encrypted Portable Vault (``.lavania-vault``, Schema v1)**:
  - Binary envelope:
    ``LVVAULT1`` (8B magic) || version(1B) || kdf_id(1B) || scrypt_n_log2(1B)
    || scrypt_r(1B) || scrypt_p(1B) || reserved(3B) || salt(16B) || nonce(12B)
    || AES-256-GCM(key, nonce, tar.gz payload, aad=header)
  - Key derivation uses ``Scrypt`` (default ``N=2**15, r=8, p=1, length=32``).
  - SQLite ``index.db`` is snapshotted via online ``src_conn.backup(dst_conn)``
    into an isolated ``0700`` temporary file (never copying a live WAL file).
  - Keychain ``lavania.vault.fernet_key`` and ``lavania.vault.hmac_key`` are
    packaged inside ``vault_keys.json`` strictly in memory and never written
    unencrypted to disk.
  - Hard secrets and transient runtime files (``env``, ``*.pid``, ``*.lock``,
    ``.daemon.lock``, ``screenshots/``, ``captures/images/``, raw images) are
    strictly excluded.
  - All verification (header, GCM authentication tag, anti-path-traversal tar
    checks, and per-file SHA-256 checksums against ``manifest.json``) completes
    before any target directory or secret store is mutated.

- **Readable Folder Export**:
  - Produces a browsable folder with L0+L2 redacted ``HUMAN.md``,
    ``memory/**/*.md``, ``model-snapshot.json``, shareable
    ``.lavania-playbook.json`` files, and an English ``README.txt``.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import struct
import tarfile
import tempfile
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .. import __version__, paths
from ..logger import get
from ..model.snapshot import build_snapshot
from ..platform import MemorySecretStore, PlatformNotSupportedError, get_secret_store
from ..playbooks import store as playbooks_store
from ..privacy import scrub
from ..privacy.vault import (
    VAULT_FERNET_KEY_NAME,
    VAULT_HMAC_KEY_NAME,
    PseudonymVault,
    SecretStoreLike,
    VaultError,
    VaultKeyError,
)

logger = get("lavania.portability.vault_bundle")

BUNDLE_MAGIC = b"LVVAULT1"
SCHEMA_VERSION = 1
MIN_PASSPHRASE_LENGTH = 8

_KDF_SCRYPT = 1
DEFAULT_SCRYPT_N_LOG2 = 15  # N = 2**15 = 32,768
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
_MIN_SCRYPT_N_LOG2 = 10
_MAX_SCRYPT_N_LOG2 = 20
_MAX_SCRYPT_R = 32
_MAX_SCRYPT_P = 16

_KEY_LEN = 32
_SALT_LEN = 16
_NONCE_LEN = 12
_GCM_TAG_LEN = 16

# 8s magic + B version + B kdf + B n_log2 + B r + B p + 3s reserved + 16s salt + 12s nonce = 44 bytes
_HEADER_FMT = "!8sBBBBB3s16s12s"
_HEADER_LEN = struct.calcsize(_HEADER_FMT)
_HEADER_RESERVED = b"\x00\x00\x00"

_PRIVATE_DIR_MODE = 0o700
_PRIVATE_FILE_MODE = 0o600

_EXCLUDED_FILENAMES: frozenset[str] = frozenset(
    {
        "env",
        ".env",
        ".pid",
        ".daemon.lock",
        ".wal-checkpoint.lock",
        ".agent-funding-usage.lock",
        "model-build.lock",
        "session-model.lock",
        "mobile-event-ingest.lock",
    }
)
_EXCLUDED_SUFFIXES: tuple[str, ...] = (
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
)
_EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        "screenshots",
        "capture-buffer",
    }
)
_EXCLUDED_PATH_PREFIXES: tuple[tuple[str, ...], ...] = (
    ("screenshots",),
    ("captures", "images"),
    ("capture-buffer",),
)

_VAULT_KEY_NAMES: tuple[str, ...] = (VAULT_FERNET_KEY_NAME, VAULT_HMAC_KEY_NAME)

_HARD_SECRET_CATEGORIES: frozenset[str] = frozenset(
    {"api_key", "token", "password", "private_key", "home_path", "high_entropy"}
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_VAULT_TOKEN_RE = re.compile(r"\[(?:PERSON|ORG|PROJECT|ADDRESS|FINANCIAL|CONTACT)_\d{4,}\]")
_ENV_LOCK = threading.RLock()


class VaultBundleError(RuntimeError):
    """Base exception for portable encrypted vault operations."""


class VaultBundleAuthError(VaultBundleError):
    """Raised when bundle decryption fails due to wrong passphrase or tampered bytes."""


class VaultBundleIntegrityError(VaultBundleError):
    """Raised when bundle format, tar structure, manifest, or checksums are invalid."""


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _validate_export_passphrase(passphrase: str) -> bytes:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long.")
    if not passphrase.strip():
        raise ValueError("Passphrase must not be blank or whitespace-only.")
    return passphrase.encode("utf-8")


def _validate_decrypt_passphrase(passphrase: str) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Passphrase must not be empty.")
    return passphrase.encode("utf-8")


def _resolve_secret_store(secret_store: Any = None) -> SecretStoreLike | None:
    if secret_store is not None:
        return secret_store
    mock_mode = os.environ.get("LAVANIA_LLM_MOCK", "").strip().lower() in {"1", "true", "yes"}
    if mock_mode:
        return MemorySecretStore()
    try:
        return get_secret_store()
    except PlatformNotSupportedError:
        return None


def _derive_key(
    passphrase_bytes: bytes,
    *,
    salt: bytes,
    n_log2: int,
    r: int,
    p: int,
) -> bytes:
    kdf = Scrypt(salt=salt, length=_KEY_LEN, n=1 << n_log2, r=r, p=p)
    return kdf.derive(passphrase_bytes)


def _is_excluded_relpath(parts: tuple[str, ...]) -> bool:
    if not parts:
        return True
    lowered = tuple(part.lower() for part in parts)
    for prefix in _EXCLUDED_PATH_PREFIXES:
        if lowered[: len(prefix)] == prefix:
            return True
    for part in lowered[:-1]:
        if part in _EXCLUDED_DIR_NAMES:
            return True
    filename = lowered[-1]
    if filename in _EXCLUDED_FILENAMES:
        return True
    return filename.endswith(_EXCLUDED_SUFFIXES)


def _validate_archive_member_path(name: str) -> str:
    """Validate that a tar member path is strictly relative, clean, and non-escaping."""
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        raise VaultBundleIntegrityError(f"Unsafe archive member path: {name!r}")
    posix = PurePosixPath(name)
    if posix.is_absolute():
        raise VaultBundleIntegrityError(f"Absolute archive member path rejected: {name!r}")
    parts = posix.parts
    if not parts:
        raise VaultBundleIntegrityError(f"Empty archive member path: {name!r}")
    for part in parts:
        if part in {"", ".", ".."} or ":" in part:
            raise VaultBundleIntegrityError(f"Path traversal member rejected: {name!r}")
    normalized = "/".join(parts)
    if normalized not in {"manifest.json", "vault_keys.json"} and _is_excluded_relpath(parts):
        raise VaultBundleIntegrityError(
            f"Archive contains forbidden secret or transient file: {normalized!r}"
        )
    return normalized


def _backup_sqlite_bytes(db_path: Path) -> bytes:
    """Snapshot a live SQLite database cleanly using the online backup API."""
    with tempfile.TemporaryDirectory(prefix="lavania-vault-db-") as tmp_dir:
        os.chmod(tmp_dir, _PRIVATE_DIR_MODE)
        backup_file = Path(tmp_dir) / "index.db"
        src_conn = sqlite3.connect(str(db_path), timeout=15.0)
        dst_conn = sqlite3.connect(str(backup_file))
        try:
            src_conn.backup(dst_conn)
            dst_conn.commit()
        finally:
            dst_conn.close()
            src_conn.close()
        return backup_file.read_bytes()


def _atomic_write_bytes(destination: Path, data: bytes, *, mode: int = _PRIVATE_FILE_MODE) -> None:
    """Atomically write bytes via ``*.part`` -> ``chmod(0o600)`` -> ``os.replace()``."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".part",
        dir=destination.parent,
    )
    part_path = Path(temp_name)
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            os.chmod(part_path, mode)
        os.replace(part_path, destination)
        with contextlib.suppress(OSError):
            os.chmod(destination, mode)
    finally:
        part_path.unlink(missing_ok=True)


def _ensure_private_tree(root_dir: Path, target_dir: Path) -> None:
    """Ensure every directory from ``root_dir`` through ``target_dir`` exists with ``0700``."""
    paths.ensure_private_dir(root_dir)
    rel = target_dir.relative_to(root_dir)
    current = root_dir
    for part in rel.parts:
        current = current / part
        paths.ensure_private_dir(current)


def _collect_vault_keys(store: SecretStoreLike | None) -> dict[str, bytes]:
    if store is None:
        return {}
    collected: dict[str, bytes] = {}
    for key_name in _VAULT_KEY_NAMES:
        try:
            raw = store.get_secret(key_name)
        except Exception as exc:  # noqa: BLE001
            raise VaultBundleError(
                f"Unable to read vault key {key_name!r} from secret store."
            ) from exc
        if raw is not None:
            if not isinstance(raw, (bytes, bytearray)) or not raw:
                raise VaultBundleError(f"Secret store returned invalid material for {key_name!r}.")
            collected[key_name] = bytes(raw)
    return collected


def _serialize_vault_keys(keys: dict[str, bytes]) -> bytes:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "keys": {
            key_name: base64.b64encode(key_bytes).decode("ascii")
            for key_name, key_bytes in sorted(keys.items())
        },
    }
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _parse_vault_keys(raw_bytes: bytes) -> dict[str, bytes]:
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise VaultBundleIntegrityError("Bundle vault_keys.json is not valid UTF-8 JSON.") from exc
    if not isinstance(doc, dict):
        raise VaultBundleIntegrityError("Bundle vault_keys.json must be a JSON object.")
    if doc.get("schema_version") != SCHEMA_VERSION:
        raise VaultBundleIntegrityError("Unsupported vault_keys.json schema version.")
    raw_keys = doc.get("keys")
    if not isinstance(raw_keys, dict):
        raise VaultBundleIntegrityError("Bundle vault_keys.json missing 'keys' object.")

    parsed: dict[str, bytes] = {}
    for key_name, encoded in raw_keys.items():
        if key_name not in _VAULT_KEY_NAMES:
            raise VaultBundleIntegrityError(f"Unexpected key name in vault_keys.json: {key_name!r}")
        if not isinstance(encoded, str) or not encoded:
            raise VaultBundleIntegrityError(f"Invalid encoded key value for {key_name!r}.")
        try:
            decoded = base64.b64decode(encoded.encode("ascii"), validate=True)
        except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
            raise VaultBundleIntegrityError(
                f"Invalid base64 key material for {key_name!r}."
            ) from exc
        if not decoded:
            raise VaultBundleIntegrityError(f"Empty key material for {key_name!r}.")
        parsed[key_name] = decoded
    return parsed


def _verify_pseudonym_db(db_path: Path, secret_store: SecretStoreLike | None) -> int:
    """Verify every row in ``pseudonym_vault`` decrypts cleanly with ``secret_store``."""
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    try:
        table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pseudonym_vault'"
        ).fetchone()
        if table is None:
            return 0
        rows = conn.execute("SELECT token FROM pseudonym_vault ORDER BY token").fetchall()
        tokens = [str(row[0]) for row in rows]
        if not tokens:
            return 0
        if secret_store is None:
            raise VaultBundleIntegrityError(
                "Database contains pseudonym_vault entries, but no secret store is available."
            )
        vault = PseudonymVault(conn, secret_store, auto_create_table=False)
        chunk_size = 500
        for idx in range(0, len(tokens), chunk_size):
            chunk = tokens[idx : idx + chunk_size]
            try:
                vault.rehydrate(" ".join(chunk), restore_high_sensitivity=True)
            except (VaultError, VaultKeyError) as exc:
                raise VaultBundleIntegrityError(
                    "Restored vault keys failed to decrypt pseudonym_vault entries."
                ) from exc
        return len(tokens)
    except sqlite3.Error as exc:
        raise VaultBundleIntegrityError(
            "Failed to inspect pseudonym_vault in restored index.db."
        ) from exc
    finally:
        conn.close()


def _pack_tar_gz(entries: dict[str, bytes]) -> bytes:
    """Build a deterministic in-memory ``tar.gz`` archive from ``arcname -> bytes``."""
    buf = io.BytesIO()
    now_ts = int(time.time())
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ordered_names = sorted(entries.keys(), key=lambda n: (n != "manifest.json", n))
        for arcname in ordered_names:
            data = entries[arcname]
            info = tarfile.TarInfo(name=arcname)
            info.size = len(data)
            info.mode = _PRIVATE_FILE_MODE
            info.mtime = now_ts
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _decrypt_and_validate_bundle(
    bundle_path: Path,
    passphrase: str,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Decrypt a ``.lavania-vault`` file in memory and validate every file checksum."""
    passphrase_bytes = _validate_decrypt_passphrase(passphrase)
    path = Path(bundle_path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Vault bundle not found: {path}")

    raw = path.read_bytes()
    if len(raw) < _HEADER_LEN + _GCM_TAG_LEN:
        raise VaultBundleIntegrityError("Vault bundle is truncated or corrupted.")

    header = raw[:_HEADER_LEN]
    ciphertext = raw[_HEADER_LEN:]

    magic, version, kdf_id, n_log2, r, p, reserved, salt, nonce = struct.unpack(_HEADER_FMT, header)
    if magic != BUNDLE_MAGIC:
        raise VaultBundleIntegrityError("Invalid vault bundle magic header; expected LVVAULT1.")
    if version != SCHEMA_VERSION:
        raise VaultBundleIntegrityError(f"Unsupported vault bundle schema version: {version}.")
    if kdf_id != _KDF_SCRYPT or reserved != _HEADER_RESERVED:
        raise VaultBundleIntegrityError("Unsupported or corrupted vault bundle KDF header.")
    if not (
        _MIN_SCRYPT_N_LOG2 <= n_log2 <= _MAX_SCRYPT_N_LOG2
        and 1 <= r <= _MAX_SCRYPT_R
        and 1 <= p <= _MAX_SCRYPT_P
    ):
        raise VaultBundleIntegrityError("Vault bundle KDF parameters are out of safe bounds.")

    key = _derive_key(passphrase_bytes, salt=salt, n_log2=n_log2, r=r, p=p)
    try:
        tar_gz_bytes = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag as exc:
        raise VaultBundleAuthError(
            "Vault bundle authentication failed: incorrect passphrase or tampered bundle."
        ) from exc

    extracted: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_gz_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                normalized = _validate_archive_member_path(member.name)
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise VaultBundleIntegrityError(
                        f"Unsupported special archive member rejected: {normalized!r}"
                    )
                if member.isdir():
                    continue
                if not member.isfile():
                    raise VaultBundleIntegrityError(
                        f"Non-regular archive member rejected: {normalized!r}"
                    )
                if normalized in extracted:
                    raise VaultBundleIntegrityError(
                        f"Duplicate archive member detected: {normalized!r}"
                    )
                file_obj = tf.extractfile(member)
                if file_obj is None:
                    raise VaultBundleIntegrityError(
                        f"Could not read archive member: {normalized!r}"
                    )
                extracted[normalized] = file_obj.read()
    except VaultBundleIntegrityError:
        raise
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, OSError) as exc:
        raise VaultBundleIntegrityError(
            "Decrypted vault payload is not a valid tar.gz archive."
        ) from exc

    manifest_raw = extracted.pop("manifest.json", None)
    if manifest_raw is None:
        raise VaultBundleIntegrityError("Vault bundle is missing manifest.json.")

    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise VaultBundleIntegrityError("Vault manifest.json is not valid UTF-8 JSON.") from exc

    if not isinstance(manifest, dict):
        raise VaultBundleIntegrityError("Vault manifest.json must be a JSON object.")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise VaultBundleIntegrityError(
            f"Unsupported manifest schema_version: {manifest.get('schema_version')!r}"
        )

    sha256_files = manifest.get("sha256_files")
    if not isinstance(sha256_files, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in sha256_files.items()
    ):
        raise VaultBundleIntegrityError("Vault manifest.json has invalid 'sha256_files' map.")

    # Ensure manifest entries and extracted archive members match 1-to-1.
    expected_names = set(sha256_files.keys())
    actual_names = set(extracted.keys())
    if expected_names != actual_names:
        missing = sorted(expected_names - actual_names)
        unexpected = sorted(actual_names - expected_names)
        raise VaultBundleIntegrityError(
            f"Vault manifest mismatch (missing={missing}, unexpected={unexpected})."
        )

    for arcname in sorted(sha256_files.keys()):
        _validate_archive_member_path(arcname)
        expected_digest = sha256_files[arcname].lower()
        actual_digest = hashlib.sha256(extracted[arcname]).hexdigest()
        if not hmac.compare_digest(actual_digest, expected_digest):
            raise VaultBundleIntegrityError(
                f"SHA-256 integrity mismatch for archived file: {arcname}"
            )

    includes_vault_keys = bool(manifest.get("includes_vault_keys", False))
    if includes_vault_keys != ("vault_keys.json" in extracted):
        raise VaultBundleIntegrityError(
            "Vault manifest 'includes_vault_keys' flag does not match archive contents."
        )
    if "vault_keys.json" in extracted:
        _parse_vault_keys(extracted["vault_keys.json"])

    return manifest, extracted


def export_encrypted_vault(
    destination_path: Path,
    passphrase: str,
    secret_store: Any = None,
    *,
    source_root: Path | None = None,
    _scrypt_n_log2: int = DEFAULT_SCRYPT_N_LOG2,
) -> dict[str, Any]:
    """Export an encrypted, authenticated ``.lavania-vault`` archive atomically."""
    passphrase_bytes = _validate_export_passphrase(passphrase)
    if not (_MIN_SCRYPT_N_LOG2 <= _scrypt_n_log2 <= _MAX_SCRYPT_N_LOG2):
        raise ValueError(
            f"Scrypt cost exponent must be between {_MIN_SCRYPT_N_LOG2} and {_MAX_SCRYPT_N_LOG2}."
        )

    root_dir = Path(source_root).expanduser().resolve() if source_root is not None else paths.root()
    destination = Path(destination_path).expanduser().resolve()
    if destination.exists() and destination.is_dir():
        raise ValueError(f"Destination path must be a file, not a directory: {destination}")

    resolved_store = _resolve_secret_store(secret_store)
    files_to_archive: dict[str, bytes] = {}

    # 1. Durable top-level files (HUMAN.md, config.toml) — never follow symlinks.
    for filename in ("HUMAN.md", "config.toml"):
        candidate = root_dir / filename
        if candidate.is_file() and not candidate.is_symlink():
            files_to_archive[filename] = candidate.read_bytes()

    # 2. Durable memory/** tree (strictly excluding symlinks, secrets, locks, and raw images).
    memory_root = root_dir / "memory"
    if memory_root.is_dir() and not memory_root.is_symlink():
        for item in sorted(memory_root.rglob("*")):
            if item.is_symlink() or not item.is_file():
                continue
            rel_parts = ("memory", *item.relative_to(memory_root).parts)
            if _is_excluded_relpath(rel_parts):
                continue
            arcname = "/".join(rel_parts)
            files_to_archive[arcname] = item.read_bytes()

    # 3. Safe online SQLite backup for index.db (never copy live WAL/SHM files directly).
    db_path = root_dir / "index.db"
    if db_path.is_file() and not db_path.is_symlink():
        files_to_archive["index.db"] = _backup_sqlite_bytes(db_path)

    # 4. In-memory Keychain pseudonym_vault keys (never written unencrypted to disk).
    vault_keys = _collect_vault_keys(resolved_store)
    includes_vault_keys = bool(vault_keys)
    if includes_vault_keys:
        files_to_archive["vault_keys.json"] = _serialize_vault_keys(vault_keys)

    # 5. Build manifest.json with per-file SHA-256 digests.
    created_at = _now_iso()
    sha256_files = {
        arcname: hashlib.sha256(data).hexdigest()
        for arcname, data in sorted(files_to_archive.items())
    }
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "lavania_version": __version__,
        "created_at": created_at,
        "sha256_files": sha256_files,
        "includes_vault_keys": includes_vault_keys,
        "excluded_secrets": ["env"],
    }
    archive_entries = dict(files_to_archive)
    archive_entries["manifest.json"] = (
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    # 6. Compress and encrypt entirely in memory.
    tar_gz_bytes = _pack_tar_gz(archive_entries)
    salt = os.urandom(_SALT_LEN)
    nonce = os.urandom(_NONCE_LEN)
    header = struct.pack(
        _HEADER_FMT,
        BUNDLE_MAGIC,
        SCHEMA_VERSION,
        _KDF_SCRYPT,
        _scrypt_n_log2,
        DEFAULT_SCRYPT_R,
        DEFAULT_SCRYPT_P,
        _HEADER_RESERVED,
        salt,
        nonce,
    )
    key = _derive_key(
        passphrase_bytes,
        salt=salt,
        n_log2=_scrypt_n_log2,
        r=DEFAULT_SCRYPT_R,
        p=DEFAULT_SCRYPT_P,
    )
    ciphertext = AESGCM(key).encrypt(nonce, tar_gz_bytes, header)
    envelope = header + ciphertext

    # 7. Atomically write encrypted bundle with 0600 permissions.
    _atomic_write_bytes(destination, envelope, mode=_PRIVATE_FILE_MODE)

    bundle_sha256 = hashlib.sha256(envelope).hexdigest()
    logger.info(
        "Exported encrypted portable vault",
        extra={
            "file_count": len(sha256_files),
            "bytes": len(envelope),
            "includes_vault_keys": includes_vault_keys,
        },
    )
    return {
        "bundle_path": str(destination),
        "bytes": len(envelope),
        "sha256": bundle_sha256,
        "file_count": len(sha256_files),
        "includes_vault_keys": includes_vault_keys,
        "excluded_secrets": ["env"],
        "created_at": created_at,
    }


def verify_encrypted_vault(bundle_path: Path, passphrase: str) -> dict[str, Any]:
    """Verify header, GCM auth tag, safe paths, and all SHA-256 digests without mutating disk."""
    manifest, extracted = _decrypt_and_validate_bundle(bundle_path, passphrase)
    verified_files = sorted(extracted.keys())
    return {
        "valid": True,
        "bundle_path": str(Path(bundle_path).expanduser().resolve()),
        "schema_version": int(manifest["schema_version"]),
        "lavania_version": str(manifest.get("lavania_version") or ""),
        "created_at": str(manifest.get("created_at") or ""),
        "file_count": len(verified_files),
        "includes_vault_keys": bool(manifest.get("includes_vault_keys", False)),
        "verified_files": verified_files,
    }


def restore_encrypted_vault(
    bundle_path: Path,
    passphrase: str,
    target_root: Path | None = None,
    secret_store: Any = None,
    *,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Verify and restore an encrypted ``.lavania-vault`` archive to ``target_root``."""
    # 1. Full cryptographic and integrity verification BEFORE touching target_root or secret_store.
    _manifest, extracted = _decrypt_and_validate_bundle(bundle_path, passphrase)

    vault_keys: dict[str, bytes] = {}
    if "vault_keys.json" in extracted:
        vault_keys = _parse_vault_keys(extracted["vault_keys.json"])

    # Pre-verify pseudonym_vault decryption in an isolated temp staging directory before mutation.
    if "index.db" in extracted and vault_keys:
        staging_store = MemorySecretStore()
        for key_name, key_bytes in vault_keys.items():
            staging_store.set_secret(key_name, key_bytes)
        with tempfile.TemporaryDirectory(prefix="lavania-vault-verify-") as tmp_dir:
            os.chmod(tmp_dir, _PRIVATE_DIR_MODE)
            staged_db = Path(tmp_dir) / "index.db"
            _atomic_write_bytes(staged_db, extracted["index.db"], mode=_PRIVATE_FILE_MODE)
            _verify_pseudonym_db(staged_db, staging_store)

    dest_root = (
        Path(target_root).expanduser().resolve() if target_root is not None else paths.root()
    )
    if dest_root.exists() and not dest_root.is_dir():
        raise VaultBundleIntegrityError(f"Target root path is not a directory: {dest_root}")

    dest_store = _resolve_secret_store(secret_store)
    if vault_keys and dest_store is None:
        raise VaultBundleError(
            "Cannot restore vault encryption keys: no platform secret store is available."
        )

    # 2. Enforce overwrite protection and create timestamped 0700 safety backup when overwriting.
    backup_path: Path | None = None
    existing_items = list(dest_root.iterdir()) if dest_root.exists() else []
    if existing_items:
        if not overwrite:
            raise FileExistsError(
                f"Target directory {dest_root} is not empty. "
                "Re-run with overwrite=True to create a safety backup first."
            )
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        backup_path = dest_root.parent / f"{dest_root.name}.backup-{stamp}-{secrets.token_hex(3)}"
        paths.ensure_private_dir(backup_path)
        for item in existing_items:
            shutil.move(str(item), str(backup_path / item.name))

    # 3. Restore files with strict 0700 directory and 0600 file permissions (never write vault_keys.json).
    paths.ensure_private_dir(dest_root)
    restored_file_count = 0
    for arcname, data in sorted(extracted.items()):
        if arcname == "vault_keys.json":
            continue
        rel = PurePosixPath(arcname)
        out_path = dest_root.joinpath(*rel.parts)
        try:
            out_path.resolve(strict=False).relative_to(dest_root.resolve())
        except ValueError as exc:
            raise VaultBundleIntegrityError(
                f"Resolved restore path escapes target root: {arcname!r}"
            ) from exc
        _ensure_private_tree(dest_root, out_path.parent)
        _atomic_write_bytes(out_path, data, mode=_PRIVATE_FILE_MODE)
        restored_file_count += 1

    # 4. Re-import vault encryption & HMAC keys into destination secret store.
    vault_keys_restored = False
    if vault_keys and dest_store is not None:
        try:
            for key_name, key_bytes in vault_keys.items():
                dest_store.set_secret(key_name, key_bytes)
        except Exception as exc:  # noqa: BLE001
            raise VaultBundleError(
                "Failed to import vault keys into destination secret store."
            ) from exc
        vault_keys_restored = True

    # 5. Verify restored pseudonym_vault rows decrypt cleanly using destination secret store.
    pseudonym_rows_verified = 0
    restored_db = dest_root / "index.db"
    if restored_db.is_file():
        pseudonym_rows_verified = _verify_pseudonym_db(restored_db, dest_store)
        with contextlib.suppress(OSError):
            os.chmod(restored_db, _PRIVATE_FILE_MODE)

    # Re-enforce 0600 on key sensitive files if present.
    for sensitive_name in ("index.db", "config.toml", "HUMAN.md"):
        sensitive_path = dest_root / sensitive_name
        if sensitive_path.is_file():
            with contextlib.suppress(OSError):
                os.chmod(sensitive_path, _PRIVATE_FILE_MODE)

    message = f"Restored {restored_file_count} files to {dest_root}"
    if vault_keys_restored:
        message += (
            f", restored Keychain vault keys, and verified "
            f"{pseudonym_rows_verified} pseudonym vault entries."
        )
    else:
        message += "."

    logger.info(
        "Restored encrypted portable vault",
        extra={
            "file_count": restored_file_count,
            "vault_keys_restored": vault_keys_restored,
            "pseudonym_rows_verified": pseudonym_rows_verified,
            "has_backup": backup_path is not None,
        },
    )
    return {
        "restored": True,
        "target_root": str(dest_root),
        "file_count": restored_file_count,
        "vault_keys_restored": vault_keys_restored,
        "pseudonym_rows_verified": pseudonym_rows_verified,
        "backup_path": str(backup_path) if backup_path is not None else None,
        "message": message,
    }


def _scrub_readable_text(text: str) -> tuple[str, int]:
    """Apply L0 hard-secret/PII scrubbing and L2 irreversible vault-token redaction."""
    if not text:
        return "", 0

    redacted = text
    redactions = 0

    for rx in (_PRIVATE_KEY_BLOCK_RE, _PRIVATE_KEY_HEADER_RE):
        matches = list(rx.finditer(redacted))
        if matches:
            redactions += len(matches)
            redacted = rx.sub(scrub.SECRET_MASK, redacted)

    l0_res = scrub.scan(redacted)
    if not l0_res.clean:
        for category, rx in scrub._PATTERNS:  # noqa: SLF001 - canonical L0 pattern registry
            matches = list(rx.finditer(redacted))
            if matches:
                redactions += len(matches)
                mask = scrub.SECRET_MASK if category in _HARD_SECRET_CATEGORIES else "[REDACTED]"
                redacted = rx.sub(mask, redacted)
        verify_l0 = scrub.scan(redacted, mask=scrub.SECRET_MASK)
        if not verify_l0.clean:
            redactions += len(verify_l0.hits)
            redacted = verify_l0.redacted

    vault_tokens = _VAULT_TOKEN_RE.findall(redacted)
    if vault_tokens:
        redactions += len(vault_tokens)
        redacted = PseudonymVault.redact_irreversible(redacted)

    return redacted, redactions


@contextlib.contextmanager
def _scoped_lavania_root(source_root: Path) -> Iterator[None]:
    """Temporarily scope ``LAVANIA_ROOT`` so playbook discovery reads ``source_root``."""
    with _ENV_LOCK:
        previous = os.environ.get("LAVANIA_ROOT")
        os.environ["LAVANIA_ROOT"] = str(source_root)
        try:
            yield
        finally:
            if previous is None:
                os.environ.pop("LAVANIA_ROOT", None)
            else:
                os.environ["LAVANIA_ROOT"] = previous


def _build_readable_readme(
    *,
    exported_at: str,
    has_human: bool,
    memory_count: int,
    has_snapshot: bool,
    playbooks_exported: int,
    redactions_applied: int,
) -> str:
    lines = [
        "Lavania Human-Readable Portable Export",
        "======================================",
        "",
        f"Exported At: {exported_at}",
        f"Lavania Version: {__version__}",
        f"Redactions Applied: {redactions_applied}",
        "",
        "Folder Layout",
        "-------------",
    ]
    if has_human:
        lines.append("- HUMAN.md: Scrubbed human-readable summary of your personal model.")
    if memory_count:
        lines.append(
            f"- memory/: {memory_count} scrubbed durable Markdown files (notes, skills, cases)."
        )
    if has_snapshot:
        lines.append(
            "- model-snapshot.json: Deterministic, L0+L2 redacted JSON projection of your model."
        )
    if playbooks_exported:
        lines.append(
            f"- playbooks/: {playbooks_exported} redacted .lavania-playbook.json workflow files."
        )
    lines.extend(
        [
            "- README.txt: This guide explaining the export contents and privacy boundaries.",
            "",
            "Privacy & Security Notes",
            "------------------------",
            "- Local secret files (such as env), API keys, JWTs, passwords, raw screenshots,",
            "  SQLite databases, and Keychain encryption keys are strictly excluded.",
            "- All exported Markdown, model snapshots, and playbooks have passed deterministic",
            "  L0 secret scrubbing and L2 irreversible pseudonym redaction.",
            "- For a full encrypted Mac-to-Mac migration (including index.db and Keychain",
            "  pseudonym_vault keys), export a passphrase-protected .lavania-vault bundle",
            "  using `lavania vault export <path.lavania-vault>`.",
            "",
        ]
    )
    return "\n".join(lines)


def export_readable_folder(
    destination_dir: Path,
    *,
    source_root: Path | None = None,
) -> dict[str, Any]:
    """Export a USB-friendly, scrubbed, human-readable folder with zero secrets."""
    root_dir = Path(source_root).expanduser().resolve() if source_root is not None else paths.root()
    dest_dir = Path(destination_dir).expanduser().resolve()
    if dest_dir.exists() and not dest_dir.is_dir():
        raise ValueError(f"Destination path must be a directory: {dest_dir}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(dest_dir, _PRIVATE_DIR_MODE)

    file_count = 0
    memory_count = 0
    playbooks_exported = 0
    redactions_applied = 0
    has_human = False
    has_snapshot = False
    exported_at = _now_iso()

    # 1. HUMAN.md (L0 + L2 scrubbed).
    human_src = root_dir / "HUMAN.md"
    if human_src.is_file() and not human_src.is_symlink():
        cleaned_human, count = _scrub_readable_text(
            human_src.read_text(encoding="utf-8", errors="replace")
        )
        redactions_applied += count
        _atomic_write_bytes(dest_dir / "HUMAN.md", cleaned_human.encode("utf-8"))
        file_count += 1
        has_human = True

    # 2. memory/**/*.md (L0 + L2 scrubbed).
    memory_src = root_dir / "memory"
    if memory_src.is_dir() and not memory_src.is_symlink():
        for md_file in sorted(memory_src.rglob("*.md")):
            if md_file.is_symlink() or not md_file.is_file():
                continue
            rel = md_file.relative_to(memory_src)
            if _is_excluded_relpath(("memory", *rel.parts)):
                continue
            cleaned_md, count = _scrub_readable_text(
                md_file.read_text(encoding="utf-8", errors="replace")
            )
            redactions_applied += count
            out_md = dest_dir / "memory" / rel
            out_md.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(out_md.parent, _PRIVATE_DIR_MODE)
            _atomic_write_bytes(out_md, cleaned_md.encode("utf-8"))
            file_count += 1
            memory_count += 1

    # 3. L0 + L2 redacted model-snapshot.json (from safe online SQLite snapshot).
    db_src = root_dir / "index.db"
    if db_src.is_file() and not db_src.is_symlink():
        with tempfile.TemporaryDirectory(prefix="lavania-readable-db-") as tmp_dir:
            os.chmod(tmp_dir, _PRIVATE_DIR_MODE)
            snap_db = Path(tmp_dir) / "index.db"
            _atomic_write_bytes(snap_db, _backup_sqlite_bytes(db_src), mode=_PRIVATE_FILE_MODE)
            conn = sqlite3.connect(str(snap_db))
            try:
                snapshot = build_snapshot(conn, redact=True, generated_at=exported_at)
            finally:
                conn.close()
        snap_redactions = snapshot.get("stats", {}).get("redactions") or {}
        if isinstance(snap_redactions, dict):
            redactions_applied += sum(int(v) for v in snap_redactions.values())
        snap_bytes = (
            json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        _atomic_write_bytes(dest_dir / "model-snapshot.json", snap_bytes)
        file_count += 1
        has_snapshot = True

    # 4. Redacted .lavania-playbook.json exports via playbooks.store.export_shareable_playbook.
    with _scoped_lavania_root(root_dir):
        playbooks = playbooks_store.list_playbooks()
        used_filenames: set[str] = set()
        for pb in playbooks:
            exported = playbooks_store.export_shareable_playbook(str(pb["id"]))
            if exported is None:
                continue
            pb_doc = exported["playbook"]
            report = exported.get("redaction_report") or {}
            redactions_applied += int(report.get("redacted_count") or 0)
            base_slug = str(pb_doc.get("id") or "playbook")
            filename = f"{base_slug}.lavania-playbook.json"
            suffix = 2
            while filename in used_filenames:
                filename = f"{base_slug}-{suffix}.lavania-playbook.json"
                suffix += 1
            used_filenames.add(filename)
            pb_dir = dest_dir / "playbooks"
            pb_dir.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(OSError):
                os.chmod(pb_dir, _PRIVATE_DIR_MODE)
            pb_bytes = (
                json.dumps(pb_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            _atomic_write_bytes(pb_dir / filename, pb_bytes)
            playbooks_exported += 1
            file_count += 1

    # 5. Clear English README.txt explaining layout and privacy guarantees.
    readme_text = _build_readable_readme(
        exported_at=exported_at,
        has_human=has_human,
        memory_count=memory_count,
        has_snapshot=has_snapshot,
        playbooks_exported=playbooks_exported,
        redactions_applied=redactions_applied,
    )
    _atomic_write_bytes(dest_dir / "README.txt", readme_text.encode("utf-8"))
    file_count += 1

    # Ensure no sensitive file mode regressions on readable export files.
    with contextlib.suppress(OSError):
        mode = dest_dir.stat().st_mode
        if stat.S_ISDIR(mode):
            os.chmod(dest_dir, _PRIVATE_DIR_MODE)

    message = (
        f"Exported {file_count} readable files ({playbooks_exported} playbooks, "
        f"{redactions_applied} redactions applied) to {dest_dir}."
    )
    logger.info(
        "Exported human-readable portable folder",
        extra={
            "file_count": file_count,
            "playbooks_exported": playbooks_exported,
            "redactions_applied": redactions_applied,
        },
    )
    return {
        "destination_dir": str(dest_dir),
        "file_count": file_count,
        "playbooks_exported": playbooks_exported,
        "redactions_applied": redactions_applied,
        "message": message,
    }
