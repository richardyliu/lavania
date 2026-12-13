"""Tests for WP-9 Pillar 2: encrypted .lavania-vault export/verify/restore, readable export, and CLI."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import stat
import struct
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from typer.testing import CliRunner

from lavania.platform import MemorySecretStore
from lavania.portability import (
    BUNDLE_MAGIC,
    VaultBundleAuthError,
    VaultBundleIntegrityError,
    export_encrypted_vault,
    export_readable_folder,
    restore_encrypted_vault,
    vault_app,
    verify_encrypted_vault,
)
from lavania.privacy.lfm_pii import ExtractedEntity
from lavania.privacy.vault import (
    VAULT_FERNET_KEY_NAME,
    VAULT_HMAC_KEY_NAME,
    PseudonymVault,
)

# Synthetic test credentials built dynamically so repo secret/PII scanners stay clean.
_FAKE_API_KEY = "sk-" + "test-secret-api-key-9876543210"
_FAKE_JWT = (
    "eyJ"
    + "hbGciOiJIUzI1NiJ9."
    + "eyJ"
    + "zdWIiOiIxMjM0NTY3ODkwIn0."
    + "syntheticSignatureValue123456"
)
_FAKE_PASSWORD = "password=" + "UltraSecretPass99!"


def _populate_sample_root(
    root: Path,
    secret_store: MemorySecretStore,
) -> dict[str, str]:
    """Create a realistic Lavania data root with WAL SQLite, pseudonym_vault, memory, and secrets."""
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)

    # Create WAL-mode index.db with evo_nodes and pseudonym_vault entries.
    db_path = root / "index.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS evo_nodes (
            node_id TEXT PRIMARY KEY,
            content TEXT NOT NULL,
            layer TEXT NOT NULL DEFAULT 'fact',
            supersedes TEXT DEFAULT '[]',
            superseded_by TEXT DEFAULT '[]',
            is_latest INTEGER DEFAULT 1,
            status TEXT DEFAULT 'active',
            file_name TEXT DEFAULT 'memory/notes.md',
            tags TEXT DEFAULT '',
            confidence REAL DEFAULT 0.9,
            conflicted INTEGER DEFAULT 0,
            occurred_at TEXT,
            valid_from TEXT,
            valid_until TEXT,
            gmt_created TEXT
        )
        """
    )
    vault = PseudonymVault(conn, secret_store)
    sample_sentence = "Alice Mercer reviewed the Acme Corp roadmap."
    p1 = vault.pseudonymize(
        sample_sentence,
        [
            ExtractedEntity(
                text="Alice Mercer",
                category="PERSON",
                sensitivity="medium",
                start=0,
                end=len("Alice Mercer"),
            ),
            ExtractedEntity(
                text="Acme Corp",
                category="ORG",
                sensitivity="high",
                start=sample_sentence.index("Acme Corp"),
                end=sample_sentence.index("Acme Corp") + len("Acme Corp"),
            ),
        ],
    )
    person_token, org_token = p1.tokens_used[0], p1.tokens_used[1]

    conn.execute(
        """
        INSERT INTO evo_nodes (node_id, content, layer, file_name, gmt_created)
        VALUES (?, ?, 'fact', 'memory/notes.md', '2026-12-13T00:00:00Z')
        """,
        (
            "node-1",
            f"Owner met {person_token} using key {_FAKE_API_KEY} on project {org_token}.",
        ),
    )
    conn.commit()
    conn.close()

    # Durable files.
    (root / "HUMAN.md").write_text(
        f"# Personal Model\n\nCollaborates with {person_token} at {org_token}.\n"
        f"Temporary debug token: {_FAKE_JWT}\n"
        f"Contact: alice@example.com\n",
        encoding="utf-8",
    )
    (root / "config.toml").write_text(
        "[runtime]\nport = 8742\n\n[privacy]\nfail_closed = true\n",
        encoding="utf-8",
    )

    mem_dir = root / "memory"
    skills_dir = mem_dir / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    (mem_dir / "notes.md").write_text(
        f"# Work Notes\n\nNotes for {person_token} at /Users/alice/workspace.\n"
        f"Credential check {_FAKE_PASSWORD} and key {_FAKE_API_KEY}.\n",
        encoding="utf-8",
    )
    (skills_dir / "skill-release-check.md").write_text(
        "---\n"
        "title: Release Readiness Check\n"
        "source_kind: observed\n"
        "enabled: true\n"
        "---\n\n"
        "# Release Readiness Check\n\n"
        f"Run verification before shipping for {org_token}.\n\n"
        "## Steps\n"
        f"1. Run pytest with key {_FAKE_API_KEY}\n"
        "2. Verify checksums\n",
        encoding="utf-8",
    )

    # Strictly excluded secrets, runtime locks, and raw images.
    (root / "env").write_text(f"OPENAI_API_KEY={_FAKE_API_KEY}\n", encoding="utf-8")
    (root / ".pid").write_text("12345\n", encoding="utf-8")
    (root / ".daemon.lock").write_text("locked\n", encoding="utf-8")
    (root / "screenshots").mkdir(exist_ok=True)
    (root / "screenshots" / "raw.png").write_bytes(b"\x89PNG\r\n\x1a\nfake-screenshot")
    (root / "captures" / "images").mkdir(parents=True, exist_ok=True)
    (root / "captures" / "images" / "capture.jpg").write_bytes(b"\xff\xd8\xff\xe0fake-jpeg")
    (mem_dir / "embedded.png").write_bytes(b"\x89PNG\r\n\x1a\nembedded-image")

    return {
        "person_token": person_token,
        "org_token": org_token,
    }


def _craft_custom_bundle(
    destination: Path,
    passphrase: str,
    entries: dict[str, bytes],
    *,
    n_log2: int = 10,
) -> None:
    """Helper to build a syntactically encrypted LVVAULT1 bundle with arbitrary tar contents."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for arcname, data in entries.items():
            info = tarfile.TarInfo(name=arcname)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    tar_gz_bytes = buf.getvalue()

    salt = os.urandom(16)
    nonce = os.urandom(12)
    header = struct.pack(
        "!8sBBBBB3s16s12s", BUNDLE_MAGIC, 1, 1, n_log2, 8, 1, b"\x00\x00\x00", salt, nonce
    )
    key = Scrypt(salt=salt, length=32, n=1 << n_log2, r=8, p=1).derive(passphrase.encode("utf-8"))
    ciphertext = AESGCM(key).encrypt(nonce, tar_gz_bytes, header)
    destination.write_bytes(header + ciphertext)


def test_encrypted_vault_full_roundtrip_and_keychain_migration(tmp_path: Path) -> None:
    src_root = tmp_path / "source-lavania"
    src_store = MemorySecretStore()
    tokens = _populate_sample_root(src_root, src_store)
    bundle_path = tmp_path / "backup.lavania-vault"
    passphrase = "correct-horse-battery-staple"

    export_res = export_encrypted_vault(
        bundle_path,
        passphrase,
        secret_store=src_store,
        source_root=src_root,
        _scrypt_n_log2=10,
    )
    assert bundle_path.is_file()
    assert stat.S_IMODE(bundle_path.stat().st_mode) == 0o600
    assert export_res["bundle_path"] == str(bundle_path.resolve())
    assert export_res["bytes"] == bundle_path.stat().st_size
    assert export_res["sha256"] == hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    assert export_res["includes_vault_keys"] is True
    assert export_res["excluded_secrets"] == ["env"]
    assert export_res["file_count"] >= 5

    raw_bundle = bundle_path.read_bytes()
    assert raw_bundle.startswith(BUNDLE_MAGIC)
    assert _FAKE_API_KEY.encode() not in raw_bundle
    assert b"Alice Mercer" not in raw_bundle
    assert b"Personal Model" not in raw_bundle

    # Verify bundle without mutating anything.
    verify_res = verify_encrypted_vault(bundle_path, passphrase)
    assert verify_res["valid"] is True
    assert verify_res["schema_version"] == 1
    assert verify_res["includes_vault_keys"] is True
    assert verify_res["file_count"] == export_res["file_count"]
    verified = set(verify_res["verified_files"])
    assert {"HUMAN.md", "config.toml", "index.db", "vault_keys.json"} <= verified
    assert "memory/notes.md" in verified
    assert "memory/skills/skill-release-check.md" in verified
    assert "env" not in verified
    assert ".pid" not in verified
    assert ".daemon.lock" not in verified
    assert not any(name.endswith((".png", ".jpg")) for name in verified)

    # Simulate migrating to a brand-new Mac with an empty directory and fresh Keychain.
    fresh_root = tmp_path / "restored-lavania"
    fresh_store = MemorySecretStore()
    restore_res = restore_encrypted_vault(
        bundle_path,
        passphrase,
        target_root=fresh_root,
        secret_store=fresh_store,
        overwrite=False,
    )
    assert restore_res["restored"] is True
    assert restore_res["target_root"] == str(fresh_root.resolve())
    assert restore_res["vault_keys_restored"] is True
    assert restore_res["pseudonym_rows_verified"] == 2
    assert restore_res["backup_path"] is None

    # Vault keys were imported into destination secret store and NEVER written to disk.
    assert not (fresh_root / "vault_keys.json").exists()
    assert fresh_store.get_secret(VAULT_FERNET_KEY_NAME) == src_store.get_secret(
        VAULT_FERNET_KEY_NAME
    )
    assert fresh_store.get_secret(VAULT_HMAC_KEY_NAME) == src_store.get_secret(VAULT_HMAC_KEY_NAME)

    # Excluded secrets and transient files were never restored.
    assert not (fresh_root / "env").exists()
    assert not (fresh_root / ".pid").exists()
    assert not (fresh_root / ".daemon.lock").exists()
    assert not (fresh_root / "screenshots").exists()
    assert not (fresh_root / "captures").exists()
    assert not (fresh_root / "memory" / "embedded.png").exists()

    # Strict 0700 / 0600 permissions enforced.
    assert stat.S_IMODE(fresh_root.stat().st_mode) == 0o700
    assert stat.S_IMODE((fresh_root / "memory").stat().st_mode) == 0o700
    assert stat.S_IMODE((fresh_root / "memory" / "skills").stat().st_mode) == 0o700
    for sensitive in ("index.db", "config.toml", "HUMAN.md", "memory/notes.md"):
        assert stat.S_IMODE((fresh_root / sensitive).stat().st_mode) == 0o600

    # Existing pseudonym_vault rows decrypt identically on the fresh store.
    conn = sqlite3.connect(str(fresh_root / "index.db"))
    try:
        restored_vault = PseudonymVault(conn, fresh_store, auto_create_table=False)
        rehydrated = restored_vault.rehydrate(
            f"{tokens['person_token']} works at {tokens['org_token']}.",
            restore_high_sensitivity=True,
        )
        assert rehydrated == "Alice Mercer works at Acme Corp."
    finally:
        conn.close()


@pytest.mark.parametrize("bad_passphrase", ["", "   ", "short", "1234567", "        "])
def test_export_rejects_empty_or_weak_passphrase(tmp_path: Path, bad_passphrase: str) -> None:
    src_root = tmp_path / "src"
    src_root.mkdir()
    with pytest.raises(ValueError):
        export_encrypted_vault(
            tmp_path / "out.lavania-vault",
            bad_passphrase,
            secret_store=MemorySecretStore(),
            source_root=src_root,
            _scrypt_n_log2=10,
        )


def test_wrong_passphrase_and_tampering_rejected(tmp_path: Path) -> None:
    src_root = tmp_path / "src"
    store = MemorySecretStore()
    _populate_sample_root(src_root, store)
    bundle = tmp_path / "vault.lavania-vault"
    passphrase = "strong-passphrase-2026"
    export_encrypted_vault(
        bundle,
        passphrase,
        secret_store=store,
        source_root=src_root,
        _scrypt_n_log2=10,
    )

    # Wrong passphrase (both >=8 chars and short).
    with pytest.raises(VaultBundleAuthError):
        verify_encrypted_vault(bundle, "wrong-passphrase-2026")
    with pytest.raises(VaultBundleAuthError):
        verify_encrypted_vault(bundle, "wrong")

    untouched_target = tmp_path / "untouched-target"
    with pytest.raises(VaultBundleAuthError):
        restore_encrypted_vault(
            bundle,
            "wrong-passphrase-2026",
            target_root=untouched_target,
            secret_store=MemorySecretStore(),
        )
    assert not untouched_target.exists()

    # Tampered ciphertext byte -> VaultBundleAuthError.
    tampered = tmp_path / "tampered.lavania-vault"
    data = bytearray(bundle.read_bytes())
    data[-5] ^= 0xFF
    tampered.write_bytes(bytes(data))
    with pytest.raises(VaultBundleAuthError):
        verify_encrypted_vault(tampered, passphrase)

    # Corrupted magic header -> VaultBundleIntegrityError.
    bad_header = tmp_path / "bad-header.lavania-vault"
    bad_bytes = bytearray(bundle.read_bytes())
    bad_bytes[0:4] = b"XXXX"
    bad_header.write_bytes(bytes(bad_bytes))
    with pytest.raises(VaultBundleIntegrityError):
        verify_encrypted_vault(bad_header, passphrase)

    # Truncated bundle -> VaultBundleIntegrityError.
    truncated = tmp_path / "truncated.lavania-vault"
    truncated.write_bytes(BUNDLE_MAGIC + b"\x01\x01")
    with pytest.raises(VaultBundleIntegrityError):
        verify_encrypted_vault(truncated, passphrase)


def test_corrupted_manifest_checksum_and_path_traversal_rejected(tmp_path: Path) -> None:
    passphrase = "integrity-passphrase-42"

    # Mismatched SHA-256 inside an otherwise validly encrypted bundle.
    bad_checksum_bundle = tmp_path / "bad-sha.lavania-vault"
    manifest = {
        "schema_version": 1,
        "lavania_version": "0.3.2",
        "created_at": "2026-12-13T00:00:00Z",
        "sha256_files": {"HUMAN.md": "0" * 64},
        "includes_vault_keys": False,
        "excluded_secrets": ["env"],
    }
    _craft_custom_bundle(
        bad_checksum_bundle,
        passphrase,
        {
            "manifest.json": json.dumps(manifest).encode("utf-8"),
            "HUMAN.md": b"# Tampered body\n",
        },
    )
    with pytest.raises(VaultBundleIntegrityError, match="SHA-256"):
        verify_encrypted_vault(bad_checksum_bundle, passphrase)

    # Path traversal member inside tar archive.
    traversal_bundle = tmp_path / "traversal.lavania-vault"
    evil_payload = b"escaped"
    evil_manifest = {
        "schema_version": 1,
        "lavania_version": "0.3.2",
        "created_at": "2026-12-13T00:00:00Z",
        "sha256_files": {"../escaped.txt": hashlib.sha256(evil_payload).hexdigest()},
        "includes_vault_keys": False,
        "excluded_secrets": ["env"],
    }
    _craft_custom_bundle(
        traversal_bundle,
        passphrase,
        {
            "manifest.json": json.dumps(evil_manifest).encode("utf-8"),
            "../escaped.txt": evil_payload,
        },
    )
    target = tmp_path / "restore-target"
    with pytest.raises(VaultBundleIntegrityError, match="Path traversal"):
        restore_encrypted_vault(
            traversal_bundle,
            passphrase,
            target_root=target,
            secret_store=MemorySecretStore(),
        )
    assert not target.exists()
    assert not (tmp_path / "escaped.txt").exists()


def test_overwrite_protection_and_safety_backup(tmp_path: Path) -> None:
    src_root = tmp_path / "src"
    store = MemorySecretStore()
    _populate_sample_root(src_root, store)
    bundle = tmp_path / "vault.lavania-vault"
    passphrase = "backup-passphrase-77"
    export_encrypted_vault(
        bundle,
        passphrase,
        secret_store=store,
        source_root=src_root,
        _scrypt_n_log2=10,
    )

    target_root = tmp_path / "existing-lavania"
    target_root.mkdir()
    (target_root / "HUMAN.md").write_text("# Old Data\n", encoding="utf-8")

    # Refuses overwrite by default without modifying existing data.
    with pytest.raises(FileExistsError):
        restore_encrypted_vault(
            bundle,
            passphrase,
            target_root=target_root,
            secret_store=MemorySecretStore(),
            overwrite=False,
        )
    assert (target_root / "HUMAN.md").read_text(encoding="utf-8") == "# Old Data\n"

    # overwrite=True creates 0700 safety backup containing old files and restores bundle.
    dest_store = MemorySecretStore()
    res = restore_encrypted_vault(
        bundle,
        passphrase,
        target_root=target_root,
        secret_store=dest_store,
        overwrite=True,
    )
    assert res["restored"] is True
    assert res["backup_path"] is not None
    backup_dir = Path(res["backup_path"])
    assert backup_dir.is_dir()
    assert stat.S_IMODE(backup_dir.stat().st_mode) == 0o700
    assert (backup_dir / "HUMAN.md").read_text(encoding="utf-8") == "# Old Data\n"
    assert "Personal Model" in (target_root / "HUMAN.md").read_text(encoding="utf-8")


def test_export_readable_folder_zero_secret_and_readme(tmp_path: Path) -> None:
    src_root = tmp_path / "src"
    store = MemorySecretStore()
    tokens = _populate_sample_root(src_root, store)
    dest_dir = tmp_path / "usb-readable-export"

    res = export_readable_folder(dest_dir, source_root=src_root)
    assert res["destination_dir"] == str(dest_dir.resolve())
    assert res["file_count"] >= 5
    assert res["playbooks_exported"] >= 1
    assert res["redactions_applied"] > 0
    assert "Exported" in res["message"]

    assert (dest_dir / "README.txt").is_file()
    assert "Lavania Human-Readable Portable Export" in (dest_dir / "README.txt").read_text(
        encoding="utf-8"
    )
    assert (dest_dir / "HUMAN.md").is_file()
    assert (dest_dir / "memory" / "notes.md").is_file()
    assert (dest_dir / "model-snapshot.json").is_file()
    playbook_files = list((dest_dir / "playbooks").glob("*.lavania-playbook.json"))
    assert len(playbook_files) >= 1

    # Strictly excluded files must not exist.
    assert not (dest_dir / "env").exists()
    assert not (dest_dir / "index.db").exists()
    assert not (dest_dir / "vault_keys.json").exists()

    # Zero-secret proof across every exported file.
    forbidden_strings = (
        _FAKE_API_KEY,
        _FAKE_JWT,
        "UltraSecretPass99!",
        tokens["person_token"],
        tokens["org_token"],
        "/Users/alice",
    )
    for exported_file in sorted(dest_dir.rglob("*")):
        if not exported_file.is_file():
            continue
        content = exported_file.read_text(encoding="utf-8")
        for forbidden in forbidden_strings:
            assert forbidden not in content, f"Leaked {forbidden!r} in {exported_file}"


def test_vault_cli_smoke_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    src_root = tmp_path / "cli-src"
    src_root.mkdir()
    (src_root / "HUMAN.md").write_text("# CLI Human Model\n", encoding="utf-8")
    (src_root / "config.toml").write_text("[runtime]\nport = 8742\n", encoding="utf-8")
    (src_root / "memory").mkdir()
    (src_root / "memory" / "journal.md").write_text("Clean note.\n", encoding="utf-8")
    (src_root / "env").write_text(f"API_KEY={_FAKE_API_KEY}\n", encoding="utf-8")

    bundle = tmp_path / "cli.lavania-vault"
    restore_target = tmp_path / "cli-restored"
    folder_target = tmp_path / "cli-readable"

    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")
    monkeypatch.setenv("TEST_VAULT_PASS", "cli-passphrase-2026")
    monkeypatch.setenv("TEST_WRONG_PASS", "wrong-cli-passphrase")

    # 1. export via --passphrase-env
    res_export = runner.invoke(
        vault_app,
        [
            "export",
            str(bundle),
            "--source-root",
            str(src_root),
            "--passphrase-env",
            "TEST_VAULT_PASS",
            "--json",
        ],
    )
    assert res_export.exit_code == 0, res_export.output
    exported_json = json.loads(res_export.output)
    assert exported_json["excluded_secrets"] == ["env"]
    assert "cli-passphrase-2026" not in res_export.output

    # 2. verify succeeds
    res_verify = runner.invoke(
        vault_app,
        ["verify", str(bundle), "--passphrase-env", "TEST_VAULT_PASS", "--json"],
    )
    assert res_verify.exit_code == 0, res_verify.output
    verified_json = json.loads(res_verify.output)
    assert verified_json["valid"] is True
    assert "env" not in verified_json["verified_files"]

    # 3. verify fails cleanly with wrong passphrase
    res_bad = runner.invoke(
        vault_app,
        ["verify", str(bundle), "--passphrase-env", "TEST_WRONG_PASS"],
    )
    assert res_bad.exit_code == 1
    assert "wrong-cli-passphrase" not in res_bad.output

    # 4. restore into fresh target
    res_restore = runner.invoke(
        vault_app,
        [
            "restore",
            str(bundle),
            "--target-root",
            str(restore_target),
            "--passphrase-env",
            "TEST_VAULT_PASS",
            "--json",
        ],
    )
    assert res_restore.exit_code == 0, res_restore.output
    restored_json = json.loads(res_restore.output)
    assert restored_json["restored"] is True
    assert (restore_target / "HUMAN.md").read_text(encoding="utf-8") == "# CLI Human Model\n"
    assert not (restore_target / "env").exists()

    # 5. export-folder
    res_folder = runner.invoke(
        vault_app,
        [
            "export-folder",
            str(folder_target),
            "--source-root",
            str(src_root),
            "--json",
        ],
    )
    assert res_folder.exit_code == 0, res_folder.output
    folder_json = json.loads(res_folder.output)
    assert folder_json["file_count"] >= 3
    assert (folder_target / "README.txt").is_file()

    # 6. Interactive prompt smoke test on export (without --passphrase-env)
    prompt_bundle = tmp_path / "prompt.lavania-vault"
    res_prompt = runner.invoke(
        vault_app,
        ["export", str(prompt_bundle), "--source-root", str(src_root)],
        input="interactive-secret-123\ninteractive-secret-123\n",
    )
    assert res_prompt.exit_code == 0, res_prompt.output
    assert prompt_bundle.is_file()
    assert verify_encrypted_vault(prompt_bundle, "interactive-secret-123")["valid"] is True
