"""Portable encrypted vault (.lavania-vault) and human-readable folder export."""

from __future__ import annotations

from .cli import vault_app
from .vault_bundle import (
    BUNDLE_MAGIC,
    MIN_PASSPHRASE_LENGTH,
    SCHEMA_VERSION,
    VaultBundleAuthError,
    VaultBundleError,
    VaultBundleIntegrityError,
    export_encrypted_vault,
    export_readable_folder,
    restore_encrypted_vault,
    verify_encrypted_vault,
)

__all__ = [
    "BUNDLE_MAGIC",
    "MIN_PASSPHRASE_LENGTH",
    "SCHEMA_VERSION",
    "VaultBundleAuthError",
    "VaultBundleError",
    "VaultBundleIntegrityError",
    "export_encrypted_vault",
    "export_readable_folder",
    "restore_encrypted_vault",
    "vault_app",
    "verify_encrypted_vault",
]
