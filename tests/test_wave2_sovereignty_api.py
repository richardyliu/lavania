"""Unit and contract tests for Wave 2 sovereignty REST API and 403 visitor guard (WP-9)."""

from __future__ import annotations

import contextlib
import sqlite3
import sys
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from lavania.api import build_api_app
from lavania.api.wave2_sovereignty import wave2_sovereignty_router
from lavania.security.auth import LOCAL_API_TOKEN_ENV, LocalAPIAuthMiddleware
from lavania.store import fts

_OWNER_TOKEN = "wave2-owner-local-api-token-at-least-32-chars"
_SCOPED_VISITOR_TOKEN = "lv_agt_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def _build_wave2_test_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(LocalAPIAuthMiddleware)
    app.include_router(wave2_sovereignty_router)
    return app


@pytest.fixture
def auth_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(LOCAL_API_TOKEN_ENV, _OWNER_TOKEN)
    monkeypatch.setenv("LAVANIA_ROOT", str(tmp_path / "lavania-root"))
    monkeypatch.setenv("LAVANIA_LLM_MOCK", "1")


@pytest.fixture
def in_memory_fts_cursor(monkeypatch: pytest.MonkeyPatch) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)

    @contextlib.contextmanager
    def _fake_cursor(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
        _ = db_path
        yield conn

    monkeypatch.setattr(fts, "cursor", _fake_cursor)
    yield conn
    conn.close()


@pytest.fixture
def unauth_client(auth_env: None) -> TestClient:
    return TestClient(_build_wave2_test_app(), headers={"host": "127.0.0.1:8742"})


@pytest.fixture
def auth_client(auth_env: None) -> TestClient:
    return TestClient(
        _build_wave2_test_app(),
        headers={
            "host": "127.0.0.1:8742",
            "Authorization": f"Bearer {_OWNER_TOKEN}",
        },
    )


def _install_fake_module(
    monkeypatch: pytest.MonkeyPatch,
    module_name: str,
    attrs: dict[str, Any],
) -> types.ModuleType:
    """Register a synthetic module and parent packages in ``sys.modules``."""
    parts = module_name.split(".")
    for idx in range(1, len(parts)):
        parent_name = ".".join(parts[:idx])
        if parent_name not in sys.modules:
            parent_mod = types.ModuleType(parent_name)
            parent_mod.__path__ = []  # type: ignore[attr-defined]
            monkeypatch.setitem(sys.modules, parent_name, parent_mod)
    mod = types.ModuleType(module_name)
    for key, value in attrs.items():
        setattr(mod, key, value)
    monkeypatch.setitem(sys.modules, module_name, mod)
    return mod


# ── Auth boundary: 401 missing/invalid vs 403 scoped visitor token ──────────


_ALL_WAVE2_ROUTES: list[tuple[str, str, dict[str, Any] | None]] = [
    ("GET", "/desktop/access/policies", None),
    ("PUT", "/desktop/access/policies/cursor-agent", {"display_name": "Cursor"}),
    ("POST", "/desktop/access/policies/cursor-agent/token", None),
    ("POST", "/desktop/access/policies/cursor-agent/revoke", None),
    ("GET", "/desktop/access/knocks", None),
    ("POST", "/desktop/access/knocks/demo", {}),
    ("POST", "/desktop/access/knocks/knock-1/decide", {"decision": "denied"}),
    ("GET", "/desktop/access/audit", None),
    (
        "POST",
        "/desktop/portability/export-vault",
        {"destination_path": "/tmp/test.lavania-vault", "passphrase": "passphrase-value"},
    ),
    ("POST", "/desktop/portability/export-folder", {"destination_dir": "/tmp/export"}),
    (
        "POST",
        "/desktop/portability/verify-vault",
        {"bundle_path": "/tmp/test.lavania-vault", "passphrase": "passphrase-value"},
    ),
    (
        "POST",
        "/desktop/portability/restore-vault",
        {
            "bundle_path": "/tmp/test.lavania-vault",
            "passphrase": "passphrase-value",
            "confirm": True,
        },
    ),
]


@pytest.mark.parametrize(("method", "path", "body"), _ALL_WAVE2_ROUTES)
def test_wave2_routes_return_401_missing_or_wrong_token_and_403_scoped_visitor(
    unauth_client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    missing = unauth_client.request(method, path, json=body)
    assert missing.status_code == 401
    assert missing.json() == {"success": False, "error": "unauthorized"}
    assert missing.headers["www-authenticate"] == "Bearer"

    wrong = unauth_client.request(
        method,
        path,
        json=body,
        headers={"Authorization": "Bearer unknown-non-visitor-token-value"},
    )
    assert wrong.status_code == 401
    assert wrong.json() == {"success": False, "error": "unauthorized"}

    visitor = unauth_client.request(
        method,
        path,
        json=body,
        headers={"Authorization": f"Bearer {_SCOPED_VISITOR_TOKEN}"},
    )
    assert visitor.status_code == 403
    assert visitor.json() == {
        "success": False,
        "error": "scoped visitor tokens are forbidden on desktop management routes",
    }
    assert "www-authenticate" not in visitor.headers
    assert visitor.headers["cache-control"] == "no-store"
    assert visitor.headers["connection"] == "close"


def test_scoped_visitor_token_is_also_403_on_existing_desktop_management_routes(
    auth_env: None,
) -> None:
    client = TestClient(build_api_app(), headers={"host": "127.0.0.1:8742"})

    resp = client.get(
        "/desktop/overview",
        headers={"Authorization": f"Bearer {_SCOPED_VISITOR_TOKEN}"},
    )
    assert resp.status_code == 403
    assert (
        resp.json()["error"] == "scoped visitor tokens are forbidden on desktop management routes"
    )

    # Duplicate Authorization headers remain 401.
    dup = client.get(
        "/desktop/overview",
        headers=[
            ("authorization", f"Bearer {_SCOPED_VISITOR_TOKEN}"),
            ("authorization", f"Bearer {_OWNER_TOKEN}"),
        ],
    )
    assert dup.status_code == 401


# ── Pillar 1: Access policies, tokens, knocks, and audit ────────────────────


def test_access_policies_crud_token_and_revoke_roundtrip(
    auth_client: TestClient,
    in_memory_fts_cursor: sqlite3.Connection,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ = in_memory_fts_cursor
    seeded = False
    schema_ensured = False
    upsert_calls: list[dict[str, Any]] = []
    policies_db: dict[str, dict[str, Any]] = {
        "cursor-agent": {
            "agent_id": "cursor-agent",
            "display_name": "Cursor Agent",
            "has_token": False,
            "status": "active",
            "allowed_domains": ["work", "playbooks"],
            "allow_receipts": True,
            "allow_writes": False,
            "max_lookback_days": 30,
            "knock_policy": "knock",
            "expires_at": None,
            "last_used_at": None,
            "created_at": "2026-12-12T10:00:00Z",
            "updated_at": "2026-12-12T10:00:00Z",
        }
    }

    def fake_ensure_schema(conn: sqlite3.Connection) -> None:
        nonlocal schema_ensured
        _ = conn
        schema_ensured = True

    def fake_seed_default_policies(conn: sqlite3.Connection) -> None:
        nonlocal seeded
        _ = conn
        seeded = True

    def fake_list_policies(conn: sqlite3.Connection) -> list[dict[str, Any]]:
        _ = conn
        return list(policies_db.values())

    def fake_upsert_policy(
        conn: sqlite3.Connection,
        agent_id: str,
        **kwargs: Any,
    ) -> dict[str, Any]:
        _ = conn
        upsert_calls.append({"agent_id": agent_id, **kwargs})
        existing = dict(
            policies_db.get(
                agent_id,
                {
                    "agent_id": agent_id,
                    "display_name": agent_id,
                    "has_token": False,
                    "status": "active",
                    "allowed_domains": ["work"],
                    "allow_receipts": True,
                    "allow_writes": False,
                    "max_lookback_days": None,
                    "knock_policy": "knock",
                    "expires_at": None,
                    "last_used_at": None,
                    "created_at": "2026-12-12T10:00:00Z",
                    "updated_at": "2026-12-12T10:05:00Z",
                },
            )
        )
        for key, value in kwargs.items():
            existing[key] = value
        policies_db[agent_id] = existing
        return existing

    def fake_issue_scoped_token(
        conn: sqlite3.Connection,
        agent_id: str,
    ) -> tuple[str, dict[str, Any]]:
        _ = conn
        if agent_id not in policies_db:
            raise KeyError(agent_id)
        policies_db[agent_id]["has_token"] = True
        policies_db[agent_id]["status"] = "active"
        return _SCOPED_VISITOR_TOKEN, dict(policies_db[agent_id])

    def fake_revoke_policy(
        conn: sqlite3.Connection,
        agent_id: str,
    ) -> dict[str, Any] | None:
        _ = conn
        if agent_id not in policies_db:
            return None
        policies_db[agent_id]["has_token"] = False
        policies_db[agent_id]["status"] = "revoked"
        return dict(policies_db[agent_id])

    _install_fake_module(
        monkeypatch,
        "lavania.access.policies",
        {
            "ensure_schema": fake_ensure_schema,
            "seed_default_policies": fake_seed_default_policies,
            "list_policies": fake_list_policies,
            "upsert_policy": fake_upsert_policy,
            "issue_scoped_token": fake_issue_scoped_token,
            "revoke_policy": fake_revoke_policy,
        },
    )

    # GET policies
    list_res = auth_client.get("/desktop/access/policies")
    assert list_res.status_code == 200
    assert schema_ensured and seeded
    assert list_res.json()["success"] is True
    assert len(list_res.json()["data"]["policies"]) == 1
    assert list_res.json()["data"]["policies"][0]["agent_id"] == "cursor-agent"

    # PUT policy (including explicit null max_lookback_days to clear lookback cap)
    put_res = auth_client.put(
        "/desktop/access/policies/cursor-agent",
        json={
            "display_name": "Cursor IDE",
            "allowed_domains": ["work", "calendar", "work"],
            "allow_receipts": True,
            "allow_writes": True,
            "max_lookback_days": None,
            "knock_policy": "auto_deny",
            "status": "active",
        },
    )
    assert put_res.status_code == 200
    updated = put_res.json()["data"]["policy"]
    assert updated["display_name"] == "Cursor IDE"
    assert updated["allowed_domains"] == ["work", "calendar"]
    assert updated["max_lookback_days"] is None
    assert updated["knock_policy"] == "auto_deny"
    assert "max_lookback_days" in upsert_calls[-1]
    assert upsert_calls[-1]["max_lookback_days"] is None

    # Validation failures on PUT
    assert (
        auth_client.put(
            "/desktop/access/policies/cursor-agent",
            json={"allowed_domains": ["secrets"]},
        ).status_code
        == 400
    )
    assert (
        auth_client.put(
            "/desktop/access/policies/cursor-agent",
            json={"knock_policy": "always_ask"},
        ).status_code
        == 400
    )
    assert (
        auth_client.put(
            "/desktop/access/policies/cursor-agent",
            json={"status": "deleted"},
        ).status_code
        == 400
    )

    # POST token
    tok_res = auth_client.post("/desktop/access/policies/cursor-agent/token")
    assert tok_res.status_code == 200
    tok_data = tok_res.json()["data"]
    assert tok_data["agent_id"] == "cursor-agent"
    assert tok_data["token"] == _SCOPED_VISITOR_TOKEN
    assert tok_data["policy"]["has_token"] is True
    assert tok_data["warning"] == "Store this token now. It will not be shown again."

    assert auth_client.post("/desktop/access/policies/missing-agent/token").status_code == 404

    # POST revoke
    rev_res = auth_client.post("/desktop/access/policies/cursor-agent/revoke")
    assert rev_res.status_code == 200
    assert rev_res.json()["data"]["policy"]["status"] == "revoked"
    assert rev_res.json()["data"]["policy"]["has_token"] is False

    assert auth_client.post("/desktop/access/policies/missing-agent/revoke").status_code == 404


def test_knocks_list_demo_decide_and_audit_roundtrip(
    auth_client: TestClient,
    in_memory_fts_cursor: sqlite3.Connection,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _ = in_memory_fts_cursor
    knocks_db: dict[str, dict[str, Any]] = {
        "knock-1": {
            "id": "knock-1",
            "agent_id": "cursor-agent",
            "agent_name": "Cursor Agent",
            "tool_name": "search",
            "requested_domain": "health",
            "query_preview": "Check sleep metrics",
            "status": "pending",
            "created_at": "2026-12-12T12:00:00Z",
            "expires_at": "2026-12-12T12:01:00Z",
            "decided_at": None,
            "remaining_seconds": 45.0,
        }
    }
    recorded_audit_limit: list[int] = []

    def fake_ensure_schema(conn: sqlite3.Connection) -> None:
        _ = conn

    def fake_seed_default_policies(conn: sqlite3.Connection) -> None:
        _ = conn

    def fake_list_knocks(conn: sqlite3.Connection) -> dict[str, Any]:
        _ = conn
        pending = [k for k in knocks_db.values() if k["status"] == "pending"]
        recent = [k for k in knocks_db.values() if k["status"] != "pending"]
        return {"pending": pending, "recent": recent}

    def fake_resolve_knock(
        conn: sqlite3.Connection,
        knock_id: str,
        decision: str,
    ) -> dict[str, Any] | None:
        _ = conn
        knock = knocks_db.get(knock_id)
        if knock is None:
            return None
        knock["status"] = decision
        knock["decided_at"] = "2026-12-12T12:00:10Z"
        knock["remaining_seconds"] = 0.0
        return dict(knock)

    def fake_create_demo_knock(
        conn: sqlite3.Connection,
        *,
        agent_id: str = "cursor-agent",
        requested_domain: str = "health",
        tool_name: str = "search",
        query_preview: str = "Check sleep quality and travel calendar correlation",
    ) -> dict[str, Any]:
        _ = conn
        knock = {
            "id": "knock-demo-2",
            "agent_id": agent_id,
            "agent_name": "Cursor Agent",
            "tool_name": tool_name,
            "requested_domain": requested_domain,
            "query_preview": query_preview,
            "status": "pending",
            "created_at": "2026-12-12T12:02:00Z",
            "expires_at": "2026-12-12T12:03:00Z",
            "decided_at": None,
            "remaining_seconds": 60.0,
        }
        knocks_db[knock["id"]] = knock
        return dict(knock)

    def fake_list_audit_entries(
        conn: sqlite3.Connection,
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        _ = conn
        recorded_audit_limit.append(limit)
        return [
            {
                "id": 1,
                "timestamp": "2026-12-12T12:00:10Z",
                "agent_id": "cursor-agent",
                "tool_name": "search",
                "domain": "health",
                "decision": "knock_approved_once",
                "knock_id": "knock-1",
                "detail": "Approved once by owner",
            }
        ]

    _install_fake_module(
        monkeypatch,
        "lavania.access.policies",
        {
            "ensure_schema": fake_ensure_schema,
            "seed_default_policies": fake_seed_default_policies,
        },
    )
    _install_fake_module(
        monkeypatch,
        "lavania.access.knocks",
        {
            "list_knocks": fake_list_knocks,
            "resolve_knock": fake_resolve_knock,
            "create_demo_knock": fake_create_demo_knock,
            "list_audit_entries": fake_list_audit_entries,
        },
    )

    # GET knocks
    list_res = auth_client.get("/desktop/access/knocks")
    assert list_res.status_code == 200
    assert len(list_res.json()["data"]["pending"]) == 1
    assert list_res.json()["data"]["recent"] == []

    # POST demo knock (no body -> defaults)
    demo_res = auth_client.post("/desktop/access/knocks/demo")
    assert demo_res.status_code == 200
    assert demo_res.json()["data"]["knock"]["id"] == "knock-demo-2"
    assert demo_res.json()["data"]["knock"]["requested_domain"] == "health"

    # Invalid domain on demo knock -> 400
    bad_demo = auth_client.post(
        "/desktop/access/knocks/demo",
        json={"requested_domain": "unknown_domain"},
    )
    assert bad_demo.status_code == 400

    # POST decide knock
    dec_res = auth_client.post(
        "/desktop/access/knocks/knock-1/decide",
        json={"decision": "approved_domain"},
    )
    assert dec_res.status_code == 200
    assert dec_res.json()["data"]["knock"]["status"] == "approved_domain"

    # Invalid decision -> 400
    bad_dec = auth_client.post(
        "/desktop/access/knocks/knock-1/decide",
        json={"decision": "maybe"},
    )
    assert bad_dec.status_code == 400

    # Missing knock -> 404
    missing_dec = auth_client.post(
        "/desktop/access/knocks/knock-missing/decide",
        json={"decision": "denied"},
    )
    assert missing_dec.status_code == 404

    # GET audit with limit
    audit_res = auth_client.get("/desktop/access/audit?limit=25")
    assert audit_res.status_code == 200
    assert recorded_audit_limit == [25]
    entries = audit_res.json()["data"]["entries"]
    assert len(entries) == 1
    assert entries[0]["decision"] == "knock_approved_once"


# ── Pillar 2: Portable Encrypted Vault & Readable Folder Export ─────────────


def test_portability_vault_export_folder_verify_and_restore_roundtrip(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class FakeVaultBundleError(RuntimeError):
        pass

    class FakeVaultBundleAuthError(FakeVaultBundleError):
        pass

    class FakeVaultBundleIntegrityError(FakeVaultBundleError):
        pass

    recorded_restore: list[dict[str, Any]] = []

    def fake_export_encrypted_vault(
        destination_path: Path,
        passphrase: str,
        secret_store: Any = None,
    ) -> dict[str, Any]:
        assert secret_store is not None
        assert len(passphrase) >= 8
        return {
            "bundle_path": str(destination_path),
            "bytes": 4096,
            "sha256": "a" * 64,
            "file_count": 7,
            "includes_vault_keys": True,
            "excluded_secrets": ["env"],
            "created_at": "2026-12-12T16:00:00Z",
        }

    def fake_export_readable_folder(destination_dir: Path) -> dict[str, Any]:
        return {
            "destination_dir": str(destination_dir),
            "file_count": 12,
            "playbooks_exported": 3,
            "redactions_applied": 4,
            "message": "Exported 12 scrubbed files to portable folder.",
        }

    def fake_verify_encrypted_vault(bundle_path: Path, passphrase: str) -> dict[str, Any]:
        if passphrase == "wrong-passphrase":
            raise FakeVaultBundleAuthError("Invalid passphrase or corrupted authentication tag.")
        if "tampered" in bundle_path.name:
            raise FakeVaultBundleIntegrityError("SHA-256 checksum mismatch for HUMAN.md.")
        return {
            "valid": True,
            "bundle_path": str(bundle_path),
            "schema_version": 1,
            "lavania_version": "0.2.0",
            "created_at": "2026-12-12T16:00:00Z",
            "file_count": 7,
            "includes_vault_keys": True,
            "verified_files": ["HUMAN.md", "config.toml", "index.db"],
        }

    def fake_restore_encrypted_vault(
        bundle_path: Path,
        passphrase: str,
        target_root: Path | None = None,
        secret_store: Any = None,
        *,
        overwrite: bool = False,
    ) -> dict[str, Any]:
        _ = target_root
        assert secret_store is not None
        if passphrase == "wrong-passphrase":
            raise FakeVaultBundleAuthError("Invalid passphrase for vault bundle.")
        if not overwrite:
            raise FileExistsError("Target Lavania root already exists and overwrite is false.")
        recorded_restore.append({"bundle_path": str(bundle_path), "overwrite": overwrite})
        return {
            "restored": True,
            "target_root": str(tmp_path / "lavania-root"),
            "file_count": 7,
            "vault_keys_restored": True,
            "pseudonym_rows_verified": 14,
            "backup_path": str(tmp_path / "lavania-root-backup"),
            "message": "Restored encrypted vault and verified 14 pseudonym entries.",
        }

    _install_fake_module(
        monkeypatch,
        "lavania.portability.vault_bundle",
        {
            "VaultBundleError": FakeVaultBundleError,
            "VaultBundleAuthError": FakeVaultBundleAuthError,
            "VaultBundleIntegrityError": FakeVaultBundleIntegrityError,
            "export_encrypted_vault": fake_export_encrypted_vault,
            "export_readable_folder": fake_export_readable_folder,
            "verify_encrypted_vault": fake_verify_encrypted_vault,
            "restore_encrypted_vault": fake_restore_encrypted_vault,
        },
    )

    bundle_file = tmp_path / "backup.lavania-vault"
    folder_dir = tmp_path / "portable-folder"

    # Export vault: short passphrase rejected with 400
    short_pw = auth_client.post(
        "/desktop/portability/export-vault",
        json={"destination_path": str(bundle_file), "passphrase": "short"},
    )
    assert short_pw.status_code == 400
    assert "8 characters" in short_pw.json()["detail"]

    # Export vault: empty path rejected with 400
    empty_path = auth_client.post(
        "/desktop/portability/export-vault",
        json={"destination_path": "   ", "passphrase": "strong-passphrase-value"},
    )
    assert empty_path.status_code == 400

    # Export vault: valid round-trip
    exp_res = auth_client.post(
        "/desktop/portability/export-vault",
        json={"destination_path": str(bundle_file), "passphrase": "strong-passphrase-value"},
    )
    assert exp_res.status_code == 200
    exp_data = exp_res.json()["data"]
    assert exp_data["includes_vault_keys"] is True
    assert exp_data["excluded_secrets"] == ["env"]
    assert exp_data["file_count"] == 7

    # Export readable folder
    folder_res = auth_client.post(
        "/desktop/portability/export-folder",
        json={"destination_dir": str(folder_dir)},
    )
    assert folder_res.status_code == 200
    assert folder_res.json()["data"]["playbooks_exported"] == 3
    assert folder_res.json()["data"]["redactions_applied"] == 4

    # Verify vault: valid, wrong passphrase (403), tampered integrity (400)
    ver_res = auth_client.post(
        "/desktop/portability/verify-vault",
        json={"bundle_path": str(bundle_file), "passphrase": "strong-passphrase-value"},
    )
    assert ver_res.status_code == 200
    assert ver_res.json()["data"]["valid"] is True
    assert ver_res.json()["data"]["schema_version"] == 1

    bad_pw_verify = auth_client.post(
        "/desktop/portability/verify-vault",
        json={"bundle_path": str(bundle_file), "passphrase": "wrong-passphrase"},
    )
    assert bad_pw_verify.status_code == 403

    tampered_verify = auth_client.post(
        "/desktop/portability/verify-vault",
        json={
            "bundle_path": str(tmp_path / "tampered.lavania-vault"),
            "passphrase": "strong-passphrase-value",
        },
    )
    assert tampered_verify.status_code == 400

    # Restore vault: confirm guard (false or omitted -> 400)
    unconfirmed = auth_client.post(
        "/desktop/portability/restore-vault",
        json={
            "bundle_path": str(bundle_file),
            "passphrase": "strong-passphrase-value",
            "confirm": False,
        },
    )
    assert unconfirmed.status_code == 400
    assert "confirm=true" in unconfirmed.json()["detail"]
    assert recorded_restore == []

    omitted_confirm = auth_client.post(
        "/desktop/portability/restore-vault",
        json={
            "bundle_path": str(bundle_file),
            "passphrase": "strong-passphrase-value",
        },
    )
    assert omitted_confirm.status_code == 400

    # Restore vault: overwrite=False error -> 400, wrong passphrase -> 403
    no_overwrite = auth_client.post(
        "/desktop/portability/restore-vault",
        json={
            "bundle_path": str(bundle_file),
            "passphrase": "strong-passphrase-value",
            "confirm": True,
            "overwrite": False,
        },
    )
    assert no_overwrite.status_code == 400

    wrong_pw_restore = auth_client.post(
        "/desktop/portability/restore-vault",
        json={
            "bundle_path": str(bundle_file),
            "passphrase": "wrong-passphrase",
            "confirm": True,
        },
    )
    assert wrong_pw_restore.status_code == 403

    # Restore vault: confirmed valid round-trip
    rest_res = auth_client.post(
        "/desktop/portability/restore-vault",
        json={
            "bundle_path": str(bundle_file),
            "passphrase": "strong-passphrase-value",
            "confirm": True,
            "overwrite": True,
        },
    )
    assert rest_res.status_code == 200
    rest_data = rest_res.json()["data"]
    assert rest_data["restored"] is True
    assert rest_data["vault_keys_restored"] is True
    assert rest_data["pseudonym_rows_verified"] == 14
    assert len(recorded_restore) == 1
