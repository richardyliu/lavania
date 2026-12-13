"""Authenticated Wave 2 sovereignty REST API routes (WP-9).

Exposes the loopback-only, owner-token-only Wave 2 endpoints consumed by the
native Lavania macOS desktop application:

- Scoped MCP Access Control & Knock-to-Ask:
  - ``GET /desktop/access/policies``
  - ``PUT /desktop/access/policies/{agent_id}``
  - ``POST /desktop/access/policies/{agent_id}/token``
  - ``POST /desktop/access/policies/{agent_id}/revoke``
  - ``GET /desktop/access/knocks``
  - ``POST /desktop/access/knocks/demo``
  - ``POST /desktop/access/knocks/{knock_id}/decide``
  - ``GET /desktop/access/audit``
- Portable Encrypted Vault & Readable Folder Export:
  - ``POST /desktop/portability/export-vault``
  - ``POST /desktop/portability/export-folder``
  - ``POST /desktop/portability/verify-vault``
  - ``POST /desktop/portability/restore-vault``

All routes inherit owner Bearer authentication and the HTTP 403 scoped-visitor
token guard from :class:`lavania.security.auth.LocalAPIAuthMiddleware`.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, NoReturn

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from ..platform import MemorySecretStore, PlatformNotSupportedError, get_secret_store
from ..store import fts
from .models import ApiResponse

wave2_sovereignty_router = APIRouter(tags=["desktop-wave2"])

_VALID_DOMAINS = frozenset({"work", "personal", "calendar", "health", "playbooks", "raw_captures"})
_VALID_POLICY_STATUSES = frozenset({"active", "paused", "revoked"})
_VALID_KNOCK_POLICIES = frozenset({"knock", "auto_deny", "auto_allow"})
_VALID_KNOCK_DECISIONS = frozenset({"approved_once", "approved_domain", "denied"})
_SAFE_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,160}$")
_MIN_PASSPHRASE_LENGTH = 8
_ONE_TIME_TOKEN_WARNING = "Store this token now. It will not be shown again."


# ── Request models ──────────────────────────────────────────────────────────


class AccessPolicyUpsertRequest(BaseModel):
    """Request body for creating or updating a scoped MCP agent access policy."""

    display_name: str | None = Field(
        default=None,
        max_length=160,
        description="Human-readable label for the external AI agent.",
    )
    allowed_domains: list[str] | None = Field(
        default=None,
        max_length=16,
        description=(
            "Allowed context domains subset of "
            "['work', 'personal', 'calendar', 'health', 'playbooks', 'raw_captures']."
        ),
    )
    allow_receipts: bool | None = Field(
        default=None,
        description="Whether this agent may read direct evidence receipts and verbatim quotes.",
    )
    allow_writes: bool | None = Field(
        default=None,
        description="Whether this agent may write or correct durable memory entries.",
    )
    max_lookback_days: int | None = Field(
        default=None,
        ge=1,
        le=3650,
        description="Optional lookback limit in days; pass null for unlimited history.",
    )
    knock_policy: str | None = Field(
        default=None,
        max_length=32,
        description="Out-of-scope handling policy: 'knock', 'auto_deny', or 'auto_allow'.",
    )
    status: str | None = Field(
        default=None,
        max_length=32,
        description="Policy lifecycle status: 'active', 'paused', or 'revoked'.",
    )
    expires_at: str | None = Field(
        default=None,
        max_length=64,
        description="Optional ISO-8601 expiration timestamp; pass null for no expiration.",
    )


class KnockDecideRequest(BaseModel):
    """Request body for resolving a pending Knock-to-Ask request."""

    decision: str = Field(
        ...,
        min_length=1,
        max_length=32,
        description="Decision: 'approved_once', 'approved_domain', or 'denied'.",
    )


class DemoKnockRequest(BaseModel):
    """Optional request body for triggering a synthetic demo knock."""

    agent_id: str = Field(
        default="cursor-agent",
        min_length=1,
        max_length=160,
        description="Agent identifier shown on the synthetic knock request.",
    )
    requested_domain: str = Field(
        default="health",
        min_length=1,
        max_length=64,
        description="Domain requested by the synthetic knock.",
    )
    tool_name: str = Field(
        default="search",
        min_length=1,
        max_length=128,
        description="MCP tool name attributed to the synthetic knock.",
    )
    query_preview: str = Field(
        default="Check sleep quality and travel calendar correlation",
        max_length=500,
        description="Scrubbed query preview shown in the live approval banner.",
    )


class VaultExportRequest(BaseModel):
    """Request body for exporting an encrypted portable ``.lavania-vault`` bundle."""

    destination_path: str = Field(
        ...,
        max_length=2048,
        description="Absolute destination file path for the encrypted .lavania-vault bundle.",
    )
    passphrase: str = Field(
        ...,
        max_length=512,
        description="User passphrase (minimum 8 characters) protecting the bundle.",
    )


class ReadableFolderExportRequest(BaseModel):
    """Request body for exporting a human-readable scrubbed folder."""

    destination_dir: str = Field(
        ...,
        max_length=2048,
        description="Absolute destination directory path for the human-readable export.",
    )


class VaultVerifyRequest(BaseModel):
    """Request body for verifying an encrypted ``.lavania-vault`` bundle."""

    bundle_path: str = Field(
        ...,
        max_length=2048,
        description="Absolute path to the .lavania-vault file to verify.",
    )
    passphrase: str = Field(
        ...,
        max_length=512,
        description="Passphrase used to decrypt and verify the bundle.",
    )


class VaultRestoreRequest(BaseModel):
    """Request body for restoring a verified ``.lavania-vault`` bundle."""

    bundle_path: str = Field(
        ...,
        max_length=2048,
        description="Absolute path to the .lavania-vault file to restore.",
    )
    passphrase: str = Field(
        ...,
        max_length=512,
        description="Passphrase used to decrypt and verify the bundle.",
    )
    confirm: bool = Field(
        default=False,
        description="Must be explicitly set to true to confirm vault restoration.",
    )
    overwrite: bool = Field(
        default=True,
        description="Whether to replace existing data after saving a safety backup.",
    )


# ── Internal helpers ────────────────────────────────────────────────────────


def _validate_resource_id(value: str, label: str) -> str:
    candidate = value.strip()
    if (
        not candidate
        or ".." in candidate
        or "/" in candidate
        or "\\" in candidate
        or not _SAFE_RESOURCE_ID_RE.match(candidate)
    ):
        raise HTTPException(status_code=400, detail=f"Invalid {label} identifier.")
    return candidate


def _validate_non_empty_path(raw_path: str, label: str) -> Path:
    trimmed = raw_path.strip()
    if not trimmed or "\x00" in trimmed:
        raise HTTPException(status_code=400, detail=f"{label} must not be empty.")
    return Path(trimmed).expanduser()


def _resolve_portability_secret_store() -> Any:
    """Resolve the active secret store for vault key export/restore."""
    if os.environ.get("LAVANIA_LLM_MOCK", "").strip().lower() in {"1", "true", "yes"}:
        return MemorySecretStore()
    try:
        return get_secret_store()
    except PlatformNotSupportedError:
        return MemorySecretStore()


def _raise_vault_http_error(exc: Exception, vb_mod: Any) -> NoReturn:
    """Translate portability vault exceptions into clean English HTTP errors."""
    auth_err_cls = getattr(vb_mod, "VaultBundleAuthError", None)
    integrity_err_cls = getattr(vb_mod, "VaultBundleIntegrityError", None)
    bundle_err_cls = getattr(vb_mod, "VaultBundleError", None)

    if isinstance(auth_err_cls, type) and isinstance(exc, auth_err_cls):
        raise HTTPException(
            status_code=403,
            detail=str(exc) or "Invalid vault passphrase or authentication failed.",
        ) from exc
    if isinstance(integrity_err_cls, type) and isinstance(exc, integrity_err_cls):
        raise HTTPException(
            status_code=400,
            detail=str(exc) or "Vault bundle failed integrity verification.",
        ) from exc
    if isinstance(bundle_err_cls, type) and isinstance(exc, bundle_err_cls):
        raise HTTPException(
            status_code=400,
            detail=str(exc) or "Vault bundle operation failed.",
        ) from exc
    if isinstance(
        exc,
        (
            ValueError,
            FileNotFoundError,
            FileExistsError,
            NotADirectoryError,
            IsADirectoryError,
            PermissionError,
            OSError,
        ),
    ):
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    raise exc


# ── Pillar 1: Scoped MCP Access Control & Knock-to-Ask ──────────────────────


@wave2_sovereignty_router.get(
    "/desktop/access/policies",
    response_model=ApiResponse,
    summary="List all scoped MCP agent access policies",
)
def desktop_list_access_policies() -> ApiResponse:
    """Return every configured agent access policy without exposing raw tokens."""
    from ..access.policies import ensure_schema, list_policies, seed_default_policies

    with fts.cursor() as conn:
        ensure_schema(conn)
        seed_default_policies(conn)
        policies = list_policies(conn)
    return ApiResponse(success=True, data={"policies": policies})


@wave2_sovereignty_router.put(
    "/desktop/access/policies/{agent_id}",
    response_model=ApiResponse,
    summary="Create or update a scoped MCP agent access policy",
)
def desktop_upsert_access_policy(
    agent_id: str,
    body: AccessPolicyUpsertRequest,
) -> ApiResponse:
    """Persist domain scopes, receipt/write flags, lookback cap, and knock policy."""
    safe_id = _validate_resource_id(agent_id, "agent")

    normalized_domains: list[str] | None = None
    if body.allowed_domains is not None:
        seen: set[str] = set()
        normalized_domains = []
        for raw_domain in body.allowed_domains:
            domain = raw_domain.strip().lower()
            if domain not in _VALID_DOMAINS:
                allowed = ", ".join(sorted(_VALID_DOMAINS))
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid domain '{raw_domain}'; expected one of: {allowed}.",
                )
            if domain not in seen:
                seen.add(domain)
                normalized_domains.append(domain)

    normalized_knock_policy: str | None = None
    if body.knock_policy is not None:
        normalized_knock_policy = body.knock_policy.strip().lower()
        if normalized_knock_policy not in _VALID_KNOCK_POLICIES:
            allowed = ", ".join(sorted(_VALID_KNOCK_POLICIES))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid knock_policy '{body.knock_policy}'; expected one of: {allowed}.",
            )

    normalized_status: str | None = None
    if body.status is not None:
        normalized_status = body.status.strip().lower()
        if normalized_status not in _VALID_POLICY_STATUSES:
            allowed = ", ".join(sorted(_VALID_POLICY_STATUSES))
            raise HTTPException(
                status_code=400,
                detail=f"Invalid status '{body.status}'; expected one of: {allowed}.",
            )

    kwargs: dict[str, Any] = {}
    if body.display_name is not None:
        trimmed_name = body.display_name.strip()
        if not trimmed_name:
            raise HTTPException(status_code=400, detail="display_name must not be empty.")
        kwargs["display_name"] = trimmed_name
    if normalized_domains is not None:
        kwargs["allowed_domains"] = normalized_domains
    if body.allow_receipts is not None:
        kwargs["allow_receipts"] = body.allow_receipts
    if body.allow_writes is not None:
        kwargs["allow_writes"] = body.allow_writes
    if "max_lookback_days" in body.model_fields_set:
        kwargs["max_lookback_days"] = body.max_lookback_days
    if normalized_knock_policy is not None:
        kwargs["knock_policy"] = normalized_knock_policy
    if normalized_status is not None:
        kwargs["status"] = normalized_status
    if "expires_at" in body.model_fields_set:
        kwargs["expires_at"] = body.expires_at

    from ..access.policies import ensure_schema, seed_default_policies, upsert_policy

    try:
        with fts.cursor() as conn:
            ensure_schema(conn)
            seed_default_policies(conn)
            policy = upsert_policy(conn, safe_id, **kwargs)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data={"policy": policy})


@wave2_sovereignty_router.post(
    "/desktop/access/policies/{agent_id}/token",
    response_model=ApiResponse,
    summary="Issue or rotate a one-time scoped visitor token for an agent",
)
def desktop_issue_access_token(agent_id: str) -> ApiResponse:
    """Issue a scoped ``lv_agt_*`` bearer token and return the plaintext value once."""
    safe_id = _validate_resource_id(agent_id, "agent")
    from ..access.policies import ensure_schema, issue_scoped_token, seed_default_policies

    try:
        with fts.cursor() as conn:
            ensure_schema(conn)
            seed_default_policies(conn)
            token, policy = issue_scoped_token(conn, safe_id)
    except KeyError as exc:
        raise HTTPException(
            status_code=404, detail=f"Access policy '{safe_id}' not found."
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return ApiResponse(
        success=True,
        data={
            "agent_id": safe_id,
            "token": token,
            "policy": policy,
            "warning": _ONE_TIME_TOKEN_WARNING,
        },
    )


@wave2_sovereignty_router.post(
    "/desktop/access/policies/{agent_id}/revoke",
    response_model=ApiResponse,
    summary="Immediately revoke an agent's scoped visitor token",
)
def desktop_revoke_access_policy(agent_id: str) -> ApiResponse:
    """Revoke an agent's token hash and transition its status to 'revoked'."""
    safe_id = _validate_resource_id(agent_id, "agent")
    from ..access.policies import ensure_schema, revoke_policy, seed_default_policies

    with fts.cursor() as conn:
        ensure_schema(conn)
        seed_default_policies(conn)
        policy = revoke_policy(conn, safe_id)
    if policy is None:
        raise HTTPException(status_code=404, detail=f"Access policy '{safe_id}' not found.")
    return ApiResponse(success=True, data={"policy": policy})


@wave2_sovereignty_router.get(
    "/desktop/access/knocks",
    response_model=ApiResponse,
    summary="List active pending knocks and recently resolved knock requests",
)
def desktop_list_knocks() -> ApiResponse:
    """Return pending knocks with remaining TTL seconds plus recent knock decisions."""
    from ..access.knocks import list_knocks
    from ..access.policies import ensure_schema

    with fts.cursor() as conn:
        ensure_schema(conn)
        payload = list_knocks(conn)
    return ApiResponse(success=True, data=payload)


@wave2_sovereignty_router.post(
    "/desktop/access/knocks/demo",
    response_model=ApiResponse,
    summary="Trigger a synthetic demo knock for testing live approval UX",
)
def desktop_trigger_demo_knock(body: DemoKnockRequest | None = None) -> ApiResponse:
    """Create a non-blocking synthetic pending knock for Menu Bar and Desktop preview."""
    req = body or DemoKnockRequest()
    safe_agent_id = _validate_resource_id(req.agent_id, "agent")
    normalized_domain = req.requested_domain.strip().lower()
    if normalized_domain not in _VALID_DOMAINS:
        allowed = ", ".join(sorted(_VALID_DOMAINS))
        raise HTTPException(
            status_code=400,
            detail=f"Invalid requested_domain '{req.requested_domain}'; expected one of: {allowed}.",
        )
    tool_name = req.tool_name.strip()
    if not tool_name:
        raise HTTPException(status_code=400, detail="tool_name must not be empty.")

    from ..access.knocks import create_demo_knock
    from ..access.policies import ensure_schema, seed_default_policies

    try:
        with fts.cursor() as conn:
            ensure_schema(conn)
            seed_default_policies(conn)
            knock = create_demo_knock(
                conn,
                agent_id=safe_agent_id,
                requested_domain=normalized_domain,
                tool_name=tool_name,
                query_preview=req.query_preview,
            )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ApiResponse(success=True, data={"knock": knock})


@wave2_sovereignty_router.post(
    "/desktop/access/knocks/{knock_id}/decide",
    response_model=ApiResponse,
    summary="Approve or deny a pending Knock-to-Ask request",
)
def desktop_decide_knock(knock_id: str, body: KnockDecideRequest) -> ApiResponse:
    """Resolve a pending knock with 'approved_once', 'approved_domain', or 'denied'."""
    safe_id = _validate_resource_id(knock_id, "knock")
    normalized_decision = body.decision.strip().lower()
    if normalized_decision not in _VALID_KNOCK_DECISIONS:
        allowed = ", ".join(sorted(_VALID_KNOCK_DECISIONS))
        raise HTTPException(
            status_code=400,
            detail=f"Invalid decision '{body.decision}'; expected one of: {allowed}.",
        )

    from ..access.knocks import resolve_knock
    from ..access.policies import ensure_schema

    try:
        with fts.cursor() as conn:
            ensure_schema(conn)
            knock = resolve_knock(conn, safe_id, normalized_decision)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if knock is None:
        raise HTTPException(status_code=404, detail=f"Knock request '{safe_id}' not found.")
    return ApiResponse(success=True, data={"knock": knock})


@wave2_sovereignty_router.get(
    "/desktop/access/audit",
    response_model=ApiResponse,
    summary="List recent scoped MCP access audit log entries",
)
def desktop_list_access_audit(
    limit: int = Query(
        default=50,
        ge=1,
        le=500,
        description="Maximum number of recent audit log entries to return.",
    ),
) -> ApiResponse:
    """Return chronological access control audit entries (newest first)."""
    from ..access.knocks import list_audit_entries
    from ..access.policies import ensure_schema

    with fts.cursor() as conn:
        ensure_schema(conn)
        entries = list_audit_entries(conn, limit=limit)
    return ApiResponse(success=True, data={"entries": entries})


# ── Pillar 2: Portable Encrypted Vault & Readable Folder Export ─────────────


@wave2_sovereignty_router.post(
    "/desktop/portability/export-vault",
    response_model=ApiResponse,
    summary="Export a passphrase-encrypted portable .lavania-vault bundle",
)
def desktop_export_encrypted_vault(body: VaultExportRequest) -> ApiResponse:
    """Package local memory, index snapshot, and vault keys into an encrypted bundle."""
    destination = _validate_non_empty_path(body.destination_path, "destination_path")
    if len(body.passphrase) < _MIN_PASSPHRASE_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"Passphrase must be at least {_MIN_PASSPHRASE_LENGTH} characters long.",
        )

    from ..portability import vault_bundle as vb

    try:
        result = vb.export_encrypted_vault(
            destination,
            body.passphrase,
            secret_store=_resolve_portability_secret_store(),
        )
    except Exception as exc:  # noqa: BLE001 - mapped to explicit HTTP 400/403 errors
        _raise_vault_http_error(exc, vb)
    return ApiResponse(success=True, data=result)


@wave2_sovereignty_router.post(
    "/desktop/portability/export-folder",
    response_model=ApiResponse,
    summary="Export a human-readable, secret-scrubbed portable folder",
)
def desktop_export_readable_folder(body: ReadableFolderExportRequest) -> ApiResponse:
    """Export HUMAN.md, scrubbed memory, redacted snapshot, and shareable playbooks."""
    destination_dir = _validate_non_empty_path(body.destination_dir, "destination_dir")

    from ..portability import vault_bundle as vb

    try:
        result = vb.export_readable_folder(destination_dir)
    except Exception as exc:  # noqa: BLE001 - mapped to explicit HTTP 400 errors
        _raise_vault_http_error(exc, vb)
    return ApiResponse(success=True, data=result)


@wave2_sovereignty_router.post(
    "/desktop/portability/verify-vault",
    response_model=ApiResponse,
    summary="Verify a .lavania-vault bundle passphrase and manifest checksums",
)
def desktop_verify_encrypted_vault(body: VaultVerifyRequest) -> ApiResponse:
    """Decrypt and verify every manifest SHA-256 digest without mutating live data."""
    bundle_path = _validate_non_empty_path(body.bundle_path, "bundle_path")
    if not body.passphrase:
        raise HTTPException(status_code=400, detail="Passphrase must not be empty.")

    from ..portability import vault_bundle as vb

    try:
        result = vb.verify_encrypted_vault(bundle_path, body.passphrase)
    except Exception as exc:  # noqa: BLE001 - mapped to explicit HTTP 400/403 errors
        _raise_vault_http_error(exc, vb)
    return ApiResponse(success=True, data=result)


@wave2_sovereignty_router.post(
    "/desktop/portability/restore-vault",
    response_model=ApiResponse,
    summary="Restore a verified .lavania-vault bundle into the local Lavania root",
)
def desktop_restore_encrypted_vault(body: VaultRestoreRequest) -> ApiResponse:
    """Restore encrypted vault contents and Keychain keys after explicit confirmation."""
    if body.confirm is not True:
        raise HTTPException(
            status_code=400,
            detail="Confirmation required: set confirm=true to restore an encrypted vault.",
        )
    bundle_path = _validate_non_empty_path(body.bundle_path, "bundle_path")
    if not body.passphrase:
        raise HTTPException(status_code=400, detail="Passphrase must not be empty.")

    from ..portability import vault_bundle as vb

    try:
        result = vb.restore_encrypted_vault(
            bundle_path,
            body.passphrase,
            secret_store=_resolve_portability_secret_store(),
            overwrite=body.overwrite,
        )
    except Exception as exc:  # noqa: BLE001 - mapped to explicit HTTP 400/403 errors
        _raise_vault_http_error(exc, vb)
    return ApiResponse(success=True, data=result)
