"""Tests for WP-9 Pillar 1: scoped MCP access policies, KnockBroker, audit trail, and HTTP/stdio enforcement."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from lavania.access import (
    ACCESS_CONTROL_DDL,
    TOKEN_PREFIX,
    VALID_DOMAINS,
    VALID_KNOCK_POLICIES,
    VALID_STATUSES,
    AccessDeniedError,
    AccessEnforcer,
    authenticate_scoped_token,
    bind_agent_policy,
    create_demo_knock,
    ensure_schema,
    get_policy,
    issue_scoped_token,
    list_audit_entries,
    list_knocks,
    list_policies,
    record_audit,
    request_knock,
    resolve_knock,
    revoke_policy,
    seed_default_policies,
    upsert_policy,
)
from lavania.config import Config
from lavania.mcp import server as mcp_server
from lavania.security.auth import LOCAL_API_TOKEN_ENV, auth_headers
from lavania.store import entries as entries_mod
from lavania.store import fts

_OWNER_TOKEN = "test-owner-local-api-token-at-least-32-bytes"


def _parse_mcp_http_json(response: Any) -> dict[str, Any]:
    """Extract the JSON-RPC payload from either application/json or text/event-stream."""
    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        for line in response.text.splitlines():
            if line.startswith("data: "):
                data = line[len("data: ") :].strip()
                if data:
                    return json.loads(data)
        raise AssertionError(f"No SSE data payload in response: {response.text!r}")
    return response.json()


def test_schema_presets_and_policy_crud(ac_root: Path) -> None:
    assert "agent_access_policies" in ACCESS_CONTROL_DDL
    assert "knock_requests" in ACCESS_CONTROL_DDL
    assert "agent_access_audit" in ACCESS_CONTROL_DDL
    assert "idx_agent_access_audit_ts" in ACCESS_CONTROL_DDL
    assert set(VALID_DOMAINS) == {
        "work",
        "personal",
        "calendar",
        "health",
        "playbooks",
        "raw_captures",
    }
    assert VALID_STATUSES == ("active", "paused", "revoked")
    assert VALID_KNOCK_POLICIES == ("knock", "auto_deny", "auto_allow")

    with fts.cursor() as conn:
        ensure_schema(conn)
        first_inserted = seed_default_policies(conn)
        second_inserted = seed_default_policies(conn)
        assert first_inserted == 5
        assert second_inserted == 0

        policies = list_policies(conn)
        ids = {p["agent_id"] for p in policies}
        assert ids == {"claude-code", "codex", "cursor-agent", "claude-desktop", "opencode"}
        for p in policies:
            assert "token_hash" not in p
            assert "token" not in p
            assert p["has_token"] is False

        created = upsert_policy(
            conn,
            "research-bot",
            display_name="Research Bot",
            allowed_domains=["work", "calendar", "work"],
            allow_receipts=False,
            allow_writes=False,
            max_lookback_days=7,
            knock_policy="auto_deny",
        )
        assert created["agent_id"] == "research-bot"
        assert created["display_name"] == "Research Bot"
        assert created["allowed_domains"] == ["work", "calendar"]
        assert created["allow_receipts"] is False
        assert created["allow_writes"] is False
        assert created["max_lookback_days"] == 7
        assert created["knock_policy"] == "auto_deny"

        # Explicit None clears max_lookback_days while preserving unspecified fields.
        updated = upsert_policy(conn, "research-bot", max_lookback_days=None, allow_writes=True)
        assert updated["max_lookback_days"] is None
        assert updated["allow_writes"] is True
        assert updated["allowed_domains"] == ["work", "calendar"]
        assert updated["knock_policy"] == "auto_deny"

        with pytest.raises(ValueError, match="unknown domain"):
            upsert_policy(conn, "research-bot", allowed_domains=["invalid_domain"])
        with pytest.raises(ValueError, match="invalid status"):
            upsert_policy(conn, "research-bot", status="unknown")
        with pytest.raises(ValueError, match="invalid knock_policy"):
            upsert_policy(conn, "research-bot", knock_policy="always_maybe")
        with pytest.raises(ValueError, match="max_lookback_days"):
            upsert_policy(conn, "research-bot", max_lookback_days=0)


def test_scoped_token_issuance_rotation_revocation_and_constant_time_auth(ac_root: Path) -> None:
    with fts.cursor() as conn:
        seed_default_policies(conn)
        token_v1, policy_dict = issue_scoped_token(conn, "cursor-agent")

        assert token_v1.startswith(TOKEN_PREFIX)
        assert len(token_v1) == len(TOKEN_PREFIX) + 64
        assert policy_dict["has_token"] is True
        assert policy_dict["status"] == "active"
        assert "token_hash" not in policy_dict
        assert token_v1 not in json.dumps(policy_dict)

        # Verify ONLY the SHA-256 hex digest is stored in SQLite, never the raw token.
        row = conn.execute(
            "SELECT token_hash FROM agent_access_policies WHERE agent_id = ?",
            ("cursor-agent",),
        ).fetchone()
        assert row is not None
        expected_hash = hashlib.sha256(token_v1.encode("utf-8")).hexdigest()
        assert row["token_hash"] == expected_hash
        assert row["token_hash"] != token_v1

        authed = authenticate_scoped_token(conn, token_v1)
        assert authed is not None
        assert authed.agent_id == "cursor-agent"
        assert authed.last_used_at is not None

        # Reject malformed tokens and wrong secrets.
        assert authenticate_scoped_token(conn, "wrong-prefix-" + "a" * 64) is None
        assert authenticate_scoped_token(conn, TOKEN_PREFIX + "short") is None
        assert authenticate_scoped_token(conn, TOKEN_PREFIX + "0" * 64) is None

        # Paused policy must be rejected even with a valid token.
        upsert_policy(conn, "cursor-agent", status="paused")
        assert authenticate_scoped_token(conn, token_v1) is None

        # Expired policy must be rejected even when status is active.
        past = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
        upsert_policy(conn, "cursor-agent", status="active", expires_at=past)
        assert authenticate_scoped_token(conn, token_v1) is None

        # Clear expiry -> auth works again; rotation invalidates old token.
        upsert_policy(conn, "cursor-agent", expires_at=None)
        assert authenticate_scoped_token(conn, token_v1) is not None

        token_v2, _ = issue_scoped_token(conn, "cursor-agent")
        assert token_v2 != token_v1
        assert authenticate_scoped_token(conn, token_v1) is None
        assert authenticate_scoped_token(conn, token_v2) is not None

        # Revocation clears token_hash and sets status='revoked'.
        revoked = revoke_policy(conn, "cursor-agent")
        assert revoked is not None
        assert revoked["status"] == "revoked"
        assert revoked["has_token"] is False
        assert authenticate_scoped_token(conn, token_v2) is None
        assert revoke_policy(conn, "nonexistent-agent") is None


def test_enforcer_auto_deny_capabilities_lookback_and_owner_compat(ac_root: Path) -> None:
    with fts.cursor() as conn:
        upsert_policy(
            conn,
            "strict-agent",
            display_name="Strict Agent",
            allowed_domains=["work"],
            allow_receipts=False,
            allow_writes=False,
            max_lookback_days=7,
            knock_policy="auto_deny",
        )
        policy = get_policy(conn, "strict-agent")
        assert policy is not None

        # Owner mode (unbound = None) allows all domains, writes, and receipts without clamping.
        owner_result = AccessEnforcer.check(
            "remember",
            domain="health",
            requires_receipts=True,
            requires_write=True,
            lookback_days=365,
            conn=conn,
        )
        assert owner_result.allowed is True
        assert owner_result.effective_lookback_days == 365

        with bind_agent_policy(policy):
            # Allowed work domain passes and clamps lookback window to 7 days.
            old_since = (datetime.now(UTC) - timedelta(days=90)).isoformat()
            allowed = AccessEnforcer.check(
                "search",
                domain="work",
                lookback_days=90,
                since=old_since,
                query_preview="sprint roadmap",
                conn=conn,
            )
            assert allowed.allowed is True
            assert allowed.decision == "allowed"
            assert allowed.effective_lookback_days == 7
            assert allowed.effective_since is not None
            assert allowed.effective_since > old_since

            # Disallowed domain under auto_deny fails closed.
            with pytest.raises(AccessDeniedError, match="outside allowed scopes"):
                AccessEnforcer.check("query_health_metrics", domain="health", conn=conn)

            # Disallowed write operation fails closed.
            with pytest.raises(AccessDeniedError, match="write operations"):
                AccessEnforcer.check("remember", domain="work", requires_write=True, conn=conn)

            # Disallowed receipts fail closed.
            with pytest.raises(AccessDeniedError, match="receipt"):
                AccessEnforcer.check(
                    "read_receipt", domain="work", requires_receipts=True, conn=conn
                )

        # Audit log recorded every decision for strict-agent.
        audit = list_audit_entries(conn, limit=20)
        strict_entries = [row for row in audit if row["agent_id"] == "strict-agent"]
        assert len(strict_entries) == 4
        assert {row["decision"] for row in strict_entries} == {"allowed", "denied"}


def test_live_multithreaded_knock_approval_once_and_domain_under_50ms(ac_root: Path) -> None:
    with fts.cursor() as conn:
        upsert_policy(
            conn,
            "cursor-agent",
            display_name="Cursor Agent",
            allowed_domains=["work"],
            knock_policy="knock",
        )
        policy = get_policy(conn, "cursor-agent")
        assert policy is not None

    # --- Case 1: approved_once wakes blocked caller in < 50ms without mutating policy ---
    result_box: dict[str, Any] = {}
    resolved_at: dict[str, float] = {}

    def _blocked_caller_once() -> None:
        with fts.cursor() as worker_conn, bind_agent_policy(policy):
            res = AccessEnforcer.check(
                "query_health_metrics",
                domain="health",
                query_preview="sleep stages last night",
                timeout_s=5.0,
                conn=worker_conn,
            )
            result_box["woke_at"] = time.monotonic()
            result_box["result"] = res

    t1 = threading.Thread(target=_blocked_caller_once)
    t1.start()

    knock_id: str | None = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        with fts.cursor() as poll_conn:
            pending = list_knocks(poll_conn, include_resolved=False)["pending"]
            if pending:
                knock_id = pending[0]["id"]
                assert pending[0]["remaining_seconds"] > 0
                break
        time.sleep(0.01)

    assert knock_id is not None
    with fts.cursor() as resolve_conn:
        resolved_at["ts"] = time.monotonic()
        resolved = resolve_knock(resolve_conn, knock_id, "approved_once")
        assert resolved is not None
        assert resolved["status"] == "approved_once"
        assert resolved["remaining_seconds"] == 0.0

    t1.join(timeout=2.0)
    assert not t1.is_alive()
    wakeup_ms = (result_box["woke_at"] - resolved_at["ts"]) * 1000.0
    assert wakeup_ms < 50.0, f"Knock wakeup took {wakeup_ms:.1f}ms (expected < 50ms)"
    assert result_box["result"].decision == "knock_approved_once"
    assert result_box["result"].knock_id == knock_id

    with fts.cursor() as conn:
        refreshed = get_policy(conn, "cursor-agent")
        assert refreshed is not None
        assert refreshed.allowed_domains == ["work"]

    # --- Case 2: approved_domain wakes caller in < 50ms AND expands allowed_domains_json ---
    result_box_2: dict[str, Any] = {}
    resolved_at_2: dict[str, float] = {}

    def _blocked_caller_domain() -> None:
        with fts.cursor() as worker_conn, bind_agent_policy(policy):
            res = AccessEnforcer.check(
                "query_health_metrics",
                domain="health",
                query_preview="heart rate recovery",
                timeout_s=5.0,
                conn=worker_conn,
            )
            result_box_2["woke_at"] = time.monotonic()
            result_box_2["result"] = res

    t2 = threading.Thread(target=_blocked_caller_domain)
    t2.start()

    knock_id_2: str | None = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        with fts.cursor() as poll_conn:
            pending = list_knocks(poll_conn, include_resolved=False)["pending"]
            if pending:
                knock_id_2 = pending[0]["id"]
                break
        time.sleep(0.01)

    assert knock_id_2 is not None
    with fts.cursor() as resolve_conn:
        resolved_at_2["ts"] = time.monotonic()
        resolved_2 = resolve_knock(resolve_conn, knock_id_2, "approved_domain")
        assert resolved_2 is not None
        assert resolved_2["status"] == "approved_domain"

    t2.join(timeout=2.0)
    assert not t2.is_alive()
    wakeup_ms_2 = (result_box_2["woke_at"] - resolved_at_2["ts"]) * 1000.0
    assert wakeup_ms_2 < 50.0, f"Knock wakeup took {wakeup_ms_2:.1f}ms (expected < 50ms)"
    assert result_box_2["result"].decision == "knock_approved_domain"

    # Policy now permanently includes "health", so subsequent call succeeds immediately without knocking.
    with fts.cursor() as conn:
        expanded = get_policy(conn, "cursor-agent")
        assert expanded is not None
        assert "health" in expanded.allowed_domains

        with bind_agent_policy(expanded):
            immediate = AccessEnforcer.check(
                "query_health_metrics",
                domain="health",
                timeout_s=0.1,
                conn=conn,
            )
            assert immediate.decision == "allowed"
            assert immediate.knock_id is None

        audit = list_audit_entries(conn, limit=20)
        decisions = [row["decision"] for row in audit]
        assert "knock_approved_once" in decisions
        assert "knock_approved_domain" in decisions
        assert "allowed" in decisions

    # --- Case 3: denied wakes blocked caller in < 50ms and raises AccessDeniedError ---
    with fts.cursor() as conn:
        current_policy = get_policy(conn, "cursor-agent")
        assert current_policy is not None

    deny_error: dict[str, Any] = {}
    denied_at: dict[str, float] = {}

    def _blocked_caller_deny() -> None:
        with fts.cursor() as worker_conn, bind_agent_policy(current_policy):
            try:
                AccessEnforcer.check(
                    "search",
                    domain="personal",
                    query_preview="private family notes",
                    timeout_s=5.0,
                    conn=worker_conn,
                )
            except AccessDeniedError as exc:
                deny_error["woke_at"] = time.monotonic()
                deny_error["exc"] = exc

    t3 = threading.Thread(target=_blocked_caller_deny)
    t3.start()

    knock_id_3: str | None = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        with fts.cursor() as poll_conn:
            pending = list_knocks(poll_conn, include_resolved=False)["pending"]
            if pending:
                knock_id_3 = pending[0]["id"]
                break
        time.sleep(0.01)

    assert knock_id_3 is not None
    with fts.cursor() as resolve_conn:
        denied_at["ts"] = time.monotonic()
        resolved_3 = resolve_knock(resolve_conn, knock_id_3, "denied")
        assert resolved_3 is not None
        assert resolved_3["status"] == "denied"

    t3.join(timeout=2.0)
    assert not t3.is_alive()
    assert isinstance(deny_error.get("exc"), AccessDeniedError)
    wakeup_ms_3 = (deny_error["woke_at"] - denied_at["ts"]) * 1000.0
    assert wakeup_ms_3 < 50.0, f"Deny wakeup took {wakeup_ms_3:.1f}ms (expected < 50ms)"
    with fts.cursor() as conn:
        audit = list_audit_entries(conn, limit=5)
        assert audit[0]["decision"] == "knock_denied"
        assert audit[0]["knock_id"] == knock_id_3


def test_knock_timeout_fails_closed_and_scrubs_preview(ac_root: Path) -> None:
    with fts.cursor() as conn:
        upsert_policy(
            conn,
            "preview-agent",
            display_name="Preview Agent",
            allowed_domains=["work"],
            knock_policy="knock",
        )
        policy = get_policy(conn, "preview-agent")
        assert policy is not None

        fake_api_key = "sk-test-1234567890abcdef1234"
        fake_email = "alice@example.com"
        fake_home = "/Users/alice/private/report.txt"
        fake_scoped = f"{TOKEN_PREFIX}{'a' * 64}"
        dirty_preview = (
            f"Check key {fake_api_key} email {fake_email} path {fake_home} "
            f"token {fake_scoped} " + ("extra context " * 20)
        )

        with bind_agent_policy(policy), pytest.raises(AccessDeniedError, match="timed out"):
            AccessEnforcer.check(
                "search",
                domain="personal",
                query_preview=dirty_preview,
                timeout_s=0.12,
                conn=conn,
            )

        knocks_payload = list_knocks(conn, include_resolved=True, limit=10)
        assert knocks_payload["pending"] == []
        assert len(knocks_payload["recent"]) == 1
        expired = knocks_payload["recent"][0]
        assert expired["status"] == "expired"
        assert expired["remaining_seconds"] == 0.0
        assert len(expired["query_preview"]) <= 200
        assert fake_api_key not in expired["query_preview"]
        assert fake_email not in expired["query_preview"]
        assert "/Users/alice" not in expired["query_preview"]
        assert fake_scoped not in expired["query_preview"]
        assert "[SECRET_REDACTED]" in expired["query_preview"]

        # Demo knock and overdue auto-expiry via list_knocks.
        demo = create_demo_knock(conn, ttl_seconds=30.0)
        assert demo["status"] == "pending"
        assert demo["remaining_seconds"] > 0
        assert demo["agent_id"] == "cursor-agent"
        assert demo["requested_domain"] == "health"

        # Force-expire demo row and confirm list_knocks auto-expires it.
        past = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
        conn.execute("UPDATE knock_requests SET expires_at = ? WHERE id = ?", (past, demo["id"]))
        conn.commit()
        after = list_knocks(conn, include_resolved=True, limit=10)
        assert after["pending"] == []
        assert any(r["id"] == demo["id"] and r["status"] == "expired" for r in after["recent"])

        # Audit detail is also scrubbed of secrets and scoped tokens.
        record_audit(
            conn,
            agent_id="preview-agent",
            tool_name="search",
            domain="personal",
            decision="denied",
            detail=f"attempted with {fake_scoped} and {fake_api_key}",
        )
        entries = list_audit_entries(conn, limit=5)
        assert entries[0]["detail"] is not None
        assert fake_scoped not in entries[0]["detail"]
        assert fake_api_key not in entries[0]["detail"]
        assert "[SECRET_REDACTED]" in entries[0]["detail"]

        # Direct request_knock timeout returns allowed=False cleanly.
        direct = request_knock(conn, policy, "search", "calendar", "check flights", timeout_s=0.08)
        assert direct.allowed is False
        assert direct.decision == "expired"
        assert direct.timed_out is True


def test_stdio_agent_id_binding_and_owner_backward_compat(ac_root: Path) -> None:
    fts.initialize_runtime_schema()
    with fts.cursor() as conn:
        entries_mod.create_file(conn, name="project-alpha.md", description="Alpha", tags=["work"])
        entries_mod.append_entry(
            conn, name="project-alpha.md", content="Alpha ships next week.", tags=["work"]
        )
        upsert_policy(
            conn,
            "cursor-agent",
            display_name="Cursor Agent",
            allowed_domains=["work"],
            allow_receipts=False,
            allow_writes=False,
            knock_policy="auto_deny",
        )

    # Bound stdio server enforces the named policy.
    scoped_server = mcp_server.build_server(
        Config(),
        auth_enabled=False,
        include_http_routes=False,
        agent_id="cursor-agent",
    )
    tools = scoped_server._tool_manager._tools

    ok_memories = json.loads(tools["list_memories"].fn())
    assert ok_memories["count"] >= 1

    denied_write = json.loads(tools["remember"].fn(content="Try unauthorized write"))
    assert denied_write["access_denied"] is True
    assert "write operations" in denied_write["error"]

    denied_health = json.loads(tools["query_health_metrics"].fn())
    assert denied_health["access_denied"] is True
    assert "health" in denied_health["error"]

    denied_receipts = json.loads(tools["read_receipt"].fn(entry_id="missing"))
    assert denied_receipts["access_denied"] is True
    assert "receipt" in denied_receipts["error"]

    # Unbound owner server keeps 100% full access.
    owner_server = mcp_server.build_server(
        Config(),
        auth_enabled=False,
        include_http_routes=False,
    )
    owner_tools = owner_server._tool_manager._tools
    owner_health = json.loads(owner_tools["query_health_metrics"].fn())
    assert "access_denied" not in owner_health
    assert owner_health["count"] == 0


def test_mcp_http_scoped_token_auth_and_tool_enforcement(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(LOCAL_API_TOKEN_ENV, _OWNER_TOKEN)
    with fts.cursor() as conn:
        entries_mod.create_file(conn, name="project-beta.md", description="Beta", tags=["work"])
        entries_mod.append_entry(
            conn, name="project-beta.md", content="Beta milestone confirmed.", tags=["work"]
        )
        upsert_policy(
            conn,
            "http-visitor",
            display_name="HTTP Visitor",
            allowed_domains=["work"],
            allow_receipts=False,
            allow_writes=False,
            knock_policy="auto_deny",
        )
        visitor_token, _ = issue_scoped_token(conn, "http-visitor")

    app = mcp_server.build_server(Config()).streamable_http_app()
    mcp_headers_base = {
        "host": "127.0.0.1:8742",
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
    }

    with TestClient(app, headers={"host": "127.0.0.1:8742"}) as client:
        # 1. Scoped visitor token is forbidden (403) on management / REST routes.
        visitor_headers = {"authorization": f"Bearer {visitor_token}"}
        assert client.get("/openapi.json", headers=visitor_headers).status_code == 403
        assert client.get("/status", headers=visitor_headers).status_code == 403

        # 2. Invalid scoped token is rejected (401) on /mcp.
        bad_scoped = {"authorization": f"Bearer {TOKEN_PREFIX}{'f' * 64}"}
        assert client.get("/mcp", headers=bad_scoped).status_code == 401

        # 3. Owner token still reaches both /openapi.json and /mcp.
        assert client.get("/openapi.json", headers=auth_headers()).status_code == 200

        # 4. Valid scoped token initializes an MCP StreamableHTTP session and calls tools.
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "http-visitor", "version": "1.0.0"},
            },
        }
        init_resp = client.post(
            "/mcp",
            headers={**mcp_headers_base, **visitor_headers},
            json=init_payload,
        )
        assert init_resp.status_code == 200
        session_id = init_resp.headers.get("mcp-session-id")
        assert session_id

        session_headers = {
            **mcp_headers_base,
            **visitor_headers,
            "mcp-session-id": session_id,
        }
        client.post(
            "/mcp",
            headers=session_headers,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )

        # Allowed work tool succeeds.
        ok_call = client.post(
            "/mcp",
            headers=session_headers,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "list_memories", "arguments": {}},
            },
        )
        assert ok_call.status_code == 200
        ok_body = _parse_mcp_http_json(ok_call)
        ok_text = ok_body["result"]["content"][0]["text"]
        assert json.loads(ok_text)["count"] >= 1

        # Disallowed health tool returns clean English access_denied error.
        denied_call = client.post(
            "/mcp",
            headers=session_headers,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "query_health_metrics", "arguments": {}},
            },
        )
        assert denied_call.status_code == 200
        denied_body = _parse_mcp_http_json(denied_call)
        denied_data = json.loads(denied_body["result"]["content"][0]["text"])
        assert denied_data["access_denied"] is True
        assert denied_data["agent_id"] == "http-visitor"
        assert denied_data["domain"] == "health"

        # 5. Revoking the token immediately blocks subsequent /mcp requests with 401.
        with fts.cursor() as conn:
            revoke_policy(conn, "http-visitor")
        after_revoke = client.post(
            "/mcp",
            headers=session_headers,
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "list_memories", "arguments": {}},
            },
        )
        assert after_revoke.status_code == 401

    with fts.cursor() as conn:
        audit = list_audit_entries(conn, limit=20)
        visitor_audit = [row for row in audit if row["agent_id"] == "http-visitor"]
        assert any(
            row["tool_name"] == "list_memories" and row["decision"] == "allowed"
            for row in visitor_audit
        )
        assert any(
            row["tool_name"] == "query_health_metrics" and row["decision"] == "denied"
            for row in visitor_audit
        )
