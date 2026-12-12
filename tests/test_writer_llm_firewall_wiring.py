"""End-to-end wiring tests for the 3-layer Privacy Firewall in ``writer/llm.py``
and irreversible vault-token redaction in ``model/snapshot.py``.

Verifies:
- Non-loopback OpenAI and Anthropic ``call_llm()`` requests pass ALL outbound
  message text (system blocks, user text, assistant text/tool calls, tool
  results) through ``L0 -> L1 -> L2`` before any bytes reach the SDK client.
- Zero plaintext PII and zero raw L0 secrets ever appear in outbound payloads.
- L0 hard secrets become ``[SECRET_REDACTED]`` and never enter ``pseudonym_vault``.
- Selective local rehydration restores ``medium``-sensitivity tokens in BOTH
  assistant text and nested tool-call arguments while keeping ``high``-sensitivity
  tokens protected.
- Strict Fail-Closed blocks outbound cloud calls on L1/L2 failure, enqueues
  safe metadata to ``OutboundRetryQueue``, makes 0 SDK calls, aborts retries
  immediately, and degrades gracefully in ``writer/agent.py``.
- Loopback endpoints bypass cloud pseudonymization while still scrubbing L0
  hard secrets.
- ``model.snapshot`` (``build_snapshot`` / ``export_snapshot`` / MCP projection)
  with ``redact=True`` scrubs BOTH L0 secrets AND all vault tokens to
  ``[REDACTED]``.
"""

from __future__ import annotations

import base64
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from lavania import config as config_mod
from lavania.config import Config, EdgeConfig, ModelConfig, PrivacyConfig
from lavania.edge.provider import EdgeUnavailableError, FakeEdgeProvider
from lavania.evomem.models import MemoryLayer, MemoryNode, MemoryStatus
from lavania.evomem.store import NodeStore
from lavania.llm.router import OutboundRetryQueue
from lavania.model import build_snapshot, export_snapshot
from lavania.privacy.firewall import PrivacyFailClosedError, PrivacyFirewall
from lavania.privacy.lfm_pii import LfmPiiExtractor
from lavania.privacy.vault import (
    SECRET_REDACTED_MASK,
    EphemeralMemorySecretStore,
    PseudonymVault,
)
from lavania.session import store as session_store
from lavania.store import fts, schema_faces
from lavania.store import relation_edges as edges
from lavania.timeline import store as timeline_store
from lavania.writer import agent as writer_agent
from lavania.writer import llm as llm_mod

# ---------------------------------------------------------------------------
# Dynamic synthetic fixtures (keeps static secret/PII/language scanners clean)
# ---------------------------------------------------------------------------


def _syn_openai_key() -> str:
    return "sk" + "-live" + "9a8b7c6d5e4f3g2h1i0j9k8l7m"


def _syn_github_token() -> str:
    return "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"


def _syn_jwt() -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(b'{"sub":"usr_42","exp":1999999999}').decode().rstrip("=")
    sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    return f"{header}.{payload}.{sig}"


def _syn_posix_home() -> str:
    return "/" + "Users" + "/alice_dev/src/app.py"


def _syn_win_home() -> str:
    return "C:" + "\\" + "Users" + "\\" + "alice_dev" + "\\" + "secrets.env"


def _syn_email() -> str:
    return "alice.chen" + "@" + "acme-labs.io"


def _syn_phone() -> str:
    return "+" + "1-415-555-0199"


def _syn_cjk_name() -> str:
    return "\u5f20\u4e09"


def _syn_jp_name() -> str:
    return "\u4f50\u85e4\u82b1\u5b50"


def _syn_address() -> str:
    return "742 Evergreen Terrace"


def _syn_iban() -> str:
    return "IBAN DE89370400440532013000"


def _build_firewall(
    conn: sqlite3.Connection,
    *,
    provider: FakeEdgeProvider | None = None,
    secret_store: Any | None = None,
) -> tuple[PrivacyFirewall, PseudonymVault, FakeEdgeProvider]:
    edge = provider or FakeEdgeProvider()
    vault = PseudonymVault(conn, secret_store or EphemeralMemorySecretStore())
    fw = PrivacyFirewall(extractor=LfmPiiExtractor(edge), vault=vault)
    return fw, vault, edge


def _token_for(conn: sqlite3.Connection, vault: PseudonymVault, category: str, text: str) -> str:
    _, hmac_key = vault._load_keys()  # noqa: SLF001 - test inspection helper
    digest = vault._compute_hmac(category, text, hmac_key)  # noqa: SLF001
    row = conn.execute(
        "SELECT token FROM pseudonym_vault WHERE text_hmac = ?", (digest,)
    ).fetchone()
    assert row is not None, f"Expected vault token for category={category}"
    return str(row[0])


# ---------------------------------------------------------------------------
# 1. Non-loopback OpenAI path: 0 outbound leaks + selective rehydration
# ---------------------------------------------------------------------------


def test_call_llm_openai_non_loopback_protects_and_selectively_rehydrates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LAVANIA_LLM_API_KEY", "synthetic-test-key")
    conn = sqlite3.connect(":memory:")
    fw, vault, _ = _build_firewall(conn)

    api_key = _syn_openai_key()
    gh_token = _syn_github_token()
    jwt_tok = _syn_jwt()
    home_path = _syn_posix_home()
    win_path = _syn_win_home()
    email = _syn_email()
    phone = _syn_phone()
    cjk_person = _syn_cjk_name()
    jp_person = _syn_jp_name()
    address = _syn_address()
    iban = _syn_iban()
    pw_val = "SuperSecretPass99!"

    captured_requests: list[dict[str, Any]] = []

    class _FakeCompletions:
        def create(self, **kwargs: Any) -> Any:
            captured_requests.append(kwargs)
            alice_tok = _token_for(conn, vault, "PERSON", "Alice Chen")
            cjk_tok = _token_for(conn, vault, "PERSON", cjk_person)
            proj_tok = _token_for(conn, vault, "PROJECT", "Project Helios")
            addr_tok = _token_for(conn, vault, "ADDRESS", address)
            email_tok = _token_for(conn, vault, "CONTACT", email)
            iban_tok = _token_for(conn, vault, "FINANCIAL", iban)

            tool_args = json.dumps(
                {
                    "summary": f"Synced with {alice_tok} and {cjk_tok} on {proj_tok}",
                    "nested": {
                        "location": addr_tok,
                        "contacts": [email_tok, {"owner": alice_tok}],
                        "billing": iban_tok,
                    },
                },
                ensure_ascii=False,
            )
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content=(
                                f"Confirmed {alice_tok} leads {proj_tok}; "
                                f"mail at {addr_tok} ({email_tok}, {iban_tok})."
                            ),
                            tool_calls=[
                                SimpleNamespace(
                                    id="call_oai_1",
                                    function=SimpleNamespace(
                                        name="append_memory",
                                        arguments=tool_args,
                                    ),
                                )
                            ],
                        ),
                        finish_reason="tool_calls",
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            )

    fake_client = SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions()))
    monkeypatch.setattr(llm_mod, "_openai_client", lambda _profile: fake_client)

    cfg = Config(
        models={
            "default": ModelConfig(
                provider="openai",
                protocol="openai",
                model="gpt-4.1-mini",
                base_url="https://api.openai.com/v1",
                api_key_env="LAVANIA_LLM_API_KEY",
            )
        }
    )

    original_messages = [
        {
            "role": "system",
            "content": f"Assistant context for Alice Chen on Project Helios (token={api_key}).",
        },
        {
            "role": "user",
            "content": (
                f"Alice Chen met {cjk_person} and {jp_person} at {address}. "
                f"Email {email}, phone {phone}, {iban}. "
                f"Repo {home_path} and {win_path}, jwt {jwt_tok}."
            ),
        },
        {
            "role": "tool",
            "tool_call_id": "call_prev",
            "name": "read_memory",
            "content": json.dumps(
                {
                    "note": f"Reviewed Project Helios with Alice Chen ({gh_token})",
                    "password": pw_val,
                },
                ensure_ascii=False,
            ),
        },
    ]
    snapshot_before = json.dumps(original_messages, ensure_ascii=False)

    with llm_mod.use_privacy_firewall(fw):
        resp = llm_mod.call_llm(cfg, "classifier", messages=original_messages)

    # Caller messages must never be mutated in place.
    assert json.dumps(original_messages, ensure_ascii=False) == snapshot_before
    assert len(captured_requests) == 1

    wire_blob = json.dumps(captured_requests[0], ensure_ascii=False)
    for forbidden in (
        api_key,
        gh_token,
        jwt_tok,
        pw_val,
        "alice_dev",
        "Alice Chen",
        cjk_person,
        jp_person,
        "Project Helios",
        address,
        email,
        phone,
        iban,
    ):
        assert forbidden not in wire_blob, "Leaked sensitive value in OpenAI wire payload"

    assert SECRET_REDACTED_MASK in wire_blob
    # Tool result remained valid JSON after protection.
    tool_wire_content = captured_requests[0]["messages"][2]["content"]
    tool_wire_json = json.loads(tool_wire_content)
    assert tool_wire_json["password"] == SECRET_REDACTED_MASK

    # L0 secrets must never enter pseudonym_vault.
    vault_rows = conn.execute("SELECT token, category FROM pseudonym_vault").fetchall()
    assert len(vault_rows) >= 5
    for secret_str in (api_key, gh_token, jwt_tok, pw_val, home_path, win_path):
        for cat in ("PERSON", "ORG", "PROJECT", "ADDRESS", "FINANCIAL", "CONTACT"):
            _, hmac_key = vault._load_keys()  # noqa: SLF001
            h = vault._compute_hmac(cat, secret_str, hmac_key)  # noqa: SLF001
            assert (
                conn.execute("SELECT 1 FROM pseudonym_vault WHERE text_hmac = ?", (h,)).fetchone()
                is None
            )

    # Selective local rehydration on assistant text: medium restored, high protected.
    text = llm_mod.extract_text(resp)
    assert "Alice Chen" in text
    assert "Project Helios" in text
    assert address not in text
    assert email not in text
    assert iban not in text
    assert "[ADDRESS_" in text
    assert "[CONTACT_" in text
    assert "[FINANCIAL_" in text

    # Selective local rehydration on nested tool-call arguments: medium restored, high protected.
    tool_calls = llm_mod.extract_tool_calls(resp)
    assert len(tool_calls) == 1
    args = tool_calls[0]["arguments"]
    assert "Alice Chen" in args["summary"]
    assert cjk_person in args["summary"]
    assert "Project Helios" in args["summary"]
    assert args["nested"]["contacts"][1]["owner"] == "Alice Chen"
    assert args["nested"]["location"].startswith("[ADDRESS_")
    assert args["nested"]["contacts"][0].startswith("[CONTACT_")
    assert args["nested"]["billing"].startswith("[FINANCIAL_")
    conn.close()


# ---------------------------------------------------------------------------
# 2. Non-loopback Anthropic path: cache_control preserved + 0 leaks + rehydration
# ---------------------------------------------------------------------------


def test_call_llm_anthropic_non_loopback_protects_blocks_and_rehydrates_tool_use(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LAVANIA_LLM_API_KEY", "synthetic-anthropic-key")
    conn = sqlite3.connect(":memory:")
    fw, vault, _ = _build_firewall(conn)

    api_key = _syn_openai_key()
    email = _syn_email()
    address = _syn_address()
    cjk_person = _syn_cjk_name()
    captured: dict[str, Any] = {}

    class _FakeAnthropicMessages:
        def create(self, **kwargs: Any) -> Any:
            captured.update(kwargs)
            alice_tok = _token_for(conn, vault, "PERSON", "Alice Chen")
            proj_tok = _token_for(conn, vault, "PROJECT", "Project Helios")
            org_tok = _token_for(conn, vault, "ORG", "Apex BioLabs Inc")
            addr_tok = _token_for(conn, vault, "ADDRESS", address)
            email_tok = _token_for(conn, vault, "CONTACT", email)
            return SimpleNamespace(
                content=[
                    SimpleNamespace(
                        type="text",
                        text=f"Updated {alice_tok} at {org_tok}; keep {addr_tok} private.",
                    ),
                    SimpleNamespace(
                        type="tool_use",
                        id="tu_anth_1",
                        name="write_note",
                        input={
                            "title": f"{proj_tok} brief",
                            "people": [alice_tok],
                            "meta": {
                                "org": org_tok,
                                "email": email_tok,
                                "address": addr_tok,
                            },
                        },
                    ),
                ],
                stop_reason="tool_use",
                usage=SimpleNamespace(input_tokens=12, output_tokens=8),
            )

    monkeypatch.setattr(
        llm_mod,
        "_anthropic_client",
        lambda _profile: SimpleNamespace(messages=_FakeAnthropicMessages()),
    )

    cfg = Config(
        models={
            "default": ModelConfig(
                provider="anthropic",
                protocol="anthropic",
                model="claude-sonnet-4-5",
                base_url="https://api.anthropic.com",
                api_key_env="LAVANIA_LLM_API_KEY",
            )
        }
    )

    ephemeral = {"type": "ephemeral"}
    messages = [
        {
            "role": "system",
            "content": [
                {
                    "type": "text",
                    "text": f"System prompt referencing Alice Chen at Apex BioLabs Inc ({api_key})",
                    "cache_control": dict(ephemeral),
                }
            ],
        },
        {
            "role": "user",
            "content": [
                {
                    "type": "text",
                    "text": (
                        f"Project Helios review with {cjk_person} and Alice Chen. "
                        f"Reach {email} or visit {address}."
                    ),
                    "cache_control": dict(ephemeral),
                }
            ],
        },
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "tu_0",
                    "type": "function",
                    "function": {
                        "name": "lookup",
                        "arguments": json.dumps({"query": "Alice Chen", "email": email}),
                    },
                }
            ],
        },
        {
            "role": "tool",
            "tool_call_id": "tu_0",
            "content": f"Result: Alice Chen works at Apex BioLabs Inc, home {_syn_posix_home()}",
        },
    ]

    resp = llm_mod.call_llm(cfg, "reducer", messages=messages, firewall=fw)

    # Cache-control metadata survives protection intact.
    assert captured["system"][0]["cache_control"] == ephemeral
    assert captured["messages"][0]["content"][0]["cache_control"] == ephemeral

    wire_blob = json.dumps(captured, ensure_ascii=False)
    for forbidden in (
        api_key,
        "alice_dev",
        "Alice Chen",
        cjk_person,
        "Project Helios",
        "Apex BioLabs Inc",
        email,
        address,
    ):
        assert forbidden not in wire_blob, "Leaked sensitive value in Anthropic wire payload"
    assert SECRET_REDACTED_MASK in wire_blob

    # Selective local rehydration on adapted response text and tool_use input.
    text = llm_mod.extract_text(resp)
    assert "Alice Chen" in text
    assert "Apex BioLabs Inc" in text
    assert address not in text
    assert "[ADDRESS_" in text

    tcs = llm_mod.extract_tool_calls(resp)
    assert len(tcs) == 1
    args = tcs[0]["arguments"]
    assert args["title"] == "Project Helios brief"
    assert args["people"] == ["Alice Chen"]
    assert args["meta"]["org"] == "Apex BioLabs Inc"
    assert args["meta"]["email"].startswith("[CONTACT_")
    assert args["meta"]["address"].startswith("[ADDRESS_")
    conn.close()


# ---------------------------------------------------------------------------
# 3. Runtime index.db vault integration (no injected firewall)
# ---------------------------------------------------------------------------


def test_call_llm_runtime_firewall_persists_encrypted_vault_in_index_db(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LAVANIA_LLM_MOCK", raising=False)
    monkeypatch.setenv("LAVANIA_LLM_API_KEY", "synthetic-key")
    captured: list[dict[str, Any]] = []

    class _FakeCompletions:
        def create(self, **kwargs: Any) -> Any:
            captured.append(kwargs)
            wire_user = kwargs["messages"][0]["content"]
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content=f"Echo: {wire_user}", tool_calls=None),
                        finish_reason="stop",
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=4, completion_tokens=4, total_tokens=8),
            )

    monkeypatch.setattr(
        llm_mod,
        "_openai_client",
        lambda _p: SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions())),
    )

    cfg = Config(
        edge=EdgeConfig(backend="fake"),
        models={
            "default": ModelConfig(
                provider="openai",
                protocol="openai",
                model="gpt-4.1-mini",
                base_url="https://api.openai.com/v1",
                api_key_env="LAVANIA_LLM_API_KEY",
            )
        },
    )
    email = _syn_email()
    resp = llm_mod.call_llm(
        cfg,
        "timeline",
        messages=[
            {
                "role": "user",
                "content": f"Alice Chen pushed Project Helios and emailed {email}.",
            }
        ],
    )

    wire_text = captured[0]["messages"][0]["content"]
    assert "Alice Chen" not in wire_text
    assert "Project Helios" not in wire_text
    assert email not in wire_text

    # Rehydrated response restores medium entities and keeps high contact tokenized.
    out = llm_mod.extract_text(resp)
    assert "Alice Chen" in out
    assert "Project Helios" in out
    assert email not in out
    assert "[CONTACT_" in out

    # Vault rows exist in index.db and ciphertext never contains plaintext.
    with fts.cursor() as conn:
        rows = conn.execute("SELECT token, category, ciphertext FROM pseudonym_vault").fetchall()
    assert len(rows) >= 3
    for _token, _cat, ct in rows:
        raw_ct = bytes(ct)
        assert b"Alice Chen" not in raw_ct
        assert b"Project Helios" not in raw_ct
        assert email.encode() not in raw_ct


# ---------------------------------------------------------------------------
# 4. Strict Fail-Closed (L1 sidecar down, L2 vault failure, retry/agent safety)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("protocol", ["openai", "anthropic"])
def test_call_llm_fail_closed_when_edge_sidecar_fails(
    monkeypatch: pytest.MonkeyPatch, protocol: str
) -> None:
    monkeypatch.setenv("LAVANIA_LLM_API_KEY", "synthetic-key")
    conn = sqlite3.connect(":memory:")
    failing_edge = FakeEdgeProvider(
        fail_complete_json=EdgeUnavailableError("Sidecar connection refused on 127.0.0.1:8743")
    )
    fw, _, _ = _build_firewall(conn, provider=failing_edge)
    retry_queue = OutboundRetryQueue()

    sdk_calls: list[Any] = []

    def _forbid_sdk(_profile: Any) -> Any:
        sdk_calls.append("CALLED")
        raise AssertionError("SDK client must never be called when Fail-Closed triggers")

    monkeypatch.setattr(llm_mod, "_openai_client", _forbid_sdk)
    monkeypatch.setattr(llm_mod, "_anthropic_client", _forbid_sdk)

    cfg = Config(
        privacy=PrivacyConfig(fail_closed=True, l1_pii_enabled=True),
        models={
            "default": ModelConfig(
                provider=protocol,
                protocol=protocol,
                model="gpt-4.1-mini" if protocol == "openai" else "claude-sonnet-4-5",
                base_url=(
                    "https://api.openai.com/v1"
                    if protocol == "openai"
                    else "https://api.anthropic.com"
                ),
                api_key_env="LAVANIA_LLM_API_KEY",
            )
        },
    )

    secret_text = f"Alice Chen key {_syn_openai_key()} email {_syn_email()}"
    with pytest.raises(PrivacyFailClosedError) as exc_info:
        llm_mod.call_llm(
            cfg,
            "reducer",
            messages=[{"role": "user", "content": secret_text}],
            firewall=fw,
            retry_queue=retry_queue,
        )

    assert exc_info.value.stage == "L1"
    assert sdk_calls == []
    assert len(retry_queue) == 1
    queued = retry_queue.pop_next()
    assert queued is not None
    assert queued.failed_stage == "L1"
    assert queued.capture_id == "reducer"
    # Retry queue metadata must contain ZERO raw PII or secrets.
    queued_repr = repr(queued)
    assert "Alice Chen" not in queued_repr
    assert _syn_openai_key() not in queued_repr
    assert _syn_email() not in queued_repr
    conn.close()


def test_call_llm_fail_closed_when_vault_secret_store_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LAVANIA_LLM_API_KEY", "synthetic-key")
    conn = sqlite3.connect(":memory:")

    class _BrokenSecretStore:
        def get_secret(self, key: str) -> bytes | None:
            raise RuntimeError("Keychain locked")

        def set_secret(self, key: str, value: bytes) -> None:
            raise RuntimeError("Keychain locked")

        def delete_secret(self, key: str) -> bool:
            raise RuntimeError("Keychain locked")

        def get_or_create_secret(self, key: str, generator: Any) -> bytes:
            raise RuntimeError("Keychain locked")

    fw, _, _ = _build_firewall(conn, secret_store=_BrokenSecretStore())
    retry_queue = OutboundRetryQueue()
    sdk_calls: list[str] = []
    monkeypatch.setattr(llm_mod, "_openai_client", lambda _p: sdk_calls.append("CALLED"))

    cfg = Config(
        privacy=PrivacyConfig(fail_closed=True),
        models={
            "default": ModelConfig(
                provider="openai",
                protocol="openai",
                model="gpt-4.1-mini",
                base_url="https://api.openai.com/v1",
                api_key_env="LAVANIA_LLM_API_KEY",
            )
        },
    )
    with pytest.raises(PrivacyFailClosedError) as exc_info:
        llm_mod.call_llm(
            cfg,
            "classifier",
            messages=[{"role": "user", "content": "Alice Chen works on Project Helios"}],
            firewall=fw,
            retry_queue=retry_queue,
        )

    assert exc_info.value.stage == "L2"
    assert sdk_calls == []
    assert len(retry_queue) == 1
    conn.close()


def test_run_tool_loop_aborts_immediately_on_fail_closed_without_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LAVANIA_LLM_API_KEY", "synthetic-key")
    conn = sqlite3.connect(":memory:")
    failing_edge = FakeEdgeProvider(fail_complete_json=EdgeUnavailableError("Sidecar down"))
    fw, _, _ = _build_firewall(conn, provider=failing_edge)
    retry_queue = OutboundRetryQueue()

    cfg = Config(
        privacy=PrivacyConfig(fail_closed=True),
        models={
            "default": ModelConfig(
                provider="openai",
                protocol="openai",
                model="gpt-4.1-mini",
                base_url="https://api.openai.com/v1",
                api_key_env="LAVANIA_LLM_API_KEY",
            )
        },
    )
    cfg.writer.llm_retry_attempts = 5
    state = SimpleNamespace(committed=False)

    with llm_mod.use_privacy_firewall(fw, retry_queue=retry_queue):
        iters = llm_mod.run_tool_loop(
            cfg,
            "classifier",
            [{"role": "user", "content": "Alice Chen edited Project Helios"}],
            tools=[],
            dispatch_fn=lambda _n, _a: {},
            valid_tool_names=set(),
            state=state,
            max_iter=3,
        )

    assert iters == 3
    assert state.committed is False
    # Exactly 1 Fail-Closed block (no retries, no duplicate queue entries).
    assert len(retry_queue) == 1
    conn.close()


def test_writer_agent_handles_privacy_fail_closed_gracefully(
    ac_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tz = timezone(timedelta(hours=8))
    start = datetime(2026, 7, 10, 14, 0, tzinfo=tz)
    end = start + timedelta(minutes=2)
    with fts.cursor() as conn:
        timeline_store.insert(
            conn,
            timeline_store.TimelineBlock(
                start_time=start,
                end_time=end,
                entries=["[Slack] Alice Chen discussed Project Helios"],
                apps_used=["Slack"],
                capture_count=1,
                normalization_status="llm",
            ),
        )
        session_store.insert(
            conn,
            session_store.SessionRow(id="sess_fc_active", start_time=start, status="active"),
        )
        session_store.set_flush_end(conn, "sess_fc_active", end)

    def _raise_fail_closed(*_args: Any, **_kwargs: Any) -> Any:
        raise PrivacyFailClosedError("Fail-Closed: sidecar unavailable", stage="L1")

    monkeypatch.setattr(writer_agent, "_model_delta_range", _raise_fail_closed)
    cfg = config_mod.load(ac_root / "config.toml")

    res = writer_agent.model_active_session(cfg, session_id="sess_fc_active")
    assert res.completed is False
    assert res.skipped_reason == "privacy_fail_closed"
    assert any("privacy_fail_closed" in err for err in res.errors)
    with fts.cursor() as conn:
        row = session_store.get_by_id(conn, "sess_fc_active")
    assert row is not None and row.delta_end is None


# ---------------------------------------------------------------------------
# 5. Loopback endpoint: skips cloud pseudonymization, still scrubs L0 secrets
# ---------------------------------------------------------------------------


def test_call_llm_loopback_skips_cloud_pseudonymization_but_scrubs_l0_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = sqlite3.connect(":memory:")
    # Even if L1 edge sidecar is completely down, loopback Tier 2 must still work!
    failing_edge = FakeEdgeProvider(fail_complete_json=EdgeUnavailableError("L1 down"))
    fw, _, _ = _build_firewall(conn, provider=failing_edge)
    retry_queue = OutboundRetryQueue()

    captured: list[dict[str, Any]] = []

    class _FakeCompletions:
        def create(self, **kwargs: Any) -> Any:
            captured.append(kwargs)
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content="Local summary ready", tool_calls=None),
                        finish_reason="stop",
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=6, completion_tokens=3, total_tokens=9),
            )

    monkeypatch.setattr(
        llm_mod,
        "_openai_client",
        lambda _p: SimpleNamespace(chat=SimpleNamespace(completions=_FakeCompletions())),
    )

    cfg = Config(
        privacy=PrivacyConfig(fail_closed=True),
        models={
            "default": ModelConfig(
                provider="ollama",
                protocol="openai",
                model="LFM2.5-24B-A2B",
                base_url="http://127.0.0.1:11434/v1",
            )
        },
    )

    api_key = _syn_openai_key()
    home_path = _syn_posix_home()
    resp = llm_mod.call_llm(
        cfg,
        "reducer",
        messages=[
            {"role": "system", "content": f"Local sovereign model with {api_key}"},
            {"role": "user", "content": f"Alice Chen worked on Project Helios in {home_path}"},
        ],
        firewall=fw,
        retry_queue=retry_queue,
    )

    assert llm_mod.extract_text(resp) == "Local summary ready"
    assert len(retry_queue) == 0
    assert len(captured) == 1
    wire_blob = json.dumps(captured[0], ensure_ascii=False)
    # L0 hard secrets MUST still be scrubbed on loopback.
    assert api_key not in wire_blob
    assert "alice_dev" not in wire_blob
    assert SECRET_REDACTED_MASK in wire_blob
    # Normal names stay intact locally without cloud pseudonymization.
    assert "Alice Chen" in wire_blob
    assert "Project Helios" in wire_blob
    assert "[PERSON_" not in wire_blob
    conn.close()


# ---------------------------------------------------------------------------
# 6. P1 #3: model.snapshot scrubs BOTH L0 secrets AND all vault tokens
# ---------------------------------------------------------------------------


def test_model_snapshot_redacts_both_l0_secrets_and_vault_tokens(
    ac_root: Path, tmp_path: Path
) -> None:
    api_key = _syn_openai_key()
    email = _syn_email()
    home_path = _syn_posix_home()
    vault_tokens = (
        "[PERSON_0001]",
        "[ORG_0002]",
        "[PROJECT_0003]",
        "[ADDRESS_0004]",
        "[FINANCIAL_0005]",
        "[CONTACT_0006]",
    )

    NodeStore().save(
        MemoryNode(
            node_id="point-vault-leak-check",
            content=(
                "Met [PERSON_0001] from [ORG_0002] about [PROJECT_0003] at [ADDRESS_0004] "
                f"with [FINANCIAL_0005], [CONTACT_0006], {email}, and {api_key}."
            ),
            layer=MemoryLayer.L2_FACT,
            file_name=home_path,
            tags="[PERSON_0001],[PROJECT_0003]",
        )
    )

    with fts.cursor() as conn:
        edges.add_edge(
            conn,
            edge_id="edge-vault-check",
            src_identity="[PERSON_0001]",
            dst_identity="[ORG_0002]",
            predicate="part_of",
            src_kind="person",
            dst_kind="org",
            provenance="inferred",
            confidence=0.9,
            label="[PROJECT_0003] collaboration",
            quote=f"Contact [CONTACT_0006] or {email} at [ADDRESS_0004]",
            status=MemoryStatus.ACTIVE,
        )
        face_id = schema_faces.record_face(
            conn,
            source=schema_faces.PROVENANCE_MINED,
            signature="Collaborates with [PERSON_0001] on [PROJECT_0003]",
            members=["point-vault-leak-check"],
            confidence=0.9,
            anchors=["[ORG_0002]", "[FINANCIAL_0005]"],
        )
        schema_faces.record_face(
            conn,
            source=schema_faces.PROVENANCE_EMERGENT,
            signature="Collaborates with [PERSON_0001] on [PROJECT_0003]",
            members=["point-vault-leak-check"],
            confidence=0.95,
            anchors=["[ORG_0002]", "[FINANCIAL_0005]"],
        )
        assert schema_faces.maybe_promote(conn, face_id)
        conn.commit()

        redacted_snap = build_snapshot(conn, redact=True)
        raw_snap = build_snapshot(conn, redact=False)
        export_path = export_snapshot(conn, out_path=tmp_path / "redacted-export.json", redact=True)

    redacted_json = json.dumps(redacted_snap, ensure_ascii=False)
    exported_text = export_path.read_text(encoding="utf-8")

    for serialized in (redacted_json, exported_text):
        for token in vault_tokens:
            assert token not in serialized, f"Vault token {token} leaked in redacted snapshot"
        assert api_key not in serialized
        assert email not in serialized
        assert "alice_dev" not in serialized
        assert "[REDACTED]" in serialized

    assert redacted_snap["stats"]["redactions"]["vault_token"] >= 1
    assert redacted_snap["stats"]["redactions"]["api_key"] >= 1
    assert redacted_snap["stats"]["redactions"]["email"] >= 1
    assert redacted_snap["stats"]["redactions"]["home_path"] >= 1
    assert export_path.stat().st_mode & 0o777 == 0o600

    # Local-only raw snapshot (redact=False) preserves tokens untouched.
    raw_json = json.dumps(raw_snap, ensure_ascii=False)
    assert "[PERSON_0001]" in raw_json
    assert "[ADDRESS_0004]" in raw_json


def test_mcp_get_model_snapshot_redacts_vault_tokens_and_l0_secrets(ac_root: Path) -> None:
    from lavania.mcp import server as mcp_server

    api_key = _syn_openai_key()
    NodeStore().save(
        MemoryNode(
            node_id="point-mcp-vault",
            content=f"[PERSON_0001] owns [FINANCIAL_0005] at [ADDRESS_0004] with {api_key}.",
            layer=MemoryLayer.L2_FACT,
            file_name="synthetic/mcp.md",
        )
    )
    with fts.cursor() as conn:
        mcp_points = mcp_server._get_model_snapshot(conn, section="points")  # noqa: SLF001

    serialized = json.dumps(mcp_points, ensure_ascii=False)
    assert "[PERSON_0001]" not in serialized
    assert "[FINANCIAL_0005]" not in serialized
    assert "[ADDRESS_0004]" not in serialized
    assert api_key not in serialized
    assert "[REDACTED]" in serialized
