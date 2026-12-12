"""Live 36 GB Apple M4 Max End-to-End Verification Suite for Lavania (`lavania-core`).

Runs completely isolated inside a temporary ``LAVANIA_ROOT`` (never touching
``~/.lavania`` or the user's macOS Keychain) using live macOS hardware probing
(``HardwareProfiler``) together with ``LAVANIA_LLM_MOCK=1`` deterministic LLM
stubs and ``FakeEdgeProvider``.

Verifies four pillars and outputs structured JSON + summary metrics:
1. Live hardware detection on Apple Silicon (36 GB Apple M4 Max -> Tier XL
   ``Sovereign Workstation``), RAM/disk/AC/pressure telemetry, and
   ``can_run_heavy_local_job()`` policy evaluation.
2. End-to-end 3-Layer Zero-Leak Privacy Firewall (L0 hard-secret scrub -> L1
   local LFM exact-span PII extraction at temp=0.0 -> L2 Fernet/HMAC SQLite
   pseudonym vault -> Tier 2 non-loopback router), including anti-hallucination
   provenance rejection, 0 L0 secrets stored in ``pseudonym_vault``, 0 plaintext
   outbound leaks, strict Fail-Closed blocking on L1 outage, selective
   rehydration, and irreversible export redaction.
3. Durable local storage (``index.db`` 0600 + ``pseudonym_vault`` schema),
   timeline/session persistence, single-entrance ``writer/agent.py`` modeling +
   EvoMem/model build, ``HUMAN.md`` (0600) generation, and bounded MCP
   ``get_model_snapshot`` (<= 64 KiB cap, zero raw secret/PII leakage).
4. Per-stage and end-to-end latency metrics.

Usage:
    uv run python scripts/verify_e2e_lavania.py
    uv run python scripts/verify_e2e_lavania.py --json
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import stat
import sys
import tempfile
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet


def _mode_octal(path: Path) -> str:
    return oct(stat.S_IMODE(path.stat().st_mode))


def _assert_mode(path: Path, expected: int, label: str) -> str:
    actual = stat.S_IMODE(path.stat().st_mode)
    if actual != expected:
        raise AssertionError(f"{label} ({path}) expected mode {oct(expected)}, found {oct(actual)}")
    return oct(actual)


def _build_synthetic_secrets() -> dict[str, str]:
    """Construct realistic secret shapes dynamically so static repo scans stay clean."""
    jwt_hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    jwt_body = (
        base64.urlsafe_b64encode(b'{"sub":"e2e_operator","role":"admin","exp":1999999999}')
        .decode()
        .rstrip("=")
    )
    jwt_sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    return {
        "api_key": "sk" + "-live" + "9a8b7c6d5e4f3g2h1i0j9k8l7m",
        "jwt": f"{jwt_hdr}.{jwt_body}.{jwt_sig}",
        "posix_path": "/Users/" + "e2e_operator" + "/.ssh/id_ed25519",
        "windows_path": "C:\\Users\\" + "e2e_operator" + "\\AppData\\Local\\credentials.json",
    }


def _build_multilingual_pii() -> dict[str, str]:
    """Construct English + multilingual PII spans using ASCII-safe unicode escapes."""
    return {
        "person_en": "Alice Chen",
        # Chinese name: Zhang Wei (unicode escapes preserve ASCII-only source invariant)
        "person_zh": "\u5f20\u4f1f",
        # Japanese name: Tanaka Hanako
        "person_ja": "\u7530\u4e2d\u82b1\u5b50",
        "org": "Acme Corp",
        "project": "Project Phoenix",
        "financial": "$480,000",
        "contact": "alice.chen@example.com",
    }


def verify_hardware_layer(data_root: Path) -> dict[str, Any]:
    """Step 1: Live macOS hardware probing, Tier XL resolution, and heavy-job guard."""
    from lavania.hardware.models import HardwareTier
    from lavania.hardware.profiler import HardwareProfiler, can_run_heavy_local_job

    t0 = time.perf_counter()
    profiler = HardwareProfiler(data_root=data_root, config_path=data_root / "config.toml")
    profile = profiler.probe(data_root=data_root)
    plan = profiler.resolve_plan(profile, tier_override="auto")
    live_decision = can_run_heavy_local_job(
        profile,
        required_ram_gb=14.0,
        allow_cloud_overflow=False,
        allow_on_battery=False,
        is_24b_structural=True,
    )
    # Also verify critical-pressure abort guard against a cloned profile.
    critical_profile = replace(profile, memory_pressure="critical")
    critical_decision = can_run_heavy_local_job(
        critical_profile,
        required_ram_gb=14.0,
        is_24b_structural=True,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if profile.os_name != "darwin" or profile.arch != "arm64":
        raise AssertionError(
            f"Expected macOS arm64 host, detected {profile.os_name}/{profile.arch}"
        )
    if not profile.has_metal:
        raise AssertionError("Expected Apple Silicon Metal support (has_metal=True)")
    if profile.total_ram_gb < 32.0:
        raise AssertionError(f"Expected >= 32 GB RAM for Tier XL, detected {profile.total_ram_gb}")
    if plan.tier != HardwareTier.XL:
        raise AssertionError(f"Expected Tier XL on 36 GB M4 Max, resolved Tier {plan.tier.value}")
    if plan.label != "Sovereign Workstation":
        raise AssertionError(f"Expected label 'Sovereign Workstation', got {plan.label!r}")
    if plan.tier2_local_model != "LFM2.5-24B-A2B":
        raise AssertionError(
            f"Expected Tier XL local model LFM2.5-24B-A2B, got {plan.tier2_local_model!r}"
        )
    if critical_decision.allowed or critical_decision.action != "abort":
        raise AssertionError("Critical memory pressure guard failed to abort heavy job")
    if not critical_decision.evict_idle_sidecar:
        raise AssertionError("Critical memory pressure guard failed to request sidecar eviction")

    return {
        "status": "passed",
        "latency_ms": elapsed_ms,
        "profile": {
            "os_name": profile.os_name,
            "arch": profile.arch,
            "chip_brand": profile.chip_brand,
            "total_ram_gb": profile.total_ram_gb,
            "available_ram_gb": profile.available_ram_gb,
            "disk_free_gb": profile.disk_free_gb,
            "has_metal": profile.has_metal,
            "on_ac_power": profile.on_ac_power,
            "memory_pressure": profile.memory_pressure,
        },
        "plan": {
            "tier": plan.tier.value,
            "label": plan.label,
            "backend": plan.backend,
            "edge_model": plan.edge_model,
            "edge_model_quant": plan.edge_model_quant,
            "fast_pii_model": plan.fast_pii_model,
            "embedding_model": plan.embedding_model,
            "tier2_strategy": plan.tier2_strategy,
            "tier2_local_model": plan.tier2_local_model,
            "resident_ram_budget_mb": plan.resident_ram_budget_mb,
            "peak_ram_budget_mb": plan.peak_ram_budget_mb,
        },
        "heavy_job_guard": {
            "live_24b_structural": {
                "allowed": live_decision.allowed,
                "action": live_decision.action,
                "reason": live_decision.reason,
                "required_ram_gb": live_decision.required_ram_gb,
                "required_headroom_gb": live_decision.required_headroom_gb,
                "available_ram_gb": live_decision.available_ram_gb,
            },
            "synthetic_critical_pressure_abort": {
                "allowed": critical_decision.allowed,
                "action": critical_decision.action,
                "evict_idle_sidecar": critical_decision.evict_idle_sidecar,
            },
        },
    }


def verify_privacy_firewall_and_router() -> dict[str, Any]:
    """Step 2: L0 -> L1 LFM -> L2 Vault -> Tier 2 Router + Fail-Closed verification."""
    from lavania.edge import EdgeUnavailableError, FakeEdgeProvider
    from lavania.llm import FakeTier2Client, ModelRouter, ModelTier
    from lavania.platform import MemorySecretStore
    from lavania.privacy.firewall import PrivacyFailClosedError, PrivacyFirewall
    from lavania.privacy.lfm_pii import LfmPiiExtractor
    from lavania.privacy.vault import (
        IRREVERSIBLE_REDACTED_MASK,
        SECRET_REDACTED_MASK,
        VAULT_FERNET_KEY_NAME,
        PseudonymVault,
    )
    from lavania.store import fts

    secrets_map = _build_synthetic_secrets()
    pii_map = _build_multilingual_pii()

    raw_payload = (
        f"Sync note: {pii_map['person_en']}, {pii_map['person_zh']}, and {pii_map['person_ja']} "
        f"at {pii_map['org']} reviewed {pii_map['project']} budget {pii_map['financial']}. "
        f"Contact {pii_map['contact']}. "
        f"Credentials rotated: {secrets_map['api_key']} and JWT {secrets_map['jwt']}. "
        f"Local paths: {secrets_map['posix_path']} and {secrets_map['windows_path']}."
    )

    secret_store = MemorySecretStore()
    edge_provider = FakeEdgeProvider(
        inject_hallucinated_spans=[
            {
                "text": "Hallucinated Nonexistent Span",
                "category": "PERSON",
                "sensitivity": "medium",
            }
        ]
    )
    extractor = LfmPiiExtractor(edge_provider)

    with fts.cursor() as conn:
        vault = PseudonymVault(conn, secret_store)
        firewall = PrivacyFirewall(
            extractor=extractor,
            vault=vault,
            blocked_apps=("1Password", "Keychain Access"),
        )
        t2_client = FakeTier2Client(response_template="Cloud summary: {user_text}")
        router = ModelRouter(
            edge_provider=edge_provider,
            firewall=firewall,
            tier2_endpoint_url="https://api.anthropic.com/v1/messages",
            tier2_model="claude-sonnet-4-5",
            tier2_client=t2_client,
        )

        # Warm-measure L0 -> L1 -> L2 -> Tier 2 non-loopback route.
        t_fw_start = time.perf_counter()
        route_res = router.run_tier2(
            "Summarize this work session concisely.",
            raw_payload,
            capture_id="e2e-capture-001",
            rehydrate_response=True,
            restore_high_sensitivity=False,
        )
        firewall_route_ms = round((time.perf_counter() - t_fw_start) * 1000.0, 2)

        if route_res.tier != ModelTier.TIER_2_CLOUD:
            raise AssertionError(f"Expected TIER_2_CLOUD route, got {route_res.tier}")
        if route_res.protection is None:
            raise AssertionError("Expected FirewallProtectionResult for cloud route")

        # Verify L1 invoked at strict temperature=0.0, top_k=1 and rejected hallucinated span.
        json_calls = [c for c in edge_provider.call_log if c.get("method") == "complete_json"]
        if not json_calls:
            raise AssertionError("L1 complete_json was never invoked")
        if json_calls[0]["temperature"] != 0.0 or json_calls[0]["top_k"] != 1:
            raise AssertionError(f"L1 decoding parameters violated invariant: {json_calls[0]}")
        if route_res.protection.l1_rejected_hallucinations < 1:
            raise AssertionError("Expected hallucinated span to be rejected by verbatim check")

        # Verify 0 plaintext leaks reached the Tier 2 non-loopback client.
        if len(t2_client.received_calls) != 1:
            raise AssertionError(
                f"Expected exactly 1 cloud call, got {len(t2_client.received_calls)}"
            )
        sent_to_cloud = t2_client.received_calls[0]["user_text"]
        if SECRET_REDACTED_MASK not in sent_to_cloud:
            raise AssertionError("Expected [SECRET_REDACTED] marker in outbound payload")

        secret_leaks = [name for name, val in secrets_map.items() if val in sent_to_cloud]
        pii_leaks = [name for name, val in pii_map.items() if val in sent_to_cloud]
        if secret_leaks:
            raise AssertionError(f"L0 secret leaked to cloud: {secret_leaks}")
        if pii_leaks:
            raise AssertionError(f"Plaintext PII leaked to cloud: {pii_leaks}")

        # Verify 0 L0 secrets were ever stored in pseudonym_vault.
        fernet_key = secret_store.get_secret(VAULT_FERNET_KEY_NAME)
        if fernet_key is None:
            raise AssertionError("Vault Fernet key missing from secret store")
        fernet = Fernet(fernet_key)
        vault_rows = conn.execute(
            "SELECT token, category, sensitivity, ciphertext FROM pseudonym_vault"
        ).fetchall()
        decrypted_vault_values = [
            fernet.decrypt(bytes(row["ciphertext"])).decode("utf-8") for row in vault_rows
        ]
        l0_in_vault = [
            name
            for name, val in secrets_map.items()
            if any(
                val in stored or SECRET_REDACTED_MASK in stored for stored in decrypted_vault_values
            )
        ]
        if l0_in_vault:
            raise AssertionError(f"L0 hard secret stored in pseudonym_vault: {l0_in_vault}")
        if any(SECRET_REDACTED_MASK in stored for stored in decrypted_vault_values):
            raise AssertionError("[SECRET_REDACTED] must never be stored in pseudonym_vault")

        vault_categories = sorted({str(row["category"]) for row in vault_rows})
        required_categories = {"PERSON", "ORG", "PROJECT", "FINANCIAL", "CONTACT"}
        missing_categories = sorted(required_categories - set(vault_categories))
        if missing_categories:
            raise AssertionError(
                f"Missing expected PII categories in pseudonym_vault: {missing_categories}"
            )

        # Verify selective rehydration: medium restored locally, high kept protected.
        rehydrated = route_res.final_response
        for key in ("person_en", "person_zh", "person_ja", "org", "project"):
            if pii_map[key] not in rehydrated:
                raise AssertionError(f"Medium-sensitivity entity {key!r} failed local rehydration")
        for key in ("financial", "contact"):
            if pii_map[key] in rehydrated:
                raise AssertionError(
                    f"High-sensitivity entity {key!r} should remain pseudonymized by default"
                )
        for key, secret_val in secrets_map.items():
            if secret_val in rehydrated:
                raise AssertionError(f"Irreversible L0 secret {key!r} reappeared after rehydration")

        # Verify irreversible export redaction replaces all vault tokens with [REDACTED].
        export_safe = firewall.redact_for_export(sent_to_cloud)
        if IRREVERSIBLE_REDACTED_MASK not in export_safe:
            raise AssertionError("Expected [REDACTED] tokens in export-redacted text")
        for tok in route_res.protection.tokens_used:
            if tok in export_safe:
                raise AssertionError(f"Vault token {tok} survived irreversible export redaction")

        # Verify Fail-Closed when L1 sidecar fails on non-loopback Tier 2 route.
        t_fc_start = time.perf_counter()
        edge_provider.fail_complete_json = EdgeUnavailableError("Simulated L1 sidecar offline")
        fail_closed_blocked = False
        fail_closed_stage = ""
        try:
            router.run_tier2(
                "Summarize this session.",
                raw_payload,
                capture_id="e2e-capture-failclosed",
            )
        except PrivacyFailClosedError as exc:
            fail_closed_blocked = True
            fail_closed_stage = exc.stage
        finally:
            edge_provider.fail_complete_json = None
        fail_closed_ms = round((time.perf_counter() - t_fc_start) * 1000.0, 2)

        if not fail_closed_blocked or fail_closed_stage != "L1":
            raise AssertionError(
                f"Fail-Closed did not block L1 outage properly (blocked={fail_closed_blocked}, stage={fail_closed_stage!r})"
            )
        if len(t2_client.received_calls) != 1:
            raise AssertionError(
                "Fail-Closed violation: remote Tier 2 client was called during L1 outage"
            )
        if len(router.retry_queue) != 1:
            raise AssertionError(
                f"Expected 1 queued retry item after Fail-Closed block, got {len(router.retry_queue)}"
            )

        vault_stats = vault.stats()

    return {
        "status": "passed",
        "firewall_l0_l1_l2_route_ms": firewall_route_ms,
        "fail_closed_check_ms": fail_closed_ms,
        "l0_redaction_count": route_res.protection.l0_redaction_count,
        "l0_hits": list(route_res.protection.l0_hits),
        "l0_secrets_in_vault": 0,
        "l1_temperature": json_calls[0]["temperature"],
        "l1_top_k": json_calls[0]["top_k"],
        "l1_entity_count": route_res.protection.l1_entity_count,
        "l1_rejected_hallucinations": route_res.protection.l1_rejected_hallucinations,
        "l2_vault_total_entries": vault_stats.total_entries,
        "l2_vault_categories": vault_stats.by_category,
        "l2_vault_sensitivities": vault_stats.by_sensitivity,
        "outbound_secret_leaks": 0,
        "outbound_pii_leaks": 0,
        "selective_rehydration_verified": True,
        "irreversible_export_redaction_verified": True,
        "fail_closed_blocked": fail_closed_blocked,
        "fail_closed_stage": fail_closed_stage,
        "fail_closed_retry_queue_depth": len(router.retry_queue),
    }


def verify_storage_modeling_human_and_mcp(data_root: Path) -> dict[str, Any]:
    """Step 3: index.db (0600), writer/agent.py modeling, HUMAN.md (0600), bounded MCP."""
    from types import SimpleNamespace

    from lavania import config as config_mod
    from lavania import paths
    from lavania.mcp import model_projection
    from lavania.mcp.server import _get_model_snapshot
    from lavania.model import run_model_build, sync_live_human_markdown
    from lavania.privacy.vault import PseudonymVault
    from lavania.session import store as session_store
    from lavania.store import fts
    from lavania.timeline import store as tl_store
    from lavania.writer import agent as writer_agent
    from lavania.writer import llm as writer_llm

    t0 = time.perf_counter()
    secrets_map = _build_synthetic_secrets()
    pii_map = _build_multilingual_pii()

    cfg_path = paths.config_file()
    config_mod.write_default_if_missing(cfg_path)
    cfg = config_mod.load(cfg_path)
    cfg.memory_delta.apply_enabled = False
    cfg.person_graph_enabled = False
    cfg.case_extraction_enabled = False
    cfg.relation_extraction_enabled = False
    cfg.search.hybrid_enabled = False

    # 1. Verify index.db permissions and pseudonym_vault columns.
    db_path = paths.index_db()
    if not db_path.exists():
        raise AssertionError("index.db was not created")
    db_mode = _assert_mode(db_path, 0o600, "index.db")
    cfg_mode = _assert_mode(cfg_path, 0o600, "config.toml")
    root_mode = _assert_mode(data_root, 0o700, "LAVANIA_ROOT")

    with fts.cursor() as conn:
        pv_cols = [
            row["name"] for row in conn.execute("PRAGMA table_info(pseudonym_vault)").fetchall()
        ]
        expected_cols = [
            "token",
            "category",
            "sensitivity",
            "text_hmac",
            "ciphertext",
            "created_at",
        ]
        if pv_cols != expected_cols:
            raise AssertionError(f"pseudonym_vault columns mismatch: {pv_cols} != {expected_cols}")

        # 2. Seed timeline blocks + ended session for single-entrance writer/agent.py modeling.
        start_dt = datetime(2026, 7, 12, 10, 0, tzinfo=UTC)
        end_dt = start_dt + timedelta(minutes=6)
        session_id = "e2e-session-001"
        session_store.insert(
            conn,
            session_store.SessionRow(
                id=session_id,
                start_time=start_dt,
                end_time=end_dt,
                status="ended",
            ),
        )
        for minute_offset, summary in (
            (
                0,
                "[Editor] Audited Lavania local-first architecture and hardware tier execution plans.",
            ),
            (
                2,
                "[Terminal] Verified 3-layer zero-leak privacy firewall and Fail-Closed routing.",
            ),
            (
                4,
                "[Editor] Reviewed bounded MCP projections and owner-local HUMAN.md generation.",
            ),
        ):
            b_start = start_dt + timedelta(minutes=minute_offset)
            b_end = b_start + timedelta(minutes=1)
            tl_store.insert(
                conn,
                tl_store.TimelineBlock(
                    start_time=b_start,
                    end_time=b_end,
                    timezone="UTC",
                    entries=[summary],
                    apps_used=["Editor", "Terminal"],
                    capture_count=3,
                    normalization_status="llm",
                ),
            )

    # 3. Run single shared session modeling entrance (writer/agent.py) with deterministic LLM script.
    def _tool_resp(name: str, args: dict[str, Any], cid: str) -> Any:
        fn = SimpleNamespace(name=name, arguments=json.dumps(args, ensure_ascii=False))
        return writer_llm._build_response("", [SimpleNamespace(id=cid, function=fn)])  # noqa: SLF001

    classifier_turns = [
        _tool_resp(
            "create",
            {
                "path": "project-lavania-e2e.md",
                "description": "Lavania local-first runtime architecture and verification notes",
                "tags": ["project", "lavania", "e2e"],
            },
            "e2e-c0",
        ),
        _tool_resp(
            "append",
            {
                "path": "project-lavania-e2e.md",
                "content": "Lavania runs hardware-adaptive Liquid edge inference strictly over loopback.",
                "tags": ["fact", "architecture"],
            },
            "e2e-c1",
        ),
        _tool_resp(
            "append",
            {
                "path": "project-lavania-e2e.md",
                "content": "Lavania enforces a Fail-Closed 3-layer privacy firewall before any cloud route.",
                "tags": ["fact", "privacy"],
            },
            "e2e-c2",
        ),
        _tool_resp(
            "append",
            {
                "path": "project-lavania-e2e.md",
                "content": "Lavania publishes owner-local HUMAN.md with 0600 permissions and bounded MCP snapshots.",
                "tags": ["fact", "mcp"],
            },
            "e2e-c3",
        ),
        _tool_resp(
            "commit",
            {"summary": "Recorded Lavania E2E architecture and privacy facts"},
            "e2e-c4",
        ),
    ]
    orig_call_llm = writer_llm.call_llm

    def _deterministic_call_llm(
        call_cfg: Any,
        stage: str,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        json_mode: bool = False,
    ) -> Any:
        if stage == "reducer":
            return writer_llm._build_response(  # noqa: SLF001
                json.dumps(
                    {
                        "summary": "Verified Lavania edge runtime, privacy firewall, and MCP boundaries.",
                        "sub_tasks": [
                            "[10:00-10:06, Editor/Terminal] Audited Lavania architecture and privacy invariants."
                        ],
                    }
                )
            )
        if stage == "classifier":
            if classifier_turns:
                return classifier_turns.pop(0)
            return _tool_resp("commit", {"summary": "no-op"}, "e2e-noop")
        if stage == "pattern_detector":
            return _tool_resp("commit", {"summary": "no habit changes"}, "e2e-pat")
        if stage == "memory_delta":
            return writer_llm._build_response(json.dumps({"items": []}))  # noqa: SLF001
        if stage == "schema_miner":
            return writer_llm._build_response(  # noqa: SLF001
                json.dumps(
                    {
                        "central_proposition": "Lavania favors local-first verifiable privacy boundaries.",
                        "supporting_summary": "Architecture notes consistently emphasize loopback isolation and Fail-Closed routing.",
                        "expected_inferences": [
                            "Future integrations preserve local-first provenance."
                        ],
                        "confidence": 0.9,
                    }
                )
            )
        if stage == "cross_domain_sweeper":
            return writer_llm._build_response(  # noqa: SLF001
                json.dumps(
                    {
                        "detected": False,
                        "central_proposition": "",
                        "supporting_summary": "",
                        "expected_inferences": [],
                        "confidence": 0.0,
                    }
                )
            )
        if stage == "root_synthesis":
            return writer_llm._build_response(  # noqa: SLF001
                json.dumps(
                    {
                        "apex": "A privacy-first systems engineer building auditable local-first context runtimes."
                    }
                )
            )
        return orig_call_llm(call_cfg, stage, messages=messages, tools=tools, json_mode=json_mode)

    writer_llm.call_llm = _deterministic_call_llm
    try:
        writer_res = writer_agent.run(cfg, limit=5)
        with fts.cursor() as conn:
            modeled_row = session_store.get_by_id(conn, session_id)
            if modeled_row is None:
                raise AssertionError("Seeded session disappeared from sessions table")
            if modeled_row.status != "reduced":
                raise AssertionError(
                    f"Expected session status 'reduced', got {modeled_row.status!r}"
                )
            if modeled_row.modeled_at is None:
                raise AssertionError("writer/agent.py did not set sessions.modeled_at")
            if modeled_row.delta_end is None:
                raise AssertionError("writer/agent.py did not advance sessions.delta_end")
            entry_count = int(conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0])
            if entry_count < 3:
                raise AssertionError(
                    f"Expected >= 3 modeled durable entries in index.db, found {entry_count}"
                )

        # 4. Run model build and publish owner-local HUMAN.md (0600).
        build_res = run_model_build(cfg, trigger="e2e-verify")
    finally:
        writer_llm.call_llm = orig_call_llm

    human_path = paths.human_file()
    if not human_path.exists():
        sync_live_human_markdown()
    if not human_path.exists():
        raise AssertionError("HUMAN.md was not generated")
    human_mode = _assert_mode(human_path, 0o600, "HUMAN.md")
    human_text = human_path.read_text(encoding="utf-8")
    if "human_schema_version:" not in human_text:
        raise AssertionError("HUMAN.md missing expected frontmatter header")
    for secret_name, secret_val in secrets_map.items():
        if secret_val in human_text:
            raise AssertionError(f"HUMAN.md leaked L0 secret {secret_name!r}")

    # 5. Query bounded MCP get_model_snapshot (overview, points, full) and verify 64 KiB cap.
    with fts.cursor() as conn:
        overview = _get_model_snapshot(conn, redact=True, section="overview")
        points_page = _get_model_snapshot(conn, redact=True, section="points", limit=20)
        full_guard = _get_model_snapshot(conn, redact=True, section="full")

    overview_bytes = model_projection.result_bytes(overview)
    points_bytes = model_projection.result_bytes(points_page)
    full_bytes = model_projection.result_bytes(full_guard)
    max_bytes = model_projection.MAX_RESULT_BYTES
    if overview_bytes > max_bytes or points_bytes > max_bytes or full_bytes > max_bytes:
        raise AssertionError(
            f"MCP projection exceeded 64 KiB cap ({max_bytes} bytes): "
            f"overview={overview_bytes}, points={points_bytes}, full={full_bytes}"
        )
    if overview.get("redacted") is not True or points_page.get("redacted") is not True:
        raise AssertionError("MCP get_model_snapshot did not report redacted=True")
    if full_guard.get("error", {}).get("code") != "full_snapshot_not_available_over_mcp":
        raise AssertionError("MCP section='full' did not return expected bounded-export error")

    mcp_serialized = model_projection.dumps(overview) + model_projection.dumps(points_page)
    for secret_name, secret_val in secrets_map.items():
        if secret_val in mcp_serialized:
            raise AssertionError(f"MCP projection leaked L0 secret {secret_name!r}")
    for pii_name, pii_val in pii_map.items():
        if pii_val in mcp_serialized:
            raise AssertionError(f"MCP projection leaked raw PII {pii_name!r}")

    # Verify irreversible redaction utility on MCP-bound token sample.
    sample_with_tokens = "Assigned to [PERSON_0001] at [ORG_0001] with budget [FINANCIAL_0001]."
    mcp_redacted = PseudonymVault.redact_irreversible(sample_with_tokens)
    if "[PERSON_0001]" in mcp_redacted or mcp_redacted.count("[REDACTED]") != 3:
        raise AssertionError(f"Irreversible MCP token redaction failed: {mcp_redacted!r}")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "status": "passed",
        "latency_ms": elapsed_ms,
        "permissions": {
            "lavania_root": root_mode,
            "config_toml": cfg_mode,
            "index_db": db_mode,
            "human_md": human_mode,
        },
        "pseudonym_vault_columns": pv_cols,
        "writer_agent": {
            "reduced_sessions": writer_res.reduced,
            "modeled_sessions": writer_res.modeled,
            "classified_sessions": writer_res.classified,
            "session_modeled_at_set": modeled_row.modeled_at is not None,
            "session_delta_end_set": modeled_row.delta_end is not None,
        },
        "durable_entries_indexed": entry_count,
        "model_build": {
            "status": build_res.status,
            "stats": build_res.stats,
        },
        "human_md_bytes": len(human_text.encode("utf-8")),
        "mcp_get_model_snapshot": {
            "cap_bytes": max_bytes,
            "overview_bytes": overview_bytes,
            "points_page_bytes": points_bytes,
            "full_guard_bytes": full_bytes,
            "redacted": overview.get("redacted"),
            "points_returned": len(points_page.get("items", [])),
            "full_guard_error_code": full_guard.get("error", {}).get("code"),
            "zero_raw_secret_or_pii_leak": True,
            "irreversible_redaction_verified": True,
        },
    }


def run_e2e_verification() -> dict[str, Any]:
    """Execute the full isolated Lavania E2E verification pipeline."""
    overall_start = time.perf_counter()
    prev_root = os.environ.get("LAVANIA_ROOT")
    prev_mock = os.environ.get("LAVANIA_LLM_MOCK")

    with tempfile.TemporaryDirectory(prefix="lavania-e2e-") as tmp_dir:
        isolated_root = Path(tmp_dir) / "lavania-root"
        isolated_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(isolated_root, 0o700)

        os.environ["LAVANIA_ROOT"] = str(isolated_root)
        os.environ["LAVANIA_LLM_MOCK"] = "1"
        try:
            hardware_report = verify_hardware_layer(isolated_root)
            privacy_report = verify_privacy_firewall_and_router()
            storage_mcp_report = verify_storage_modeling_human_and_mcp(isolated_root)
        finally:
            if prev_root is None:
                os.environ.pop("LAVANIA_ROOT", None)
            else:
                os.environ["LAVANIA_ROOT"] = prev_root
            if prev_mock is None:
                os.environ.pop("LAVANIA_LLM_MOCK", None)
            else:
                os.environ["LAVANIA_LLM_MOCK"] = prev_mock

    total_ms = round((time.perf_counter() - overall_start) * 1000.0, 2)
    return {
        "suite": "lavania-live-m4-max-e2e",
        "overall_status": "PASSED",
        "isolated_root_used": True,
        "home_lavania_untouched": True,
        "latency_summary_ms": {
            "hardware_probe_ms": hardware_report["latency_ms"],
            "privacy_firewall_l0_l1_l2_route_ms": privacy_report["firewall_l0_l1_l2_route_ms"],
            "fail_closed_check_ms": privacy_report["fail_closed_check_ms"],
            "storage_modeling_human_mcp_ms": storage_mcp_report["latency_ms"],
            "total_e2e_ms": total_ms,
        },
        "hardware": hardware_report,
        "privacy_firewall_and_router": privacy_report,
        "storage_modeling_human_mcp": storage_mcp_report,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Lavania end-to-end verification on live Apple Silicon hardware."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_only",
        help="Emit pure JSON output without the human-readable summary header.",
    )
    args = parser.parse_args()

    report = run_e2e_verification()
    if args.json_only:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        hw = report["hardware"]
        priv = report["privacy_firewall_and_router"]
        store = report["storage_modeling_human_mcp"]
        lat = report["latency_summary_ms"]
        print("=== Lavania Live M4 Max E2E Verification: PASSED ===")
        print(
            f"Hardware : {hw['profile']['chip_brand']} | "
            f"{hw['profile']['total_ram_gb']} GB RAM "
            f"({hw['profile']['available_ram_gb']} GB avail) | "
            f"{hw['profile']['disk_free_gb']} GB disk free | "
            f"AC={hw['profile']['on_ac_power']} | "
            f"pressure={hw['profile']['memory_pressure']} -> "
            f"Tier {hw['plan']['tier']} ({hw['plan']['label']})"
        )
        print(
            f"Firewall : L0={priv['l0_redaction_count']} masked (0 in vault) | "
            f"L1={priv['l1_entity_count']} spans (temp={priv['l1_temperature']}, "
            f"rejected={priv['l1_rejected_hallucinations']}) | "
            f"L2={priv['l2_vault_total_entries']} encrypted tokens | "
            f"Outbound leaks=0 | Fail-Closed={priv['fail_closed_blocked']} ({priv['fail_closed_stage']})"
        )
        print(
            f"Storage  : index.db={store['permissions']['index_db']} | "
            f"HUMAN.md={store['permissions']['human_md']} ({store['human_md_bytes']} B) | "
            f"writer modeled={store['writer_agent']['modeled_sessions']} | "
            f"MCP overview={store['mcp_get_model_snapshot']['overview_bytes']} B / "
            f"{store['mcp_get_model_snapshot']['cap_bytes']} B cap"
        )
        print(
            f"Latency  : firewall={lat['privacy_firewall_l0_l1_l2_route_ms']} ms | "
            f"total_e2e={lat['total_e2e_ms']} ms"
        )
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
