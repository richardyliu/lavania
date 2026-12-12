# AGENTS.md — Lavania Runtime (`lavania-core`)

Single source of truth for coding agents working in `lavania-core`.
Code is authoritative; keep code, schemas, and docs in sync within the same PR.

## Mission & Runtime Boundary

Lavania is a commercial-grade, local-first Personal Database and Context Runtime
derived from `Intuition-Lab/personal-model` (Apache-2.0) and augmented with a
hardware-adaptive Liquid AI (LFM2/LFM2.5) edge inference sidecar and a 3-layer
zero-leak privacy firewall.

This repository owns:
- Cross-platform OS adapter interfaces (`src/lavania/platform/`) with v1 production
  implementation for Apple Silicon macOS (`arm64`) and typed stubs for Windows/Linux;
- Hardware & Memory Tier Discriminator (`src/lavania/hardware/`) routing S/M/L/XL tiers;
- Process-isolated Local Edge Sidecar (`src/lavania/edge/`) running Liquid LFM models
  via `llama-server` / `MLX` behind a pluggable `EdgeModelProvider` protocol;
- 3-layer Privacy Firewall (`src/lavania/privacy/`): L0 deterministic regex, L1 local
  LFM exact-span PII extraction, L2 Keychain-encrypted reversible pseudonymization vault;
- Timeline, deterministic sessions, narrow auditable writers, EvoMem, `HUMAN.md`,
  English-only local 3D viewer, REST API, and bounded MCP server.

This repository does NOT own:
- Cloud SaaS billing/auth servers, computer-use actuation, meeting audio recording,
  or unrestricted autonomous task execution.

## Environment & Key Constants

- Primary v1 target: macOS 14+ Apple Silicon (`arm64`), Python 3.12–3.13 via `uv`.
- Package: `src/lavania/`; CLI: `lavania = "lavania.cli:app"`.
- Data root: `~/.lavania` (override via `LAVANIA_ROOT`).
- Loopback ports: Daemon `127.0.0.1:8742`, Edge Sidecar `127.0.0.1:8743`.

## Required Verification Gates (Run Before Every Commit/PR)

```bash
LAVANIA_LLM_MOCK=1 uv run pytest -m "not macos and not integration"
uv run ruff check .
uv run ruff format --check .
uv run python scripts/secret_scan.py
uv run python scripts/pii_scan.py
uv run python scripts/language_scan.py
uv run python scripts/license_check.py
```

When touching SQLite schema or FastAPI routes, ALWAYS regenerate and test drift:

```bash
uv run python scripts/regen_openapi.py
uv run python scripts/regen_db_schema.py
uv run pytest tests/test_openapi_drift.py tests/test_db_schema_drift.py -q
```

## Non-Negotiable Architecture, UX & Security Invariants

1. **English-Only UI/UX & Prompts**: Every user-facing surface — CLI help/output,
   `onboard`/`doctor` copy, error messages, local 3D web viewer UI/UX, MCP tool
   descriptions, `HUMAN.md` section headings/templates, logs, docs, and ALL internal
   LLM system/user prompts — MUST be written strictly in clean, idiomatic **English**
   (enforced in CI via `scripts/language_scan.py`). Data ingestion, OCR, and PII
   extraction MUST still handle multilingual user content safely (non-English strings
   are permitted ONLY inside dedicated multilingual test fixtures).
2. **Zero-Leak Outbound Boundary**: Raw screen/AX/OCR text MUST NEVER be sent to
   any non-loopback LLM endpoint without passing `L0 scrub -> L1 LFM PII -> L2 Vault`.
3. **Never Rewrite Source Text**: Local LFM PII extraction MUST run at `temperature=0.0`
   with strict JSON Schema returning exact verbatim substrings. Every extracted span
   MUST be verified with `span in original_text` before deterministic replacement.
4. **Irreversible Secrets**: L0 matches (API keys, JWTs, passwords, home paths,
   high-entropy secrets) MUST be permanently masked as `[SECRET_REDACTED]` and
   NEVER stored in `pseudonym_vault`.
5. **Platform Isolation**: No file outside `src/lavania/platform/macos/` may import
   macOS-only frameworks, call `launchctl`/`sysctl`/`security`, or hardcode macOS paths.
6. **Sidecar Process Isolation**: Never load `mlx` or `llama.cpp` model weights
   in-process inside the main Python daemon. Always communicate over loopback IPC
   with strict timeouts, health checks, and graceful degradation.
7. **Single Modeling Entrance**: `writer/agent.py` remains the sole shared session
   modeling entrypoint guarded by `sessions.delta_end`, `sessions.modeled_at`, and
   `session-model.lock`. Do NOT create duplicate modeling pipelines.
8. **Commercial License Compliance**: Never delete or strip `NOTICE`, `LICENSE`,
   or `THIRD_PARTY_NOTICES` (Apache-2.0 Persome + MIT OpenChronicle + Apache-2.0
   PaddleOCR + LFM Open License v1.0). Never add GPL/AGPL dependencies.
9. **File Permissions**: Enforce `0700` on data directories and `0600` on `env`,
   `config.toml`, `index.db`, `HUMAN.md`, and vault metadata.
