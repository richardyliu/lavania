# Lavania Runtime Architecture (`lavania-core`)

`lavania-core` is a commercial-grade, local-first **Personal Database and Context Runtime** derived from [`Intuition-Lab/personal-model`](https://github.com/Intuition-Lab/personal-model) (Apache-2.0) and augmented with:

- a **Cross-Platform OS Abstraction Layer** (`src/lavania/platform/`) with v1 production support on Apple Silicon macOS (`arm64`) and typed stubs for Windows and Linux;
- a **Hardware & Memory Tier Discriminator** (`src/lavania/hardware/`) routing models and resource budgets across `S / M / L / XL` tiers with a dynamic memory-pressure and battery guard;
- a **Process-Isolated Liquid AI (`LFM2` / `LFM2.5`) Edge Inference Sidecar** (`src/lavania/edge/`) behind a pluggable `EdgeModelProvider` protocol;
- a **3-Layer Zero-Leak Fail-Closed Privacy Firewall** (`src/lavania/privacy/`) combining deterministic secret scrubbing (`L0`), local exact-span PII extraction (`L1`), and a Keychain-encrypted reversible pseudonymization vault (`L2`).

## Scope & Runtime Boundary

This repository owns:

1. **Observation** — cross-platform capture contracts, Apple Silicon AX event watching, subprocess-isolated local OCR, and authenticated ingest.
2. **Edge Pre-Processing & Privacy** — hardware tiering, process-isolated local LFM inference, and the 3-layer zero-leak outbound boundary.
3. **State Formation & Personal Modeling** — 1-minute timeline blocks, deterministic sessions, narrow auditable writers, EvoMem, structural geometry (`Points -> Lines -> Faces -> Volumes -> Root`), and deterministic `HUMAN.md` rendering.
4. **Local Access Surfaces** — CLI (`lavania`), loopback REST API (`127.0.0.1:8742`), English-only 3D Constellation Viewer (`/model`), and bounded MCP server (stdio and authenticated HTTP/SSE).

This repository does **not** own cloud SaaS billing/authentication servers, computer-use actuation, meeting audio recording, or unrestricted autonomous task execution.

---

## End-to-End System Flow

```mermaid
flowchart TD
    subgraph L1["1. Cross-Platform Capture Layer (v1: Apple Silicon macOS)"]
        AXW["lavania-ax-watcher (Swift NDJSON Event Stream)"]
        AXH["lavania-ax-helper (Swift Focused AX Tree)"]
        OCR["Isolated OCR Worker (PP-OCRv6 / Apple Vision)"]
        ING["Authenticated Ingest API (Mobile / Health / CLI)"]
    end

    subgraph L2["2. Hardware-Adaptive Liquid AI Edge Sidecar (127.0.0.1:8743)"]
        PROF["Hardware & Memory Tier Discriminator (S / M / L / XL)"]
        LFM_GATE["Noise Gate & Value Router (LFM2.5-350M)"]
        LFM_PARSE["Dirty OCR & Chat Structurer (LFM2-350M-Extract)"]
        LFM_PII["L1 Exact-Span PII Extractor (temp=0.0, JSON Schema)"]
        LFM_EMB["Local Embeddings (LFM2.5-Encoder-230M/350M)"]
    end

    subgraph L3["3. 3-Layer Zero-Leak Privacy Firewall"]
        REG["L0: Deterministic Hard Secret Regex (Irreversible)"]
        VAULT["L2: Keychain-Encrypted Pseudonym Vault (SQLite + Fernet)"]
    end

    subgraph L4["4. State Formation & Durable Local Storage"]
        S1["Unified S1 Capture Contract & Buffer"]
        TL["1-Minute Timeline Blocks"]
        SESS["Deterministic Session Cutter"]
        DB["SQLite WAL (FTS5 + Vectors + EvoMem + Receipts + Vault)"]
        MD["Durable Markdown & HUMAN.md"]
    end

    subgraph L5["5. Narrow Auditable Writers & Tier 2 Deep Engine"]
        RED["5-Minute Session Reducer"]
        DELTA["Evidence-Gated Memory Delta + Deterministic Apply"]
        MINE["Pattern / Case / Schema Miner / Root Synthesis"]
        T2["Tier 2 Engine (Pseudonymized Cloud OR Sovereign Local LFM2.5-24B-A2B)"]
    end

    subgraph L6["6. Agent & User Interfaces (100% English UI/UX)"]
        MCP["Bounded MCP Server (stdio / HTTP, 64 KiB page cap)"]
        VIEW["Local 3D Constellation Viewer (Three.js)"]
        AGENTS["External Agents (Claude Code / Codex / Cursor)"]
    end

    AXW --> AXH --> S1
    AXH -. "AX text insufficient" .-> OCR --> S1
    ING --> S1

    PROF -. "Governs models & caps" .-> LFM_GATE
    S1 --> REG --> LFM_GATE
    LFM_GATE -- "High-signal window" --> LFM_PARSE --> TL --> SESS
    SESS --> LFM_PII --> VAULT
    VAULT -- "Pseudonymized window" --> RED --> T2
    T2 -- "Structured Delta" --> VAULT
    VAULT -- "Selective local rehydration" --> DELTA --> DB
    DB --> MINE --> T2
    DB --> LFM_EMB --> DB
    DB --> MD

    DB --> MCP --> AGENTS
    DB --> VIEW
```

Native screen capture ships in production for macOS 14+ Apple Silicon (`arm64`). Storage, privacy firewall, hardware policy, model projection, MCP, and offline tests run cross-platform under `LAVANIA_LLM_MOCK=1`.

---

## Cross-Platform OS Abstraction (`src/lavania/platform/`)

Business modules (`capture/`, `timeline/`, `session/`, `writer/`, `privacy/`, `mcp/`, `hardware/`, `edge/`) never import macOS frameworks or shell out directly to `launchctl`, `sysctl`, `pmset`, or `security`. Every OS capability sits behind five typed `Protocol` interfaces in `src/lavania/platform/protocols.py`:

| Protocol | v1 Production (`platform/macos/`) | Windows Stub (`platform/windows/`) | Linux Stub (`platform/linux/`) |
| --- | --- | --- | --- |
| `CaptureAdapter` | Swift `lavania-ax-watcher` & `lavania-ax-helper` | Rust/C# UIAutomation helper (planned) | AT-SPI2 + Wayland/X11 Portal helper (planned) |
| `OcrAdapter` | Subprocess PP-OCRv6 + Apple Vision fallback | WinRT `Windows.Media.Ocr` / ONNX PP-OCRv6 (planned) | ONNX PP-OCRv6 / Tesseract (planned) |
| `SecretStoreAdapter` | macOS Keychain (`com.lavania.vault`) + in-memory test double | Windows Credential Manager / DPAPI (planned) | freedesktop Secret Service (`libsecret`, planned) |
| `ServiceManagerAdapter` | macOS `LaunchAgent` (`com.lavania.daemon`, `com.lavania.edge`) | Windows Task Scheduler / Service (planned) | `systemd --user` unit (planned) |
| `HardwareProbeAdapter` | `sysctl` + `pmset` + `kern.memorystatus_vm_pressure_level` | WMI / DXGI / `GlobalMemoryStatusEx` (planned) | `/proc/meminfo` + `/sys/class/power_supply` (planned) |

Windows and Linux adapters raise a clear English `PlatformNotSupportedError` for unimplemented OS calls until native helpers land. A static isolation test suite (`tests/test_platform_isolation.py`) enforces zero macOS-only imports or CLI invocations outside `src/lavania/platform/macos/`.

### Cross-Platform Native Capture Wire Protocol v1

Native capture helpers stream newline-delimited JSON (NDJSON) events over `stdout`:

```json
{
  "schema_version": 1,
  "event_type": "focus_changed",
  "captured_at": "2026-12-12T11:30:05.120-08:00",
  "platform": "darwin-arm64",
  "app_id": "com.tinyspeck.slackmacgap",
  "app_name": "Slack",
  "window_title": "#launch-planning",
  "is_secure_input": false,
  "url": null,
  "focused_text": "Target v1 release next Tuesday",
  "visible_text": "...",
  "needs_ocr_fallback": false
}
```

---

## Hardware & Memory Tier Discriminator (`src/lavania/hardware/`)

Lavania never hardcodes edge model sizes. `src/lavania/hardware/` probes host telemetry (`HardwareProfile`: OS, CPU architecture, chip brand, total/available RAM, free disk on `~/.lavania`, Metal/CUDA/NPU flags, AC power state, and kernel VM memory pressure) and resolves a deterministic `TierExecutionPlan`:

| Tier | RAM Range | Free Disk Req | Tier 1 Edge Model (Clean / Route / L1 PII) | Local Embeddings | Tier 2 Deep Reasoning Strategy | RAM Hard Budget |
| --- | --- | --- | --- | --- | --- | --- |
| **Tier S** (`Ultra-Light`) | `< 16 GB` | `>= 3 GB` | `LFM2-350M-Extract` (GGUF `Q4_K_M`, on-demand launch, 60s idle auto-evict) | Disabled (FTS5 lexical only) | Pseudonymized Cloud (mandatory) | Resident `< 150 MB`, Peak `< 600 MB` |
| **Tier M** (`Balanced Edge`) | `16 - 23 GB` | `>= 5 GB` | `LFM2-350M-Extract` (GGUF `Q4_K_M`, resident) | `LFM2.5-Encoder-230M` (optional) | Pseudonymized Cloud (default) | Resident `< 700 MB` |
| **Tier L** (`Rich Hybrid`) | `24 - 31 GB` | `>= 12 GB` | `LFM2.5-1.2B-Instruct` (MLX 4-bit / GGUF `Q4_K_M`, resident) | `LFM2.5-Encoder-350M` | Pseudonymized Cloud (default) or on-demand offline `LFM2.5-8B-A1B` | Resident `< 1.5 GB`, Batch Peak `< 7 GB` |
| **Tier XL** (`Sovereign Workstation`) | `>= 32 GB` (incl. **36 GB M4 Max**) | `>= 25 GB` | `LFM2.5-1.2B-Instruct` (MLX 4-bit, resident) + `LFM2-350M-Extract` (fast PII) | `LFM2.5-Encoder-350M` | **100% Offline Sovereign Mode ready out of the box**: batch-scheduled `LFM2.5-24B-A2B` (~2B active params/token) on AC power, or user-selected Hybrid Cloud | Resident `< 2.2 GB`, Batch Peak `< 16 GB` |

### Automatic Downgrade & Dynamic Runtime Pressure Guard

- **Low-disk & non-Apple-Silicon downgrade**: If `disk_free_gb` falls below a tier's disk requirement, the profiler automatically steps down to the highest tier that fits. Non-`arm64` / non-`darwin` hosts default to `llama.cpp` compatibility mode under Tier S or Tier M budgets.
- **Runtime guard (`can_run_heavy_local_job`)**:
  1. `memory_pressure == "critical"`: immediately defer/abort heavy jobs, evict idle edge sidecars, and keep only S1 capture + L0 regex active.
  2. `memory_pressure == "warn"` or `available_ram_gb < required_ram_gb * 1.35`: defer heavy jobs to the persistent retry queue (overflow to pseudonymized cloud only if the user explicitly enabled `allow_cloud_overflow = true`).
  3. `on_ac_power == False`: defer `24B` structural builds (`schema_miner`, `root_synthesis`) until plugged in unless the user explicitly invokes `lavania model build --on-battery`.

---

## Process-Isolated Liquid AI Edge Sidecar (`src/lavania/edge/`)

Model weights (`mlx` or `llama.cpp`) are **never** loaded in-process inside the main Python daemon.

- **Loopback IPC & Auth**: The edge sidecar binds exclusively to `http://127.0.0.1:8743/v1` and requires an ephemeral per-launch 32-byte Bearer token shared only between the daemon supervisor and the sidecar subprocess.
- **Pluggable `EdgeModelProvider` Protocol**:
  - `LlamaServerEdgeProvider` — OpenAI-compatible `llama-server` backend with strict GBNF / JSON Schema constrained decoding (recommended for L1 PII extraction).
  - `MlxEdgeProvider` — native Apple Silicon Metal acceleration for high-throughput `LFM2.5-1.2B` and `LFM2.5-24B-A2B` inference.
  - `FakeEdgeProvider` — deterministic offline mock used across CI and unit tests.
- **Zero Vendor Lock-In**: Because all edge calls flow through `EdgeModelProvider`, Lavania can swap Liquid AI LFM weights for pure Apache-2.0 edge checkpoints (e.g., Qwen2.5/Qwen3 small checkpoints) without changing any upstream privacy, capture, or writer code.
- **Lifecycle**: Health-checked with strict timeouts, graceful degradation, and Tier S 60-second idle auto-eviction.

---

## 3-Layer Zero-Leak Fail-Closed Privacy Firewall (`src/lavania/privacy/`)

Raw screen, Accessibility, or OCR text must **never** leave localhost to any non-loopback LLM endpoint without passing all three layers in sequence (`L0 -> L1 -> L2`):

1. **L0 — Deterministic Hard Secret Scrubber (`scrub.py`)**:
   - Sub-millisecond regex gate catching API keys (`sk-`, `ghp_`, `AKIA`, `AIza`, `xox`), JWTs, Bearer tokens, password assignments, phone numbers, 13–19 digit payment/ID runs, POSIX (`/(?:Users|home)/...`) and Windows (`[A-Za-z]:\Users\...`) home paths, and `>= 32`-character high-entropy tokens.
   - **Irreversible rule**: L0 matches are permanently masked as `[SECRET_REDACTED]` and are **never** written to `pseudonym_vault`.
2. **L1 — Local Liquid LFM Exact-Span PII Extractor (`lfm_pii.py`)**:
   - Runs `LFM2-350M-Extract` (or `LFM2.5-1.2B`) locally at `temperature=0.0`, `top_k=1` with a strict English system prompt and JSON Schema extracting `PERSON`, `ORG`, `PROJECT`, `ADDRESS`, `FINANCIAL`, and `CONTACT` spans across multilingual user text.
   - **Never rewrite source text**: Every extracted span is verified with `entity.text in original_text` before deterministic longest-first replacement, preventing hallucinated rewrites and preserving receipt provenance.
3. **L2 — Keychain-Encrypted Reversible Pseudonym Vault (`vault.py`)**:
   - Encryption (Fernet) and deduplication (HMAC-SHA256) keys are stored exclusively in `platform.secrets` (macOS Keychain service `com.lavania.vault`), never in plaintext files or logs.
   - Deduplicates entities via `HMAC-SHA256(hmac_key, f"{category}:{normalized_text}")` to assign stable cross-session tokens (e.g., `[PERSON_0001]`, `[PROJECT_0004]`).
   - **Outbound cloud path**: `pseudonymize()` transforms sensitive spans before leaving `127.0.0.1`; Tier 2 reasons over stable entity graphs; selective `rehydrate()` restores medium-sensitivity entities locally while keeping high-sensitivity entities protected.
   - **MCP / export path**: `redact_irreversible()` masks sensitive entities with `[REDACTED]` by default.
   - **Fail-Closed invariant**: If the L1 Edge Sidecar or Vault is unavailable while Tier 2 targets a non-loopback endpoint, Lavania **blocks the outbound request** and enqueues work for local retry. It never falls back to transmitting plaintext to the cloud.

---

## State Formation, Single Modeling Entrance & Model Construction

1. **Capture convergence**: In `capture.source="daemon"`, `lavania-ax-watcher` streams focus events and `lavania-ax-helper` reads focused trees (with subprocess-isolated PP-OCRv6 or Apple Vision fallback when AX text is empty). In `capture.source="ingest"`, an authenticated bearer producer submits events directly. Mobile and Apple Health observations join through the loopback ingest bridge into the same S1 capture contract.
2. **Timeline & sessions**: `parsers/` normalizes app structures; `timeline/` aggregates records into 1-minute blocks preserving authored evidence; `session/` cuts bounded work sessions deterministically.
3. **Single modeling entrance (`writer/agent.py`)**: All session modeling — daemon scheduler, retry queue, CLI, and MCP Sampling — flows through `writer/agent.py`, guarded by `sessions.delta_end`, `sessions.modeled_at`, and `session-model.lock`.
4. **4-gate evidence admission**: `memory_delta` outputs must satisfy verbatim quote lookup, roster/session entity resolution, a closed predicate allowlist, and confidence thresholds; 5 consecutive failures fall back to deterministic heuristics.
5. **3-day habit threshold**: Promoted patterns and observed skills require independent evidence across at least 3 distinct calendar days.
6. **Structural build (`ModelBuildCoordinator`)**: Protected by an exclusive `flock` on `<LAVANIA_ROOT>/model-build.lock`, running in deterministic order:
   1. pending state formation;
   2. EvoMem baseline/backfill;
   3. entity, reusable-case, and relation enrichment;
   4. level-1 schema mining (`Faces`);
   5. level-2 cross-domain synthesis (`Volumes`);
   6. level-3 `Root` synthesis;
   7. vector backfill.

   Missing geometry marks the build `degraded` without overwriting a previously valid `Root`. The runtime then deterministically renders owner-only `HUMAN.md` with zero extra LLM calls.

Detailed stage behavior lives in [`docs/capture.md`](docs/capture.md), [`docs/timeline.md`](docs/timeline.md), [`docs/session.md`](docs/session.md), and [`docs/writer.md`](docs/writer.md).

---

## Runtime Control Plane & Storage

- **Daemon lifecycle**: Every daemon holds `<LAVANIA_ROOT>/.daemon.lock` and writes owner-only `.runtime-state.json` containing generation, phase, policy, permission, worker, hardware tier, and privacy receipts. LaunchAgent ownership binds `com.lavania.daemon` and `com.lavania.edge` to verified executable paths.
- **TCC-stable native helpers**: Signed Swift binaries (`lavania-ax-helper`, `lavania-ax-watcher`, `lavania-vision-ocr`) live outside the Python virtualenv under immutable `~/.lavania/native/<source-digest>/` paths so runtime updates do not invalidate macOS Accessibility or Screen Recording grants.
- **Transactional updates**: `lavania update` builds an inactive virtualenv and atomically exchanges it with the active venv on the same filesystem, rolling back cleanly if onboarding fails.
- **Storage layout (`~/.lavania`, override via `LAVANIA_ROOT`)**: Data directories enforce mode `0700`; private files (`env`, `config.toml`, `index.db`, `HUMAN.md`, `exports/*.json`, `.runtime-state.json`) enforce mode `0600`.

| Artifact | Purpose |
| --- | --- |
| `capture-buffer/*.json` | Bounded raw S1 capture records |
| `memory/*.md` | Human-readable durable memory and schema projections |
| `index.db` | WAL-mode SQLite (`FTS5`, vectors, EvoMem, receipts, sessions, `pseudonym_vault`) |
| `model-build.json` | Reproducibility manifest for the last structural build |
| `HUMAN.md` | Deterministic owner-local model reading view (`0600`) |
| `exports/*.json` | Redacted versioned JSON snapshots (`0600`) |
| `.runtime-state.json` | Owner-only daemon generation, tier, and readiness receipt |
| `native/<source-digest>/` | Immutable Swift AX and Vision helper binaries |

SQLite schema reference is tracked in [`docs/db-schema.sql`](docs/db-schema.sql) and enforced via drift tests (`tests/test_db_schema_drift.py`).

---

## Public Surfaces & Hard Invariants

- **CLI (`lavania`)**: Full lifecycle, onboarding, diagnostics, hardware tiering, edge sidecar management, privacy firewall inspection, LLM setup, MCP server/client installers, and structural model commands.
- **REST API (`127.0.0.1:8742`)**: Loopback-only authenticated health, status, permissions, ingest, and model viewer routes. See [`docs/api.md`](docs/api.md) (drift-checked against `openapi.json` via `tests/test_openapi_drift.py`).
- **3D Constellation Viewer (`/model`)**: 100% English, offline-bundled Three.js visualization of `Points`, `Lines`, `Faces`, `Volumes`, and `Root` with in-place owner corrections and provenance drill-down.
- **Bounded MCP Server (`io.lavania/lavania`)**: Runs over stdio (`lavania mcp` with parent-death watchdog) or authenticated loopback HTTP/SSE. `get_model_snapshot` defaults to `section="overview"` with a strict **64 KiB** byte cap per page, and `resolve_evidence` separates stored lineage (`sources`), time-adjacent `context`, and revision `history`. See [`MCP.md`](MCP.md) and [`MODEL_FORMAT.md`](MODEL_FORMAT.md).
- **Compliance & Quality Gates**: CI enforces offline mocked tests (`LAVANIA_LLM_MOCK=1`), OpenAPI and SQLite schema drift checks, `ruff` lint/format, `scripts/secret_scan.py`, `scripts/pii_scan.py`, `scripts/language_scan.py` (100% English UI/UX & prompts), `scripts/license_check.py` (Apache-2.0 / MIT / LFM Open License v1.0 notice integrity + zero GPL/AGPL dependencies), `scripts/check_doc_links.py`, and `pip-audit`. See [`SECURITY_PRIVACY.md`](SECURITY_PRIVACY.md).
