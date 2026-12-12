# Lavania (`lavania-core`)

<!-- mcp-name: io.lavania/lavania -->

**Commercial-grade, local-first Personal Database and Context Runtime for AI agents.**

Lavania turns focused desktop activity and imported knowledge into an evidence-linked **Personal Model** (`HUMAN.md` + EvoMem + 3D Constellation Viewer), protected by a **3-layer zero-leak Fail-Closed Privacy Firewall** and accelerated by a **hardware-adaptive Liquid AI (`LFM2` / `LFM2.5`) edge sidecar**.

[![CI](https://github.com/richardyliu/lavania/actions/workflows/ci.yml/badge.svg)](https://github.com/richardyliu/lavania/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/code-Apache--2.0-blue)](LICENSE) [![Apple Silicon macOS 14+](https://img.shields.io/badge/macOS-14%2B%20Apple%20Silicon-black)](#quick-start) [![MCP](https://img.shields.io/badge/interface-MCP-0b7285)](MCP.md)

**Runs locally on your machine. Private by design. Yours to inspect, correct, export, and delete.**

<p align="center">
  <img src="docs/assets/readme/demo-preview.gif" alt="Preview of the Lavania 3D Constellation Viewer orbiting an evidence-linked personal model" width="100%">
</p>

[Quick Start](#quick-start) · [Architecture](ARCHITECTURE.md) · [Hardware Tiers](#hardware--memory-tier-discriminator) · [Privacy Firewall](#3-layer-zero-leak-privacy-firewall) · [MCP Integration](#works-with-claude-code-codex-cursor-agent-and-mcp-clients) · [Licensing](#licensing--commercial-compliance)

---

## Why Lavania

Derived from [`Intuition-Lab/personal-model`](https://github.com/Intuition-Lab/personal-model) (Apache-2.0) and engineered for commercial reliability, Lavania gives coding and knowledge agents a durable, auditable model of how you work without sending raw screen text to third-party servers.

- **One evidence-linked memory across agents**: Connect the same Personal Model to Claude Code, Codex, Cursor Agent, Claude Desktop, opencode, and any standard MCP client.
- **Zero-leak Fail-Closed Privacy Firewall**: Every outbound payload passes `L0` deterministic secret scrubbing, `L1` local Liquid LFM exact-span PII extraction, and `L2` Keychain-encrypted reversible pseudonymization. If the local firewall is unavailable, outbound cloud calls fail closed.
- **Hardware-adaptive Liquid AI Edge Sidecar**: Process-isolated local inference on `127.0.0.1:8743` adapts automatically across `S / M / L / XL` memory tiers — including 100% offline **Sovereign Tier XL** on 36 GB+ Apple Silicon workstations — behind a pluggable `EdgeModelProvider` protocol.
- **Cross-platform ready**: Ships v1 production adapters for **Apple Silicon macOS 14+ (`arm64`)** while isolating all OS interactions behind typed `src/lavania/platform/` `Protocol` contracts and Windows/Linux stubs.
- **Inspectable & owner-editable**: Every claim carries source receipts (`read_receipt`, `resolve_evidence`), renders deterministically to `~/.lavania/HUMAN.md`, and opens in a 100% English offline 3D Constellation Viewer (`/model`).

---

## Your Personal Model (`HUMAN.md` & EvoMem)

Lavania distills raw captures and imported Markdown notes through a deterministic pipeline (`Capture -> 1-Minute Timeline -> Sessions -> 5-Minute Reducer -> EvoMem`) into five structural layers:

| Layer | Meaning |
| --- | --- |
| **Point** | A sourced observation or factual event with verbatim receipt provenance |
| **Line** | A temporal evolution (`supersedes`) or typed relation between entities |
| **Face** | A repeated behavioral pattern verified across at least 3 distinct calendar days |
| **Volume** | A higher-order structure synthesizing related Faces across domains |
| **Root** | The current integrated model of what matters now and how you work |

![Concept illustration of a Lavania personal model with evidence-linked Points, Lines, Faces, Volumes, and a Root](docs/assets/readme/personal-model.png)

_Concept illustration of a mature Lavania personal model._

---

## Hardware & Memory Tier Discriminator

Lavania probes your hardware at startup (`lavania hardware profile`) and never hardcodes heavy models onto constrained machines. A dynamic runtime guard (`can_run_heavy_local_job`) continuously checks kernel memory pressure, available RAM headroom, free disk space, and AC power before launching batch inference.

| Tier | RAM Range | Free Disk | Tier 1 Edge Sidecar (Clean / Route / L1 PII) | Local Embeddings | Tier 2 Deep Engine | RAM Budget |
| --- | --- | --- | --- | --- | --- | --- |
| **Tier S** (`Ultra-Light`) | `< 16 GB` | `>= 3 GB` | `LFM2-350M-Extract` (GGUF `Q4_K_M`, on-demand, 60s idle evict) | Disabled (FTS5 only) | Pseudonymized Cloud (mandatory) | Resident `< 150 MB`, Peak `< 600 MB` |
| **Tier M** (`Balanced Edge`) | `16 - 23 GB` | `>= 5 GB` | `LFM2-350M-Extract` (GGUF `Q4_K_M`, resident) | `LFM2.5-Encoder-230M` (optional) | Pseudonymized Cloud (default) | Resident `< 700 MB` |
| **Tier L** (`Rich Hybrid`) | `24 - 31 GB` | `>= 12 GB` | `LFM2.5-1.2B-Instruct` (MLX 4-bit / GGUF, resident) | `LFM2.5-Encoder-350M` | Pseudonymized Cloud or on-demand offline `LFM2.5-8B-A1B` | Resident `< 1.5 GB`, Peak `< 7 GB` |
| **Tier XL** (`Sovereign Workstation`) | `>= 32 GB` (incl. **36 GB M4 Max**) | `>= 25 GB` | `LFM2.5-1.2B-Instruct` (MLX 4-bit, resident) + `LFM2-350M-Extract` (fast PII) | `LFM2.5-Encoder-350M` | **100% Offline Sovereign Mode**: batch `LFM2.5-24B-A2B` on AC power, or Hybrid Cloud | Resident `< 2.2 GB`, Batch Peak `< 16 GB` |

- **Low-disk & compatibility downgrade**: Automatically steps down if free disk space is below a tier's minimum. Non-Apple-Silicon hosts run in `llama.cpp` compatibility mode under Tier S/M budgets.
- **Pressure & battery protection**: Heavy `8B`/`24B` builds defer automatically under `warn`/`critical` VM pressure or on battery power (override explicitly with `lavania model build --on-battery`).

---

## Process-Isolated Liquid AI Edge Sidecar

Local edge inference runs in a dedicated OS subprocess bound strictly to `http://127.0.0.1:8743/v1` with an ephemeral per-launch 32-byte Bearer token. Model weights are **never** loaded inside the main Python daemon process.

All inference flows through the pluggable `EdgeModelProvider` protocol:

- **`LlamaServerEdgeProvider`**: OpenAI-compatible `llama-server` with strict GBNF / JSON Schema constrained decoding for exact-span L1 PII extraction.
- **`MlxEdgeProvider`**: Native Apple Silicon Metal acceleration for high-throughput `LFM2.5-1.2B` and `LFM2.5-24B-A2B`.
- **`FakeEdgeProvider`**: Deterministic offline mock for zero-network CI and test suites.

Because the sidecar is provider-abstracted, deployments can swap Liquid AI LFM models for Apache-2.0 edge checkpoints at any time with zero architecture changes.

---

## 3-Layer Zero-Leak Privacy Firewall

Raw screen, Accessibility, and OCR text never leaves your machine unredacted. Every outbound non-loopback LLM call passes through three mandatory stages:

1. **L0 — Deterministic Secret Scrubber**: Sub-millisecond regex gate matching API keys (`sk-`, `ghp_`, `AKIA`, `AIza`, `xox`), JWTs, Bearer tokens, passwords, phone numbers, card/ID numbers, POSIX & Windows home paths, and high-entropy secrets. Matches are **irreversibly masked** as `[SECRET_REDACTED]` and never stored in the vault.
2. **L1 — Local Liquid LFM Exact-Span PII Extractor**: Runs locally at `temperature=0.0` with strict JSON Schema (`PERSON`, `ORG`, `PROJECT`, `ADDRESS`, `FINANCIAL`, `CONTACT`) across multilingual text. Every span is verified verbatim (`span in original_text`) before deterministic replacement — source prose is never rewritten.
3. **L2 — Keychain-Encrypted Reversible Pseudonym Vault**: Fernet encryption and HMAC-SHA256 deduplication keys live exclusively in OS secret storage (macOS Keychain `com.lavania.vault`). Outbound payloads use stable cross-session tokens (e.g., `[PERSON_0001]`, `[PROJECT_0004]`), selectively rehydrating medium-sensitivity entities locally on write while masking MCP/export surfaces irreversibly (`[REDACTED]`).
4. **Fail-Closed Policy**: If the local L1 sidecar or Keychain vault is unavailable when targeting a cloud Tier 2 endpoint, Lavania blocks the request and queues it for retry rather than sending plaintext.

Read the complete [Security & Privacy Model](SECURITY_PRIVACY.md).

---

## Quick Start

**Requirements**: macOS 14+ on Apple Silicon (`arm64`), Python 3.12–3.13, `uv`, and Xcode Command Line Tools.

### Install from source

```bash
git clone https://github.com/richardyliu/lavania.git
cd lavania
uv sync --all-extras
lavania onboard
lavania doctor
lavania model open --after 30
```

Or run the guided source installer:

```bash
bash install.sh
```

- **Permissions**: `lavania onboard` explains each macOS grant before requesting it. Accessibility is bound to immutable native helpers (`~/.lavania/native/<digest>/lavania-ax-helper` and `lavania-ax-watcher`). Screen Recording is requested only when local OCR or screenshots are enabled. Full Disk Access is never required.
- **Data root & permissions**: Stored under `~/.lavania` (override via `LAVANIA_ROOT`) with mode `0700` on directories and `0600` on `env`, `config.toml`, `index.db`, `HUMAN.md`, and vault metadata.
- **Import existing history**: Read-only Markdown, Obsidian, and Notion import is available during onboarding or via `lavania import-data` (see [Importing Guide](docs/importing.md)).

### Configure Tier 1 Edge & Tier 2 Deep Models

```bash
lavania hardware profile
lavania edge pull
lavania edge status
lavania llm setup
lavania llm status --check
```

You can also test the 3-layer privacy firewall directly on synthetic text:

```bash
lavania privacy test "Email alice@example.com about Project Apollo with key sk-test-1234567890abcdef"
```

---

## Works with Claude Code, Codex, Cursor Agent, and MCP Clients

Lavania serves a bounded MCP server (`io.lavania/lavania`) over stdio (with a parent-death watchdog) or authenticated loopback HTTP/SSE (`127.0.0.1:8742`). `get_model_snapshot` defaults to `section="overview"` with a strict **64 KiB** page budget, and `resolve_evidence` cleanly separates stored lineage (`sources`), time-adjacent `context`, and version `history`.

| Client | Connection | Setup Command |
| --- | --- | --- |
| [Claude Code](docs/mcp-clients.md#claude-code) | Native stdio installer | `lavania install claude-code` |
| [Codex CLI & IDE](docs/mcp-clients.md#codex-cli-and-ide-extension) | Native stdio installer | `lavania install codex` |
| [Cursor Agent CLI](docs/mcp-clients.md#cursor-agent-cli) | Native stdio installer | `lavania install cursor-agent` |
| [Claude Desktop](docs/mcp-clients.md#claude-desktop) | Managed stdio config | `lavania install claude-desktop` |
| [opencode](docs/mcp-clients.md#opencode) | Managed stdio config | `lavania install opencode` |
| [Other MCP clients](docs/mcp-clients.md#generic-clients) | Generated MCP JSON | `lavania install mcp-json --filename lavania-mcp.json` |

See the [MCP Client Guide](docs/mcp-clients.md), [MCP Tool Contract](MCP.md), and [Model Format Contract](MODEL_FORMAT.md).

---

## CLI Command Reference

```text
lavania
├── onboard                  # Hardware probe -> permissions -> edge weights -> health proof
├── doctor                   # Full diagnostics: permissions, tier, sidecar, SQLite/FTS5/vault, licenses
├── hardware
│   ├── profile [--json]     # Print detected hardware profile and resolved tier execution plan
│   └── set-tier <tier|auto> # Override or restore automatic tiering (S / M / L / XL / auto)
├── edge
│   ├── status               # Local Liquid sidecar status, active model, RSS memory, latency
│   ├── start / stop         # Start or stop process-isolated edge inference sidecar (127.0.0.1:8743)
│   └── pull                 # Download & checksum-verify GGUF/MLX weights for active tier
├── privacy
│   ├── status               # Firewall status (L0/L1/L2), vault entry counts, blocked apps
│   ├── test "<text>"        # Dry-run 3-layer firewall showing redacted + pseudonymized output
│   └── purge-vault          # Wipe vault and rotate Keychain encryption/HMAC keys
├── llm
│   ├── setup                # Configure Tier 2 cloud or local sovereign model
│   └── status [--check]     # Probe Tier 1 Edge + Tier 2 Deep channels
├── start / stop / status    # Main daemon lifecycle management (127.0.0.1:8742)
├── mcp                      # Run stdio MCP server (with parent-death watchdog)
├── install <client>         # Configure claude-code / codex / cursor-agent / claude-desktop / mcp-json
└── model
    ├── build                # Trigger structural build (Points -> Faces -> Volumes -> Root)
    ├── status               # Snapshot coverage, node counts, build manifest
    ├── open                 # Open the local English 3D Constellation Viewer (/model)
    └── export --out <path>  # Redacted versioned JSON snapshot export (mode 0600)
```

---

## Development & Verification Gates

Run the full offline verification suite before every commit or PR:

```bash
LAVANIA_LLM_MOCK=1 uv run pytest -m "not macos and not integration"
uv run pytest tests/test_openapi_drift.py tests/test_db_schema_drift.py -q
uv run ruff check .
uv run ruff format --check .
uv run python scripts/secret_scan.py
uv run python scripts/pii_scan.py
uv run python scripts/language_scan.py
uv run python scripts/license_check.py
uv run python scripts/check_doc_links.py
```

See [ARCHITECTURE.md](ARCHITECTURE.md), [CONTRIBUTING.md](CONTRIBUTING.md), [docs/operations.md](docs/operations.md), and [docs/troubleshooting.md](docs/troubleshooting.md) for deep dives.

---

## Licensing & Commercial Compliance

- **Runtime source code**: Licensed under the [Apache License, Version 2.0](LICENSE).
- **Upstream attributions**: Derived from [`Intuition-Lab/personal-model`](https://github.com/Intuition-Lab/personal-model) (Apache-2.0) and `OpenChronicle` (MIT), with bundled `PaddleOCR PP-OCRv6` on-device OCR weights (Apache-2.0). Full legal attributions are preserved in [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
- **Liquid AI edge model weights**: Governed by the **LFM Open License v1.0** (free for commercial use, fine-tuning, and distribution for legal entities with annual revenue under **$10M USD/year**, with no copyleft propagation; entities at or above $10M ARR require a Liquid AI commercial license or can swap in Apache-2.0 checkpoints via `EdgeModelProvider`). See [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
- **Zero copyleft guarantee**: CI enforces `scripts/license_check.py` and `pip-audit` on every push and pull request to verify all legal notices and reject any pure GPL/AGPL dependency.

---

## macOS Desktop App & Packaging

Lavania includes a native SwiftUI macOS 14+ Apple Silicon (`arm64`) desktop application (`desktop/LavaniaApp/`) built with Swift Package Manager and Apple Command Line Tools (no full Xcode installation required). The packaging pipeline in `packaging/macos/` assembles `dist/Lavania.app` with the native executable, generated `AppIcon.icns`, all four compiled `arm64` capture/OCR helpers (`Contents/Helpers/`), legal notices (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES`), and the optional standalone PyInstaller Python runtime (`Contents/Resources/runtime/`).

### Fast Local Dev Build (`.app` + `.dmg`)

Skips the PyInstaller runtime bundle while compiling all four native Swift helpers, generating `AppIcon.icns`, building the SwiftUI release binary, ad-hoc signing `dist/Lavania.app`, and creating a verified UDZO disk image:

```bash
bash packaging/macos/build_app.sh --skip-python-bundle
bash packaging/macos/build_dmg.sh
```

This produces `dist/Lavania.app`, `dist/Lavania-<version>-arm64.dmg`, `dist/SHA256SUMS.txt`, and `dist/RELEASES.json`.

### Full Standalone Bundle (with Embedded Python Runtime)

```bash
bash packaging/macos/build_app.sh
bash packaging/macos/build_dmg.sh
```

### Developer ID Signing & Apple Notarization

Set `LAVANIA_CODESIGN_IDENTITY` before running [build_app.sh](packaging/macos/build_app.sh) and [build_dmg.sh](packaging/macos/build_dmg.sh) to sign inside-out with Hardened Runtime ([Lavania.entitlements](packaging/macos/Lavania.entitlements)), then submit and staple with [notarize.sh](packaging/macos/notarize.sh):

```bash
export LAVANIA_CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID1234)"
bash packaging/macos/build_app.sh
bash packaging/macos/build_dmg.sh

# Notarize using a stored notarytool keychain profile (recommended)
export NOTARYTOOL_KEYCHAIN_PROFILE="lavania-notary"
bash packaging/macos/notarize.sh
```

Alternatively, pass `APPLE_ID`, `APPLE_TEAM_ID`, and `APPLE_APP_SPECIFIC_PASSWORD` to [notarize.sh](packaging/macos/notarize.sh).
