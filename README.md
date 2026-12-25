# Lavania Guard (`lavania-guard`)

[![CI](https://github.com/richardyliu/lavania/actions/workflows/ci.yml/badge.svg)](https://github.com/richardyliu/lavania/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) [![Rust](https://img.shields.io/badge/core-Rust%202021-orange)](#architecture)

**Local & VPC MCP and AI Agent Egress Security Proxy Gateway — built in Rust with compile-time zero-leak guarantees, L0/L1/L2 fail-closed DLP, indirect prompt-injection defense, and cryptographically signed audit receipts.**

Lavania Guard sits between fleets of coding/enterprise agents (Claude Code, Codex, Cursor, internal MCP clients) and external cloud LLM APIs. If an agent encounters an indirect prompt injection or attempts to transmit secrets, MNPI, client PII, law-firm matter codes, or ITAR technical identifiers, Lavania Guard intercepts, scrubs, or blocks the egress before a single byte leaves your machine or VPC.

---

## Core Security Capabilities

1. **Compile-Time Zero-Leak Boundary (`lavania-privacy`, `lavania-edge`)**
   - Raw input lives inside zeroizing `RawText(SecretString)` wrappers.
   - `ScrubbedPayload` has a crate-private constructor (`pub(crate)`) and intentionally does not implement `Deserialize`.
   - Outbound cloud functions (`CloudClient::send_chat`) accept only `&ScrubbedPayload` — verified continuously in CI via `trybuild` compile-fail tests (`raw_string_rejected.rs`, `raw_text_rejected.rs`).
2. **3-Layer Fail-Closed DLP + Enterprise Watchlist (`L0 -> Watchlist -> L1 -> L2`)**
   - **L0 Deterministic Secret Scrubber**: Single-pass `RegexSet` pre-filter (linear time, ReDoS-safe, `< 200 µs` on 4 KB payloads) irreversibly masks API keys, JWTs, PEM blocks, Bearer/`lv_agt_*` tokens, Luhn-validated cards, SSNs, and IBANs as `[SECRET_REDACTED]`. Hard secrets never enter the reversible vault.
   - **Enterprise Controlled Watchlist**: `aho-corasick` (`LeftmostLongest`) multi-pattern scanner with whole-word and case-sensitivity controls for hot-reloadable MNPI deal codenames, restricted tickers, law-firm Matter IDs, and ITAR/USML identifiers.
   - **L1 Local Liquid LFM Exact-Span Extraction**: Loopback-enforced (`validate_loopback_url` + `.no_proxy()`) local `LFM2-350M-Extract` / `LFM2.5-1.2B` sidecar returning verified verbatim byte spans. Fails closed (`HTTP 503`) if L1 is unreachable or returns malformed spans.
   - **L2 AES-256-GCM + HMAC-SHA256 Pseudonym Vault + SSE Streaming Rehydration**: Consistent cross-turn placeholders (`[MNPI_1]`, `[ORG_2]`) backed by `Zeroizing<[u8; 32]>` keys and a bounded `StreamingRehydrator` that handles placeholders split across arbitrary SSE token chunks.
3. **Indirect Prompt Injection & Obfuscated Exfiltration Sentinel (`GuardSentinel`)**
   - Deterministic fast-path catches prompt-override directives, forged system delimiters, exfiltration instructions, and **Base64 / Hex-encoded secret smuggling** (decoding blobs in memory and sweeping through L0).
   - Optional semantic escalation to a post-trained local Liquid LFM checkpoint.
4. **Zero-Trust MCP Policy Enforcer & Live Knock-to-Ask (`lavania-access`)**
   - Constant-time (`subtle::ConstantTimeEq`) SHA-256 `lv_agt_*` token verification, per-agent domain allowlists, write locks, lookback clamping, live revocation, and `< 10 ms` async human approval (`KnockBroker`).
5. **Tamper-Evident Cryptographic Audit Ledger (`lavania-store`)**
   - Every proxy request, MCP tool call, redaction count, and security block is recorded as a **SHA-256 hash-chained (`prev_hash -> entry_hash`), Ed25519-signed receipt** verifiable offline via `lavania-guard audit verify` or `GET /guard/audit/verify`.

---

## Repository Layout

```text
lavania/
├── rust/
│   └── crates/
│       ├── lavania-privacy/   # Type-state RawText/ScrubbedPayload, L0 scrub, Watchlist, L2 Vault, SSE Rehydrator, LVVAULT1
│       ├── lavania-store/     # guard.db SQLite policy store + SHA-256 hash-chained Ed25519 SignedAuditLedger
│       ├── lavania-edge/      # CloudClient zero-leak proof (trybuild), loopback LFM bridge, GuardSentinel
│       ├── lavania-access/    # Scoped agent policies, constant-time auth, <10ms async KnockBroker
│       ├── lavania-server/    # Transparent OpenAI/Anthropic egress proxy, MCP security gateway, CISO control plane
│       └── lavania-cli/       # Native `lavania-guard` binary
├── training/                  # Liquid LFM security post-training & CISO benchmark eval suite
│   ├── schemas/               # Multi-task JSON schemas, UTF-8 span verifier, commercial license gate, decontamination
│   ├── data/                  # Synthetic MNPI/ITAR/MCP-injection/hard-negative dataset generator & permissive adapter
│   ├── grammars/              # Strict llama.cpp GBNF constrained-decoding grammar (`lavania_guard.gbnf`)
│   ├── train/                 # Apple Silicon MLX-LM LoRA configs/runner + GPU TRL SFT & GRPO verifiable-reward scripts
│   ├── eval/                  # Held-out benchmark eval harness emitting Markdown + JSON CISO scorecards
│   └── tests/                 # Offline pytest verification suite
└── scripts/                   # Repo secret, PII, English-source, and doc-link compliance gates
```

---

## Quick Start

### 1. Build & Test the Rust Security Gateway

```bash
cd rust
cargo test --workspace --release
cargo build --release --bin lavania-guard
```

### 2. Start the Local Security Proxy Gateway

```bash
./rust/target/release/lavania-guard --data-dir ~/.lavania-guard serve \
  --host 127.0.0.1 \
  --port 8742 \
  --openai-upstream https://api.openai.com/v1 \
  --anthropic-upstream https://api.anthropic.com
```

Point any OpenAI/Anthropic SDK or agent (Claude Code, Codex, Cursor) at `http://127.0.0.1:8742` using either the owner token (`~/.lavania-guard/env`) or a scoped `lv_agt_*` agent token issued via:

```bash
./rust/target/release/lavania-guard policy create claude-code --domains work --knock-policy knock
./rust/target/release/lavania-guard policy issue-token claude-code
./rust/target/release/lavania-guard audit verify --json
```

### 3. Run LFM Security Post-Training & Benchmark Eval

```bash
uv sync --locked
uv run pytest -q

# Generate verified, decontaminated, commercial-license-clean datasets:
uv run python -m training.data.build_dataset --out-dir training/artifacts/dataset_v1

# Evaluate the native Rust guard binary on the held-out security suite:
uv run python -m training.eval.run_eval \
  --backend rust-guard \
  --rust-bin rust/target/release/lavania-guard

# Apple Silicon MLX-LM LoRA fine-tuning (add --fuse to export standalone weights):
uv run python -m training.train.train_mlx_lora \
  --config training/train/configs/lfm2_350m_mlx_lora.yaml --dry-run

# Single-GPU TRL Stage-1 SFT + Stage-2 GRPO verifiable-reward post-training:
uv run python -m training.train.train_trl_sft --dry-run
uv run python -m training.train.train_trl_grpo --dry-run
```

---

## Documentation & Compliance

- [Architecture & Proxy Data Flow](ARCHITECTURE.md)
- [Security, Cryptography & Threat Model](SECURITY_PRIVACY.md)
- [Security Policy](SECURITY.md)
- [Apache-2.0 License](LICENSE) · [NOTICE](NOTICE) · [Third-Party Notices](THIRD_PARTY_NOTICES)
