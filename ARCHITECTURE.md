# Lavania Guard Architecture

Lavania Guard is structured as a 6-crate Rust workspace (`rust/crates/*`) paired with a Python security post-training and held-out benchmark evaluation toolkit (`training/`).

## 1. End-to-End Proxy & MCP Security Pipeline

```text
Agent (Claude Code / Codex / Cursor / Internal MCP Client)
  │  Authorization: Bearer lv_agt_*  (or x-api-key)
  ▼
[lavania-server] Axum 0.8 Gateway
  ├── POST /v1/chat/completions  (OpenAI JSON + SSE Streaming Proxy)
  ├── POST /v1/messages          (Anthropic Messages API Proxy)
  ├── POST /mcp                  (JSON-RPC 2.0 MCP Security Gateway)
  └── /guard/*                   (Owner-only Control Plane & CISO Audit API)
  │
  ├──▶ [lavania-access] PolicyStore + AccessEnforcer + KnockBroker (<10ms async approval)
  ├──▶ [lavania-edge]   GuardSentinel (Deterministic Injection/Base64/Hex + Local Loopback LFM)
  ├──▶ [lavania-privacy]
  │      1. L0 Deterministic Hard-Secret Scrubber (RegexSet, irreversible [SECRET_REDACTED])
  │      2. Enterprise ControlledWatchlist (Aho-Corasick: MNPI / MATTER / ITAR)
  │      3. L1 Local Loopback Liquid LFM Exact-Span Extractor (Fail-Closed)
  │      4. L2 AES-256-GCM + HMAC-SHA256 PseudonymVault + StreamingRehydrator (SSE)
  │      5. Final L0 Defense-in-Depth Sweep -> ScrubbedPayload::new_verified(...)
  └──▶ [lavania-store]  guard.db (WAL, 0600) + SHA-256 Hash-Chained Ed25519 SignedAuditLedger
```

## 2. Crate Responsibilities

| Crate | Responsibility |
|---|---|
| `lavania-privacy` | Zeroizing `RawText`, crate-private `ScrubbedPayload`, L0 hard-secret `RegexSet` scrubber, `ControlledWatchlist` (`aho-corasick`), L2 AES-256-GCM + HMAC-SHA256 `PseudonymVault`, `StreamingRehydrator`, `LVVAULT1` encrypted archive export/verify/restore. |
| `lavania-store` | Security-only SQLite store (`guard.db`) and `SignedAuditLedger` implementing canonical SHA-256 hash chaining + Ed25519 signatures + full-chain tamper verification. |
| `lavania-edge` | `CloudClient` compile-time zero-leak egress (`trybuild`-verified), loopback-enforced `LocalEdgeHttpBackend` (`.no_proxy()`), `LocalLfmPiiExtractor`, `GuardSentinel`, and hardware tier discriminator. |
| `lavania-access` | Constant-time SHA-256 `lv_agt_*` verification, per-agent domain/write/lookback policies, live revocation, and sub-10ms `KnockBroker` approval broker. |
| `lavania-server` | Transparent OpenAI & Anthropic egress proxies, SSE split-chunk rehydration, MCP JSON-RPC tool-call guard, and owner-authenticated admin API. |
| `lavania-cli` | Single native `lavania-guard` binary for serving, scrubbing, scanning, policy management, cryptographic audit verification, and encrypted vault backup. |

## 3. Local Liquid LFM Security Post-Training Pipeline (`training/`)

1. **Multi-Task Contracts (`training/schemas/guard_schema.py`)**: Enforces commercial-only dataset licenses (rejecting `CC-BY-NC` / copyleft), exact UTF-8 byte-offset span alignment, and SHA-256 train/eval decontamination.
2. **Dataset Construction (`training/data/build_dataset.py`)**: Synthesizes enterprise MNPI, law-firm Matter, ITAR/USML, MCP indirect prompt injection, Base64/Hex obfuscated exfiltration, and ~50% clean developer hard-negatives, plus permissive public dataset import adapters.
3. **Two-Stage Post-Training (`training/train/`)**:
   - **Stage 1 (SFT / MLX LoRA)**: Apple Silicon `mlx-lm` LoRA configs for `LFM2-350M-Extract` and `LFM2.5-1.2B-Instruct`, plus single-GPU TRL `SFTTrainer`.
   - **Stage 2 (GRPO / RLVR)**: `rewards.py` scores completions deterministically with a 4× asymmetric recall penalty (`-4.0` missed attack/secret vs `-0.5` false positive) and `-5.0` hallucinated-span penalty.
   - **Inference Grammar (`training/grammars/lavania_guard.gbnf`)**: `llama.cpp` GBNF constrained decoding eliminates malformed JSON at inference time.
4. **Held-Out Evaluation (`training/eval/run_eval.py`)**: Benchmarks either the native Rust `lavania-guard` binary or any loopback-served LFM checkpoint across attack catch recall, obfuscated-secret recall, clean hard-negative FPR, L1 verbatim F1, and P50/P95 latency.
