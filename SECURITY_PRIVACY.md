# Lavania Guard Security, Cryptography & Threat Model

## 1. Threat Model

Lavania Guard defends engineering, financial, legal, and defense organizations running autonomous AI agents (Claude Code, Codex, Cursor, custom MCP orchestrators) against:

1. **Indirect Prompt Injection & Tool Hijacking**: Malicious instructions hidden inside external PR comments, web pages, emails, or third-party MCP tool outputs attempting to override agent instructions or invoke unauthorized tools.
2. **Accidental or Malicious Secret / MNPI / ITAR Egress**: Production API keys, private keys, client PII, restricted deal codenames, law-firm matter numbers, or ITAR/USML technical specifications leaking into cloud LLM prompts.
3. **Obfuscated Exfiltration**: Prompt-injected agents encoding credentials as Base64 or Hex payloads to slip past standard regex DLP filters.
4. **Insider Audit Tampering**: Post-hoc modification or deletion of security logs in local or VPC storage.

## 2. Cryptographic & Type-System Invariants

- **Compile-Time Zero-Leak Proof**: `lavania-edge/tests/compile_fail_raw_egress.rs` runs `trybuild` in CI to assert that passing raw `String`, `&str`, or `RawText` to `CloudClient::send_chat` fails Rust compilation. Only `lavania_privacy::firewall::PrivacyFirewall` can instantiate `ScrubbedPayload`.
- **Memory Zeroization**: `RawText` wraps `secrecy::SecretString` and all 256-bit AES/HMAC/Ed25519 key material lives inside `zeroize::Zeroizing<[u8; 32]>`. Debug formatters redact all secrets and raw payloads.
- **L0 Hard-Secret Segregation**: L0 rules (`scrub.rs`) irreversibly replace credentials with `[SECRET_REDACTED]`. `PseudonymVault::pseudonymize` explicitly rejects any value matching `is_l0_hard_secret`, ensuring credentials never enter reversible storage.
- **L2 Authenticated Encryption & Blind Indexing**:
  - Ciphertext encryption: `AES-256-GCM` with fresh 96-bit `OsRng` nonces and AAD binding `(placeholder, entity_type)`.
  - Cross-turn consistency: `HMAC-SHA256` blind index using a separate 256-bit key so identical entities map to identical placeholders without exposing plaintext keys.
- **Loopback Enforcement**:
  - `validate_bind_addr` refuses non-loopback server binds unless `--allow-non-loopback` is explicitly set.
  - `LocalEdgeHttpBackend` rejects any non-loopback URL and configures `reqwest::ClientBuilder::no_proxy()` so corporate `HTTP_PROXY` variables cannot divert raw L1 payloads off-host.
- **Constant-Time Authentication**: Owner bearer tokens and `lv_agt_*` visitor token SHA-256 digests are verified with `subtle::ConstantTimeEq`.
- **Tamper-Evident Audit Receipts**: Every entry in `signed_audit_ledger` chains `entry_hash = SHA-256(seq || prev_hash || canonical_event_json)` from 64-zero genesis and signs `entry_hash` with `Ed25519`. `SignedAuditLedger::verify_chain()` detects any byte modification, row deletion, or sequence reordering.
- **Encrypted Portable Archives (`LVVAULT1`)**: Exports use `scrypt` + `AES-256-GCM` (AAD = 44-byte header) + constant-time per-file SHA-256 verification and exclude `env`, `.env`, and `audit_signing.key`.
- **Unix File Permissions**: `guard.db`, `env`, `watchlist.json`, and `audit_signing.key` are created with mode `0600`.
