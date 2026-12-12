# Claude Code Orientation — Lavania (`lavania-core`)

Read and follow [`AGENTS.md`](AGENTS.md). It is the single source of truth for
agents working in `lavania-core`: Runtime boundaries, environment constants,
architecture invariants, 100% English UI/UX & prompt rules, zero-leak privacy
guarantees, commercial license compliance, and required verification gates.

Code is authoritative. Keep behavior, OpenAPI/SQLite contracts, and
documentation in sync within the same change, and run all offline tests, drift
checks, lint, secret/PII/language/license gates before committing with DCO
sign-off (`git commit -s`).
