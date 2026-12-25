//! Streaming SSE / chunked-transfer rehydration buffer (`[ENTITY_N] -> plaintext`).
//!
//! When cloud LLMs stream responses over Server-Sent Events (SSE), a pseudonym
//! placeholder such as `[ORG_0001]` may be split across arbitrary token chunks
//! (e.g., `"["`, `"ORG_"`, `"0001]"`). [`StreamingRehydrator`] maintains a tiny,
//! bounded pending buffer (`<= 64` bytes) that holds only valid placeholder
//! prefixes, flushes clean prose immediately with zero added latency, and
//! rehydrates complete tokens locally through [`PseudonymVault`].

use std::sync::Arc;

use crate::types::PrivacyError;
use crate::vault::PseudonymVault;

/// Hard upper bound on bytes held in the pending placeholder prefix buffer.
/// Prevents unbounded buffering if an upstream model emits an unclosed `[`.
const MAX_PENDING_BYTES: usize = 64;

/// Stateful chunk-by-chunk rehydrator safe for SSE token streams.
#[derive(Debug)]
pub struct StreamingRehydrator {
    vault: Arc<PseudonymVault>,
    pending: String,
}

impl StreamingRehydrator {
    /// Create a new [`StreamingRehydrator`] backed by `vault`.
    pub fn new(vault: Arc<PseudonymVault>) -> Self {
        Self {
            vault,
            pending: String::new(),
        }
    }

    /// Feed the next streamed token/text chunk and return the safely rehydrated
    /// prefix ready for immediate emission to the caller.
    pub fn push(&mut self, chunk: &str) -> Result<String, PrivacyError> {
        if chunk.is_empty() {
            return Ok(String::new());
        }
        self.pending.push_str(chunk);
        self.drain(false)
    }

    /// Flush all remaining buffered bytes at end-of-stream.
    pub fn finish(&mut self) -> Result<String, PrivacyError> {
        self.drain(true)
    }

    fn drain(&mut self, flush_all: bool) -> Result<String, PrivacyError> {
        if self.pending.is_empty() {
            return Ok(String::new());
        }

        if flush_all {
            let remaining = std::mem::take(&mut self.pending);
            return self.vault.rehydrate(&remaining);
        }

        // Find the last '[' that could still be the start of an incomplete `[CAT_123]` token.
        let split_at = find_safe_flush_boundary(&self.pending);
        if split_at == 0 {
            return Ok(String::new());
        }

        let ready = self.pending[..split_at].to_string();
        self.pending.drain(..split_at);
        self.vault.rehydrate(&ready)
    }
}

/// Returns the byte index up to which `buf` can be safely rehydrated and emitted
/// without cutting an in-progress `[CATEGORY_123]` placeholder in half.
fn find_safe_flush_boundary(buf: &str) -> usize {
    let Some(last_open) = buf.rfind('[') else {
        return buf.len();
    };

    let tail = &buf[last_open..];
    // If there is already a closing ']', the placeholder is complete (or malformed).
    if tail.contains(']') || tail.len() > MAX_PENDING_BYTES {
        return buf.len();
    }

    // Check whether `tail` is still a valid prefix of `\[[A-Z][A-Z0-9]*_\d+\]`.
    if is_valid_placeholder_prefix(tail) {
        last_open
    } else {
        buf.len()
    }
}

/// Validates that `s` (starting with `[`) can still grow into `\[[A-Z][A-Z0-9]*_\d+\]`.
fn is_valid_placeholder_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes[0] != b'[' {
        return false;
    }
    if bytes.len() == 1 {
        return true;
    }
    // First character after '[' must be uppercase ASCII letter.
    if !bytes[1].is_ascii_uppercase() {
        return false;
    }

    let mut seen_underscore = false;
    for &b in &bytes[2..] {
        if !seen_underscore {
            if b == b'_' {
                seen_underscore = true;
            } else if !(b.is_ascii_uppercase() || b.is_ascii_digit()) {
                return false;
            }
        } else if !b.is_ascii_digit() {
            return false;
        }
    }
    true
}
