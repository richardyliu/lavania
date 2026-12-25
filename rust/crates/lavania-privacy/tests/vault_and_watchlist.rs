//! Integration tests for enterprise ControlledWatchlist, SSE StreamingRehydrator,
//! and LVVAULT1 portable encrypted vault export/verify/restore.

use std::fs;

use lavania_privacy::portable_vault::{export_vault, restore_vault, verify_vault};
use lavania_privacy::{
    ControlledWatchlist, FirewallConfig, PrivacyFirewall, RawText, WatchlistAction, WatchlistEntry,
    SECRET_REDACTED_MASK,
};
use tempfile::TempDir;

#[test]
fn enterprise_watchlist_pseudonymizes_mnpi_and_irreversibly_masks_itar() {
    let fw = PrivacyFirewall::with_in_memory_vault(FirewallConfig {
        fail_closed: true,
        enable_l1: false,
        enable_l2: true,
    })
    .expect("create firewall")
    .with_watchlist(
        ControlledWatchlist::compile(vec![
            WatchlistEntry {
                term: "Project Helios".to_string(),
                category: "MNPI".to_string(),
                action: WatchlistAction::Pseudonymize,
                case_sensitive: false,
                whole_word: true,
            },
            WatchlistEntry {
                term: "USML-CAT-IV-992".to_string(),
                category: "ITAR".to_string(),
                action: WatchlistAction::IrreversibleRedact,
                case_sensitive: true,
                whole_word: true,
            },
            WatchlistEntry {
                term: "ACME".to_string(),
                category: "TICKER".to_string(),
                action: WatchlistAction::Pseudonymize,
                case_sensitive: true,
                whole_word: true,
            },
        ])
        .expect("compile watchlist"),
    );

    let raw = RawText::new(
        "Briefing on project helios acquisition of ACME (not acme_corp) referencing spec USML-CAT-IV-992.",
    );
    let scrubbed = fw.prepare_outbound(&raw, None).expect("scrub");
    let out = scrubbed.as_str();

    assert!(!out.contains("helios"));
    assert!(!out.contains("ACME"));
    assert!(!out.contains("USML-CAT-IV-992"));
    assert!(
        out.contains("acme_corp"),
        "case-sensitive whole-word ACME must not match acme_corp"
    );
    assert!(out.contains(SECRET_REDACTED_MASK));
    assert!(out.contains("[MNPI_1]"));
    assert!(out.contains("[TICKER_1]"));

    let restored = fw.rehydrate(out).expect("rehydrate");
    assert!(restored.contains("project helios"));
    assert!(restored.contains("ACME"));
    assert!(
        !restored.contains("USML-CAT-IV-992"),
        "irreversible ITAR redaction must never enter L2 vault"
    );
}

#[test]
fn streaming_rehydrator_handles_split_sse_chunks_and_unclosed_brackets() {
    let fw = PrivacyFirewall::with_in_memory_vault(FirewallConfig {
        fail_closed: true,
        enable_l1: false,
        enable_l2: true,
    })
    .expect("create firewall");
    fw.set_watchlist(vec![WatchlistEntry {
        term: "Meridian Capital".to_string(),
        category: "ORG".to_string(),
        action: WatchlistAction::Pseudonymize,
        case_sensitive: false,
        whole_word: true,
    }])
    .expect("set watchlist");

    let scrubbed = fw
        .prepare_outbound(&RawText::new("Client Meridian Capital approved."), None)
        .expect("scrub");
    assert!(scrubbed.as_str().contains("[ORG_1]"));

    // Split "[ORG_1]" across single-character SSE chunks and mix with normal brackets.
    let chunks = [
        "Report for ",
        "[",
        "OR",
        "G_",
        "1",
        "]",
        " with array [0, 1] and trailing [UNCLOSED",
    ];
    let mut stream = fw.streaming_rehydrator();
    let mut assembled = String::new();
    for c in chunks {
        assembled.push_str(&stream.push(c).expect("push chunk"));
    }
    assembled.push_str(&stream.finish().expect("finish stream"));

    assert_eq!(
        assembled,
        "Report for Meridian Capital with array [0, 1] and trailing [UNCLOSED"
    );
}

#[test]
fn portable_vault_export_verify_restore_roundtrip_excludes_env_secrets() {
    let src = TempDir::new().expect("src");
    let dst = TempDir::new().expect("dst");
    let archive = src.path().join("guard-backup.lavania-vault");

    fs::write(src.path().join("guard.db"), b"sqlite-policy-audit-bytes").expect("write db");
    fs::write(src.path().join("env"), b"LAVANIA_TOKEN=super-secret").expect("write env");
    fs::write(src.path().join("watchlist.json"), b"{\"entries\":[]}").expect("write watchlist");

    let exported = export_vault(src.path(), &archive, "correct-horse-battery-99").expect("export");
    assert!(exported.verified);
    assert_eq!(exported.file_count, 2);
    assert!(exported.excluded_secrets.iter().any(|s| s == "env"));

    let verified = verify_vault(&archive, "correct-horse-battery-99").expect("verify");
    assert!(verified.verified);

    let restored =
        restore_vault(&archive, dst.path(), "correct-horse-battery-99").expect("restore");
    assert!(restored.verified);
    assert!(dst.path().join("guard.db").exists());
    assert!(dst.path().join("watchlist.json").exists());
    assert!(!dst.path().join("env").exists());
}
