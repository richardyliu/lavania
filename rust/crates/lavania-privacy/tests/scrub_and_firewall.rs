use std::time::Instant;

use lavania_privacy::firewall::{FirewallConfig, PrivacyFirewall};
use lavania_privacy::scrub::{
    is_l0_hard_secret, is_valid_credit_card, is_valid_iban, is_valid_us_ssn, scrub_l0,
    scrub_l0_with_options, L0ScrubOptions, SECRET_REDACTED_MASK,
};
use lavania_privacy::vault::{
    InMemoryKeyProvider, KeyProvider, MacOsKeychainProvider, PseudonymVault,
};
use lavania_privacy::{LocalPiiExtractor, PiiSpan, PrivacyError, RawText};

struct FixedExtractor {
    spans: Vec<PiiSpan>,
}

impl LocalPiiExtractor for FixedExtractor {
    fn extract_spans(&self, _text: &str) -> Result<Vec<PiiSpan>, PrivacyError> {
        Ok(self.spans.clone())
    }
}

struct FailingExtractor;

impl LocalPiiExtractor for FailingExtractor {
    fn extract_spans(&self, _text: &str) -> Result<Vec<PiiSpan>, PrivacyError> {
        Err(PrivacyError::VaultError(
            "local L1 model timed out".to_string(),
        ))
    }
}

#[test]
fn raw_text_redacts_debug_and_exposes_locally() {
    let raw = RawText::new("super-confidential-patient-record");
    let dbg = format!("{raw:?}");
    assert_eq!(dbg, "RawText([REDACTED])");
    assert!(!dbg.contains("confidential"));
    assert_eq!(raw.expose(), "super-confidential-patient-record");
    assert_eq!(raw.len(), "super-confidential-patient-record".len());
    assert!(!raw.is_empty());
}

#[test]
fn l0_scrubs_all_provider_keys_tokens_jwt_and_pem() {
    // Construct synthetic credential shapes programmatically so source contains zero literal secrets.
    let openai_key = format!("sk-proj-{}", "AbCdEfGh1234567890XyZ");
    let anthropic_key = format!("sk-ant-{}", "api03_1234567890ABCDEFGH");
    let github_classic = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0kL");
    let github_fine = format!("github_pat_{}", "11ABCDEF0123456789_XYZabc");
    let aws_access = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let aws_temp = format!("ASIA{}", "1234567890ABCDEF");
    let aws_secret = format!(
        "aws_secret_access_key={}",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    );
    let stripe_live = format!("sk_live_{}", "51H1234567890abcdefGHIJ");
    let stripe_rk = format!("rk_live_{}", "51H1234567890abcdefGHIJ");
    let stripe_pk = format!("pk_live_{}", "51H1234567890abcdefGHIJ");
    let slack_bot = format!(
        "xoxb-{}-{}-{}",
        "123456789012", "123456789012", "AbCdEf123456"
    );
    let slack_user = format!("xoxp-{}-{}", "123456789012", "987654321098");
    let slack_app = format!("xoxa-{}-{}", "123456789012", "abcdef123456");
    let jwt = format!(
        "eyJ{}.eyJ{}.{}",
        "hbGciOiJIUzI1NiJ9", "zdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    );
    let pem = format!(
        "{}RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestbody\n{}RSA PRIVATE KEY-----",
        "-----BEGIN ", "-----END "
    );
    let bearer = format!("Bearer {}", "tok_9876543210abcdef1234");
    let lv_agt = format!("lv_agt_{}", "agentToken123456789");

    let cases = [
        ("openai", openai_key),
        ("anthropic", anthropic_key),
        ("github_classic", github_classic),
        ("github_fine", github_fine),
        ("aws_access", aws_access),
        ("aws_temp", aws_temp),
        ("aws_secret", aws_secret),
        ("stripe_live", stripe_live),
        ("stripe_rk", stripe_rk),
        ("stripe_pk", stripe_pk),
        ("slack_bot", slack_bot),
        ("slack_user", slack_user),
        ("slack_app", slack_app),
        ("jwt", jwt),
        ("pem", pem),
        ("bearer", bearer),
        ("lv_agt", lv_agt),
    ];

    for (label, secret) in cases {
        let input = format!("Log entry [{label}]: {secret} end.");
        let res = scrub_l0(&input);
        assert!(
            res.hit_count >= 1,
            "expected L0 hit for {label}, got 0 (matched: {:?})",
            res.matched_rules
        );
        assert!(
            !res.scrubbed_text.contains(&secret),
            "secret leaked for {label}: {}",
            res.scrubbed_text
        );
        assert!(
            res.scrubbed_text.contains(SECRET_REDACTED_MASK),
            "missing redaction mask for {label}"
        );
    }
}

#[test]
fn l0_validates_luhn_cards_us_ssns_and_ibans() {
    // Valid Luhn test card (4111-1111-1111-1111) vs invalid Luhn (4111-1111-1111-1112).
    let valid_card = format!("{}-{}-{}-{}", "4111", "1111", "1111", "1111");
    let invalid_card = format!("{}-{}-{}-{}", "4111", "1111", "1111", "1112");
    assert!(is_valid_credit_card(&valid_card));
    assert!(!is_valid_credit_card(&invalid_card));
    assert!(!is_valid_credit_card("0000-0000-0000-0000"));

    let card_res = scrub_l0(&format!("Pay with {valid_card}, ref {invalid_card}"));
    assert!(!card_res.scrubbed_text.contains(&valid_card));
    assert!(card_res.scrubbed_text.contains(&invalid_card));
    assert!(card_res.matched_rules.contains(&"credit_card".to_string()));

    // Valid US SSN vs invalid SSA allocations (000 / 666 / 900).
    let valid_ssn = format!("{}-{}-{}", "123", "45", "6789");
    assert!(is_valid_us_ssn(&valid_ssn));
    assert!(!is_valid_us_ssn("000-12-3456"));
    assert!(!is_valid_us_ssn("666-12-3456"));
    assert!(!is_valid_us_ssn("900-12-3456"));

    let ssn_res = scrub_l0(&format!("SSN {valid_ssn} and invalid 666-12-3456"));
    assert!(!ssn_res.scrubbed_text.contains(&valid_ssn));
    assert!(ssn_res.scrubbed_text.contains("666-12-3456"));
    assert!(ssn_res.matched_rules.contains(&"us_ssn".to_string()));

    // Valid IBAN (ISO 13616 MOD-97-10) vs invalid check digits.
    let valid_iban = "DE89 3704 0044 0532 0130 00";
    let invalid_iban = "DE00 3704 0044 0532 0130 00";
    assert!(is_valid_iban(valid_iban));
    assert!(!is_valid_iban(invalid_iban));

    let iban_res = scrub_l0(&format!("Wire to {valid_iban}; bad ref {invalid_iban}"));
    assert!(!iban_res.scrubbed_text.contains(valid_iban));
    assert!(iban_res.scrubbed_text.contains(invalid_iban));
    assert!(iban_res.matched_rules.contains(&"iban".to_string()));
}

#[test]
fn l0_optional_email_phone_and_home_path_modes() {
    let text = "Contact alice@example.com or +1 415-555-0199 from /Users/alice/docs";

    // Default L0 preserves emails/phones so L1/L2 can pseudonymize them reversibly.
    let default_res = scrub_l0(text);
    assert_eq!(default_res.hit_count, 0);
    assert_eq!(default_res.scrubbed_text, text);

    // Strict L0 scrubs emails, phones, and home paths deterministically.
    let strict_res = scrub_l0_with_options(text, L0ScrubOptions::strict());
    assert!(strict_res.hit_count >= 3);
    assert!(!strict_res.scrubbed_text.contains("alice@example.com"));
    assert!(!strict_res.scrubbed_text.contains("415-555-0199"));
    assert!(!strict_res.scrubbed_text.contains("/Users/alice"));
}

#[test]
fn l0_4kb_payload_latency_under_200_microseconds_in_release() {
    // Warm up compiled OnceLock regexes before timing.
    let _ = scrub_l0("warmup");

    let mut clean_4kb = String::with_capacity(4200);
    while clean_4kb.len() < 4096 {
        clean_4kb.push_str(
            "2026-12-15T09:30:00Z [Xcode] Editing lavania-privacy crate documentation and tests. ",
        );
    }

    let mut dirty_4kb = clean_4kb.clone();
    dirty_4kb.push_str(&format!(
        " key=sk-proj-{} token=ghp_{}",
        "AbCdEfGh1234567890XyZ", "a1B2c3D4e5F6g7H8i9J0kL"
    ));

    let iters = 200u32;
    let start_clean = Instant::now();
    for _ in 0..iters {
        let res = scrub_l0(&clean_4kb);
        assert_eq!(res.hit_count, 0);
    }
    let avg_clean_us = start_clean.elapsed().as_micros() / u128::from(iters);

    let start_dirty = Instant::now();
    for _ in 0..iters {
        let res = scrub_l0(&dirty_4kb);
        assert!(res.hit_count >= 2);
    }
    let avg_dirty_us = start_dirty.elapsed().as_micros() / u128::from(iters);

    // Enforce strict < 200 µs budget in release builds.
    if !cfg!(debug_assertions) {
        assert!(
            avg_clean_us < 200,
            "clean 4KB scrub took {avg_clean_us} µs (budget < 200 µs)"
        );
        assert!(
            avg_dirty_us < 200,
            "dirty 4KB scrub took {avg_dirty_us} µs (budget < 200 µs)"
        );
    }
}

#[test]
fn l2_vault_aes_gcm_blind_index_rehydrate_and_row_persistence() {
    let provider = InMemoryKeyProvider::with_deterministic_seed([0x42; 32]);
    let vault = PseudonymVault::new(&provider).expect("vault init");

    // Deterministic blind index: same normalized value maps to identical placeholder.
    let p1 = vault.pseudonymize("Alice Rivera", "PERSON").unwrap();
    let p1_dup = vault.pseudonymize("  alice   rivera ", "person").unwrap();
    assert_eq!(p1, "[PERSON_1]");
    assert_eq!(p1_dup, "[PERSON_1]");

    let org1 = vault.pseudonymize("Acme Robotics", "ORG").unwrap();
    assert_eq!(org1, "[ORG_1]");
    assert_eq!(vault.entry_count(), 2);

    // Vault Debug must NEVER expose keys or plaintext.
    let dbg = format!("{vault:?}");
    assert!(!dbg.contains("Alice"));
    assert!(!dbg.contains("Acme"));

    // Rehydration round-trip.
    let cloud_reply = format!("Follow up with {p1} at {org1} regarding [UNKNOWN_99].");
    let local = vault.rehydrate(&cloud_reply).unwrap();
    assert_eq!(
        local,
        "Follow up with Alice Rivera at Acme Robotics regarding [UNKNOWN_99]."
    );

    // Irreversible redaction masks placeholders while preserving [SECRET_REDACTED].
    let export_text = vault.redact_irreversible(&format!("{p1} {SECRET_REDACTED_MASK} {org1}"));
    assert_eq!(
        export_text,
        format!("[REDACTED] {SECRET_REDACTED_MASK} [REDACTED]")
    );

    // Export / import rows into a fresh vault with the same deterministic key provider.
    let rows = vault.export_rows();
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert!(!row.ciphertext_b64.contains("Alice"));
        assert!(!row.ciphertext_b64.contains("Acme"));
    }

    let restored_vault = PseudonymVault::new(&provider).unwrap();
    assert_eq!(restored_vault.import_rows(&rows).unwrap(), 2);
    assert_eq!(
        restored_vault.rehydrate(&cloud_reply).unwrap(),
        "Follow up with Alice Rivera at Acme Robotics regarding [UNKNOWN_99]."
    );

    // Subsequent allocation must not collide with imported [PERSON_1].
    let p2 = restored_vault.pseudonymize("Bob Chen", "PERSON").unwrap();
    assert_eq!(p2, "[PERSON_2]");

    // Wrong key must fail GCM authentication cleanly.
    let wrong_provider = InMemoryKeyProvider::with_deterministic_seed([0x99; 32]);
    let wrong_vault = PseudonymVault::new(&wrong_provider).unwrap();
    wrong_vault.import_rows(&rows).unwrap();
    let err = wrong_vault.rehydrate(&p1).unwrap_err();
    assert!(matches!(err, PrivacyError::VaultError(_)));

    // Hard secrets must never enter the reversible vault.
    let secret = format!("sk-proj-{}", "AbCdEfGh1234567890XyZ");
    assert!(is_l0_hard_secret(&secret));
    assert!(matches!(
        vault.pseudonymize(&secret, "SECRET"),
        Err(PrivacyError::VaultError(_))
    ));
}

#[test]
fn keychain_provider_rejects_invalid_identifiers() {
    let provider = MacOsKeychainProvider::new("invalid service name with spaces!");
    let err = provider.get_or_create_key("valid.purpose").unwrap_err();
    assert!(matches!(err, PrivacyError::InvalidInput(_)));

    let ok_service = MacOsKeychainProvider::default();
    assert_eq!(ok_service.service(), "com.lavania.vault");
    let err2 = ok_service.get_or_create_key("bad;purpose").unwrap_err();
    assert!(matches!(err2, PrivacyError::InvalidInput(_)));
}

#[test]
fn firewall_end_to_end_and_fail_closed_invariants() {
    let fw = PrivacyFirewall::with_in_memory_vault(FirewallConfig::default()).unwrap();
    let api_key = format!("sk-proj-{}", "AbCdEfGh1234567890XyZ");
    let raw = RawText::new(format!(
        "Alice Rivera works at Acme Robotics and tested key {api_key}."
    ));

    let extractor = FixedExtractor {
        spans: vec![
            PiiSpan {
                start: 0,
                end: 12,
                entity_type: "PERSON".to_string(),
                value: "Alice Rivera".to_string(),
            },
            PiiSpan {
                start: 0,
                end: 0, // value-based match
                entity_type: "ORG".to_string(),
                value: "Acme Robotics".to_string(),
            },
        ],
    };

    let payload = fw.prepare_outbound(&raw, Some(&extractor)).unwrap();
    assert!(payload.l0_hits() >= 1);
    assert_eq!(payload.l1_hits(), 2);
    assert_eq!(
        payload.redaction_count(),
        payload.l0_hits() + payload.l1_hits()
    );
    assert!(payload.placeholder_map_id().is_some());
    assert!(!payload.as_str().contains("Alice Rivera"));
    assert!(!payload.as_str().contains("Acme Robotics"));
    assert!(!payload.as_str().contains(&api_key));
    assert!(payload.as_str().contains(SECRET_REDACTED_MASK));
    assert!(payload.as_str().contains("[PERSON_1]"));
    assert!(payload.as_str().contains("[ORG_1]"));

    // Payload serializes cleanly (Serialize kept; Deserialize deliberately omitted).
    let serialized = serde_json::to_string(&payload).unwrap();
    assert!(serialized.contains("[PERSON_1]"));
    assert!(!serialized.contains("Alice Rivera"));

    // Local rehydration restores PII while hard secrets remain irreversibly redacted.
    let rehydrated = fw.rehydrate(payload.as_str()).unwrap();
    assert!(rehydrated.contains("Alice Rivera"));
    assert!(rehydrated.contains("Acme Robotics"));
    assert!(rehydrated.contains(SECRET_REDACTED_MASK));
    assert!(!rehydrated.contains(&api_key));

    // Fail-closed: L1 error MUST block egress.
    let err_fail = fw
        .prepare_outbound(&raw, Some(&FailingExtractor))
        .unwrap_err();
    assert!(matches!(err_fail, PrivacyError::FailClosedBlocked(_)));

    // Fail-closed: missing L1 extractor when enable_l1=true MUST block egress.
    let err_missing = fw.prepare_outbound(&raw, None).unwrap_err();
    assert!(matches!(err_missing, PrivacyError::FailClosedBlocked(_)));

    // Fail-closed: malformed span offsets MUST block egress.
    let bad_extractor = FixedExtractor {
        spans: vec![PiiSpan {
            start: 5,
            end: 9999,
            entity_type: "PERSON".to_string(),
            value: "Alice".to_string(),
        }],
    };
    let err_malformed = fw.prepare_outbound(&raw, Some(&bad_extractor)).unwrap_err();
    assert!(matches!(err_malformed, PrivacyError::FailClosedBlocked(_)));

    // L2 disabled: L1 spans become irreversible [REDACTED] with no placeholder_map_id.
    let fw_no_l2 = PrivacyFirewall::with_in_memory_vault(FirewallConfig {
        fail_closed: true,
        enable_l1: true,
        enable_l2: false,
    })
    .unwrap();
    let payload_no_l2 = fw_no_l2.prepare_outbound(&raw, Some(&extractor)).unwrap();
    assert!(payload_no_l2.placeholder_map_id().is_none());
    assert!(payload_no_l2.as_str().contains("[REDACTED]"));
    assert!(!payload_no_l2.as_str().contains("Alice Rivera"));
    assert!(!payload_no_l2.as_str().contains(&api_key));
}

#[test]
fn firewall_fail_open_fallback_and_non_overlapping_substring_spans() {
    let fw_open = PrivacyFirewall::with_in_memory_vault(FirewallConfig {
        fail_closed: false,
        enable_l1: true,
        enable_l2: true,
    })
    .unwrap();
    let secret = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0kL");
    let raw = RawText::new(format!("Alice Johnson met Alice with token {secret}"));

    // Even with fail_closed=false and a failing L1 extractor, L0 hard secrets MUST still be scrubbed.
    let degraded = fw_open
        .prepare_outbound(&raw, Some(&FailingExtractor))
        .unwrap();
    assert!(!degraded.as_str().contains(&secret));
    assert!(degraded.as_str().contains(SECRET_REDACTED_MASK));
    assert_eq!(degraded.l1_hits(), 0);

    // Overlapping span lengths ("Alice Johnson" vs "Alice") must replace longest first cleanly.
    let overlapping = FixedExtractor {
        spans: vec![
            PiiSpan {
                start: 0,
                end: 0,
                entity_type: "PERSON".to_string(),
                value: "Alice".to_string(),
            },
            PiiSpan {
                start: 0,
                end: 0,
                entity_type: "PERSON".to_string(),
                value: "Alice Johnson".to_string(),
            },
        ],
    };
    let clean = fw_open.prepare_outbound(&raw, Some(&overlapping)).unwrap();
    assert_eq!(clean.l1_hits(), 2);
    assert!(!clean.as_str().contains("Alice"));
    let restored = fw_open.rehydrate(clean.as_str()).unwrap();
    assert!(restored.starts_with("Alice Johnson met Alice with token "));
    assert!(restored.contains(SECRET_REDACTED_MASK));
}
