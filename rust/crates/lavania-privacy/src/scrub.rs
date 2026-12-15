//! Layer 0 (L0) deterministic secret and PII scrubber.
//!
//! Zero-network, linear-time regex scrubbing using a single-pass [`RegexSet`]
//! pre-filter so clean payloads return in tens of microseconds while hard
//! secrets (API keys, JWTs, PEM keys, Luhn-validated credit cards, SSNs,
//! IBANs, Bearer/`lv_agt_*` tokens, and optional email/phone/home-path rules)
//! are deterministically masked as `[SECRET_REDACTED]`.

use std::sync::OnceLock;

use regex::{Regex, RegexSet};

use crate::types::ScrubResult;

/// Default irreversible L0 redaction marker.
pub const SECRET_REDACTED_MASK: &str = "[SECRET_REDACTED]";

/// Options controlling optional L0 scrubbing categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L0ScrubOptions {
    /// Also scrub email addresses in L0 (default `false` so L1/L2 can pseudonymize them).
    pub scrub_emails: bool,
    /// Also scrub phone numbers in L0 (default `false` so L1/L2 can pseudonymize them).
    pub scrub_phones: bool,
    /// Also scrub local OS user home directory paths (default `false`).
    pub scrub_home_paths: bool,
    /// Replacement mask written over matched secrets.
    pub mask: &'static str,
}

impl Default for L0ScrubOptions {
    fn default() -> Self {
        Self {
            scrub_emails: false,
            scrub_phones: false,
            scrub_home_paths: false,
            mask: SECRET_REDACTED_MASK,
        }
    }
}

impl L0ScrubOptions {
    /// Strict preset enabling email, phone, and OS home-path scrubbing at L0.
    pub fn strict() -> Self {
        Self {
            scrub_emails: true,
            scrub_phones: true,
            scrub_home_paths: true,
            mask: SECRET_REDACTED_MASK,
        }
    }
}

struct CompiledRules {
    /// Single-pass pre-filter covering all hard-secret trigger shapes.
    hard_prefilter: RegexSet,
    /// Ordered hard-secret replacement rules.
    pem_block: Regex,
    pem_header: Regex,
    bearer_token: Regex,
    lavania_agent_token: Regex,
    jwt: Regex,
    aws_secret_assignment: Regex,
    password_assignment: Regex,
    unicode_password_assignment: Regex,
    anthropic_key: Regex,
    openai_key: Regex,
    stripe_key: Regex,
    github_token: Regex,
    aws_access_key: Regex,
    google_api_key: Regex,
    slack_token: Regex,
    credit_card_candidate: Regex,
    us_ssn: Regex,
    iban_candidate: Regex,
    /// Optional L0 rules.
    email: Regex,
    phone_intl: Regex,
    phone_us: Regex,
    phone_cn: Regex,
    home_path_posix: Regex,
    home_path_win_bs: Regex,
    home_path_win_fs: Regex,
}

static RULES: OnceLock<CompiledRules> = OnceLock::new();

// Indices into `hard_prefilter` so we only invoke the regexes that actually triggered.
const IDX_PEM: usize = 0;
const IDX_BEARER: usize = 1;
const IDX_LV_AGT: usize = 2;
const IDX_JWT: usize = 3;
const IDX_AWS_SECRET: usize = 4;
const IDX_PASSWORD: usize = 5;
const IDX_UNICODE_PASSWORD: usize = 6;
const IDX_ANTHROPIC: usize = 7;
const IDX_OPENAI: usize = 8;
const IDX_STRIPE: usize = 9;
const IDX_GITHUB: usize = 10;
const IDX_AWS_ACCESS: usize = 11;
const IDX_GOOGLE: usize = 12;
const IDX_SLACK: usize = 13;
const IDX_CARD: usize = 14;
const IDX_SSN: usize = 15;
const IDX_IBAN: usize = 16;

fn rules() -> &'static CompiledRules {
    RULES.get_or_init(|| {
        const PAT_PEM_HEADER: &str = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----";
        const PAT_PEM_BLOCK: &str =
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----";
        const PAT_BEARER: &str =
            r"(?i)\b(?:bearer|authorization)\s*[:=]?\s+(?:bearer\s+)?[A-Za-z0-9._\-+/=]{16,}";
        const PAT_LV_AGT: &str = r"\blv_agt_[A-Za-z0-9_\-]{12,}\b";
        const PAT_JWT: &str = r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b";
        const PAT_AWS_SECRET: &str =
            r#"(?i)\baws_secret_access_key\b\s*[:=]\s*['"]?[A-Za-z0-9/+=]{32,}['"]?"#;
        const PAT_PASSWORD: &str =
            r"(?i)\b(?:password|passwd|pwd|secret|token|api[_\-]?key)\b\s*[:=]\s*\S+";
        const PAT_UNICODE_PASSWORD: &str =
            "(?:\u{5bc6}\u{7801}|\u{53e3}\u{4ee4}|\u{5bc6}\u{94a5})\\s*[:\u{ff1a}=]\\s*\\S+";
        const PAT_ANTHROPIC: &str = r"\bsk-ant-[A-Za-z0-9_\-]{16,}\b";
        const PAT_OPENAI: &str = r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{16,}\b";
        const PAT_STRIPE: &str =
            r"\b(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|(?:pk|rk)-[A-Za-z0-9_\-]{16,})\b";
        const PAT_GITHUB: &str =
            r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b";
        const PAT_AWS_ACCESS: &str = r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b";
        const PAT_GOOGLE: &str = r"\bAIza[0-9A-Za-z_\-]{30,}\b";
        const PAT_SLACK: &str = r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b";
        const PAT_CARD: &str = r"\b(?:\d[ \-]?){12,18}\d\b";
        const PAT_SSN: &str = r"\b\d{3}-\d{2}-\d{4}\b";
        const PAT_IBAN: &str = r"\b[A-Z]{2}\d{2}(?:[ \-]?[A-Z0-9]){11,30}\b";

        let hard_prefilter = RegexSet::new([
            PAT_PEM_HEADER,
            PAT_BEARER,
            PAT_LV_AGT,
            PAT_JWT,
            PAT_AWS_SECRET,
            PAT_PASSWORD,
            PAT_UNICODE_PASSWORD,
            PAT_ANTHROPIC,
            PAT_OPENAI,
            PAT_STRIPE,
            PAT_GITHUB,
            PAT_AWS_ACCESS,
            PAT_GOOGLE,
            PAT_SLACK,
            PAT_CARD,
            PAT_SSN,
            PAT_IBAN,
        ])
        .expect("static L0 RegexSet must compile");

        CompiledRules {
            hard_prefilter,
            pem_block: Regex::new(PAT_PEM_BLOCK).expect("valid regex"),
            pem_header: Regex::new(PAT_PEM_HEADER).expect("valid regex"),
            bearer_token: Regex::new(PAT_BEARER).expect("valid regex"),
            lavania_agent_token: Regex::new(PAT_LV_AGT).expect("valid regex"),
            jwt: Regex::new(PAT_JWT).expect("valid regex"),
            aws_secret_assignment: Regex::new(PAT_AWS_SECRET).expect("valid regex"),
            password_assignment: Regex::new(PAT_PASSWORD).expect("valid regex"),
            unicode_password_assignment: Regex::new(PAT_UNICODE_PASSWORD).expect("valid regex"),
            anthropic_key: Regex::new(PAT_ANTHROPIC).expect("valid regex"),
            openai_key: Regex::new(PAT_OPENAI).expect("valid regex"),
            stripe_key: Regex::new(PAT_STRIPE).expect("valid regex"),
            github_token: Regex::new(PAT_GITHUB).expect("valid regex"),
            aws_access_key: Regex::new(PAT_AWS_ACCESS).expect("valid regex"),
            google_api_key: Regex::new(PAT_GOOGLE).expect("valid regex"),
            slack_token: Regex::new(PAT_SLACK).expect("valid regex"),
            credit_card_candidate: Regex::new(PAT_CARD).expect("valid regex"),
            us_ssn: Regex::new(PAT_SSN).expect("valid regex"),
            iban_candidate: Regex::new(PAT_IBAN).expect("valid regex"),
            email: Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
                .expect("valid regex"),
            phone_intl: Regex::new(r"\+\d[\d\s\-()]{8,18}\d\b").expect("valid regex"),
            phone_us: Regex::new(r"(?:\(\d{3}\)\s*\d{3}[\-\s]\d{4}|\b\d{3}-\d{3}-\d{4}\b)")
                .expect("valid regex"),
            phone_cn: Regex::new(r"\b1[3-9]\d{9}\b").expect("valid regex"),
            home_path_posix: Regex::new(r#"/(?:Users|home)/[^/\s"'<>|,;)\]]+"#)
                .expect("valid regex"),
            home_path_win_bs: Regex::new(r#"(?i)[A-Za-z]:\\Users\\[^\\\s"'<>|,;)\]]+"#)
                .expect("valid regex"),
            home_path_win_fs: Regex::new(r#"(?i)[A-Za-z]:/Users/[^/\s"'<>|,;)\]]+"#)
                .expect("valid regex"),
        }
    })
}

/// Run L0 deterministic hard-secret scrubbing with default options.
pub fn scrub_l0(text: &str) -> ScrubResult {
    scrub_l0_with_options(text, L0ScrubOptions::default())
}

/// Run L0 deterministic secret & optional PII scrubbing with explicit [`L0ScrubOptions`].
pub fn scrub_l0_with_options(text: &str, options: L0ScrubOptions) -> ScrubResult {
    if text.is_empty() {
        return ScrubResult {
            scrubbed_text: String::new(),
            hit_count: 0,
            matched_rules: Vec::new(),
        };
    }

    let r = rules();
    let matches = r.hard_prefilter.matches(text);
    let has_hard_candidates = matches.matched_any();

    if !has_hard_candidates
        && !options.scrub_emails
        && !options.scrub_phones
        && !options.scrub_home_paths
    {
        return ScrubResult {
            scrubbed_text: text.to_string(),
            hit_count: 0,
            matched_rules: Vec::new(),
        };
    }

    let mut current = text.to_string();
    let mut hit_count: usize = 0;
    let mut matched_rules: Vec<String> = Vec::new();
    let mask = options.mask;

    if has_hard_candidates {
        if matches.matched(IDX_PEM) {
            apply_regex(
                &r.pem_block,
                "pem_private_key",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
            apply_regex(
                &r.pem_header,
                "pem_private_key",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_BEARER) {
            apply_regex(
                &r.bearer_token,
                "bearer_token",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_LV_AGT) {
            apply_regex(
                &r.lavania_agent_token,
                "lavania_agent_token",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_JWT) {
            apply_regex(
                &r.jwt,
                "jwt",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_AWS_SECRET) {
            apply_regex(
                &r.aws_secret_assignment,
                "aws_secret_key",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_ANTHROPIC) {
            apply_regex(
                &r.anthropic_key,
                "anthropic_api_key",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_OPENAI) {
            apply_regex(
                &r.openai_key,
                "openai_api_key",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_STRIPE) {
            apply_regex(
                &r.stripe_key,
                "stripe_key",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_GITHUB) {
            apply_regex(
                &r.github_token,
                "github_token",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_AWS_ACCESS) {
            apply_regex(
                &r.aws_access_key,
                "aws_access_key",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_GOOGLE) {
            apply_regex(
                &r.google_api_key,
                "google_api_key",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_SLACK) {
            apply_regex(
                &r.slack_token,
                "slack_token",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_PASSWORD) {
            apply_regex(
                &r.password_assignment,
                "password_assignment",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_UNICODE_PASSWORD) {
            apply_regex(
                &r.unicode_password_assignment,
                "password_assignment",
                mask,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_SSN) {
            apply_validated_regex(
                &r.us_ssn,
                "us_ssn",
                mask,
                is_valid_us_ssn,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_IBAN) {
            apply_validated_regex(
                &r.iban_candidate,
                "iban",
                mask,
                is_valid_iban,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
        if matches.matched(IDX_CARD) {
            apply_validated_regex(
                &r.credit_card_candidate,
                "credit_card",
                mask,
                is_valid_credit_card,
                &mut current,
                &mut hit_count,
                &mut matched_rules,
            );
        }
    }

    if options.scrub_emails {
        apply_regex(
            &r.email,
            "email",
            mask,
            &mut current,
            &mut hit_count,
            &mut matched_rules,
        );
    }

    if options.scrub_phones {
        apply_regex(
            &r.phone_intl,
            "phone",
            mask,
            &mut current,
            &mut hit_count,
            &mut matched_rules,
        );
        apply_regex(
            &r.phone_us,
            "phone",
            mask,
            &mut current,
            &mut hit_count,
            &mut matched_rules,
        );
        apply_regex(
            &r.phone_cn,
            "phone",
            mask,
            &mut current,
            &mut hit_count,
            &mut matched_rules,
        );
    }

    if options.scrub_home_paths {
        apply_regex(
            &r.home_path_posix,
            "home_path",
            mask,
            &mut current,
            &mut hit_count,
            &mut matched_rules,
        );
        apply_regex(
            &r.home_path_win_bs,
            "home_path",
            mask,
            &mut current,
            &mut hit_count,
            &mut matched_rules,
        );
        apply_regex(
            &r.home_path_win_fs,
            "home_path",
            mask,
            &mut current,
            &mut hit_count,
            &mut matched_rules,
        );
    }

    ScrubResult {
        scrubbed_text: current,
        hit_count,
        matched_rules,
    }
}

/// Return `true` if `value` matches any irreversible L0 hard-secret shape
/// (or already contains `[SECRET_REDACTED]`).
pub fn is_l0_hard_secret(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value.contains(SECRET_REDACTED_MASK) {
        return true;
    }
    scrub_l0(value).hit_count > 0
}

/// Validate a credit card candidate (13–19 ASCII digits) using the Luhn algorithm.
pub fn is_valid_credit_card(candidate: &str) -> bool {
    let mut digits: [u8; 19] = [0; 19];
    let mut len = 0usize;
    for b in candidate.bytes() {
        if b.is_ascii_digit() {
            if len >= 19 {
                return false;
            }
            digits[len] = b - b'0';
            len += 1;
        } else if b != b' ' && b != b'-' {
            return false;
        }
    }
    if !(13..=19).contains(&len) {
        return false;
    }
    // Reject all-zero or repeated single-digit dummy runs like 0000-0000-0000-0000.
    if digits[..len].iter().all(|&d| d == digits[0]) {
        return false;
    }
    luhn_checksum(&digits[..len])
}

fn luhn_checksum(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Validate a US Social Security Number (`AAA-GG-SSSS`) against SSA allocation rules.
pub fn is_valid_us_ssn(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    if bytes.len() != 11 || bytes[3] != b'-' || bytes[6] != b'-' {
        return false;
    }
    let area: u16 = match candidate[0..3].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let group: u16 = match candidate[4..6].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let serial: u16 = match candidate[7..11].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// Validate an International Bank Account Number (IBAN) via ISO 13616 MOD-97-10.
pub fn is_valid_iban(candidate: &str) -> bool {
    let compact: Vec<u8> = candidate
        .bytes()
        .filter(|&b| b != b' ' && b != b'-')
        .collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    if !compact[0].is_ascii_uppercase()
        || !compact[1].is_ascii_uppercase()
        || !compact[2].is_ascii_digit()
        || !compact[3].is_ascii_digit()
    {
        return false;
    }
    if !compact[4..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }

    // Rearrange: move first 4 chars to end, replace A..Z with 10..35, compute mod 97 == 1.
    let mut remainder: u32 = 0;
    for &b in compact[4..].iter().chain(compact[..4].iter()) {
        if b.is_ascii_digit() {
            remainder = (remainder * 10 + u32::from(b - b'0')) % 97;
        } else {
            let val = u32::from(b - b'A') + 10;
            remainder = (remainder * 100 + val) % 97;
        }
    }
    remainder == 1
}

fn record_rule(matched_rules: &mut Vec<String>, rule_name: &str) {
    if !matched_rules.iter().any(|r| r == rule_name) {
        matched_rules.push(rule_name.to_string());
    }
}

fn apply_regex(
    rx: &Regex,
    rule_name: &str,
    mask: &str,
    text: &mut String,
    hit_count: &mut usize,
    matched_rules: &mut Vec<String>,
) {
    let mut local_hits = 0usize;
    let mut out = String::with_capacity(text.len());
    let mut last_end = 0usize;
    for m in rx.find_iter(text) {
        out.push_str(&text[last_end..m.start()]);
        out.push_str(mask);
        last_end = m.end();
        local_hits += 1;
    }
    if local_hits > 0 {
        out.push_str(&text[last_end..]);
        *text = out;
        *hit_count += local_hits;
        record_rule(matched_rules, rule_name);
    }
}

fn apply_validated_regex<F>(
    rx: &Regex,
    rule_name: &str,
    mask: &str,
    validator: F,
    text: &mut String,
    hit_count: &mut usize,
    matched_rules: &mut Vec<String>,
) where
    F: Fn(&str) -> bool,
{
    let mut local_hits = 0usize;
    let mut out = String::with_capacity(text.len());
    let mut last_end = 0usize;
    for m in rx.find_iter(text) {
        let matched = m.as_str();
        if !validator(matched) {
            continue;
        }
        out.push_str(&text[last_end..m.start()]);
        out.push_str(mask);
        last_end = m.end();
        local_hits += 1;
    }
    if local_hits > 0 {
        out.push_str(&text[last_end..]);
        *text = out;
        *hit_count += local_hits;
        record_rule(matched_rules, rule_name);
    }
}
