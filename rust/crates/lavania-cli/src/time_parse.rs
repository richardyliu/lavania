//! Relative duration and ISO-8601 timestamp parsing for `--since` flags.

use chrono::{DateTime, NaiveDate, NaiveDateTime, TimeZone, Utc};

use crate::error::CliError;

/// Parse a `--since` value into UTC Unix epoch seconds relative to the current clock.
///
/// Supported formats:
/// - Relative durations: `30s`, `30m`, `2h`, `4h`, `7d`, `2w`, fractional (`1.5h`),
///   or compound (`1h30m`, `2d12h`).
/// - ISO-8601 date: `YYYY-MM-DD` (midnight UTC).
/// - RFC 3339 / ISO-8601 timestamp: `2026-12-14T10:30:00Z`, `2026-12-14T10:30:00+08:00`,
///   `2026-12-14T10:30:00`, `2026-12-14 10:30:00`.
/// - Raw Unix epoch seconds: `1700000000`.
pub fn parse_since(input: &str) -> Result<i64, CliError> {
    parse_since_with_now(input, Utc::now().timestamp())
}

/// Deterministic variant of [`parse_since`] using an explicit `now_epoch` (UTC seconds).
pub fn parse_since_with_now(input: &str, now_epoch: i64) -> Result<i64, CliError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidInput(
            "expected a non-empty --since value (e.g., 30m, 2h, 7d, or 2026-12-14)".to_string(),
        ));
    }

    // 1. Raw integer Unix epoch seconds.
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let epoch = trimmed.parse::<i64>().map_err(|_| {
            CliError::InvalidInput(format!("invalid Unix epoch timestamp: '{trimmed}'"))
        })?;
        return Ok(epoch);
    }

    // 2. Relative duration (e.g. `30m`, `2h`, `7d`, `1.5h`, `1h30m`).
    if let Some(offset_secs) = try_parse_relative_duration(trimmed)? {
        return Ok(now_epoch.saturating_sub(offset_secs));
    }

    // 3. RFC 3339 / ISO-8601 datetime with timezone offset.
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.timestamp());
    }

    // 4. ISO-8601 calendar date `YYYY-MM-DD` -> midnight UTC.
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let dt = date
            .and_hms_opt(0, 0, 0)
            .ok_or_else(|| CliError::InvalidInput(format!("invalid date: '{trimmed}'")))?;
        return Ok(Utc.from_utc_datetime(&dt).timestamp());
    }

    // 5. Naive ISO-8601 datetime assumed UTC.
    for fmt in [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Ok(Utc.from_utc_datetime(&ndt).timestamp());
        }
    }

    Err(CliError::InvalidInput(format!(
        "could not parse --since '{trimmed}'; expected a relative duration (30m, 2h, 4h, 7d) or ISO-8601 date/timestamp"
    )))
}

/// Format a UTC Unix epoch timestamp as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_epoch_utc(ts_epoch: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts_epoch, 0)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| ts_epoch.to_string())
}

/// Attempt to parse a relative duration such as `30m`, `2h`, `7d`, `1.5h`, `2d12h`.
///
/// Returns `Ok(None)` when the string does not look like a relative duration (e.g., an ISO date),
/// or `Err(...)` when it looks like a malformed duration (e.g., `0h` or `-5m`).
fn try_parse_relative_duration(input: &str) -> Result<Option<i64>, CliError> {
    if let Some(rest) = input.strip_prefix('-') {
        if !rest.is_empty() && rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            return Err(CliError::InvalidInput(format!(
                "duration must be positive: '{input}'"
            )));
        }
    }

    // Must not contain ISO separators like '-', ':', or 'T' in the middle.
    if input.contains('-') || input.contains(':') {
        return Ok(None);
    }

    let bytes = input.as_bytes();
    let mut idx = 0;
    let mut total_secs: f64 = 0.0;
    let mut matched_any = false;

    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        let num_start = idx;
        let mut saw_dot = false;
        while idx < bytes.len() {
            let b = bytes[idx];
            if b.is_ascii_digit() {
                idx += 1;
            } else if b == b'.' && !saw_dot {
                saw_dot = true;
                idx += 1;
            } else {
                break;
            }
        }
        if idx == num_start {
            return Ok(None);
        }

        let num_str = &input[num_start..idx];
        let amount = num_str.parse::<f64>().map_err(|_| {
            CliError::InvalidInput(format!("invalid numeric value in duration '{input}'"))
        })?;

        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            return Ok(None);
        }

        let unit = (bytes[idx] as char).to_ascii_lowercase();
        idx += 1;

        let multiplier = match unit {
            's' => 1.0,
            'm' => 60.0,
            'h' => 3_600.0,
            'd' => 86_400.0,
            'w' => 604_800.0,
            _ => {
                return Err(CliError::InvalidInput(format!(
                    "unsupported duration unit '{unit}' in '{input}'; use s, m, h, d, or w"
                )));
            }
        };

        total_secs += amount * multiplier;
        matched_any = true;
    }

    if !matched_any {
        return Ok(None);
    }
    if !total_secs.is_finite() || total_secs <= 0.0 {
        return Err(CliError::InvalidInput(format!(
            "duration must be positive: '{input}'"
        )));
    }

    Ok(Some(total_secs.round() as i64))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_NOW: i64 = 1_765_700_000;

    #[test]
    fn parses_relative_durations() {
        assert_eq!(
            parse_since_with_now("30s", BASE_NOW).unwrap(),
            BASE_NOW - 30
        );
        assert_eq!(
            parse_since_with_now("30m", BASE_NOW).unwrap(),
            BASE_NOW - 1_800
        );
        assert_eq!(
            parse_since_with_now("2h", BASE_NOW).unwrap(),
            BASE_NOW - 7_200
        );
        assert_eq!(
            parse_since_with_now("4H", BASE_NOW).unwrap(),
            BASE_NOW - 14_400
        );
        assert_eq!(
            parse_since_with_now("7d", BASE_NOW).unwrap(),
            BASE_NOW - 7 * 86_400
        );
        assert_eq!(
            parse_since_with_now("2w", BASE_NOW).unwrap(),
            BASE_NOW - 14 * 86_400
        );
        assert_eq!(
            parse_since_with_now("1h30m", BASE_NOW).unwrap(),
            BASE_NOW - 5_400
        );
        assert_eq!(
            parse_since_with_now("1.5h", BASE_NOW).unwrap(),
            BASE_NOW - 5_400
        );
    }

    #[test]
    fn parses_iso_dates_and_timestamps() {
        assert_eq!(
            parse_since_with_now("2026-12-14", BASE_NOW).unwrap(),
            1_797_206_400
        );
        assert_eq!(
            parse_since_with_now("2026-12-14T10:30:00Z", BASE_NOW).unwrap(),
            1_797_244_200
        );
        assert_eq!(
            parse_since_with_now("2026-12-14T18:30:00+08:00", BASE_NOW).unwrap(),
            1_797_244_200
        );
        assert_eq!(
            parse_since_with_now("2026-12-14 10:30:00", BASE_NOW).unwrap(),
            1_797_244_200
        );
        assert_eq!(
            parse_since_with_now("1700000000", BASE_NOW).unwrap(),
            1_700_000_000
        );
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert!(parse_since_with_now("", BASE_NOW).is_err());
        assert!(parse_since_with_now("0h", BASE_NOW).is_err());
        assert!(parse_since_with_now("-2h", BASE_NOW).is_err());
        assert!(parse_since_with_now("5y", BASE_NOW).is_err());
        assert!(parse_since_with_now("not-a-time", BASE_NOW).is_err());
    }

    #[test]
    fn formats_epoch_as_rfc3339() {
        assert_eq!(format_epoch_utc(1_797_206_400), "2026-12-14T00:00:00Z");
    }
}
