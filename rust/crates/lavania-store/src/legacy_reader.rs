//! Safe read-only bridge for existing Python `~/.lavania/index.db` databases.
//!
//! Opens SQLite strictly with `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` so live Python
//! stores are never mutated during Phase 1 strangler-fig coexistence.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use tracing::debug;

use crate::access_store::constant_time_hash_eq;
use crate::{
    clip_text, extract_url_domain, parse_timestamp_epoch, AgentAccessPolicy, EvidenceContext,
    StoreError, TimelineItem,
};

/// Internal policy row fetched from legacy `agent_access_policies`.
#[derive(Debug, Clone)]
pub(crate) struct LegacyPolicyRecord {
    pub policy: AgentAccessPolicy,
    pub token_hash: Option<String>,
    pub expires_at: Option<String>,
}

/// Read-only adapter over an existing Python Lavania `~/.lavania/index.db`.
#[derive(Clone)]
pub struct LegacyIndexReader {
    conn: Arc<Mutex<Connection>>,
    path: PathBuf,
}

impl std::fmt::Debug for LegacyIndexReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyIndexReader")
            .field("path", &self.path)
            .finish()
    }
}

impl LegacyIndexReader {
    /// Opens an existing Python `index.db` strictly read-only (`SQLITE_OPEN_READ_ONLY`).
    pub fn open_readonly(path: &Path) -> Result<Self, StoreError> {
        if !path.exists() {
            return Err(StoreError::NotFound(format!(
                "legacy index database not found at {}",
                path.display()
            )));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.pragma_update(None, "query_only", "ON")?;
        conn.pragma_update(None, "busy_timeout", 3000i64)?;
        debug!(path = %path.display(), "opened legacy index.db read-only");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: path.to_path_buf(),
        })
    }

    /// Returns the filesystem path of the opened legacy database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Lists normalized timeline items across legacy `captures`, `timeline_blocks`,
    /// `calendar_events`, and `audio_transcripts`, ordered newest-first.
    pub fn list_timeline(
        &self,
        since_epoch: Option<i64>,
        limit: usize,
        app_filter: Option<&str>,
        source_filter: Option<&str>,
    ) -> Result<Vec<TimelineItem>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock();
        let normalized_source = normalize_source_filter(source_filter);
        let app_needle = app_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let per_table_limit = limit.saturating_mul(4).clamp(100, 2000);
        let mut items = Vec::new();

        if matches!(normalized_source.as_deref(), None | Some("capture"))
            && table_exists(&conn, "captures")?
        {
            items.extend(read_legacy_captures(&conn, per_table_limit)?);
        }
        if matches!(normalized_source.as_deref(), None | Some("block"))
            && table_exists(&conn, "timeline_blocks")?
        {
            items.extend(read_legacy_blocks(&conn, per_table_limit)?);
        }
        if matches!(normalized_source.as_deref(), None | Some("calendar"))
            && table_exists(&conn, "calendar_events")?
        {
            items.extend(read_legacy_calendar(&conn, per_table_limit)?);
        }
        if matches!(normalized_source.as_deref(), None | Some("audio"))
            && table_exists(&conn, "audio_transcripts")?
        {
            items.extend(read_legacy_audio(&conn, per_table_limit)?);
        }

        items.retain(|item| {
            if let Some(since) = since_epoch {
                if item.ts_epoch < since {
                    return false;
                }
            }
            if let Some(ref needle) = app_needle {
                let matched = item
                    .app_name
                    .as_deref()
                    .map(|a| a.to_ascii_lowercase().contains(needle))
                    .unwrap_or(false);
                if !matched {
                    return false;
                }
            }
            true
        });

        items.sort_by(|a, b| {
            b.ts_epoch
                .cmp(&a.ts_epoch)
                .then_with(|| b.evidence_id.cmp(&a.evidence_id))
        });
        items.truncate(limit);
        Ok(items)
    }

    /// Searches across legacy `captures`, `entries`, `timeline_blocks`, `calendar_events`,
    /// and `audio_transcripts` without mutating the database.
    pub fn search_text(
        &self,
        query: &str,
        since_epoch: Option<i64>,
        limit: usize,
    ) -> Result<Vec<TimelineItem>, StoreError> {
        let cleaned = query.trim();
        if cleaned.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock();
        let like_pattern = format!("%{}%", cleaned.to_ascii_lowercase());
        let per_table_limit = limit.saturating_mul(3).clamp(50, 500);
        let mut results = Vec::new();

        if table_exists(&conn, "captures")? {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
                FROM captures
                WHERE LOWER(COALESCE(app_name, '')) LIKE ?1
                   OR LOWER(COALESCE(window_title, '')) LIKE ?1
                   OR LOWER(COALESCE(focused_value, '')) LIKE ?1
                   OR LOWER(COALESCE(visible_text, '')) LIKE ?1
                   OR LOWER(COALESCE(url, '')) LIKE ?1
                ORDER BY timestamp DESC
                LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![like_pattern, per_table_limit as i64], |row| {
                capture_row_to_item(row)
            })?;
            for row in rows {
                results.push(row?);
            }
        }

        if table_exists(&conn, "entries")? {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, path, prefix, timestamp, tags, content
                FROM entries
                WHERE COALESCE(superseded, '') NOT IN ('1', 'true', 'yes')
                  AND (
                      LOWER(COALESCE(content, '')) LIKE ?1
                      OR LOWER(COALESCE(tags, '')) LIKE ?1
                      OR LOWER(COALESCE(path, '')) LIKE ?1
                  )
                LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![like_pattern, per_table_limit as i64], |row| {
                entry_row_to_item(row)
            })?;
            for row in rows {
                results.push(row?);
            }
        }

        if table_exists(&conn, "timeline_blocks")? {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, start_time, end_time, entries, apps_used,
                       focus_excerpt, focus_structured, attention_surface
                FROM timeline_blocks
                WHERE LOWER(COALESCE(entries, '')) LIKE ?1
                   OR LOWER(COALESCE(apps_used, '')) LIKE ?1
                   OR LOWER(COALESCE(focus_excerpt, '')) LIKE ?1
                   OR LOWER(COALESCE(focus_structured, '')) LIKE ?1
                   OR LOWER(COALESCE(attention_surface, '')) LIKE ?1
                ORDER BY start_time DESC
                LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![like_pattern, per_table_limit as i64], |row| {
                block_row_to_item(row)
            })?;
            for row in rows {
                results.push(row?);
            }
        }

        if table_exists(&conn, "calendar_events")? {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, calendar_name, title, start_at, end_at, location, notes
                FROM calendar_events
                WHERE LOWER(COALESCE(title, '')) LIKE ?1
                   OR LOWER(COALESCE(location, '')) LIKE ?1
                   OR LOWER(COALESCE(notes, '')) LIKE ?1
                   OR LOWER(COALESCE(calendar_name, '')) LIKE ?1
                ORDER BY start_at DESC
                LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![like_pattern, per_table_limit as i64], |row| {
                calendar_row_to_item(row)
            })?;
            for row in rows {
                results.push(row?);
            }
        }

        if table_exists(&conn, "audio_transcripts")? {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, started_at, title, speaker, transcript_text
                FROM audio_transcripts
                WHERE LOWER(COALESCE(transcript_text, '')) LIKE ?1
                   OR LOWER(COALESCE(title, '')) LIKE ?1
                   OR LOWER(COALESCE(speaker, '')) LIKE ?1
                ORDER BY started_at DESC
                LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![like_pattern, per_table_limit as i64], |row| {
                audio_row_to_item(row)
            })?;
            for row in rows {
                results.push(row?);
            }
        }

        let mut seen = HashSet::new();
        results.retain(|item| {
            if let Some(since) = since_epoch {
                if item.ts_epoch < since {
                    return false;
                }
            }
            seen.insert(item.evidence_id.clone())
        });

        results.sort_by(|a, b| {
            b.ts_epoch
                .cmp(&a.ts_epoch)
                .then_with(|| b.evidence_id.cmp(&a.evidence_id))
        });
        results.truncate(limit);
        Ok(results)
    }

    /// Resolves a legacy evidence ID (`capture:<id>`, `block:<id>`, `calendar:<id>`, `audio:<id>`,
    /// `entry:<id>` / `memory:<id>`, or bare `<id>`) with `±window_minutes` surrounding timeline items.
    pub fn get_evidence_context(
        &self,
        evidence_id: &str,
        window_minutes: i64,
    ) -> Result<Option<EvidenceContext>, StoreError> {
        let cleaned = evidence_id.trim();
        if cleaned.is_empty() {
            return Ok(None);
        }
        let (prefix_opt, target_id) = match cleaned.split_once(':') {
            Some((p, id)) if !p.trim().is_empty() && !id.trim().is_empty() => {
                (Some(p.trim().to_ascii_lowercase()), id.trim())
            }
            _ => (None, cleaned),
        };
        let conn = self.conn.lock();

        let matched_item = match prefix_opt.as_deref() {
            Some("capture" | "captures") => lookup_capture(&conn, target_id)?,
            Some("block" | "blocks" | "timeline") => lookup_block(&conn, target_id)?,
            Some("calendar" | "calendar_event") => lookup_calendar(&conn, target_id)?,
            Some("audio" | "audio_transcript") => lookup_audio(&conn, target_id)?,
            Some("entry" | "entries" | "memory") => lookup_entry(&conn, target_id)?,
            Some(_) => None,
            None => {
                if let Some(item) = lookup_capture(&conn, target_id)? {
                    Some(item)
                } else if let Some(item) = lookup_block(&conn, target_id)? {
                    Some(item)
                } else if let Some(item) = lookup_calendar(&conn, target_id)? {
                    Some(item)
                } else if let Some(item) = lookup_audio(&conn, target_id)? {
                    Some(item)
                } else {
                    lookup_entry(&conn, target_id)?
                }
            }
        };

        let Some(item) = matched_item else {
            return Ok(None);
        };

        let half_window_secs = window_minutes.max(0).saturating_mul(60);
        let surrounding =
            collect_surrounding_legacy(&conn, item.ts_epoch, half_window_secs, &item.evidence_id)?;

        Ok(Some(EvidenceContext {
            evidence_id: item.evidence_id,
            source_type: item.source_type,
            timestamp: if item.timestamp.is_empty() {
                None
            } else {
                Some(item.timestamp)
            },
            app_name: item.app_name,
            window_title: item.window_title,
            url_domain: item.url_domain,
            speaker: item.speaker,
            title: item.summary,
            excerpt: item.excerpt,
            surrounding_events: surrounding,
        }))
    }

    /// Loads an `AgentAccessPolicy` by `agent_id` from legacy `agent_access_policies`.
    pub fn load_policy(&self, agent_id: &str) -> Result<Option<AgentAccessPolicy>, StoreError> {
        Ok(self.load_policy_record(agent_id)?.map(|rec| rec.policy))
    }

    /// Finds an `AgentAccessPolicy` by SHA-256 hex `token_hash` using constant-time comparison.
    pub fn find_policy_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<AgentAccessPolicy>, StoreError> {
        Ok(self
            .find_policy_record_by_token_hash(token_hash)?
            .map(|rec| rec.policy))
    }

    pub(crate) fn load_policy_record(
        &self,
        agent_id: &str,
    ) -> Result<Option<LegacyPolicyRecord>, StoreError> {
        let conn = self.conn.lock();
        if !table_exists(&conn, "agent_access_policies")? {
            return Ok(None);
        }
        conn.query_row(
            r#"
            SELECT agent_id, display_name, token_hash, status, allowed_domains_json,
                   allow_receipts, allow_writes, max_lookback_days, expires_at
            FROM agent_access_policies
            WHERE agent_id = ?1
            "#,
            params![agent_id],
            parse_policy_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    pub(crate) fn find_policy_record_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<LegacyPolicyRecord>, StoreError> {
        let candidate = token_hash.trim();
        if candidate.is_empty() {
            return Ok(None);
        }
        let conn = self.conn.lock();
        if !table_exists(&conn, "agent_access_policies")? {
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            r#"
            SELECT agent_id, display_name, token_hash, status, allowed_domains_json,
                   allow_receipts, allow_writes, max_lookback_days, expires_at
            FROM agent_access_policies
            WHERE token_hash IS NOT NULL
            "#,
        )?;
        let rows = stmt.query_map([], parse_policy_row)?;
        let mut matched = None;
        for row in rows {
            let rec = row?;
            if let Some(ref stored_hash) = rec.token_hash {
                if constant_time_hash_eq(candidate, stored_hash) {
                    matched = Some(rec);
                }
            }
        }
        Ok(matched)
    }
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, StoreError> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1 LIMIT 1",
            params![name],
            |row| row.get(0),
        )
        .optional()?;
    Ok(exists.is_some())
}

fn normalize_source_filter(source_filter: Option<&str>) -> Option<String> {
    let raw = source_filter?.trim().to_ascii_lowercase();
    if raw.is_empty() || raw == "all" {
        return None;
    }
    match raw.as_str() {
        "capture" | "captures" | "ax" | "ocr" => Some("capture".to_string()),
        "block" | "blocks" | "timeline" | "timeline_blocks" => Some("block".to_string()),
        "calendar" | "calendar_events" => Some("calendar".to_string()),
        "audio" | "audio_transcripts" => Some("audio".to_string()),
        other => Some(other.to_string()),
    }
}

fn parse_policy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LegacyPolicyRecord> {
    let agent_id: String = row.get(0)?;
    let display_name: String = row.get(1)?;
    let token_hash: Option<String> = row.get(2)?;
    let status: String = row.get(3)?;
    let domains_json: String = row.get(4)?;
    let allow_receipts: i64 = row.get(5)?;
    let allow_writes: i64 = row.get(6)?;
    let max_lookback_days: Option<i64> = row.get(7)?;
    let expires_at: Option<String> = row.get(8)?;

    let allowed_domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();
    Ok(LegacyPolicyRecord {
        policy: AgentAccessPolicy {
            agent_id,
            display_name,
            allowed_domains,
            allow_receipts: allow_receipts != 0,
            allow_writes: allow_writes != 0,
            max_lookback_days,
            status,
        },
        token_hash,
        expires_at,
    })
}

fn capture_row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineItem> {
    let id: String = row.get(0)?;
    let timestamp: String = row.get(1)?;
    let app_name: Option<String> = row.get(2)?;
    let window_title: Option<String> = row.get(3)?;
    let focused_value: Option<String> = row.get(4)?;
    let visible_text: Option<String> = row.get(5)?;
    let url: Option<String> = row.get(6)?;

    let ts_epoch = parse_timestamp_epoch(&timestamp).unwrap_or(0);
    let summary = {
        let summary_src = window_title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| app_name.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("Screen Capture");
        clip_text(summary_src, 120)
    };
    let excerpt = focused_value
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| visible_text.as_deref().filter(|s| !s.trim().is_empty()))
        .unwrap_or(summary.as_str())
        .to_string();

    Ok(TimelineItem {
        evidence_id: format!("capture:{id}"),
        id,
        timestamp,
        ts_epoch,
        source_type: "capture".to_string(),
        domain: "work".to_string(),
        app_name,
        window_title,
        url_domain: extract_url_domain(url.as_deref()),
        speaker: None,
        summary,
        excerpt,
    })
}

fn block_row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineItem> {
    let id: String = row.get(0)?;
    let start_time: String = row.get(1)?;
    let _end_time: String = row.get(2)?;
    let entries_raw: String = row.get(3)?;
    let apps_raw: String = row.get(4)?;
    let focus_excerpt: String = row.get(5)?;
    let focus_structured: String = row.get(6)?;
    let attention_surface: String = row.get(7)?;

    let apps: Vec<String> = serde_json::from_str(&apps_raw).unwrap_or_default();
    let entries: Vec<String> = serde_json::from_str(&entries_raw).unwrap_or_else(|_| {
        if entries_raw.trim().is_empty() {
            Vec::new()
        } else {
            vec![entries_raw.clone()]
        }
    });

    let app_name = apps.into_iter().next();
    let window_title = if attention_surface.trim().is_empty() {
        None
    } else {
        Some(attention_surface.clone())
    };
    let summary_src = if !attention_surface.trim().is_empty() {
        attention_surface.as_str()
    } else if let Some(first) = entries.first() {
        first.as_str()
    } else {
        "Timeline Block"
    };
    let excerpt = if !focus_structured.trim().is_empty() {
        focus_structured
    } else if !entries.is_empty() {
        entries.join(" ")
    } else {
        focus_excerpt
    };

    Ok(TimelineItem {
        evidence_id: format!("block:{id}"),
        id,
        ts_epoch: parse_timestamp_epoch(&start_time).unwrap_or(0),
        timestamp: start_time,
        source_type: "block".to_string(),
        domain: "work".to_string(),
        app_name,
        window_title,
        url_domain: None,
        speaker: None,
        summary: clip_text(summary_src, 120),
        excerpt,
    })
}

fn calendar_row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineItem> {
    let id: String = row.get(0)?;
    let calendar_name: String = row.get(1)?;
    let title: String = row.get(2)?;
    let start_at: String = row.get(3)?;
    let end_at: String = row.get(4)?;
    let location: Option<String> = row.get(5)?;
    let notes: Option<String> = row.get(6)?;

    let mut parts = vec![title.clone()];
    if !start_at.trim().is_empty() {
        if !end_at.trim().is_empty() && end_at != start_at {
            parts.push(format!("({start_at} to {end_at})"));
        } else {
            parts.push(format!("({start_at})"));
        }
    }
    if let Some(ref loc) = location {
        if !loc.trim().is_empty() {
            parts.push(format!("@ {loc}"));
        }
    }
    if let Some(ref n) = notes {
        if !n.trim().is_empty() {
            parts.push(n.clone());
        }
    }

    Ok(TimelineItem {
        evidence_id: format!("calendar:{id}"),
        id,
        ts_epoch: parse_timestamp_epoch(&start_at).unwrap_or(0),
        timestamp: start_at,
        source_type: "calendar".to_string(),
        domain: "calendar".to_string(),
        app_name: Some(calendar_name),
        window_title: Some(title.clone()),
        url_domain: None,
        speaker: None,
        summary: clip_text(&title, 120),
        excerpt: parts.join(" "),
    })
}

fn audio_row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineItem> {
    let id: String = row.get(0)?;
    let started_at: String = row.get(1)?;
    let title: String = row.get(2)?;
    let speaker: String = row.get(3)?;
    let transcript_text: String = row.get(4)?;

    let display_title = if title.trim().is_empty() {
        format!("Audio ({speaker})")
    } else {
        title
    };

    Ok(TimelineItem {
        evidence_id: format!("audio:{id}"),
        id,
        ts_epoch: parse_timestamp_epoch(&started_at).unwrap_or(0),
        timestamp: started_at,
        source_type: "audio".to_string(),
        domain: "audio".to_string(),
        app_name: Some("Audio".to_string()),
        window_title: Some(display_title.clone()),
        url_domain: None,
        speaker: Some(speaker),
        summary: clip_text(&display_title, 120),
        excerpt: transcript_text,
    })
}

fn entry_row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimelineItem> {
    let id: String = row.get(0)?;
    let path: String = row.get(1)?;
    let prefix: String = row.get(2)?;
    let timestamp: String = row.get(3)?;
    let _tags: String = row.get(4)?;
    let content: String = row.get(5)?;

    let domain = infer_legacy_entry_domain(&path, &prefix);
    let summary = {
        let summary_src = if !path.trim().is_empty() {
            path.as_str()
        } else {
            content.as_str()
        };
        clip_text(summary_src, 120)
    };

    Ok(TimelineItem {
        evidence_id: format!("entry:{id}"),
        id,
        ts_epoch: parse_timestamp_epoch(&timestamp).unwrap_or(0),
        timestamp,
        source_type: "entry".to_string(),
        domain,
        app_name: None,
        window_title: Some(path),
        url_domain: None,
        speaker: None,
        summary,
        excerpt: content,
    })
}

fn infer_legacy_entry_domain(path: &str, prefix: &str) -> String {
    let lower_path = path.to_ascii_lowercase();
    let lower_prefix = prefix.to_ascii_lowercase();
    if lower_path.contains("health") || lower_prefix.contains("health") {
        "health".to_string()
    } else if lower_path.contains("calendar") || lower_prefix.contains("calendar") {
        "calendar".to_string()
    } else if lower_path.contains("personal") || lower_prefix.contains("personal") {
        "personal".to_string()
    } else {
        "work".to_string()
    }
}

fn read_legacy_captures(conn: &Connection, limit: usize) -> Result<Vec<TimelineItem>, StoreError> {
    let mut stmt = conn.prepare(
        r#"
        SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
        FROM captures
        ORDER BY timestamp DESC
        LIMIT ?1
        "#,
    )?;
    let rows = stmt
        .query_map(params![limit as i64], capture_row_to_item)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn read_legacy_blocks(conn: &Connection, limit: usize) -> Result<Vec<TimelineItem>, StoreError> {
    let mut stmt = conn.prepare(
        r#"
        SELECT id, start_time, end_time, entries, apps_used,
               focus_excerpt, focus_structured, attention_surface
        FROM timeline_blocks
        ORDER BY start_time DESC
        LIMIT ?1
        "#,
    )?;
    let rows = stmt
        .query_map(params![limit as i64], block_row_to_item)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn read_legacy_calendar(conn: &Connection, limit: usize) -> Result<Vec<TimelineItem>, StoreError> {
    let mut stmt = conn.prepare(
        r#"
        SELECT id, calendar_name, title, start_at, end_at, location, notes
        FROM calendar_events
        ORDER BY start_at DESC
        LIMIT ?1
        "#,
    )?;
    let rows = stmt
        .query_map(params![limit as i64], calendar_row_to_item)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn read_legacy_audio(conn: &Connection, limit: usize) -> Result<Vec<TimelineItem>, StoreError> {
    let mut stmt = conn.prepare(
        r#"
        SELECT id, started_at, title, speaker, transcript_text
        FROM audio_transcripts
        ORDER BY started_at DESC
        LIMIT ?1
        "#,
    )?;
    let rows = stmt
        .query_map(params![limit as i64], audio_row_to_item)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn lookup_capture(conn: &Connection, target_id: &str) -> Result<Option<TimelineItem>, StoreError> {
    if !table_exists(conn, "captures")? {
        return Ok(None);
    }
    if let Some(item) = conn
        .query_row(
            r#"
            SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
            FROM captures
            WHERE id = ?1
            "#,
            params![target_id],
            capture_row_to_item,
        )
        .optional()?
    {
        return Ok(Some(item));
    }
    if let Ok(rowid) = target_id.parse::<i64>() {
        return conn
            .query_row(
                r#"
                SELECT id, timestamp, app_name, window_title, focused_value, visible_text, url
                FROM captures
                WHERE rowid = ?1
                "#,
                params![rowid],
                capture_row_to_item,
            )
            .optional()
            .map_err(StoreError::from);
    }
    Ok(None)
}

fn lookup_block(conn: &Connection, target_id: &str) -> Result<Option<TimelineItem>, StoreError> {
    if !table_exists(conn, "timeline_blocks")? {
        return Ok(None);
    }
    conn.query_row(
        r#"
        SELECT id, start_time, end_time, entries, apps_used,
               focus_excerpt, focus_structured, attention_surface
        FROM timeline_blocks
        WHERE id = ?1
        "#,
        params![target_id],
        block_row_to_item,
    )
    .optional()
    .map_err(StoreError::from)
}

fn lookup_calendar(conn: &Connection, target_id: &str) -> Result<Option<TimelineItem>, StoreError> {
    if !table_exists(conn, "calendar_events")? {
        return Ok(None);
    }
    conn.query_row(
        r#"
        SELECT id, calendar_name, title, start_at, end_at, location, notes
        FROM calendar_events
        WHERE id = ?1
        "#,
        params![target_id],
        calendar_row_to_item,
    )
    .optional()
    .map_err(StoreError::from)
}

fn lookup_audio(conn: &Connection, target_id: &str) -> Result<Option<TimelineItem>, StoreError> {
    if !table_exists(conn, "audio_transcripts")? {
        return Ok(None);
    }
    conn.query_row(
        r#"
        SELECT id, started_at, title, speaker, transcript_text
        FROM audio_transcripts
        WHERE id = ?1
        "#,
        params![target_id],
        audio_row_to_item,
    )
    .optional()
    .map_err(StoreError::from)
}

fn lookup_entry(conn: &Connection, target_id: &str) -> Result<Option<TimelineItem>, StoreError> {
    if !table_exists(conn, "entries")? {
        return Ok(None);
    }
    conn.query_row(
        r#"
        SELECT id, path, prefix, timestamp, tags, content
        FROM entries
        WHERE id = ?1 OR path = ?1
        LIMIT 1
        "#,
        params![target_id],
        entry_row_to_item,
    )
    .optional()
    .map_err(StoreError::from)
}

fn collect_surrounding_legacy(
    conn: &Connection,
    center_epoch: i64,
    half_window_secs: i64,
    exclude_evidence_id: &str,
) -> Result<Vec<TimelineItem>, StoreError> {
    if center_epoch == 0 {
        return Ok(Vec::new());
    }
    let min_epoch = center_epoch.saturating_sub(half_window_secs);
    let max_epoch = center_epoch.saturating_add(half_window_secs);

    let mut pool = Vec::new();
    if table_exists(conn, "captures")? {
        pool.extend(read_legacy_captures(conn, 500)?);
    }
    if table_exists(conn, "timeline_blocks")? {
        pool.extend(read_legacy_blocks(conn, 200)?);
    }
    if table_exists(conn, "calendar_events")? {
        pool.extend(read_legacy_calendar(conn, 200)?);
    }
    if table_exists(conn, "audio_transcripts")? {
        pool.extend(read_legacy_audio(conn, 200)?);
    }

    pool.retain(|item| {
        item.evidence_id != exclude_evidence_id
            && item.ts_epoch >= min_epoch
            && item.ts_epoch <= max_epoch
    });
    pool.sort_by(|a, b| {
        a.ts_epoch
            .cmp(&b.ts_epoch)
            .then_with(|| a.evidence_id.cmp(&b.evidence_id))
    });
    pool.truncate(100);
    Ok(pool)
}
