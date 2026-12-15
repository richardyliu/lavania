//! `lavania-rs query`, `timeline`, and `evidence` command handlers.
//!
//! Enforces scoped `lv_agt_*` visitor policies via `AccessStore` (exit code `2` on denial
//! with mandatory `agent_access_audit` logging), searches local SQLite FTS5 (`LocalSearchIndex`)
//! plus v1 SQLite (`SqliteStore`) and read-only legacy Python `index.db` (`LegacyIndexReader`),
//! and deterministically L0-scrubs returned excerpts via `lavania_privacy::scrub_l0`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use chrono::Utc;
use lavania_store::{
    AccessDecision, AccessStore, EvidenceContext, LegacyIndexReader, SearchHit, SearchRequest,
    SqliteStore, TimelineItem, NAMESPACE_EVENTS, NAMESPACE_MEMORIES,
};
use serde::Serialize;

use crate::cli::{EvidenceArgs, QueryArgs, TimelineArgs};
use crate::commands::index::open_search_index;
use crate::commands::RunContext;
use crate::error::CliError;
use crate::output::{print_json, truncate_chars};
use crate::time_parse::{format_epoch_utc, parse_since};

/// Machine-readable response payload for `lavania-rs query --json`.
#[derive(Debug, Clone, Serialize)]
pub struct QueryResponse {
    pub query: String,
    pub since_epoch: Option<i64>,
    pub sources: Vec<String>,
    pub limit: usize,
    pub count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub hits: Vec<SearchHit>,
}

/// Machine-readable response payload for `lavania-rs timeline --json`.
#[derive(Debug, Clone, Serialize)]
pub struct TimelineResponse {
    pub since_epoch: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_filter: Option<String>,
    pub limit: usize,
    pub count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub items: Vec<TimelineItem>,
}

/// Machine-readable response payload for `lavania-rs evidence --json`.
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceResponse {
    pub window_minutes: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(flatten)]
    pub evidence: EvidenceContext,
}

struct OpenedStores {
    sqlite: SqliteStore,
    legacy: Option<LegacyIndexReader>,
    access: AccessStore,
}

fn open_stores(data_dir: &Path) -> Result<OpenedStores, CliError> {
    fs::create_dir_all(data_dir)?;
    let sqlite_path = data_dir.join("lavania.db");
    let legacy_path = data_dir.join("index.db");

    let sqlite = SqliteStore::open(&sqlite_path)?;
    let legacy = if legacy_path.is_file() {
        match LegacyIndexReader::open_readonly(&legacy_path) {
            Ok(reader) => Some(reader),
            Err(err) => {
                tracing::warn!(
                    path = %legacy_path.display(),
                    error = %err,
                    "failed to open legacy index.db read-only; continuing with v1 SQLite only"
                );
                None
            }
        }
    } else {
        None
    };

    let access = match legacy.clone() {
        Some(reader) => AccessStore::with_legacy_reader(sqlite.clone(), reader),
        None => AccessStore::new(sqlite.clone()),
    };

    Ok(OpenedStores {
        sqlite,
        legacy,
        access,
    })
}

fn map_sources_to_domains(sources: &[String]) -> Vec<String> {
    let mut domains = Vec::new();
    for src in sources {
        let candidate = match src.as_str() {
            "calendar" | "calendar_events" => Some("calendar"),
            "health" | "health_events" => Some("health"),
            "audio" | "audio_transcripts" => Some("audio"),
            "work" => Some("work"),
            "personal" => Some("personal"),
            _ => None,
        };
        if let Some(dom) = candidate {
            if !domains.iter().any(|existing: &String| existing == dom) {
                domains.push(dom.to_string());
            }
        }
    }
    domains
}

fn enforce_policy(
    access: &AccessStore,
    token: Option<&str>,
    agent_id: Option<&str>,
    requested_domains: &[String],
    requested_since_epoch: Option<i64>,
    action: &str,
) -> Result<AccessDecision, CliError> {
    let decision = access.authenticate_and_check(
        token,
        agent_id,
        requested_domains,
        requested_since_epoch,
        action,
    )?;

    if !decision.allowed {
        return Err(CliError::PolicyDenied {
            reason: decision.reason,
            agent_id: decision.agent_id,
            action: action.to_string(),
        });
    }

    Ok(decision)
}

fn effective_since_for_policy(
    requested_since: Option<i64>,
    decision: &AccessDecision,
) -> Option<i64> {
    let policy_floor = decision.max_lookback_days.map(|days| {
        let lookback_secs = days.max(0).saturating_mul(86_400);
        Utc::now().timestamp().saturating_sub(lookback_secs)
    });

    match (requested_since, policy_floor) {
        (Some(req), Some(floor)) => Some(req.max(floor)),
        (Some(req), None) => Some(req),
        (None, Some(floor)) => Some(floor),
        (None, None) => None,
    }
}

fn domain_allowed(domain: &str, allowed_domains: Option<&[String]>) -> bool {
    let Some(allowed) = allowed_domains else {
        return true;
    };
    if allowed.iter().any(|d| d == "*") {
        return true;
    }
    allowed.iter().any(|d| d.eq_ignore_ascii_case(domain))
}

fn source_matches(item_source: &str, filters: &[String]) -> bool {
    if filters.is_empty() || filters.iter().any(|s| s.eq_ignore_ascii_case("all")) {
        return true;
    }
    let normalized_item = item_source.trim().to_ascii_lowercase();
    filters.iter().any(|f| {
        let f_norm = f.trim().to_ascii_lowercase();
        normalized_item == f_norm
            || (f_norm == "captures" && (normalized_item == "capture" || normalized_item == "ax"))
            || (f_norm == "capture" && normalized_item == "ax")
    })
}

fn timeline_item_to_hit(item: TimelineItem, base_score: f32) -> SearchHit {
    let excerpt = if !item.excerpt.trim().is_empty() {
        item.excerpt.clone()
    } else {
        item.summary.clone()
    };
    SearchHit {
        id: item.evidence_id.clone(),
        score: base_score,
        domain: item.domain.clone(),
        source_type: item.source_type.clone(),
        app_name: item.app_name.clone().unwrap_or_default(),
        ts_epoch: item.ts_epoch,
        excerpt,
        payload_json: serde_json::json!({
            "id": item.id,
            "evidence_id": item.evidence_id,
            "timestamp": item.timestamp,
            "window_title": item.window_title,
            "url_domain": item.url_domain,
            "speaker": item.speaker,
            "summary": item.summary,
        }),
    }
}

fn scrub_hit(mut hit: SearchHit, restrict_receipts: bool) -> SearchHit {
    hit.excerpt = lavania_privacy::scrub_l0(&hit.excerpt).scrubbed_text;
    if restrict_receipts {
        hit.payload_json = serde_json::Value::Null;
    }
    hit
}

fn scrub_timeline_item(mut item: TimelineItem, restrict_receipts: bool) -> TimelineItem {
    item.excerpt = lavania_privacy::scrub_l0(&item.excerpt).scrubbed_text;
    item.summary = lavania_privacy::scrub_l0(&item.summary).scrubbed_text;
    if restrict_receipts {
        if let Some(title) = item.window_title.take() {
            item.window_title = Some(lavania_privacy::scrub_l0(&title).scrubbed_text);
        }
    }
    item
}

fn scrub_evidence_context(mut ctx: EvidenceContext) -> EvidenceContext {
    ctx.excerpt = lavania_privacy::scrub_l0(&ctx.excerpt).scrubbed_text;
    ctx.title = lavania_privacy::scrub_l0(&ctx.title).scrubbed_text;
    if let Some(title) = ctx.window_title.take() {
        ctx.window_title = Some(lavania_privacy::scrub_l0(&title).scrubbed_text);
    }
    ctx.surrounding_events = ctx
        .surrounding_events
        .into_iter()
        .map(|item| scrub_timeline_item(item, false))
        .collect();
    ctx
}

/// Execute `lavania-rs query`.
pub async fn run_query(ctx: &RunContext<'_>, args: &QueryArgs) -> Result<(), CliError> {
    let query_text = args.text.trim();
    if query_text.is_empty() {
        return Err(CliError::InvalidInput(
            "query text must not be empty".to_string(),
        ));
    }
    if args.limit == 0 {
        return Err(CliError::InvalidInput(
            "--limit must be at least 1".to_string(),
        ));
    }

    let since_epoch = args.since.as_deref().map(parse_since).transpose()?;
    let sources: Vec<String> = args
        .sources
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let agent_id = args.effective_agent_id();
    let token = args.effective_token();

    let stores = open_stores(ctx.data_dir)?;
    let requested_domains = map_sources_to_domains(&sources);
    let decision = enforce_policy(
        &stores.access,
        token.as_deref(),
        agent_id.as_deref(),
        &requested_domains,
        since_epoch,
        "query",
    )?;
    let effective_since = effective_since_for_policy(since_epoch, &decision);
    let allowed_domains_slice = decision.allowed_domains.as_deref();
    let restrict_receipts = !decision.allow_receipts;

    let mut merged_hits: Vec<SearchHit> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    // 1. Local SQLite FTS5 hybrid search across `lavania_events` and `lavania_memories`
    //    when `search_index.db` has been initialized under `data_dir`.
    if ctx.data_dir.join("search_index.db").is_file() {
        let search_index = open_search_index(ctx)?;
        let search_req = SearchRequest {
            query_text: query_text.to_string(),
            query_vector: None,
            allowed_domains: decision.allowed_domains.clone(),
            source_types: if sources.is_empty() {
                None
            } else {
                Some(sources.clone())
            },
            app_filter: None,
            since_epoch: effective_since,
            top_k: args.limit,
        };

        for ns in [NAMESPACE_EVENTS, NAMESPACE_MEMORIES] {
            match search_index.hybrid_search(ns, search_req.clone()).await {
                Ok(ns_hits) => {
                    for hit in ns_hits {
                        if !domain_allowed(&hit.domain, allowed_domains_slice) {
                            continue;
                        }
                        if seen_ids.insert(hit.id.clone()) {
                            merged_hits.push(scrub_hit(hit, restrict_receipts));
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        namespace = ns,
                        error = %err,
                        "local SQLite FTS5 hybrid search skipped for namespace"
                    );
                }
            }
        }
    }

    // 2. Clean v1 SQLite OLTP text search fallback / supplement.
    let fetch_limit = args.limit.saturating_mul(3).max(args.limit);
    let sqlite_items =
        stores
            .sqlite
            .search_events_text(query_text, effective_since, fetch_limit)?;
    for (idx, item) in sqlite_items.into_iter().enumerate() {
        if !domain_allowed(&item.domain, allowed_domains_slice) {
            continue;
        }
        if !source_matches(&item.source_type, &sources) {
            continue;
        }
        if seen_ids.insert(item.evidence_id.clone()) {
            let score = 0.5 / (1.0 + idx as f32 * 0.05);
            merged_hits.push(scrub_hit(
                timeline_item_to_hit(item, score),
                restrict_receipts,
            ));
        }
    }

    // 3. Read-only legacy Python `index.db` bridge supplement.
    if let Some(ref legacy) = stores.legacy {
        let legacy_items = legacy.search_text(query_text, effective_since, fetch_limit)?;
        for (idx, item) in legacy_items.into_iter().enumerate() {
            if !domain_allowed(&item.domain, allowed_domains_slice) {
                continue;
            }
            if !source_matches(&item.source_type, &sources) {
                continue;
            }
            if seen_ids.insert(item.evidence_id.clone()) {
                let score = 0.4 / (1.0 + idx as f32 * 0.05);
                merged_hits.push(scrub_hit(
                    timeline_item_to_hit(item, score),
                    restrict_receipts,
                ));
            }
        }
    }

    merged_hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.ts_epoch.cmp(&a.ts_epoch))
    });
    merged_hits.truncate(args.limit);

    let response = QueryResponse {
        query: query_text.to_string(),
        since_epoch: effective_since,
        sources,
        limit: args.limit,
        count: merged_hits.len(),
        agent_id: decision.agent_id.or(agent_id),
        hits: merged_hits,
    };

    emit_query_response(ctx, &response)
}

/// Execute `lavania-rs timeline`.
pub async fn run_timeline(ctx: &RunContext<'_>, args: &TimelineArgs) -> Result<(), CliError> {
    if args.limit == 0 {
        return Err(CliError::InvalidInput(
            "--limit must be at least 1".to_string(),
        ));
    }

    let since_epoch = args.since.as_deref().map(parse_since).transpose()?;
    let app_filter = args
        .app
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let source_filter = args
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let agent_id = args.effective_agent_id();
    let token = args.effective_token();

    let stores = open_stores(ctx.data_dir)?;
    let requested_domains = source_filter
        .as_ref()
        .map(|s| map_sources_to_domains(std::slice::from_ref(s)))
        .unwrap_or_default();
    let decision = enforce_policy(
        &stores.access,
        token.as_deref(),
        agent_id.as_deref(),
        &requested_domains,
        since_epoch,
        "timeline",
    )?;
    let effective_since = effective_since_for_policy(since_epoch, &decision);
    let allowed_domains_slice = decision.allowed_domains.as_deref();
    let restrict_receipts = !decision.allow_receipts;

    let fetch_limit = args.limit.saturating_mul(3).max(args.limit);
    let mut merged: Vec<TimelineItem> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for item in stores.sqlite.list_timeline(
        effective_since,
        fetch_limit,
        app_filter.as_deref(),
        source_filter.as_deref(),
    )? {
        if !domain_allowed(&item.domain, allowed_domains_slice) {
            continue;
        }
        if seen.insert(item.evidence_id.clone()) {
            merged.push(scrub_timeline_item(item, restrict_receipts));
        }
    }

    if let Some(ref legacy) = stores.legacy {
        for item in legacy.list_timeline(
            effective_since,
            fetch_limit,
            app_filter.as_deref(),
            source_filter.as_deref(),
        )? {
            if !domain_allowed(&item.domain, allowed_domains_slice) {
                continue;
            }
            if seen.insert(item.evidence_id.clone()) {
                merged.push(scrub_timeline_item(item, restrict_receipts));
            }
        }
    }

    merged.sort_by(|a, b| b.ts_epoch.cmp(&a.ts_epoch).then_with(|| a.id.cmp(&b.id)));
    merged.truncate(args.limit);

    let response = TimelineResponse {
        since_epoch: effective_since,
        app_filter,
        source_filter,
        limit: args.limit,
        count: merged.len(),
        agent_id: decision.agent_id.or(agent_id),
        items: merged,
    };

    emit_timeline_response(ctx, &response)
}

/// Execute `lavania-rs evidence`.
pub async fn run_evidence(ctx: &RunContext<'_>, args: &EvidenceArgs) -> Result<(), CliError> {
    let evidence_id = args.evidence_id.trim();
    if evidence_id.is_empty() {
        return Err(CliError::InvalidInput(
            "evidence_id must not be empty".to_string(),
        ));
    }
    if args.window_minutes < 0 {
        return Err(CliError::InvalidInput(format!(
            "--window-minutes must be non-negative (got {})",
            args.window_minutes
        )));
    }

    let agent_id = args.effective_agent_id();
    let token = args.effective_token();

    let stores = open_stores(ctx.data_dir)?;
    let decision = enforce_policy(
        &stores.access,
        token.as_deref(),
        agent_id.as_deref(),
        &[],
        None,
        "evidence",
    )?;
    let effective_since = effective_since_for_policy(None, &decision);
    let allowed_domains_slice = decision.allowed_domains.as_deref();

    let mut found = stores
        .sqlite
        .get_evidence_context(evidence_id, args.window_minutes)?;

    if found.is_none() {
        if let Some(ref legacy) = stores.legacy {
            found = legacy.get_evidence_context(evidence_id, args.window_minutes)?;
        }
    }

    let Some(mut evidence) = found else {
        return Err(CliError::NotFound(format!(
            "evidence '{evidence_id}' not found in {}",
            ctx.data_dir.display()
        )));
    };

    let inferred_domains = map_sources_to_domains(&[evidence.source_type.to_ascii_lowercase()]);
    for dom in &inferred_domains {
        if !domain_allowed(dom, allowed_domains_slice) {
            return Err(CliError::PolicyDenied {
                reason: format!("domain_not_allowed:{dom}"),
                agent_id: decision.agent_id,
                action: "evidence".to_string(),
            });
        }
    }

    // Enforce scoped domain & lookback filtering on surrounding context.
    evidence.surrounding_events.retain(|item| {
        let within_domain = domain_allowed(&item.domain, allowed_domains_slice);
        let within_lookback = effective_since.is_none_or(|floor| item.ts_epoch >= floor);
        within_domain && within_lookback
    });

    let response = EvidenceResponse {
        window_minutes: args.window_minutes,
        agent_id: decision.agent_id.or(agent_id),
        evidence: scrub_evidence_context(evidence),
    };

    emit_evidence_response(ctx, &response)
}

/// Render a [`QueryResponse`] as JSON or human-readable terminal output.
pub fn emit_query_response(ctx: &RunContext<'_>, response: &QueryResponse) -> Result<(), CliError> {
    if ctx.json {
        return print_json(response);
    }

    if response.hits.is_empty() {
        println!("No matching results for \"{}\".", response.query);
        return Ok(());
    }

    println!("Query \"{}\" ({} hit(s)):", response.query, response.count);
    for (idx, hit) in response.hits.iter().enumerate() {
        println!(
            "  {}. [{}] {} | {} | {} | score={:.3}",
            idx + 1,
            hit.source_type,
            format_epoch_utc(hit.ts_epoch),
            hit.app_name,
            hit.domain,
            hit.score
        );
        println!("     id: {}  {}", hit.id, truncate_chars(&hit.excerpt, 120));
    }
    Ok(())
}

/// Render a [`TimelineResponse`] as JSON or human-readable terminal output.
pub fn emit_timeline_response(
    ctx: &RunContext<'_>,
    response: &TimelineResponse,
) -> Result<(), CliError> {
    if ctx.json {
        return print_json(response);
    }

    if response.items.is_empty() {
        println!("No timeline events found.");
        return Ok(());
    }

    println!("Timeline ({} event(s)):", response.count);
    for item in &response.items {
        let app = item.app_name.as_deref().unwrap_or("-");
        let snippet = if !item.summary.trim().is_empty() {
            truncate_chars(&item.summary, 110)
        } else {
            truncate_chars(&item.excerpt, 110)
        };
        println!(
            "  {} [{}] {} ({}) — {}",
            item.timestamp, item.source_type, app, item.evidence_id, snippet
        );
    }
    Ok(())
}

/// Render an [`EvidenceResponse`] as JSON or human-readable terminal output.
pub fn emit_evidence_response(
    ctx: &RunContext<'_>,
    response: &EvidenceResponse,
) -> Result<(), CliError> {
    if ctx.json {
        return print_json(response);
    }

    let ev = &response.evidence;
    println!("Evidence: {}", ev.evidence_id);
    println!("  Source           : {}", ev.source_type);
    if let Some(ts) = &ev.timestamp {
        println!("  Timestamp        : {ts}");
    }
    if let Some(app) = &ev.app_name {
        println!("  App              : {app}");
    }
    if let Some(win) = &ev.window_title {
        println!("  Window           : {win}");
    }
    if let Some(domain) = &ev.url_domain {
        println!("  Domain           : {domain}");
    }
    if let Some(speaker) = &ev.speaker {
        println!("  Speaker          : {speaker}");
    }
    println!("  Title            : {}", ev.title);
    println!("  Excerpt          : {}", ev.excerpt);

    if !ev.surrounding_events.is_empty() {
        println!(
            "  Surrounding (±{} min, {} event(s)):",
            response.window_minutes,
            ev.surrounding_events.len()
        );
        for item in &ev.surrounding_events {
            let app = item.app_name.as_deref().unwrap_or("-");
            println!(
                "    {} [{}] {} ({}) — {}",
                item.timestamp,
                item.source_type,
                app,
                item.evidence_id,
                truncate_chars(&item.excerpt, 90)
            );
        }
    }
    Ok(())
}
