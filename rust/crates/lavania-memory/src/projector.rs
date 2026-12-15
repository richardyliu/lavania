//! Stage 3 — Human Markdown & Redacted 5-Layer Constellation Projector.
//!
//! Deterministically projects the current SQLite personal memory & graph state into:
//! 1. Owner-local (`0600`) human-readable Markdown:
//!    - `<root_dir>/HUMAN.md` (with `Identity & Focus`, `Active Projects`,
//!      `Key Entities & Relationships`, `Recent Highlights`, and `Privacy & Ownership Footer`).
//!    - `<root_dir>/memory/<domain>.md` (`work.md`, `personal.md`, `calendar.md`, `audio.md`, etc.).
//! 2. The exact 5-layer Constellation JSON (`points`, `lines`, `faces`, `volumes`, `root`,
//!    `stats`, `generated_at`, `build_status`) consumed by `resources/model_assets/viewer.js`
//!    and `lavania-server`'s `routes/constellation.rs`, with mandatory L0 strict + L2
//!    `redact_irreversible()` applied to every projected label, claim, and summary.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use lavania_privacy::vault::redact_placeholders_irreversible;
use lavania_privacy::{
    scrub_l0, scrub_l0_with_options, L0ScrubOptions, PrivacyFirewall, PseudonymVault,
};
use lavania_store::{AudioTranscriptRecord, MemoryRecord, SqliteStore, TimelineItem};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use ulid::Ulid;

use crate::MemoryError;

/// Managed projection marker written to `<root_dir>/HUMAN.md`.
pub const HUMAN_MD_MANAGED_MARKER: &str = "<!-- lavania:managed-projection v1 -->";
/// Current Constellation JSON contract schema version.
pub const CONSTELLATION_SCHEMA_VERSION: u32 = 1;

/// Privacy redactor hook accepted by [`MemoryProjector`].
///
/// Implemented for [`PrivacyFirewall`], [`PseudonymVault`], `Option<&T>`, `Arc<T>`, and `()`
/// so callers can pass whichever privacy handle they already hold while always enforcing
/// mandatory L0 strict + L2 irreversible redaction.
pub trait ProjectionPrivacy {
    /// Irreversibly mask all L2 `[CATEGORY_N]` placeholders to `[REDACTED]`.
    fn redact_l2_irreversible(&self, text: &str) -> String;
}

impl ProjectionPrivacy for PrivacyFirewall {
    fn redact_l2_irreversible(&self, text: &str) -> String {
        self.redact_irreversible(text)
    }
}

impl ProjectionPrivacy for PseudonymVault {
    fn redact_l2_irreversible(&self, text: &str) -> String {
        self.redact_irreversible(text)
    }
}

impl ProjectionPrivacy for () {
    fn redact_l2_irreversible(&self, text: &str) -> String {
        redact_placeholders_irreversible(text)
    }
}

impl<T: ProjectionPrivacy + ?Sized> ProjectionPrivacy for &T {
    fn redact_l2_irreversible(&self, text: &str) -> String {
        (**self).redact_l2_irreversible(text)
    }
}

impl<T: ProjectionPrivacy + ?Sized> ProjectionPrivacy for Arc<T> {
    fn redact_l2_irreversible(&self, text: &str) -> String {
        (**self).redact_l2_irreversible(text)
    }
}

impl<T: ProjectionPrivacy> ProjectionPrivacy for Option<T> {
    fn redact_l2_irreversible(&self, text: &str) -> String {
        match self {
            Some(inner) => inner.redact_l2_irreversible(text),
            None => redact_placeholders_irreversible(text),
        }
    }
}

/// Applies mandatory L0 strict secret/PII/home-path scrubbing followed by L2 irreversible
/// `[CATEGORY_N]` -> `[REDACTED]` redaction, returning `(redacted_text, redaction_hits)`.
pub fn redact_for_projection<P: ProjectionPrivacy>(text: &str, privacy: &P) -> (String, usize) {
    if text.is_empty() {
        return (String::new(), 0);
    }
    let l0 = scrub_l0_with_options(text, L0ScrubOptions::strict());
    let l2_out = privacy.redact_l2_irreversible(&l0.scrubbed_text);
    let l2_hits = usize::from(l2_out != l0.scrubbed_text);
    // Defense-in-depth second L0 pass ensures no hard secret survives placeholder normalization.
    let final_l0 = scrub_l0_with_options(&l2_out, L0ScrubOptions::strict());
    (
        final_l0.scrubbed_text,
        l0.hit_count + l2_hits + final_l0.hit_count,
    )
}

/// Model build lifecycle status matching `docs/model-contract.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildStatus {
    NotBuilt,
    Building,
    Complete,
    Degraded,
}

/// Layer 1 Constellation Point (observed fact, entity, or compiled memory claim).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstellationPoint {
    pub id: String,
    pub kind: String,
    pub domain: String,
    pub content: String,
    pub signature: String,
    pub summary: String,
    pub status: String,
    pub is_latest: bool,
    pub valid_from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    pub created_at: String,
    pub occurred_at: String,
    pub observations: usize,
    pub confidence: f64,
    pub receipt: String,
    pub evidence_ids: Vec<String>,
    pub file_name: String,
    #[serde(default)]
    pub supersedes: Vec<String>,
    #[serde(default)]
    pub superseded_by: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
}

/// Layer 2 Constellation Line (vertical `evolution` superseding edge or horizontal `relation` edge).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstellationLine {
    pub id: String,
    /// `"evolution"` for `supersedes` edges; `"relation"` for semantic edges.
    pub kind: String,
    pub source: String,
    pub target: String,
    /// Compatibility alias for `source`.
    pub from: String,
    /// Compatibility alias for `target`.
    pub to: String,
    pub predicate: String,
    /// Compatibility alias for `predicate`.
    pub relation: String,
    pub label: String,
    pub domain: String,
    pub confidence: f64,
    pub observations: usize,
    pub valid_from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    pub created_at: String,
    pub evidence_ids: Vec<String>,
}

/// Layer 3 Constellation Face (recurring workflow / semantic pattern schema).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstellationFace {
    pub id: String,
    pub kind: String,
    pub domain: String,
    pub signature: String,
    pub summary: String,
    pub observations: usize,
    pub confidence: f64,
    pub valid_from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    pub updated_at: String,
    pub members: Vec<String>,
    pub member_receipts: Vec<String>,
    pub source_receipts: Vec<String>,
}

/// Layer 4 Constellation Volume (domain or cross-domain structural cluster).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstellationVolume {
    pub id: String,
    pub kind: String,
    pub domain: String,
    pub signature: String,
    pub summary: String,
    pub observations: usize,
    pub confidence: f64,
    pub valid_from: String,
    pub members: Vec<String>,
    /// Compatibility alias for `members`.
    pub member_ids: Vec<String>,
    pub source_receipts: Vec<String>,
}

/// Layer 5 Constellation Root (personal model apex identity statement).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstellationRoot {
    pub id: String,
    pub kind: String,
    pub signature: String,
    pub summary: String,
    pub observations: usize,
    pub confidence: f64,
    pub valid_from: String,
    pub members: Vec<String>,
    pub source_receipts: Vec<String>,
}

/// Auditable geometry & redaction statistics for a [`ConstellationGraph`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConstellationStats {
    pub points: usize,
    pub lines: usize,
    pub evolution_lines: usize,
    pub relation_lines: usize,
    pub faces: usize,
    pub volumes: usize,
    pub roots: usize,
    pub redactions_applied: usize,
}

/// Redacted 5-layer Constellation Personal Model graph JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstellationGraph {
    pub schema_version: u32,
    pub points: Vec<ConstellationPoint>,
    pub lines: Vec<ConstellationLine>,
    pub faces: Vec<ConstellationFace>,
    pub volumes: Vec<ConstellationVolume>,
    pub root: Option<ConstellationRoot>,
    pub stats: ConstellationStats,
    pub generated_at: String,
    pub build_status: BuildStatus,
}

impl ConstellationGraph {
    /// Wraps this graph in the HTTP envelope expected by `resources/model_assets/viewer.js`
    /// (`GET /model/{session}/graph`).
    pub fn to_viewer_envelope(&self) -> Value {
        json!({
            "generated_at": self.generated_at,
            "build_status": self.build_status,
            "model": self,
        })
    }

    /// Projects the scrubbed summary payload expected by `GET /model/{session}/share-card`
    /// (excluding individual points, receipts, and raw timestamps).
    pub fn to_share_card_payload(&self) -> Value {
        let faces: Vec<Value> = self
            .faces
            .iter()
            .map(|f| {
                json!({
                    "id": f.id,
                    "kind": f.kind,
                    "domain": f.domain,
                    "signature": f.signature,
                    "observations": f.observations,
                    "confidence": f.confidence,
                })
            })
            .collect();
        let volumes: Vec<Value> = self
            .volumes
            .iter()
            .map(|v| {
                json!({
                    "id": v.id,
                    "kind": v.kind,
                    "domain": v.domain,
                    "signature": v.signature,
                    "observations": v.observations,
                    "confidence": v.confidence,
                })
            })
            .collect();
        let root = self.root.as_ref().map(|r| {
            json!({
                "id": r.id,
                "kind": r.kind,
                "signature": r.signature,
                "observations": r.observations,
                "confidence": r.confidence,
            })
        });
        let model = json!({
            "root": root,
            "faces": faces,
            "volumes": volumes,
            "stats": self.stats,
            "build_status": self.build_status,
        });
        json!({
            "generated_at": self.generated_at,
            "model": model,
            "root": model["root"],
            "faces": model["faces"],
            "volumes": model["volumes"],
            "stats": model["stats"],
        })
    }
}

/// Output summary returned by [`MemoryProjector::project_markdown`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarkdownProjectionReport {
    pub human_md_path: PathBuf,
    pub domain_files: Vec<PathBuf>,
    pub active_memories_rendered: usize,
    pub historical_memories_rendered: usize,
    pub generated_at: String,
}

/// Full Stage 3 projection summary returned by [`MemoryProjector::project_all`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectionSummary {
    pub points: usize,
    pub lines: usize,
    pub faces: usize,
    pub volumes: usize,
    pub root_count: usize,
    pub human_md_path: PathBuf,
    pub domain_files: Vec<PathBuf>,
    pub last_build_at: String,
    pub build_status: BuildStatus,
    pub graph: ConstellationGraph,
}

#[derive(Debug, Clone)]
struct StoredGraphNode {
    id: String,
    layer: String,
    domain: String,
    title: String,
    content: String,
    confidence: f64,
    valid_from: String,
    valid_until: Option<String>,
    evidence_ids: Vec<String>,
    created_at: String,
    updated_at: String,
}

#[derive(Debug, Clone)]
struct StoredGraphEdge {
    id: String,
    src_node_id: String,
    dst_node_id: String,
    relation: String,
    confidence: f64,
    valid_from: String,
    valid_until: Option<String>,
    evidence_ids: Vec<String>,
    created_at: String,
}

/// Stateless Stage 3 Markdown & 5-Layer Constellation Projector.
pub struct MemoryProjector;

impl MemoryProjector {
    /// Atomically projects `<root_dir>/HUMAN.md` and `<root_dir>/memory/<domain>.md`
    /// with owner-only `0600` file permissions.
    pub fn project_markdown(
        root_dir: &Path,
        sqlite: &SqliteStore,
    ) -> Result<MarkdownProjectionReport, MemoryError> {
        let generated_at = Utc::now().to_rfc3339();
        ensure_private_dir(root_dir)?;
        let memory_dir = root_dir.join("memory");
        ensure_private_dir(&memory_dir)?;

        let memories = sqlite.list_memories(None, 5_000)?;
        let events = sqlite.list_timeline(None, 200, None, None)?;
        let audio = sqlite.list_audio_transcripts(None, 100)?;
        let (graph_nodes, graph_edges) = load_graph_tables(sqlite)?;

        let active_memories: Vec<&MemoryRecord> = memories
            .iter()
            .filter(|m| m.valid_until.is_none())
            .collect();
        let historical_memories: Vec<&MemoryRecord> = memories
            .iter()
            .filter(|m| m.valid_until.is_some())
            .collect();

        // Group records by sanitized domain for per-domain Markdown rendering.
        let mut memories_by_domain: BTreeMap<String, Vec<&MemoryRecord>> = BTreeMap::new();
        for mem in &memories {
            memories_by_domain
                .entry(sanitize_domain(&mem.domain))
                .or_default()
                .push(mem);
        }

        let mut events_by_domain: BTreeMap<String, Vec<&TimelineItem>> = BTreeMap::new();
        for ev in &events {
            events_by_domain
                .entry(sanitize_domain(&ev.domain))
                .or_default()
                .push(ev);
        }

        let mut all_domains: BTreeSet<String> = BTreeSet::new();
        all_domains.extend(memories_by_domain.keys().cloned());
        all_domains.extend(events_by_domain.keys().cloned());
        if !audio.is_empty() {
            all_domains.insert("audio".to_string());
        }

        // 1. Render and atomically write `<root_dir>/HUMAN.md` (0600).
        let human_md = render_human_markdown(
            &generated_at,
            &active_memories,
            &historical_memories,
            &graph_nodes,
            &graph_edges,
            &events,
            &audio,
            &all_domains,
        );
        let human_md_path = root_dir.join("HUMAN.md");
        atomic_write_private(&human_md_path, human_md.as_bytes())?;

        // 2. Render and atomically write `<root_dir>/memory/<domain>.md` (0600).
        let mut domain_files = Vec::new();
        for domain in &all_domains {
            let domain_mems = memories_by_domain
                .get(domain)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let domain_evs = events_by_domain
                .get(domain)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let domain_audio: &[AudioTranscriptRecord] =
                if domain == "audio" { &audio } else { &[] };
            let md = render_domain_markdown(
                domain,
                &generated_at,
                domain_mems,
                domain_evs,
                domain_audio,
            );
            let file_path = memory_dir.join(format!("{domain}.md"));
            atomic_write_private(&file_path, md.as_bytes())?;
            domain_files.push(file_path);
        }

        Ok(MarkdownProjectionReport {
            human_md_path,
            domain_files,
            active_memories_rendered: active_memories.len(),
            historical_memories_rendered: historical_memories.len(),
            generated_at,
        })
    }

    /// Projects the redacted 5-layer Constellation Personal Model graph JSON consumed by
    /// `resources/model_assets/viewer.js` and `lavania-server`'s `routes/constellation.rs`.
    ///
    /// Every label, claim, title, signature, and summary passes through mandatory L0 strict +
    /// L2 irreversible redaction so no raw secrets or unredacted PII ever escape.
    pub fn project_constellation_graph<P: ProjectionPrivacy>(
        sqlite: &SqliteStore,
        privacy: &P,
    ) -> Result<ConstellationGraph, MemoryError> {
        let generated_at = Utc::now().to_rfc3339();
        let memories = sqlite.list_memories(None, 2_000)?;
        let events = sqlite.list_timeline(None, 200, None, None)?;
        let (stored_nodes, stored_edges) = load_graph_tables(sqlite)?;

        let mut redactions_applied = 0usize;
        let mut redact = |raw: &str| -> String {
            let (clean, hits) = redact_for_projection(raw, privacy);
            redactions_applied += hits;
            clean
        };

        // Precompute vertical evolution links (`supersedes` / `superseded_by`) from stored edges.
        let mut supersedes_map: HashMap<String, Vec<String>> = HashMap::new();
        let mut superseded_by_map: HashMap<String, Vec<String>> = HashMap::new();
        for edge in &stored_edges {
            if edge.relation.eq_ignore_ascii_case("supersedes") {
                supersedes_map
                    .entry(edge.src_node_id.clone())
                    .or_default()
                    .push(edge.dst_node_id.clone());
                superseded_by_map
                    .entry(edge.dst_node_id.clone())
                    .or_default()
                    .push(edge.src_node_id.clone());
            }
        }

        let mut points: Vec<ConstellationPoint> = Vec::new();
        let mut seen_point_ids: BTreeSet<String> = BTreeSet::new();
        let mut seen_point_keys: BTreeSet<(String, String, bool)> = BTreeSet::new();
        let mut point_domain_by_id: HashMap<String, String> = HashMap::new();
        let mut domain_point_ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut domain_receipts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        // 1a. Project stored `point` graph nodes first (preserving compaction lineage & temporal bounds).
        for node in stored_nodes.iter().filter(|n| n.layer == "point") {
            let domain = sanitize_domain(&node.domain);
            let title = redact(&node.title);
            let content = redact(&node.content);
            let is_latest = node.valid_until.is_none();
            let status = if is_latest { "active" } else { "shadow" }.to_string();
            let file_name = format!("memory/{domain}.md");
            let receipt = format!("⟨{}:{file_name}⟩", node.id);

            let display_content = if content.is_empty() {
                title.clone()
            } else {
                content.clone()
            };
            let display_signature = if title.is_empty() {
                clip_text(&display_content, 96)
            } else {
                title
            };

            seen_point_ids.insert(node.id.clone());
            seen_point_keys.insert((
                domain.clone(),
                display_signature.to_ascii_lowercase(),
                is_latest,
            ));
            point_domain_by_id.insert(node.id.clone(), domain.clone());
            domain_point_ids
                .entry(domain.clone())
                .or_default()
                .push(node.id.clone());
            domain_receipts
                .entry(domain.clone())
                .or_default()
                .insert(receipt.clone());

            points.push(ConstellationPoint {
                id: node.id.clone(),
                kind: "point".to_string(),
                domain,
                content: display_content,
                signature: display_signature,
                summary: clip_text(&content, 200),
                status,
                is_latest,
                valid_from: node.valid_from.clone(),
                valid_until: node.valid_until.clone(),
                created_at: node.created_at.clone(),
                occurred_at: node.valid_from.clone(),
                observations: node.evidence_ids.len().max(1),
                confidence: clamp_confidence(node.confidence),
                receipt,
                evidence_ids: node.evidence_ids.clone(),
                file_name,
                supersedes: supersedes_map.remove(&node.id).unwrap_or_default(),
                superseded_by: superseded_by_map.remove(&node.id).unwrap_or_default(),
                source_type: Some("memory".to_string()),
                app_name: None,
            });
        }

        // 1b. Supplement with any `memories` not already represented by a stored `point` graph node.
        for mem in &memories {
            let point_id = format!("pt_{}", mem.id);
            let domain = sanitize_domain(&mem.domain);
            let is_latest = mem.valid_until.is_none();
            let title = redact(&mem.title);
            let key = (domain.clone(), title.to_ascii_lowercase(), is_latest);
            if !seen_point_ids.insert(point_id.clone()) || seen_point_keys.contains(&key) {
                continue;
            }
            seen_point_keys.insert(key);
            let content = redact(&mem.content);
            let status = if is_latest { "active" } else { "shadow" }.to_string();
            let file_name = if mem.path.trim().is_empty() {
                format!("memory/{domain}.md")
            } else {
                mem.path.clone()
            };
            let receipt = format!("⟨memory:{}:{file_name}⟩", mem.id);

            point_domain_by_id.insert(point_id.clone(), domain.clone());
            domain_point_ids
                .entry(domain.clone())
                .or_default()
                .push(point_id.clone());
            domain_receipts
                .entry(domain.clone())
                .or_default()
                .insert(receipt.clone());

            points.push(ConstellationPoint {
                id: point_id.clone(),
                kind: "point".to_string(),
                domain,
                content: if content.is_empty() {
                    title.clone()
                } else {
                    content.clone()
                },
                signature: title,
                summary: clip_text(&content, 200),
                status,
                is_latest,
                valid_from: mem.valid_from.clone(),
                valid_until: mem.valid_until.clone(),
                created_at: mem.updated_at.clone(),
                occurred_at: mem.valid_from.clone(),
                observations: 1,
                confidence: clamp_confidence(mem.confidence),
                receipt,
                evidence_ids: vec![format!("memory:{}", mem.id)],
                file_name,
                supersedes: supersedes_map.remove(&point_id).unwrap_or_default(),
                superseded_by: superseded_by_map.remove(&point_id).unwrap_or_default(),
                source_type: Some("memory".to_string()),
                app_name: None,
            });
        }

        // 1c. If no memories/points exist yet, project recent timeline events directly so the
        // viewer still renders an immediate live snapshot.
        if points.is_empty() {
            for ev in &events {
                let point_id = format!("pt_{}", ev.id);
                if !seen_point_ids.insert(point_id.clone()) {
                    continue;
                }
                let domain = sanitize_domain(&ev.domain);
                let summary = redact(&ev.summary);
                let excerpt = redact(&ev.excerpt);
                let app_name = ev.app_name.as_deref().map(&mut redact);
                let file_name = format!("memory/{domain}.md");
                let receipt = format!("⟨{}:{file_name}⟩", ev.evidence_id);

                point_domain_by_id.insert(point_id.clone(), domain.clone());
                domain_point_ids
                    .entry(domain.clone())
                    .or_default()
                    .push(point_id.clone());
                domain_receipts
                    .entry(domain.clone())
                    .or_default()
                    .insert(receipt.clone());

                points.push(ConstellationPoint {
                    id: point_id,
                    kind: "point".to_string(),
                    domain,
                    content: if excerpt.is_empty() {
                        summary.clone()
                    } else {
                        excerpt.clone()
                    },
                    signature: summary,
                    summary: clip_text(&excerpt, 200),
                    status: "active".to_string(),
                    is_latest: true,
                    valid_from: ev.timestamp.clone(),
                    valid_until: None,
                    created_at: ev.timestamp.clone(),
                    occurred_at: ev.timestamp.clone(),
                    observations: 1,
                    confidence: 0.78,
                    receipt,
                    evidence_ids: vec![ev.evidence_id.clone()],
                    file_name,
                    supersedes: Vec::new(),
                    superseded_by: Vec::new(),
                    source_type: Some(ev.source_type.clone()),
                    app_name,
                });
            }
        }

        // 2. Project Faces (layer 3): stored `face` nodes + synthesized per-domain faces if needed.
        let mut faces: Vec<ConstellationFace> = Vec::new();
        let mut domain_face_ids: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut face_domains: HashMap<String, String> = HashMap::new();

        for node in stored_nodes
            .iter()
            .filter(|n| n.layer == "face" && n.valid_until.is_none())
        {
            let domain = sanitize_domain(&node.domain);
            let signature = redact(&node.title);
            let summary = redact(&node.content);
            let member_pts = domain_point_ids.get(&domain).cloned().unwrap_or_default();
            let receipts: Vec<String> = domain_receipts
                .get(&domain)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();

            domain_face_ids
                .entry(domain.clone())
                .or_default()
                .push(node.id.clone());
            face_domains.insert(node.id.clone(), domain.clone());

            faces.push(ConstellationFace {
                id: node.id.clone(),
                kind: "face".to_string(),
                domain,
                signature,
                summary,
                observations: member_pts.len().max(node.evidence_ids.len()).max(1),
                confidence: clamp_confidence(node.confidence),
                valid_from: node.valid_from.clone(),
                valid_until: node.valid_until.clone(),
                updated_at: node.updated_at.clone(),
                members: member_pts,
                member_receipts: receipts.clone(),
                source_receipts: receipts,
            });
        }

        // Synthesize a clean pattern Face for any domain that has Points but no explicit Face yet.
        for (domain, pt_ids) in &domain_point_ids {
            if domain_face_ids
                .get(domain)
                .is_some_and(|ids| !ids.is_empty())
            {
                continue;
            }
            let face_id = format!("face_{domain}_pattern");
            let receipts: Vec<String> = domain_receipts
                .get(domain)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let first_ts = points
                .iter()
                .find(|p| p.domain == *domain)
                .map(|p| p.valid_from.clone())
                .unwrap_or_else(|| generated_at.clone());
            let sig = redact(&format!("{} active pattern", capitalize_first(domain)));
            let sum = redact(&format!(
                "Synthesized {} pattern spanning {} local observation(s).",
                domain,
                pt_ids.len()
            ));

            domain_face_ids
                .entry(domain.clone())
                .or_default()
                .push(face_id.clone());
            face_domains.insert(face_id.clone(), domain.clone());

            faces.push(ConstellationFace {
                id: face_id,
                kind: "face".to_string(),
                domain: domain.clone(),
                signature: sig,
                summary: sum,
                observations: pt_ids.len(),
                confidence: 0.82,
                valid_from: first_ts,
                valid_until: None,
                updated_at: generated_at.clone(),
                members: pt_ids.clone(),
                member_receipts: receipts.clone(),
                source_receipts: receipts,
            });
        }

        // 3. Project Volumes (layer 4): stored `volume` nodes + synthesized domain cluster volumes.
        let mut volumes: Vec<ConstellationVolume> = Vec::new();
        let mut seen_volume_domains: BTreeSet<String> = BTreeSet::new();

        for node in stored_nodes
            .iter()
            .filter(|n| n.layer == "volume" && n.valid_until.is_none())
        {
            let domain = sanitize_domain(&node.domain);
            seen_volume_domains.insert(domain.clone());
            let signature = redact(&node.title);
            let summary = redact(&node.content);
            let member_faces = domain_face_ids.get(&domain).cloned().unwrap_or_default();
            let receipts: Vec<String> = domain_receipts
                .get(&domain)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();

            volumes.push(ConstellationVolume {
                id: node.id.clone(),
                kind: "volume".to_string(),
                domain,
                signature,
                summary,
                observations: member_faces
                    .len()
                    .max(receipts.len())
                    .max(node.evidence_ids.len())
                    .max(1),
                confidence: clamp_confidence(node.confidence),
                valid_from: node.valid_from.clone(),
                members: member_faces.clone(),
                member_ids: member_faces,
                source_receipts: receipts,
            });
        }

        for (domain, f_ids) in &domain_face_ids {
            if seen_volume_domains.contains(domain) {
                continue;
            }
            let receipts: Vec<String> = domain_receipts
                .get(domain)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let vol_id = format!("vol_{domain}");
            let sig = redact(&format!("{} focus cluster", capitalize_first(domain)));
            let sum = redact(&format!(
                "Consolidated {} structure across {} pattern(s).",
                domain,
                f_ids.len()
            ));
            let first_ts = faces
                .iter()
                .find(|f| f.domain == *domain)
                .map(|f| f.valid_from.clone())
                .unwrap_or_else(|| generated_at.clone());

            volumes.push(ConstellationVolume {
                id: vol_id,
                kind: "volume".to_string(),
                domain: domain.clone(),
                signature: sig,
                summary: sum,
                observations: receipts.len().max(f_ids.len()).max(1),
                confidence: 0.85,
                valid_from: first_ts,
                members: f_ids.clone(),
                member_ids: f_ids.clone(),
                source_receipts: receipts,
            });
        }

        // 4. Project Lines (layer 2): stored `graph_edges` + fallback co-domain relation lines.
        let mut lines: Vec<ConstellationLine> = Vec::new();
        let mut seen_line_ids: BTreeSet<String> = BTreeSet::new();

        for edge in &stored_edges {
            if !seen_line_ids.insert(edge.id.clone()) {
                continue;
            }
            let is_evolution = edge.relation.eq_ignore_ascii_case("supersedes");
            let kind = if is_evolution {
                "evolution"
            } else {
                "relation"
            }
            .to_string();
            let predicate = redact(&edge.relation);
            let label = redact(&humanize_relation(&predicate));
            let domain = point_domain_by_id
                .get(&edge.src_node_id)
                .or_else(|| face_domains.get(&edge.src_node_id))
                .cloned()
                .unwrap_or_else(|| "work".to_string());

            lines.push(ConstellationLine {
                id: edge.id.clone(),
                kind,
                source: edge.src_node_id.clone(),
                target: edge.dst_node_id.clone(),
                from: edge.src_node_id.clone(),
                to: edge.dst_node_id.clone(),
                predicate: predicate.clone(),
                relation: predicate,
                label,
                domain,
                confidence: clamp_confidence(edge.confidence),
                observations: edge.evidence_ids.len().max(1),
                valid_from: edge.valid_from.clone(),
                valid_until: edge.valid_until.clone(),
                created_at: edge.created_at.clone(),
                evidence_ids: edge.evidence_ids.clone(),
            });
        }

        // If no explicit lines exist yet but multiple points share a domain, emit bounded
        // `co_domain` relation lines so the constellation graph stays connected.
        if lines.is_empty() {
            for (domain, pt_ids) in &domain_point_ids {
                for pair in pt_ids.windows(2).take(25) {
                    let line_id = format!("rel_{}_{}", pair[0], pair[1]);
                    if !seen_line_ids.insert(line_id.clone()) {
                        continue;
                    }
                    lines.push(ConstellationLine {
                        id: line_id,
                        kind: "relation".to_string(),
                        source: pair[0].clone(),
                        target: pair[1].clone(),
                        from: pair[0].clone(),
                        to: pair[1].clone(),
                        predicate: "co_domain".to_string(),
                        relation: "co_domain".to_string(),
                        label: "Same domain context".to_string(),
                        domain: domain.clone(),
                        confidence: 0.7,
                        observations: 1,
                        valid_from: generated_at.clone(),
                        valid_until: None,
                        created_at: generated_at.clone(),
                        evidence_ids: Vec::new(),
                    });
                }
            }
        }

        // 5. Project Root (layer 5): stored `root` node or synthesized personal model apex.
        let all_receipts: Vec<String> = domain_receipts
            .values()
            .flat_map(|s| s.iter().cloned())
            .collect();
        let volume_ids: Vec<String> = volumes.iter().map(|v| v.id.clone()).collect();

        let root = if let Some(stored_root) = stored_nodes
            .iter()
            .find(|n| n.layer == "root" && n.valid_until.is_none())
        {
            Some(ConstellationRoot {
                id: stored_root.id.clone(),
                kind: "root".to_string(),
                signature: redact(&stored_root.title),
                summary: redact(&stored_root.content),
                observations: points.len() + faces.len(),
                confidence: clamp_confidence(stored_root.confidence),
                valid_from: stored_root.valid_from.clone(),
                members: volume_ids,
                source_receipts: all_receipts,
            })
        } else if !points.is_empty() || !faces.is_empty() || !volumes.is_empty() {
            let domain_list: Vec<String> = domain_point_ids
                .keys()
                .map(|d| capitalize_first(d))
                .collect();
            let domain_summary = if domain_list.is_empty() {
                "local context".to_string()
            } else {
                domain_list.join(", ")
            };
            let earliest_ts = points
                .iter()
                .map(|p| p.valid_from.as_str())
                .min()
                .unwrap_or(&generated_at)
                .to_string();
            let sig = redact(&format!(
                "Local Personal Model across {} ({} points, {} faces, {} volumes)",
                domain_summary,
                points.len(),
                faces.len(),
                volumes.len()
            ));
            let sum = redact(&format!(
                "Redacted 5-layer personal model synthesized locally across {}.",
                domain_summary
            ));
            Some(ConstellationRoot {
                id: "root_personal_model".to_string(),
                kind: "root".to_string(),
                signature: sig,
                summary: sum,
                observations: points.len() + faces.len(),
                confidence: 0.9,
                valid_from: earliest_ts,
                members: volume_ids,
                source_receipts: all_receipts,
            })
        } else {
            None
        };

        let evolution_lines = lines.iter().filter(|l| l.kind == "evolution").count();
        let relation_lines = lines.iter().filter(|l| l.kind != "evolution").count();
        let roots_count = usize::from(root.is_some());

        let build_status = if points.is_empty()
            && faces.is_empty()
            && volumes.is_empty()
            && root.is_none()
        {
            BuildStatus::NotBuilt
        } else if !points.is_empty() && !faces.is_empty() && !volumes.is_empty() && root.is_some() {
            BuildStatus::Complete
        } else {
            BuildStatus::Degraded
        };

        let stats = ConstellationStats {
            points: points.len(),
            lines: lines.len(),
            evolution_lines,
            relation_lines,
            faces: faces.len(),
            volumes: volumes.len(),
            roots: roots_count,
            redactions_applied,
        };

        Ok(ConstellationGraph {
            schema_version: CONSTELLATION_SCHEMA_VERSION,
            points,
            lines,
            faces,
            volumes,
            root,
            stats,
            generated_at,
            build_status,
        })
    }

    /// Runs both Stage 3 Markdown projection (`HUMAN.md` + `memory/<domain>.md`) and
    /// redacted 5-layer Constellation graph projection, returning a unified [`ProjectionSummary`].
    pub fn project_all<P: ProjectionPrivacy>(
        root_dir: &Path,
        sqlite: &SqliteStore,
        privacy: &P,
    ) -> Result<ProjectionSummary, MemoryError> {
        let md = Self::project_markdown(root_dir, sqlite)?;
        let graph = Self::project_constellation_graph(sqlite, privacy)?;
        Ok(ProjectionSummary {
            points: graph.stats.points,
            lines: graph.stats.lines,
            faces: graph.stats.faces,
            volumes: graph.stats.volumes,
            root_count: graph.stats.roots,
            human_md_path: md.human_md_path,
            domain_files: md.domain_files,
            last_build_at: graph.generated_at.clone(),
            build_status: graph.build_status,
            graph,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn render_human_markdown(
    generated_at: &str,
    active_memories: &[&MemoryRecord],
    historical_memories: &[&MemoryRecord],
    graph_nodes: &[StoredGraphNode],
    graph_edges: &[StoredGraphEdge],
    events: &[TimelineItem],
    audio: &[AudioTranscriptRecord],
    all_domains: &BTreeSet<String>,
) -> String {
    let mut out = String::new();
    out.push_str(HUMAN_MD_MANAGED_MARKER);
    out.push('\n');
    out.push_str("# HUMAN.md — Personal Memory Overview\n\n");
    out.push_str(&format!("_Last updated: {generated_at}_\n\n"));

    // Section 1: Identity & Focus
    out.push_str("## Identity & Focus\n\n");
    if active_memories.is_empty() && events.is_empty() && audio.is_empty() {
        out.push_str(
            "Your local personal model is still forming. Keep Lavania running to observe local context and compile structured memories.\n\n",
        );
    } else {
        let domain_summary: Vec<String> = all_domains.iter().map(|d| format!("`{d}`")).collect();
        out.push_str(&format!(
            "- **Active domains**: {}\n",
            if domain_summary.is_empty() {
                "none yet".to_string()
            } else {
                domain_summary.join(", ")
            }
        ));
        out.push_str(&format!(
            "- **Memory footprint**: {} active memories ({} historical revisions), {} graph nodes, {} semantic edges.\n",
            active_memories.len(),
            historical_memories.len(),
            graph_nodes.len(),
            graph_edges.len(),
        ));

        let top_faces: Vec<&StoredGraphNode> = graph_nodes
            .iter()
            .filter(|n| n.layer == "face" && n.valid_until.is_none())
            .take(5)
            .collect();
        if !top_faces.is_empty() {
            out.push_str("- **Primary focus patterns**:\n");
            for face in top_faces {
                let title = scrub_l0(&face.title).scrubbed_text;
                let content = clip_text(&scrub_l0(&face.content).scrubbed_text, 140);
                out.push_str(&format!("  - **{title}**: {content}\n"));
            }
        }
        out.push('\n');
    }

    // Section 2: Active Projects
    out.push_str("## Active Projects\n\n");
    let project_memories: Vec<&&MemoryRecord> = active_memories
        .iter()
        .filter(|m| {
            let d = sanitize_domain(&m.domain);
            d == "work" || d == "projects" || d == "calendar"
        })
        .take(12)
        .collect();
    let fallback_projects: Vec<&&MemoryRecord> = if project_memories.is_empty() {
        active_memories.iter().take(10).collect()
    } else {
        project_memories
    };

    if fallback_projects.is_empty() {
        out.push_str("_No active projects compiled yet._\n\n");
    } else {
        for mem in fallback_projects {
            let title = scrub_l0(&mem.title).scrubbed_text;
            let content = clip_text(&scrub_l0(&mem.content).scrubbed_text, 220);
            out.push_str(&format!(
                "- **{}** (`{}`, confidence {:.0}%): {}\n",
                title,
                sanitize_domain(&mem.domain),
                clamp_confidence(mem.confidence) * 100.0,
                content
            ));
        }
        out.push('\n');
    }

    // Section 3: Key Entities & Relationships
    out.push_str("## Key Entities & Relationships\n\n");
    let node_titles: HashMap<&str, String> = graph_nodes
        .iter()
        .map(|n| (n.id.as_str(), scrub_l0(&n.title).scrubbed_text))
        .collect();

    if graph_nodes.is_empty() && graph_edges.is_empty() {
        out.push_str("_No entity relationships extracted yet._\n\n");
    } else {
        let entity_nodes: Vec<&StoredGraphNode> = graph_nodes
            .iter()
            .filter(|n| n.valid_until.is_none())
            .take(15)
            .collect();
        if !entity_nodes.is_empty() {
            out.push_str("### Entities\n\n");
            for node in entity_nodes {
                let title = scrub_l0(&node.title).scrubbed_text;
                let content = clip_text(&scrub_l0(&node.content).scrubbed_text, 140);
                out.push_str(&format!(
                    "- **{}** (`{}` / `{}`): {}\n",
                    title, node.layer, node.domain, content
                ));
            }
            out.push('\n');
        }

        if !graph_edges.is_empty() {
            out.push_str("### Relationships\n\n");
            for edge in graph_edges.iter().take(20) {
                let src = node_titles
                    .get(edge.src_node_id.as_str())
                    .cloned()
                    .unwrap_or_else(|| edge.src_node_id.clone());
                let dst = node_titles
                    .get(edge.dst_node_id.as_str())
                    .cloned()
                    .unwrap_or_else(|| edge.dst_node_id.clone());
                let rel = humanize_relation(&edge.relation);
                out.push_str(&format!("- {src} — _{rel}_ → {dst}\n"));
            }
            out.push('\n');
        }
    }

    // Section 4: Recent Highlights
    out.push_str("## Recent Highlights\n\n");
    if active_memories.is_empty() && events.is_empty() && audio.is_empty() {
        out.push_str("_No recent highlights recorded yet._\n\n");
    } else {
        for mem in active_memories.iter().take(8) {
            let title = scrub_l0(&mem.title).scrubbed_text;
            let content = clip_text(&scrub_l0(&mem.content).scrubbed_text, 180);
            out.push_str(&format!(
                "- [{}] **{}**: {}\n",
                mem.valid_from, title, content
            ));
        }
        if active_memories.len() < 8 {
            let remaining = 8 - active_memories.len();
            for ev in events.iter().take(remaining) {
                let summary = scrub_l0(&ev.summary).scrubbed_text;
                let excerpt = clip_text(&scrub_l0(&ev.excerpt).scrubbed_text, 160);
                out.push_str(&format!(
                    "- [{}] **{}** ({}): {}\n",
                    ev.timestamp, summary, ev.source_type, excerpt
                ));
            }
        }
        out.push('\n');
    }

    // Section 5: Privacy & Ownership Footer
    out.push_str("## Privacy & Ownership Footer\n\n");
    out.push_str(
        "This file is a local, owner-only (`0600`) human-readable projection generated by Lavania from your local SQLite database. ",
    );
    out.push_str(
        "Detected hard secrets are automatically redacted, and your personal memory remains 100% under your local control with zero cloud upload unless explicitly opted in.\n",
    );

    out
}

fn render_domain_markdown(
    domain: &str,
    generated_at: &str,
    memories: &[&MemoryRecord],
    events: &[&TimelineItem],
    audio: &[AudioTranscriptRecord],
) -> String {
    let mut out = String::new();
    out.push_str(HUMAN_MD_MANAGED_MARKER);
    out.push('\n');
    out.push_str(&format!(
        "# {} Memory (`memory/{}.md`)\n\n",
        capitalize_first(domain),
        domain
    ));
    out.push_str(&format!("_Last updated: {generated_at}_\n\n"));

    let active: Vec<&&MemoryRecord> = memories
        .iter()
        .filter(|m| m.valid_until.is_none())
        .collect();
    let historical: Vec<&&MemoryRecord> = memories
        .iter()
        .filter(|m| m.valid_until.is_some())
        .collect();

    out.push_str("## Active Memories\n\n");
    if active.is_empty() {
        out.push_str("_No active compiled memories in this domain yet._\n\n");
    } else {
        for mem in &active {
            let title = scrub_l0(&mem.title).scrubbed_text;
            let content = scrub_l0(&mem.content).scrubbed_text;
            out.push_str(&format!("### {title}\n\n"));
            out.push_str(&format!(
                "- **Valid from**: {}\n- **Confidence**: {:.0}%\n- **ID**: `{}`\n\n{}\n\n",
                mem.valid_from,
                clamp_confidence(mem.confidence) * 100.0,
                mem.id,
                content
            ));
        }
    }

    if !historical.is_empty() {
        out.push_str("## Historical Revisions\n\n");
        for mem in &historical {
            let title = scrub_l0(&mem.title).scrubbed_text;
            let content = clip_text(&scrub_l0(&mem.content).scrubbed_text, 220);
            let until = mem.valid_until.as_deref().unwrap_or("unknown");
            out.push_str(&format!(
                "- **{}** ({} -> {}): {}\n",
                title, mem.valid_from, until, content
            ));
        }
        out.push('\n');
    }

    if !events.is_empty() {
        out.push_str("## Recent Observations\n\n");
        for ev in events.iter().take(25) {
            let summary = scrub_l0(&ev.summary).scrubbed_text;
            let excerpt = clip_text(&scrub_l0(&ev.excerpt).scrubbed_text, 180);
            out.push_str(&format!(
                "- [{}] **{}** (`{}`): {}\n",
                ev.timestamp, summary, ev.evidence_id, excerpt
            ));
        }
        out.push('\n');
    }

    if !audio.is_empty() {
        out.push_str("## Audio Transcripts\n\n");
        for tr in audio.iter().take(25) {
            let title = if tr.title.trim().is_empty() {
                format!("Transcript ({})", tr.speaker)
            } else {
                scrub_l0(&tr.title).scrubbed_text
            };
            let body = clip_text(&scrub_l0(&tr.transcript_text).scrubbed_text, 220);
            out.push_str(&format!(
                "- [{}] **{}** ({}): {}\n",
                tr.started_at, title, tr.speaker, body
            ));
        }
        out.push('\n');
    }

    out
}

fn load_graph_tables(
    sqlite: &SqliteStore,
) -> Result<(Vec<StoredGraphNode>, Vec<StoredGraphEdge>), MemoryError> {
    let Some(path) = sqlite.path() else {
        return Ok((Vec::new(), Vec::new()));
    };
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "busy_timeout", 5000i64)?;

    let mut nodes = Vec::new();
    {
        let mut stmt = conn.prepare(
            r#"
            SELECT id, layer, domain, title, content, confidence,
                   valid_from, valid_until, evidence_ids_json, created_at, updated_at
            FROM graph_nodes
            ORDER BY updated_at DESC, id ASC
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            let ev_raw: String = row.get(8)?;
            let evidence_ids: Vec<String> = serde_json::from_str(&ev_raw).unwrap_or_default();
            Ok(StoredGraphNode {
                id: row.get(0)?,
                layer: row.get(1)?,
                domain: row.get(2)?,
                title: row.get(3)?,
                content: row.get(4)?,
                confidence: row.get(5)?,
                valid_from: row.get(6)?,
                valid_until: row.get(7)?,
                evidence_ids,
                created_at: row.get(9)?,
                updated_at: row.get(10)?,
            })
        })?;
        for row in rows {
            nodes.push(row?);
        }
    }

    let mut edges = Vec::new();
    {
        let mut stmt = conn.prepare(
            r#"
            SELECT id, src_node_id, dst_node_id, relation, confidence,
                   valid_from, valid_until, evidence_ids_json, created_at
            FROM graph_edges
            ORDER BY created_at DESC, id ASC
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            let ev_raw: String = row.get(7)?;
            let evidence_ids: Vec<String> = serde_json::from_str(&ev_raw).unwrap_or_default();
            Ok(StoredGraphEdge {
                id: row.get(0)?,
                src_node_id: row.get(1)?,
                dst_node_id: row.get(2)?,
                relation: row.get(3)?,
                confidence: row.get(4)?,
                valid_from: row.get(5)?,
                valid_until: row.get(6)?,
                evidence_ids,
                created_at: row.get(8)?,
            })
        })?;
        for row in rows {
            edges.push(row?);
        }
    }

    Ok((nodes, edges))
}

fn ensure_private_dir(dir: &Path) -> Result<(), MemoryError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_private(target: &Path, bytes: &[u8]) -> Result<(), MemoryError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("projection");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Ulid::generate()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }

    fs::rename(&tmp_path, target)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(target, fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

fn sanitize_domain(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "work".to_string()
    } else {
        trimmed.to_string()
    }
}

fn clamp_confidence(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.5
    }
}

fn clip_text(text: &str, max_chars: usize) -> String {
    let cleaned = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    let prefix: String = cleaned.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{prefix}…")
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn humanize_relation(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "supersedes" => "Supersedes previous version".to_string(),
        "belongs_to" => "Belongs to".to_string(),
        "engaged_with" => "Engaged with".to_string(),
        "discussed_in" => "Discussed in".to_string(),
        "co_occurs" => "Co-occurs with".to_string(),
        "co_domain" => "Same domain context".to_string(),
        other => capitalize_first(&other.replace('_', " ")),
    }
}
