//! Native SQLite FTS5 BM25 + optional vector cosine hybrid search index.
//!
//! Uses SQLite FTS5 (`unicode61`) for fast local BM25 retrieval paired with optional
//! float32 vector storage and weighted Reciprocal Rank Fusion (RRF), matching the
//! original single-file local database design with zero external search engine dependencies.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use tracing::debug;

use crate::{clip_text, LavaniaDoc, SearchHit, SearchIndexStatus, SearchRequest, StoreError};

/// Default namespace for normalized captures, OCR, calendar, and audio events.
pub const NAMESPACE_EVENTS: &str = "lavania_events";
/// Default namespace for compiled memory entries and personal graph claims.
pub const NAMESPACE_MEMORIES: &str = "lavania_memories";
/// Default offline hash embedding vector dimensionality.
pub const DEFAULT_EMBED_DIM: usize = 64;
/// Default SQLite page-cache budget in megabytes.
pub const DEFAULT_CACHE_MB: usize = 64;

const DEFAULT_VECTOR_RRF_WEIGHT: f32 = 0.75;
const DEFAULT_BM25_RRF_WEIGHT: f32 = 0.25;
const RRF_K: f32 = 60.0;

const SEARCH_INDEX_SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS search_docs (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
    namespace TEXT NOT NULL,
    id TEXT NOT NULL,
    domain TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT '',
    app_name TEXT NOT NULL DEFAULT '',
    ts_epoch INTEGER NOT NULL DEFAULT 0,
    text TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT 'null',
    vector_blob BLOB,
    UNIQUE(namespace, id)
);

CREATE INDEX IF NOT EXISTS idx_search_docs_ns_domain
    ON search_docs(namespace, domain, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_search_docs_ns_ts
    ON search_docs(namespace, ts_epoch DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS search_docs_fts USING fts5(
    namespace UNINDEXED,
    doc_id UNINDEXED,
    text,
    tokenize='unicode61'
);
"#;

/// Computes a deterministic L2-normalized feature-hashed embedding over alphanumeric tokens
/// and character trigrams so local hybrid search works offline with zero external dependencies.
pub fn deterministic_hash_embed(text: &str, dim: usize) -> Vec<f32> {
    if dim == 0 {
        return Vec::new();
    }
    let mut vec = vec![0.0f32; dim];
    let mut token = String::new();

    let emit_token = |tok: &str, out: &mut [f32]| {
        if tok.is_empty() {
            return;
        }
        hash_feature(tok.as_bytes(), 1.0, out);
        let bytes = tok.as_bytes();
        if bytes.len() >= 3 {
            for win in bytes.windows(3) {
                hash_feature(win, 0.5, out);
            }
        }
    };

    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            for lower in ch.to_lowercase() {
                token.push(lower);
            }
        } else if !token.is_empty() {
            emit_token(&token, &mut vec);
            token.clear();
        }
    }
    if !token.is_empty() {
        emit_token(&token, &mut vec);
    }

    let norm_sq: f64 = vec.iter().map(|&x| (x as f64) * (x as f64)).sum();
    if norm_sq > 0.0 {
        let inv = (1.0 / norm_sq.sqrt()) as f32;
        for x in &mut vec {
            *x *= inv;
        }
    } else {
        vec[0] = 1.0;
    }
    vec
}

#[inline]
fn hash_feature(bytes: &[u8], weight: f32, out: &mut [f32]) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h = h.wrapping_add(0x9e37_79b9_7f4a_7c15);
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;

    let idx = (h as usize) % out.len();
    let sign = if ((h >> 63) & 1) == 0 {
        1.0f32
    } else {
        -1.0f32
    };
    out[idx] += sign * weight;
}

/// Local SQLite FTS5 + vector hybrid search index rooted at `<data_root>/search_index.db`.
#[derive(Clone)]
pub struct LocalSearchIndex {
    db_path: PathBuf,
    cache_budget_mb: usize,
    conn: Arc<Mutex<Connection>>,
    seq: Arc<Mutex<u64>>,
}

impl std::fmt::Debug for LocalSearchIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSearchIndex")
            .field("db_path", &self.db_path)
            .field("cache_budget_mb", &self.cache_budget_mb)
            .finish()
    }
}

impl LocalSearchIndex {
    /// Opens (or creates) the local SQLite FTS5 + vector search index under `data_root`.
    pub fn open(data_root: &Path, cache_budget_mb: usize) -> Result<Self, StoreError> {
        fs::create_dir_all(data_root)?;
        let db_path = data_root.join("search_index.db");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(SEARCH_INDEX_SCHEMA)?;
        let cache_kb = -((cache_budget_mb.max(4) as i64) * 1024);
        let _ = conn.pragma_update(None, "cache_size", cache_kb);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
        }

        debug!(db_path = %db_path.display(), "opened local SQLite FTS5 search index");

        Ok(Self {
            db_path,
            cache_budget_mb,
            conn: Arc::new(Mutex::new(conn)),
            seq: Arc::new(Mutex::new(0)),
        })
    }

    /// Opens the local search index using the default cache budget.
    pub fn open_default(data_root: &Path) -> Result<Self, StoreError> {
        Self::open(data_root, DEFAULT_CACHE_MB)
    }

    /// Upserts a single Lavania document into `namespace`.
    pub async fn upsert_document(
        &self,
        namespace: &str,
        doc: LavaniaDoc,
    ) -> Result<u64, StoreError> {
        self.upsert_documents(namespace, vec![doc]).await
    }

    /// Upserts a batch of Lavania documents into `namespace` inside a single transaction.
    pub async fn upsert_documents(
        &self,
        namespace: &str,
        docs: Vec<LavaniaDoc>,
    ) -> Result<u64, StoreError> {
        if docs.is_empty() {
            return Ok(0);
        }

        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        for doc in docs {
            let vector = match doc.vector {
                Some(v) if !v.is_empty() => v,
                _ => deterministic_hash_embed(&doc.text, DEFAULT_EMBED_DIM),
            };
            let vector_blob = encode_f32_le(&vector);
            let payload_str = serde_json::to_string(&doc.payload_json)?;

            let existing_rowid: Option<i64> = tx
                .query_row(
                    "SELECT rowid FROM search_docs WHERE namespace = ?1 AND id = ?2",
                    params![namespace, doc.id],
                    |row| row.get(0),
                )
                .optional()?;

            if let Some(rowid) = existing_rowid {
                tx.execute(
                    "UPDATE search_docs
                     SET domain = ?1, source_type = ?2, app_name = ?3, ts_epoch = ?4,
                         text = ?5, payload_json = ?6, vector_blob = ?7
                     WHERE rowid = ?8",
                    params![
                        doc.domain,
                        doc.source_type,
                        doc.app_name,
                        doc.ts_epoch,
                        doc.text,
                        payload_str,
                        vector_blob,
                        rowid,
                    ],
                )?;
                tx.execute(
                    "DELETE FROM search_docs_fts WHERE rowid = ?1",
                    params![rowid],
                )?;
                tx.execute(
                    "INSERT INTO search_docs_fts(rowid, namespace, doc_id, text)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![rowid, namespace, doc.id, doc.text],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO search_docs
                     (namespace, id, domain, source_type, app_name, ts_epoch, text, payload_json, vector_blob)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        namespace,
                        doc.id,
                        doc.domain,
                        doc.source_type,
                        doc.app_name,
                        doc.ts_epoch,
                        doc.text,
                        payload_str,
                        vector_blob,
                    ],
                )?;
                let rowid = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO search_docs_fts(rowid, namespace, doc_id, text)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![rowid, namespace, doc.id, doc.text],
                )?;
            }
        }
        tx.commit()?;

        let mut seq = self.seq.lock();
        *seq += 1;
        Ok(*seq)
    }

    /// Deletes documents by ID from `namespace`.
    pub async fn delete_documents(
        &self,
        namespace: &str,
        ids: Vec<String>,
    ) -> Result<u64, StoreError> {
        if ids.is_empty() {
            return Ok(0);
        }

        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        for id in &ids {
            let rowid: Option<i64> = tx
                .query_row(
                    "SELECT rowid FROM search_docs WHERE namespace = ?1 AND id = ?2",
                    params![namespace, id],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(rowid) = rowid {
                tx.execute(
                    "DELETE FROM search_docs_fts WHERE rowid = ?1",
                    params![rowid],
                )?;
                tx.execute("DELETE FROM search_docs WHERE rowid = ?1", params![rowid])?;
            }
        }
        tx.commit()?;

        let mut seq = self.seq.lock();
        *seq += 1;
        Ok(*seq)
    }

    /// Runs local hybrid search combining SQLite FTS5 BM25, optional vector cosine similarity,
    /// metadata filters (`domain`, `source_type`, `app_name`, `since_epoch`), and weighted RRF.
    pub async fn hybrid_search(
        &self,
        namespace: &str,
        req: SearchRequest,
    ) -> Result<Vec<SearchHit>, StoreError> {
        if req.top_k == 0 {
            return Ok(Vec::new());
        }
        if let Some(ref domains) = req.allowed_domains {
            if domains.is_empty() {
                return Ok(Vec::new());
            }
        }

        let conn = self.conn.lock();
        let (where_sql, sql_params) = build_filter_where(namespace, &req);

        // Load filtered candidate documents from SQLite.
        let select_sql = format!(
            "SELECT rowid, id, domain, source_type, app_name, ts_epoch, text, payload_json, vector_blob
             FROM search_docs
             WHERE {where_sql}
             ORDER BY ts_epoch DESC"
        );
        let mut stmt = conn.prepare(&select_sql)?;
        let rows = stmt.query_map(params_from_iter(sql_params.iter()), |row| {
            Ok(StoredRow {
                rowid: row.get(0)?,
                id: row.get(1)?,
                domain: row.get(2)?,
                source_type: row.get(3)?,
                app_name: row.get(4)?,
                ts_epoch: row.get(5)?,
                text: row.get(6)?,
                payload_json: row.get(7)?,
                vector_blob: row.get(8)?,
            })
        })?;

        let mut candidates: Vec<StoredRow> = Vec::new();
        for row in rows {
            candidates.push(row?);
        }
        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let by_rowid: HashMap<i64, usize> = candidates
            .iter()
            .enumerate()
            .map(|(idx, row)| (row.rowid, idx))
            .collect();

        // 1. SQLite FTS5 BM25 lexical ranking.
        let query_trimmed = req.query_text.trim();
        let mut bm25_ranks: HashMap<usize, usize> = HashMap::new();
        if let Some(fts_query) = build_fts5_query(query_trimmed) {
            let mut fts_stmt = conn.prepare(
                "SELECT rowid, bm25(search_docs_fts) AS rank_score
                 FROM search_docs_fts
                 WHERE search_docs_fts MATCH ?1 AND namespace = ?2
                 ORDER BY rank_score ASC
                 LIMIT ?3",
            )?;
            let fts_limit = ((req.top_k * 8).max(64)) as i64;
            if let Ok(mut fts_rows) = fts_stmt.query(params![fts_query, namespace, fts_limit]) {
                let mut rank = 0usize;
                while let Ok(Some(row)) = fts_rows.next() {
                    if let Ok(rowid) = row.get::<_, i64>(0) {
                        if let Some(&idx) = by_rowid.get(&rowid) {
                            bm25_ranks.insert(idx, rank);
                            rank += 1;
                        }
                    }
                }
            };
        }

        // 2. Vector cosine ranking (external dense vector or deterministic offline hash embed).
        let explicit_vec = req.query_vector.as_ref().filter(|v| !v.is_empty());
        let fallback_vec = if explicit_vec.is_none() && !query_trimmed.is_empty() {
            let target_dim = candidates
                .iter()
                .find_map(|c| c.vector_blob.as_ref().map(|b| b.len() / 4))
                .filter(|&d| d > 0)
                .unwrap_or(DEFAULT_EMBED_DIM);
            Some(deterministic_hash_embed(query_trimmed, target_dim))
        } else {
            None
        };
        let query_vec = explicit_vec.or(fallback_vec.as_ref());

        let mut vec_scored: Vec<(usize, f32)> = Vec::new();
        if let Some(qvec) = query_vec {
            for (idx, row) in candidates.iter().enumerate() {
                if let Some(ref blob) = row.vector_blob {
                    let doc_vec = decode_f32_le(blob);
                    if doc_vec.len() == qvec.len() && !doc_vec.is_empty() {
                        let sim = cosine_similarity(qvec, &doc_vec);
                        vec_scored.push((idx, sim));
                    }
                }
            }
            vec_scored.sort_by(|a, b| b.1.total_cmp(&a.1));
        }
        let vec_ranks: HashMap<usize, usize> = vec_scored
            .iter()
            .enumerate()
            .map(|(rank, (idx, _))| (*idx, rank))
            .collect();
        let vec_sims: HashMap<usize, f32> = vec_scored.into_iter().collect();

        // 3. Weighted RRF fusion (with substring boost for exact phrase matches).
        let query_lower = query_trimmed.to_ascii_lowercase();
        let mut fused: Vec<(usize, f32)> = Vec::with_capacity(candidates.len());
        for (idx, row) in candidates.iter().enumerate() {
            let mut score = 0.0f32;
            if let Some(&r) = bm25_ranks.get(&idx) {
                score += DEFAULT_BM25_RRF_WEIGHT / (RRF_K + (r as f32) + 1.0);
            }
            if let Some(&r) = vec_ranks.get(&idx) {
                let sim = vec_sims.get(&idx).copied().unwrap_or(0.0);
                if sim > 0.0 || explicit_vec.is_some() {
                    score += DEFAULT_VECTOR_RRF_WEIGHT / (RRF_K + (r as f32) + 1.0);
                }
            }
            if !query_lower.is_empty() && row.text.to_ascii_lowercase().contains(&query_lower) {
                score += 0.015;
            }
            if query_trimmed.is_empty() && explicit_vec.is_none() {
                // Filter-only browse: rank by recency.
                score = 1.0 / ((idx as f32) + 1.0);
            }
            fused.push((idx, score));
        }

        fused.sort_by(|a, b| {
            b.1.total_cmp(&a.1)
                .then_with(|| candidates[b.0].ts_epoch.cmp(&candidates[a.0].ts_epoch))
        });
        fused.truncate(req.top_k);

        let mut hits = Vec::with_capacity(fused.len());
        for (idx, score) in fused {
            let row = &candidates[idx];
            let payload_json =
                serde_json::from_str(&row.payload_json).unwrap_or(serde_json::Value::Null);
            hits.push(SearchHit {
                id: row.id.clone(),
                score,
                domain: row.domain.clone(),
                source_type: row.source_type.clone(),
                app_name: row.app_name.clone(),
                ts_epoch: row.ts_epoch,
                excerpt: clip_text(&row.text, 300),
                payload_json,
            });
        }
        Ok(hits)
    }

    /// Creates a snapshot copy of namespace `src` under `dst` inside SQLite for isolated staging.
    pub async fn snapshot_namespace(&self, src: &str, dst: &str) -> Result<(), StoreError> {
        let mut conn = self.conn.lock();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM search_docs WHERE namespace = ?1",
            params![src],
            |r| r.get(0),
        )?;
        if count == 0 {
            return Err(StoreError::NotFound(format!(
                "search namespace '{src}' does not exist or is empty"
            )));
        }

        let tx = conn.transaction()?;
        // Clear any pre-existing target snapshot.
        tx.execute(
            "DELETE FROM search_docs_fts WHERE namespace = ?1",
            params![dst],
        )?;
        tx.execute("DELETE FROM search_docs WHERE namespace = ?1", params![dst])?;

        let rows: Vec<StoredRow> = {
            let mut stmt = tx.prepare(
                "SELECT rowid, id, domain, source_type, app_name, ts_epoch, text, payload_json, vector_blob
                 FROM search_docs WHERE namespace = ?1",
            )?;
            let mapped = stmt.query_map(params![src], |row| {
                Ok(StoredRow {
                    rowid: row.get(0)?,
                    id: row.get(1)?,
                    domain: row.get(2)?,
                    source_type: row.get(3)?,
                    app_name: row.get(4)?,
                    ts_epoch: row.get(5)?,
                    text: row.get(6)?,
                    payload_json: row.get(7)?,
                    vector_blob: row.get(8)?,
                })
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        for row in rows {
            tx.execute(
                "INSERT INTO search_docs
                 (namespace, id, domain, source_type, app_name, ts_epoch, text, payload_json, vector_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    dst,
                    row.id,
                    row.domain,
                    row.source_type,
                    row.app_name,
                    row.ts_epoch,
                    row.text,
                    row.payload_json,
                    row.vector_blob,
                ],
            )?;
            let new_rowid = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO search_docs_fts(rowid, namespace, doc_id, text)
                 VALUES (?1, ?2, ?3, ?4)",
                params![new_rowid, dst, row.id, row.text],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes a namespace and its FTS5 entries.
    pub async fn delete_namespace(&self, namespace: &str) -> Result<(), StoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM search_docs_fts WHERE namespace = ?1",
            params![namespace],
        )?;
        tx.execute(
            "DELETE FROM search_docs WHERE namespace = ?1",
            params![namespace],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Optimizes the SQLite FTS5 index and checkpoints the WAL.
    pub async fn optimize_namespace(&self, _namespace: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO search_docs_fts(search_docs_fts) VALUES('optimize')",
            [],
        )?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(true)
    }

    /// Returns index path, active namespaces, document count, and cache budget.
    pub fn status(&self) -> Result<SearchIndexStatus, StoreError> {
        let conn = self.conn.lock();
        let mut stmt =
            conn.prepare("SELECT DISTINCT namespace FROM search_docs ORDER BY namespace ASC")?;
        let mut namespaces = BTreeSet::new();
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            namespaces.insert(row?);
        }
        let document_count: u64 = conn
            .query_row("SELECT COUNT(*) FROM search_docs", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0)
            .max(0) as u64;

        Ok(SearchIndexStatus {
            db_path: self.db_path.display().to_string(),
            backend: "sqlite_fts5_hybrid".to_string(),
            namespaces: namespaces.into_iter().collect(),
            document_count,
            cache_budget_mb: self.cache_budget_mb,
        })
    }
}

struct StoredRow {
    rowid: i64,
    id: String,
    domain: String,
    source_type: String,
    app_name: String,
    ts_epoch: i64,
    text: String,
    payload_json: String,
    vector_blob: Option<Vec<u8>>,
}

fn build_filter_where(
    namespace: &str,
    req: &SearchRequest,
) -> (String, Vec<rusqlite::types::Value>) {
    let mut clauses = vec!["namespace = ?".to_string()];
    let mut values: Vec<rusqlite::types::Value> = vec![namespace.to_string().into()];

    if let Some(ref domains) = req.allowed_domains {
        let has_wildcard = domains.iter().any(|d| d == "*");
        if !has_wildcard {
            let placeholders = vec!["?"; domains.len()].join(", ");
            clauses.push(format!("domain IN ({placeholders})"));
            for d in domains {
                values.push(d.clone().into());
            }
        }
    }

    if let Some(ref sources) = req.source_types {
        if !sources.is_empty() {
            let placeholders = vec!["?"; sources.len()].join(", ");
            clauses.push(format!("source_type IN ({placeholders})"));
            for s in sources {
                values.push(s.clone().into());
            }
        }
    }

    if let Some(ref app) = req.app_filter {
        let trimmed = app.trim();
        if !trimmed.is_empty() {
            clauses.push("LOWER(app_name) = LOWER(?)".to_string());
            values.push(trimmed.to_string().into());
        }
    }

    if let Some(since) = req.since_epoch {
        clauses.push("ts_epoch >= ?".to_string());
        values.push(since.into());
    }

    (clauses.join(" AND "), values)
}

fn build_fts5_query(raw: &str) -> Option<String> {
    let terms: Vec<String> = raw
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .map(str::trim)
        .filter(|t| t.len() >= 2)
        .map(|t| format!("\"{}\"", t.replace('"', "")))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" OR "))
    }
}

fn encode_f32_le(vec: &[f32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(vec.len() * 4);
    for &v in vec {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    bytes
}

fn decode_f32_le(bytes: &[u8]) -> Vec<f32> {
    let (chunks, _) = bytes.as_chunks::<4>();
    chunks
        .iter()
        .map(|&chunk| f32::from_le_bytes(chunk))
        .collect()
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f64;
    let mut na = 0.0f64;
    let mut nb = 0.0f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        na += xf * xf;
        nb += yf * yf;
    }
    if na <= 0.0 || nb <= 0.0 {
        0.0
    } else {
        (dot / (na.sqrt() * nb.sqrt())) as f32
    }
}
