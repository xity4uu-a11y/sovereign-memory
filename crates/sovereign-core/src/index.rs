use crate::models::{MemoryRecord, SourceType};
use chrono::{DateTime, Datelike, Duration, NaiveTime, TimeZone, Utc, Weekday};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Instant;

/// Fixed dimensionality for deterministic local semantic vectors (matches `vec0` `float[128]`).
pub const EMBEDDING_DIM: usize = 128;

const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "been", "by", "did", "do", "does", "for", "from",
    "had", "has", "have", "how", "i", "in", "is", "it", "me", "my", "of", "on", "or", "read",
    "said", "save", "saved", "say", "show", "that", "the", "this", "to", "was", "we", "were",
    "what", "when", "where", "which", "who", "with", "about", "into", "around", "over",
];

/// Semantic concept clusters mapped onto stable vector dimensions so conceptually related
/// queries (e.g., "billing" <-> "invoice", "concurrency" <-> "async tokio") score strongly.
const CONCEPT_CLUSTERS: &[&[&str]] = &[
    &["async", "await", "tokio", "future", "futures", "pin", "poll", "concurrency", "runtime", "scheduler", "reactor"],
    &["rust", "cargo", "crate", "borrow", "lifetime", "clippy", "rustc", "wasm", "tauri"],
    &["deadline", "q4", "milestone", "launch", "schedule", "roadmap", "release", "freeze", "planning", "meeting"],
    &["invoice", "billing", "client", "payment", "contract", "scope", "budget", "receipt", "quote", "ledger"],
    &["encrypt", "encryption", "argon2", "argon2id", "aes", "gcm", "aad", "cipher", "vault", "smem", "crypto", "key"],
    &["privacy", "redact", "scrub", "pii", "luhn", "ssn", "incognito", "blocklist", "password", "secret", "forget"],
    &["sqlite", "fts5", "vec0", "vector", "bm25", "rrf", "index", "search", "query", "embedding", "database", "sql"],
    &["git", "commit", "diff", "branch", "merge", "refactor", "repository", "history", "patch", "function"],
    &["ocr", "tesseract", "paddleocr", "screen", "screenshot", "capture", "dhash", "frame", "window", "display"],
    &["ollama", "llama", "webllm", "webgpu", "llm", "model", "prompt", "citation", "grounding", "local"],
    &["terminal", "shell", "bash", "zsh", "powershell", "cli", "command", "curl", "docker"],
    &["obsidian", "markdown", "notes", "bookmark", "browser", "article", "firefox", "chrome", "docs"],
];

/// Tokenizes text into normalized lowercase search terms.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '-' {
            for lower in ch.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            if current.len() >= 2 {
                tokens.push(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if current.len() >= 2 {
        tokens.push(current);
    }
    tokens
}

fn scan_tokens<F: FnMut(&str)>(text: &str, buf: &mut String, mut on_token: F) {
    buf.clear();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '-' {
            for lower in ch.to_lowercase() {
                buf.push(lower);
            }
        } else if !buf.is_empty() {
            if buf.len() >= 2 {
                on_token(buf.as_str());
            }
            buf.clear();
        }
    }
    if buf.len() >= 2 {
        on_token(buf.as_str());
    }
    buf.clear();
}

pub fn tokenize_query(text: &str) -> Vec<String> {
    let all = tokenize(text);
    let filtered: Vec<String> = all
        .iter()
        .filter(|t| !STOP_WORDS.contains(&t.as_str()))
        .cloned()
        .collect();
    if filtered.is_empty() {
        all
    } else {
        filtered
    }
}

fn fnv1a_hash(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Computes a deterministic, L2-normalized 128-dimensional local semantic embedding vector
/// combining concept-cluster dimensions, signed token feature hashing, and character trigrams.
pub fn embed_text(text: &str) -> Vec<f32> {
    let mut vec = vec![0.0f32; EMBEDDING_DIM];
    let tokens = tokenize(text);
    if tokens.is_empty() {
        return vec;
    }

    for token in &tokens {
        if STOP_WORDS.contains(&token.as_str()) {
            continue;
        }
        // Signed token projection into dimensions 16..128.
        let h1 = fnv1a_hash(token.as_bytes());
        let dim = 16 + ((h1 as usize) % (EMBEDDING_DIM - 16));
        let sign = if (h1 >> 63) == 0 { 1.0f32 } else { -1.0f32 };
        vec[dim] += sign * 1.4;

        // Character 3-grams for morphological tolerance (e.g. async/asynchronous, encrypt/encrypted).
        let bytes = token.as_bytes();
        if bytes.len() >= 3 {
            for win in bytes.windows(3) {
                let hg = fnv1a_hash(win);
                let gdim = 16 + ((hg as usize) % (EMBEDDING_DIM - 16));
                let gsign = if (hg >> 63) == 0 { 1.0f32 } else { -1.0f32 };
                vec[gdim] += gsign * 0.35;
            }
        }

        // Concept cluster projection into dedicated semantic dimensions 0..16.
        for (cluster_idx, keywords) in CONCEPT_CLUSTERS.iter().enumerate() {
            if keywords
                .iter()
                .any(|kw| token == kw || (token.len() >= 4 && kw.starts_with(token.as_str())))
            {
                vec[cluster_idx % 16] += 2.2;
            }
        }
    }

    // L2 normalize so cosine similarity is an exact dot product in [-1, 1].
    let norm: f32 = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-8 {
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb: f32 = b.iter().map(|y| y * y).sum::<f32>().sqrt();
    if na <= 1e-8 || nb <= 1e-8 {
        0.0
    } else {
        (dot / (na * nb)).clamp(-1.0, 1.0)
    }
}

/// Parsed UTC temporal window extracted from natural-language queries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemporalParseResult {
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub matched_phrase: Option<String>,
    pub cleaned_query: String,
}

/// Returns the most recent occurrence of `target_weekday` strictly before `now`'s UTC date.
pub fn most_recent_weekday_before(now: DateTime<Utc>, target_weekday: Weekday) -> DateTime<Utc> {
    let today = now.date_naive();
    let today_num = today.weekday().num_days_from_monday() as i64;
    let target_num = target_weekday.num_days_from_monday() as i64;
    let mut delta = (today_num - target_num).rem_euclid(7);
    if delta == 0 {
        delta = 7;
    }
    let date = today - Duration::days(delta);
    Utc.from_utc_datetime(&date.and_time(NaiveTime::MIN))
}

fn relative_duration_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:last|past)\s+(\d+)\s+(minute|minutes|min|hour|hours|hr|day|days|week|weeks)\b")
            .expect("valid relative duration regex")
    })
}

fn last_weekday_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:last|on)\s+(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b")
            .expect("valid weekday regex")
    })
}

/// Parses conversational temporal expressions (`"last Tuesday"`, `"last week"`, `"today"`,
/// `"yesterday"`, `"last month"`, `"last 3 days"`) into explicit UTC date windows.
pub fn parse_temporal_window(query: &str, now: DateTime<Utc>) -> TemporalParseResult {
    let today_start = Utc.from_utc_datetime(&now.date_naive().and_time(NaiveTime::MIN));

    // 1. `last <weekday>` (e.g. "last Tuesday")
    if let Some(caps) = last_weekday_regex().captures(query) {
        let full = caps[0].to_string();
        let weekday = match caps[1].to_ascii_lowercase().as_str() {
            "monday" => Weekday::Mon,
            "tuesday" => Weekday::Tue,
            "wednesday" => Weekday::Wed,
            "thursday" => Weekday::Thu,
            "friday" => Weekday::Fri,
            "saturday" => Weekday::Sat,
            _ => Weekday::Sun,
        };
        let day_start = most_recent_weekday_before(now, weekday);
        let day_end = day_start + Duration::days(1);
        let cleaned = strip_phrase(query, &full);
        return TemporalParseResult {
            since: Some(day_start),
            until: Some(day_end),
            matched_phrase: Some(full),
            cleaned_query: cleaned,
        };
    }

    // 2. `last N minutes/hours/days/weeks`
    if let Some(caps) = relative_duration_regex().captures(query) {
        let full = caps[0].to_string();
        let amount: i64 = caps[1].parse().unwrap_or(1).max(1);
        let unit = caps[2].to_ascii_lowercase();
        let dur = match unit.as_str() {
            "minute" | "minutes" | "min" => Duration::minutes(amount),
            "hour" | "hours" | "hr" => Duration::hours(amount),
            "week" | "weeks" => Duration::days(amount * 7),
            _ => Duration::days(amount),
        };
        return TemporalParseResult {
            since: Some(now - dur),
            until: Some(now),
            matched_phrase: Some(full.clone()),
            cleaned_query: strip_phrase(query, &full),
        };
    }

    // 3. Named relative ranges
    let named_patterns: [(&str, DateTime<Utc>, DateTime<Utc>); 6] = [
        ("last month", now - Duration::days(31), now),
        ("past month", now - Duration::days(31), now),
        ("last week", now - Duration::days(7), now),
        ("past week", now - Duration::days(7), now),
        ("yesterday", today_start - Duration::days(1), today_start),
        ("today", today_start, now),
    ];

    let lower = query.to_ascii_lowercase();
    for (phrase, since, until) in named_patterns {
        if let Some(pos) = lower.find(phrase) {
            let matched = query[pos..pos + phrase.len()].to_string();
            return TemporalParseResult {
                since: Some(since),
                until: Some(until),
                matched_phrase: Some(matched.clone()),
                cleaned_query: strip_phrase(query, &matched),
            };
        }
    }

    TemporalParseResult {
        since: None,
        until: None,
        matched_phrase: None,
        cleaned_query: query.trim().to_string(),
    }
}

fn strip_phrase(query: &str, phrase: &str) -> String {
    let replaced = query.replacen(phrase, " ", 1);
    replaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Parameters for hybrid BM25 + 128-dim semantic vector search.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchQuery {
    pub query: String,
    #[serde(default)]
    pub source_type: Option<SourceType>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub since: Option<DateTime<Utc>>,
    #[serde(default)]
    pub until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Single ranked search match with provenance metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub citation_index: usize,
    pub score: f64,
    pub bm25_score: f64,
    pub vector_score: f64,
    pub matched_snippet: String,
    pub record: MemoryRecord,
}

/// Complete response from `search_memories`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub query: String,
    pub effective_query: String,
    pub temporal_filter: TemporalParseResult,
    pub total_candidates: usize,
    pub took_ms: f64,
    pub hits: Vec<SearchHit>,
}

/// Runs hybrid BM25 lexical + 128-dim cosine semantic Reciprocal Rank Fusion (RRF) search
/// over encrypted-in-RAM memory records.
pub fn search_memories(
    records: &[MemoryRecord],
    params: &SearchQuery,
    now: DateTime<Utc>,
) -> SearchResponse {
    let started = Instant::now();
    let temporal = parse_temporal_window(&params.query, now);
    let since = params.since.or(temporal.since);
    let until = params.until.or(temporal.until);
    let limit = params.limit.unwrap_or(10).clamp(1, 100);

    let effective_query = if temporal.cleaned_query.trim().is_empty() {
        params.query.trim().to_string()
    } else {
        temporal.cleaned_query.clone()
    };

    // Apply metadata and temporal filters first.
    let candidates: Vec<&MemoryRecord> = records
        .iter()
        .filter(|rec| {
            if let Some(st) = params.source_type {
                if rec.source_type != st {
                    return false;
                }
            }
            if let Some(ref app_filter) = params.app_name {
                let needle = app_filter.trim().to_ascii_lowercase();
                if !needle.is_empty() && !rec.app_name.to_ascii_lowercase().contains(&needle) {
                    return false;
                }
            }
            if let Some(s) = since {
                if rec.timestamp < s {
                    return false;
                }
            }
            if let Some(u) = until {
                if rec.timestamp > u {
                    return false;
                }
            }
            true
        })
        .collect();

    let total_candidates = candidates.len();
    if candidates.is_empty() {
        return SearchResponse {
            query: params.query.clone(),
            effective_query,
            temporal_filter: temporal,
            total_candidates: 0,
            took_ms: elapsed_ms(started),
            hits: Vec::new(),
        };
    }

    let query_terms = tokenize_query(&effective_query);
    if query_terms.is_empty() {
        // Pure temporal / filter browse: return newest matches first.
        let mut sorted = candidates;
        sorted.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
        let hits = sorted
            .into_iter()
            .take(limit)
            .enumerate()
            .map(|(idx, rec)| SearchHit {
                citation_index: idx + 1,
                score: 1.0,
                bm25_score: 0.0,
                vector_score: 0.0,
                matched_snippet: extract_snippet(&rec.content, &[]),
                record: rec.clone(),
            })
            .collect();

        return SearchResponse {
            query: params.query.clone(),
            effective_query,
            temporal_filter: temporal,
            total_candidates,
            took_ms: elapsed_ms(started),
            hits,
        };
    }

    // 1. Prepare corpus statistics for BM25 (k1 = 1.5, b = 0.75) using a zero-allocation
    // streaming tokenizer that tracks exact document lengths, title matches, and query-term counts.
    let mut unique_qterms: Vec<&str> = Vec::with_capacity(query_terms.len());
    let mut qterm_slot: HashMap<&str, usize> = HashMap::with_capacity(query_terms.len());
    for qt in &query_terms {
        if !qterm_slot.contains_key(qt.as_str()) {
            let slot = unique_qterms.len();
            unique_qterms.push(qt.as_str());
            qterm_slot.insert(qt.as_str(), slot);
        }
    }
    let q_count = unique_qterms.len();
    let n_cands = candidates.len();

    let mut doc_lens = vec![0usize; n_cands];
    let mut doc_tf = vec![0u32; n_cands * q_count];
    let mut doc_in_title = vec![false; n_cands * q_count];
    let mut df = vec![0usize; q_count];
    let mut total_len = 0usize;
    let mut term_buf = String::with_capacity(64);

    for (idx, rec) in candidates.iter().enumerate() {
        let base = idx * q_count;
        let mut dl = 0usize;

        let mut scan_field = |field: &str, is_title: bool| {
            scan_tokens(field, &mut term_buf, |tok| {
                dl += 1;
                if let Some(&slot) = qterm_slot.get(tok) {
                    let cell = base + slot;
                    if doc_tf[cell] == 0 {
                        df[slot] += 1;
                    }
                    doc_tf[cell] = doc_tf[cell].saturating_add(1);
                    if is_title {
                        doc_in_title[cell] = true;
                    }
                }
            });
        };

        scan_field(&rec.title, true);
        scan_field(&rec.window_title, true);
        scan_field(&rec.app_name, false);
        for tag in &rec.tags {
            scan_field(tag, false);
        }
        scan_field(&rec.content, false);

        doc_lens[idx] = dl;
        total_len += dl;
    }

    let n_docs = n_cands as f64;
    let avgdl = (total_len as f64 / n_docs).max(1.0);
    let k1 = 1.5f64;
    let b = 0.75f64;

    // 2. Compute BM25 scores and 128-dim cosine similarity scores.
    let q_embedding = embed_text(&effective_query);
    let mut bm25_scores = vec![0.0f64; n_cands];
    let mut vec_scores = vec![0.0f64; n_cands];

    for (idx, rec) in candidates.iter().enumerate() {
        let base = idx * q_count;
        let dl = doc_lens[idx] as f64;

        let mut score = 0.0f64;
        for qterm in &query_terms {
            let slot = qterm_slot[qterm.as_str()];
            let tf = f64::from(doc_tf[base + slot]);
            if tf <= 0.0 {
                continue;
            }
            let doc_freq = df[slot] as f64;
            let idf = ((n_docs - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0).ln();
            let norm_tf = (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avgdl)));
            let title_boost = if doc_in_title[base + slot] { 1.6 } else { 1.0 };
            score += idf * norm_tf * title_boost;
        }
        bm25_scores[idx] = score;

        let sim = if rec.embedding.len() == EMBEDDING_DIM {
            cosine_similarity(&q_embedding, &rec.embedding)
        } else {
            let computed = embed_text(&format!("{} {}", rec.title, rec.content));
            cosine_similarity(&q_embedding, &computed)
        };
        vec_scores[idx] = f64::from(sim.max(0.0));
    }

    // 3. Rank independently by BM25 and vector similarity, then fuse with Reciprocal Rank Fusion.
    let mut bm25_order: Vec<usize> = (0..candidates.len()).collect();
    bm25_order.sort_by(|&a, &b| {
        bm25_scores[b]
            .total_cmp(&bm25_scores[a])
            .then_with(|| candidates[b].timestamp.cmp(&candidates[a].timestamp))
    });

    let mut vec_order: Vec<usize> = (0..candidates.len()).collect();
    vec_order.sort_by(|&a, &b| {
        vec_scores[b]
            .total_cmp(&vec_scores[a])
            .then_with(|| candidates[b].timestamp.cmp(&candidates[a].timestamp))
    });

    let mut bm25_rank = vec![candidates.len() + 1; candidates.len()];
    for (rank, &doc_idx) in bm25_order.iter().enumerate() {
        bm25_rank[doc_idx] = rank + 1;
    }

    let mut vec_rank = vec![candidates.len() + 1; candidates.len()];
    for (rank, &doc_idx) in vec_order.iter().enumerate() {
        vec_rank[doc_idx] = rank + 1;
    }

    let rrf_k = 60.0f64;
    let mut fused: Vec<(usize, f64)> = (0..candidates.len())
        .filter_map(|idx| {
            let has_bm25 = bm25_scores[idx] > 0.0;
            let has_vec = vec_scores[idx] >= 0.08;
            if !has_bm25 && !has_vec {
                return None;
            }
            let rrf_bm25 = if has_bm25 {
                1.0 / (rrf_k + bm25_rank[idx] as f64)
            } else {
                0.0
            };
            let rrf_vec = if has_vec {
                1.0 / (rrf_k + vec_rank[idx] as f64)
            } else {
                0.0
            };
            // Combine RRF rank fusion with a small tie-breaking magnitude bonus.
            let combined = rrf_bm25 + rrf_vec + (bm25_scores[idx].min(10.0) * 1e-4) + (vec_scores[idx] * 1e-3);
            Some((idx, combined))
        })
        .collect();

    fused.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| candidates[b.0].timestamp.cmp(&candidates[a.0].timestamp))
    });

    let hits = fused
        .into_iter()
        .take(limit)
        .enumerate()
        .map(|(pos, (idx, score))| {
            let rec = candidates[idx];
            SearchHit {
                citation_index: pos + 1,
                score: (score * 10_000.0).round() / 10_000.0,
                bm25_score: (bm25_scores[idx] * 1_000.0).round() / 1_000.0,
                vector_score: (vec_scores[idx] * 1_000.0).round() / 1_000.0,
                matched_snippet: extract_snippet(&rec.content, &query_terms),
                record: rec.clone(),
            }
        })
        .collect();

    SearchResponse {
        query: params.query.clone(),
        effective_query,
        temporal_filter: temporal,
        total_candidates,
        took_ms: elapsed_ms(started),
        hits,
    }
}

fn elapsed_ms(started: Instant) -> f64 {
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    (ms * 100.0).round() / 100.0
}

fn extract_snippet(content: &str, query_terms: &[String]) -> String {
    let single_line = content.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.chars().count() <= 210 {
        return single_line;
    }

    let lower = single_line.to_ascii_lowercase();
    let best_byte_pos = query_terms
        .iter()
        .filter_map(|term| lower.find(term.as_str()))
        .min()
        .unwrap_or(0);

    // Convert byte offset safely to char boundaries.
    let prefix_chars = single_line[..best_byte_pos].chars().count();
    let start_char = prefix_chars.saturating_sub(50);
    let snippet: String = single_line.chars().skip(start_char).take(200).collect();

    if start_char > 0 {
        format!("...{snippet}...")
    } else {
        format!("{snippet}...")
    }
}

/// Emits valid SQLite FTS5 + `sqlite-vec` (`vec0`) schema DDL and snapshot `INSERT` rows
/// for interoperability with standard SQLite tooling.
///
/// When `include_vec0` is `true`, emits `CREATE VIRTUAL TABLE IF NOT EXISTS memories_vec USING vec0(memory_id INTEGER PRIMARY KEY, embedding float[128])`
/// and vector `INSERT` statements alongside the FTS5 virtual table and triggers.
/// Pass `include_vec0 = false` for stock SQLite runtimes (such as `node:sqlite`) without the `sqlite-vec` extension loaded.
pub fn export_sqlite_sql(records: &[MemoryRecord], include_vec0: bool) -> String {
    let mut sql = String::with_capacity(4096 + records.len() * 512);
    sql.push_str("-- Sovereign Memory SQLite FTS5 + sqlite-vec (vec0) Snapshot Export\n");
    sql.push_str("BEGIN TRANSACTION;\n\n");

    sql.push_str(
        "CREATE TABLE IF NOT EXISTS memories (\n\
         \x20\x20\x20\x20rowid INTEGER PRIMARY KEY AUTOINCREMENT,\n\
         \x20\x20\x20\x20id TEXT NOT NULL UNIQUE,\n\
         \x20\x20\x20\x20source_type TEXT NOT NULL,\n\
         \x20\x20\x20\x20timestamp TEXT NOT NULL,\n\
         \x20\x20\x20\x20app_name TEXT NOT NULL,\n\
         \x20\x20\x20\x20window_title TEXT NOT NULL,\n\
         \x20\x20\x20\x20title TEXT NOT NULL,\n\
         \x20\x20\x20\x20content TEXT NOT NULL,\n\
         \x20\x20\x20\x20source_path TEXT,\n\
         \x20\x20\x20\x20line_anchor TEXT,\n\
         \x20\x20\x20\x20content_hash TEXT NOT NULL,\n\
         \x20\x20\x20\x20dhash INTEGER,\n\
         \x20\x20\x20\x20tags_json TEXT NOT NULL DEFAULT '[]',\n\
         \x20\x20\x20\x20redactions_applied INTEGER NOT NULL DEFAULT 0\n\
         );\n\n",
    );

    sql.push_str(
        "CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(\n\
         \x20\x20\x20\x20title,\n\
         \x20\x20\x20\x20content,\n\
         \x20\x20\x20\x20app_name,\n\
         \x20\x20\x20\x20window_title,\n\
         \x20\x20\x20\x20content='memories',\n\
         \x20\x20\x20\x20content_rowid='rowid',\n\
         \x20\x20\x20\x20tokenize='porter unicode61'\n\
         );\n\n",
    );

    sql.push_str(
        "CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN\n\
         \x20\x20\x20\x20INSERT INTO memories_fts(rowid, title, content, app_name, window_title)\n\
         \x20\x20\x20\x20VALUES (new.rowid, new.title, new.content, new.app_name, new.window_title);\n\
         END;\n\n",
    );

    sql.push_str(
        "CREATE TABLE IF NOT EXISTS memory_embeddings (\n\
         \x20\x20\x20\x20memory_id INTEGER PRIMARY KEY REFERENCES memories(rowid) ON DELETE CASCADE,\n\
         \x20\x20\x20\x20dims INTEGER NOT NULL DEFAULT 128,\n\
         \x20\x20\x20\x20embedding_json TEXT NOT NULL\n\
         );\n\n",
    );

    if include_vec0 {
        sql.push_str(
            "CREATE VIRTUAL TABLE IF NOT EXISTS memories_vec USING vec0(\n\
             \x20\x20\x20\x20memory_id INTEGER PRIMARY KEY,\n\
             \x20\x20\x20\x20embedding float[128]\n\
             );\n\n",
        );
    }

    for (idx, rec) in records.iter().enumerate() {
        let rowid = idx + 1;
        let tags_json = serde_json::to_string(&rec.tags).unwrap_or_else(|_| "[]".to_string());
        let emb = if rec.embedding.len() == EMBEDDING_DIM {
            rec.embedding.clone()
        } else {
            embed_text(&format!("{} {}", rec.title, rec.content))
        };
        let emb_json = format!(
            "[{}]",
            emb.iter()
                .map(|v| format!("{v:.6}"))
                .collect::<Vec<_>>()
                .join(",")
        );

        let source_path_sql = rec
            .source_path
            .as_deref()
            .map(sql_quote)
            .unwrap_or_else(|| "NULL".to_string());
        let line_anchor_sql = rec
            .line_anchor
            .as_deref()
            .map(sql_quote)
            .unwrap_or_else(|| "NULL".to_string());
        let dhash_sql = rec
            .dhash
            .map(|h| (h as i64).to_string())
            .unwrap_or_else(|| "NULL".to_string());

        sql.push_str(&format!(
            "INSERT OR REPLACE INTO memories (rowid, id, source_type, timestamp, app_name, window_title, title, content, source_path, line_anchor, content_hash, dhash, tags_json, redactions_applied) VALUES ({rowid}, {}, {}, {}, {}, {}, {}, {}, {source_path_sql}, {line_anchor_sql}, {}, {dhash_sql}, {}, {});\n",
            sql_quote(&rec.id),
            sql_quote(rec.source_type.as_str()),
            sql_quote(&rec.timestamp.to_rfc3339()),
            sql_quote(&rec.app_name),
            sql_quote(&rec.window_title),
            sql_quote(&rec.title),
            sql_quote(&rec.content),
            sql_quote(&rec.content_hash),
            sql_quote(&tags_json),
            rec.redactions_applied
        ));

        sql.push_str(&format!(
            "INSERT OR REPLACE INTO memory_embeddings (memory_id, dims, embedding_json) VALUES ({rowid}, {EMBEDDING_DIM}, {});\n",
            sql_quote(&emb_json)
        ));

        if include_vec0 {
            sql.push_str(&format!(
                "INSERT INTO memories_vec (memory_id, embedding) VALUES ({rowid}, {});\n",
                sql_quote(&emb_json)
            ));
        }
    }

    sql.push_str("\nCOMMIT;\n");
    sql
}

fn sql_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporal_parser_resolves_last_tuesday_and_relative_phrases() {
        // Wednesday 2026-11-25 15:00:00Z
        let now = Utc.with_ymd_and_hms(2026, 11, 25, 15, 0, 0).unwrap();

        let tue = parse_temporal_window("What was that Rust article I read last Tuesday about async?", now);
        assert_eq!(tue.matched_phrase.as_deref(), Some("last Tuesday"));
        assert_eq!(
            tue.since.unwrap().date_naive().to_string(),
            "2026-11-24"
        );
        assert_eq!(
            tue.until.unwrap().date_naive().to_string(),
            "2026-11-25"
        );
        assert!(!tue.cleaned_query.to_ascii_lowercase().contains("last tuesday"));

        let week = parse_temporal_window("invoice notes from last week", now);
        assert_eq!(week.since, Some(now - Duration::days(7)));
        assert_eq!(week.until, Some(now));

        let today = parse_temporal_window("git commits today", now);
        assert_eq!(today.since.unwrap().date_naive().to_string(), "2026-11-25");

        let month = parse_temporal_window("Q4 roadmap last month", now);
        assert_eq!(month.since, Some(now - Duration::days(31)));
    }

    #[test]
    fn hybrid_bm25_and_vector_rrf_ranks_exact_and_semantic_matches() {
        let now = Utc.with_ymd_and_hms(2026, 11, 25, 15, 0, 0).unwrap();
        let last_tue = most_recent_weekday_before(now, Weekday::Tue) + Duration::hours(14);

        let mut r1 = MemoryRecord::new(
            SourceType::ScreenOcr,
            last_tue,
            "Firefox",
            "Async Rust Internals",
            "Async Rust Internals: Pin, Poll, and Tokio",
            "Deep dive into Tokio work-stealing async schedulers and Pin<Box<T>> futures.",
            None,
            None,
            vec!["rust".to_string()],
        );
        r1.embedding = embed_text(&format!("{} {}", r1.title, r1.content));

        let mut r2 = MemoryRecord::new(
            SourceType::MeetingTranscript,
            now - Duration::days(2),
            "WhisperFlow",
            "Q4 Planning",
            "Q4 Deadline Review",
            "Confirmed November 30 freeze deadline for release v1.0.",
            None,
            None,
            vec!["meeting".to_string()],
        );
        r2.embedding = embed_text(&format!("{} {}", r2.title, r2.content));

        let resp = search_memories(
            &[r1.clone(), r2],
            &SearchQuery {
                query: "What was that Rust article I read last Tuesday about async?".to_string(),
                ..Default::default()
            },
            now,
        );

        assert_eq!(resp.hits.len(), 1);
        assert_eq!(resp.hits[0].record.id, r1.id);
        assert!(resp.hits[0].bm25_score > 0.0);
        assert!(resp.hits[0].vector_score > 0.2);
    }

    #[test]
    fn export_sqlite_sql_contains_fts5_and_vec0_ddl() {
        let now = Utc::now();
        let mut rec = MemoryRecord::new(
            SourceType::Document,
            now,
            "Local Docs",
            "notes.md",
            "Async Rust Note",
            "Pin and Poll semantics with single quote 'escaping' test.",
            Some("notes.md".to_string()),
            Some("L1-L5".to_string()),
            vec!["rust".to_string()],
        );
        rec.embedding = embed_text(&rec.content);

        let full_sql = export_sqlite_sql(&[rec.clone()], true);
        assert!(full_sql.contains("CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5"));
        assert!(full_sql.contains("CREATE VIRTUAL TABLE IF NOT EXISTS memories_vec USING vec0"));
        assert!(full_sql.contains("embedding float[128]"));
        assert!(full_sql.contains("''escaping''"));

        let compat_sql = export_sqlite_sql(&[rec], false);
        assert!(compat_sql.contains("memories_fts USING fts5"));
        assert!(!compat_sql.contains("USING vec0"));
    }
}
