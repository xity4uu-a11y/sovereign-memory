use crate::crypto::{self, KdfParams};
use crate::index::{embed_text, search_memories, SearchQuery};
use crate::models::{MemoryRecord, SourceType};
use crate::privacy::{PrivacyConfig, PrivacyGuard};
use crate::vault::VaultPayload;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::time::Instant;

/// Parameters for reproducible local performance benchmarking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkConfig {
    pub memories: usize,
    pub queries: usize,
    pub kdf_params: KdfParams,
}

impl Default for BenchmarkConfig {
    fn default() -> Self {
        Self {
            memories: 5_000,
            queries: 100,
            kdf_params: KdfParams::owasp_default(),
        }
    }
}

/// Measured wall-clock latency, throughput, and encrypted storage metrics from a live run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub memories_count: usize,
    pub queries_count: usize,
    pub index_total_ms: f64,
    pub index_docs_per_sec: f64,
    pub query_p50_ms: f64,
    pub query_p95_ms: f64,
    pub query_avg_ms: f64,
    pub query_min_ms: f64,
    pub query_max_ms: f64,
    pub total_hits_returned: usize,
    pub encrypt_ms: f64,
    pub decrypt_ms: f64,
    pub vault_disk_bytes: u64,
    pub vault_disk_kb: f64,
    pub encryption_cipher: String,
    pub kdf_algorithm: String,
    pub cloud_bytes_sent: u64,
}

const TOPICS: &[(&str, &str, SourceType, &str, &str)] = &[
    (
        "Firefox",
        "Async Rust Internals: Pin, Poll, and Tokio Work-Stealing",
        SourceType::ScreenOcr,
        "Exploring how self-referential Rust futures require Pin<Box<T>> across await yield points and how Tokio work-stealing queues balance tasks across worker threads.",
        "rust",
    ),
    (
        "Obsidian",
        "Client X Phase 2 Invoice and Milestone Billing Scope",
        SourceType::Document,
        "Prepared invoice draft INV-2026-041 covering local RAG indexing, privacy audit handoff, net-15 billing schedule, and portable SQLite FTS5 export.",
        "billing",
    ),
    (
        "VS Code",
        "crypto.rs - Argon2id and AES-256-GCM Header AAD",
        SourceType::CodeDiff,
        "Bound the 48-byte SMEM binary header and domain separator sovereign-memory:v1 into AES-256-GCM AAD so any salt or KDF bit-flip fails authentication.",
        "crypto",
    ),
    (
        "Git",
        "[sovereign-memory] refactor(index): streaming BM25 + 128d cosine RRF",
        SourceType::GitCommit,
        "Optimized BM25 lexical scoring with k1=1.5, b=0.75, 1.6x title boost, and Reciprocal Rank Fusion alongside 128-dimensional semantic vectors.",
        "search",
    ),
    (
        "Ghostty",
        "$ cargo test -p sovereign-core && cargo clippy --all-targets",
        SourceType::TerminalCmd,
        "Ran full pure-Rust unit tests, clippy warning audit, plugin manifest verification, and local sqlite-vec schema validation.",
        "terminal",
    ),
    (
        "WhisperFlow",
        "Q4 Launch & Architecture Review - Release Freeze",
        SourceType::MeetingTranscript,
        "Engineering lead confirmed Q4 deadline is November 30 for release freeze after Argon2id benchmark verification and security review.",
        "meeting",
    ),
    (
        "Firefox",
        "sqlite-vec Documentation - vec0 float[128] Virtual Tables",
        SourceType::BrowserBookmark,
        "Reference guide for combining SQLite FTS5 Porter stemmer full-text indexes with sqlite-vec vec0 float[128] local vector similarity tables.",
        "sqlite",
    ),
    (
        "VS Code",
        "privacy.rs - ISO/IEC 7812 Luhn Card and Token Scrubber",
        SourceType::CodeDiff,
        "Verified pre-index PII redaction strips Luhn-valid payment cards, SSNs, JWTs, Bearer tokens, and inline password assignments before encryption.",
        "privacy",
    ),
    (
        "Ghostty",
        "$ OLLAMA_HOST=127.0.0.1:11434 ollama run llama3.2",
        SourceType::TerminalCmd,
        "Verified local Ollama HTTP/1.1 loopback binding and deterministic offline extractive Q&A fallback with zero cloud egress.",
        "ollama",
    ),
    (
        "Obsidian",
        "Linux Wayland PipeWire and macOS ScreenCaptureKit Notes",
        SourceType::Document,
        "Design notes comparing grim, scrot, PipeWire portals, ScreenCaptureKit, and 64-bit dHash perceptual frame deduplication at Hamming threshold 4.",
        "capture",
    ),
];

const BENCH_QUERIES: &[&str] = &[
    "What was that Rust article I read last Tuesday about async?",
    "Where did I save that Client X invoice billing note?",
    "Argon2id AES-256-GCM header AAD encryption",
    "What did the meeting say about Q4 deadline?",
    "sqlite-vec vec0 float128 fts5 virtual table",
    "BM25 reciprocal rank fusion vector search optimization",
    "Luhn payment card and bearer token privacy redaction",
    "ollama loopback llama3.2 local inference last week",
    "dHash perceptual frame deduplication Wayland PipeWire",
    "cargo clippy test terminal commands today",
];

/// Runs a real, reproducible local benchmark measuring:
/// 1. Indexing throughput for `config.memories` memories (PII scrub + SHA-256 hash + 128-dim embedding)
/// 2. Latency percentiles across `config.queries` natural-language Hybrid BM25 + 128-dim Cosine RRF queries
/// 3. Full Argon2id + AES-256-GCM `.smem` vault seal (`encrypt_ms`), unlock (`decrypt_ms`), and disk size
pub fn run_benchmark(config: &BenchmarkConfig) -> Result<BenchmarkReport, String> {
    let n = config.memories.max(1);
    let q_runs = config.queries.max(1);
    let guard = PrivacyGuard::default();
    let now = Utc::now();

    // 1. Measure indexing N realistic memories in RAM.
    let idx_start = Instant::now();
    let mut records = Vec::with_capacity(n);
    for i in 0..n {
        let (app, base_title, source_type, base_body, tag) = TOPICS[i % TOPICS.len()];
        let age_minutes = ((i * 9) % (30 * 24 * 60)) as i64;
        let ts = now - Duration::minutes(age_minutes);
        let title = format!("{base_title} #{i}");
        let raw_content = format!(
            "{base_body} Iteration {i} recorded in local workspace segment {}.",
            i % 97
        );
        let scrubbed = guard.scrub_text(&raw_content);
        let mut rec = MemoryRecord::new(
            source_type,
            ts,
            app,
            &title,
            &title,
            scrubbed.cleaned,
            Some(format!("local/bench/{tag}/item_{i}.md")),
            Some(format!("L1-L{}", (i % 40) + 10)),
            vec![tag.to_string(), source_type.as_str().to_string()],
        );
        rec.redactions_applied = scrubbed.redactions;
        rec.embedding = embed_text(&format!("{} {} {}", rec.title, rec.app_name, rec.content));
        records.push(rec);
    }
    let index_total_ms = round2(idx_start.elapsed().as_secs_f64() * 1000.0);
    let index_secs = idx_start.elapsed().as_secs_f64().max(1e-6);
    let index_docs_per_sec = round2((n as f64) / index_secs);

    // 2. Measure `q_runs` Hybrid BM25 + 128-dim Cosine RRF queries.
    let mut query_latencies_ms = Vec::with_capacity(q_runs);
    let mut total_hits_returned = 0usize;
    for q_idx in 0..q_runs {
        let q_text = BENCH_QUERIES[q_idx % BENCH_QUERIES.len()];
        let q_start = Instant::now();
        let resp = search_memories(
            &records,
            &SearchQuery {
                query: q_text.to_string(),
                limit: Some(10),
                ..Default::default()
            },
            now,
        );
        query_latencies_ms.push(q_start.elapsed().as_secs_f64() * 1000.0);
        total_hits_returned += resp.hits.len();
    }

    query_latencies_ms.sort_by(|a, b| a.total_cmp(b));
    let query_min_ms = round2(query_latencies_ms[0]);
    let query_max_ms = round2(query_latencies_ms[query_latencies_ms.len() - 1]);
    let query_avg_ms = round2(
        query_latencies_ms.iter().sum::<f64>() / (query_latencies_ms.len() as f64),
    );
    let query_p50_ms = round2(percentile(&query_latencies_ms, 0.50));
    let query_p95_ms = round2(percentile(&query_latencies_ms, 0.95));

    // 3. Measure full Argon2id + AES-256-GCM vault seal, disk size, and unlock.
    let payload = VaultPayload {
        schema_version: 1,
        created_at: now,
        updated_at: now,
        privacy_config: PrivacyConfig::default(),
        records,
    };

    let tmp_vault = std::env::temp_dir().join(format!(
        "sovereign-memory-bench-{}-{}.smem",
        std::process::id(),
        n
    ));
    let passphrase = b"sovereign-memory-local-benchmark-passphrase";

    let enc_start = Instant::now();
    let mut plaintext = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let sealed = crypto::seal(&plaintext, passphrase, config.kdf_params)
        .map_err(|e| e.to_string())?;
    crypto::zero_bytes(&mut plaintext);
    fs::write(&tmp_vault, &sealed).map_err(|e| e.to_string())?;
    let encrypt_ms = round2(enc_start.elapsed().as_secs_f64() * 1000.0);

    let vault_disk_bytes = fs::metadata(&tmp_vault)
        .map(|m| m.len())
        .unwrap_or(sealed.len() as u64);
    let vault_disk_kb = round2((vault_disk_bytes as f64) / 1024.0);

    let dec_start = Instant::now();
    let raw_on_disk = fs::read(&tmp_vault).map_err(|e| e.to_string())?;
    let (mut opened_bytes, _key, _header) =
        crypto::open(&raw_on_disk, passphrase).map_err(|e| e.to_string())?;
    let reopened: VaultPayload =
        serde_json::from_slice(&opened_bytes).map_err(|e| e.to_string())?;
    crypto::zero_bytes(&mut opened_bytes);
    let decrypt_ms = round2(dec_start.elapsed().as_secs_f64() * 1000.0);

    let _ = fs::remove_file(&tmp_vault);

    if reopened.records.len() != n {
        return Err(format!(
            "benchmark integrity check failed: expected {n} decrypted records, got {}",
            reopened.records.len()
        ));
    }

    Ok(BenchmarkReport {
        version: crate::VERSION.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        memories_count: n,
        queries_count: q_runs,
        index_total_ms,
        index_docs_per_sec,
        query_p50_ms,
        query_p95_ms,
        query_avg_ms,
        query_min_ms,
        query_max_ms,
        total_hits_returned,
        encrypt_ms,
        decrypt_ms,
        vault_disk_bytes,
        vault_disk_kb,
        encryption_cipher: "AES-256-GCM".to_string(),
        kdf_algorithm: format!(
            "Argon2id (m={}KiB, t={}, p={})",
            config.kdf_params.m_cost_kib, config.kdf_params.t_cost, config.kdf_params.p_cost
        ),
        cloud_bytes_sent: 0,
    })
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn round2(val: f64) -> f64 {
    (val * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benchmark_runner_measures_index_search_and_encrypted_vault_roundtrip() {
        let report = run_benchmark(&BenchmarkConfig {
            memories: 60,
            queries: 10,
            kdf_params: KdfParams::fast_for_test(),
        })
        .expect("benchmark completes cleanly");

        assert_eq!(report.memories_count, 60);
        assert_eq!(report.queries_count, 10);
        assert_eq!(report.cloud_bytes_sent, 0);
        assert!(report.index_docs_per_sec > 0.0);
        assert!(report.query_p50_ms <= report.query_p95_ms);
        assert!(report.query_min_ms <= report.query_max_ms);
        assert!(report.total_hits_returned > 0);
        assert!(report.vault_disk_bytes > 48);
        assert!(report.vault_disk_kb > 0.0);
        assert!(report.encrypt_ms >= 0.0);
        assert!(report.decrypt_ms >= 0.0);
    }
}
