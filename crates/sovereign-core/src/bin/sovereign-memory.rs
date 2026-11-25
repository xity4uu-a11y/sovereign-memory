use chrono::Utc;
use clap::{Parser, Subcommand};
use sovereign_core::ai_qa::{answer_memory_question, AskRequest, DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL};
use sovereign_core::bench::{run_benchmark, BenchmarkConfig};
use sovereign_core::capture::{
    capture_screen_to_file, detect_active_window, probe_environment, process_captured_frame,
    run_capture_loop, run_tesseract_ocr, CaptureLoopConfig, CaptureOutcome, FrameDeduplicator,
    DEFAULT_DHASH_THRESHOLD,
};
use sovereign_core::crypto::KdfParams;
use sovereign_core::index::{export_sqlite_sql, search_memories, SearchQuery};
use sovereign_core::ingestors::{
    ingest_browser_bookmarks, ingest_directory, ingest_git_repo, ingest_meeting_transcript,
    ingest_terminal_history,
};
use sovereign_core::models::SourceType;
use sovereign_core::plugins::load_and_validate_plugins;
use sovereign_core::server::{serve_loopback, serve_loopback_with_shutdown, AppState};
use sovereign_core::vault::Vault;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::sync::{watch, RwLock};

#[derive(Parser)]
#[command(
    name = "sovereign-memory",
    version = sovereign_core::VERSION,
    about = "Encrypted, 100% local open-source digital memory and timeline search (zero cloud)."
)]
struct Cli {
    /// Path to the encrypted `.smem` vault file (default: ~/.sovereign-memory/vault.smem).
    #[arg(long, global = true)]
    vault: Option<PathBuf>,

    /// Vault passphrase (or set SOVEREIGN_MEMORY_PASSPHRASE in environment).
    #[arg(long, global = true)]
    passphrase: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new Argon2id + AES-256-GCM encrypted `.smem` vault.
    Init {
        /// Seed 24 realistic multi-source sample memories (zero real secrets).
        #[arg(long)]
        seed_demo: bool,
        /// Overwrite an existing vault file if present.
        #[arg(long)]
        force: bool,
    },
    /// Start continuous local screen capture with pre-capture PrivacyGuard, dHash dedup, OCR, and Ctrl+C shutdown.
    Start {
        /// Seconds between capture cycles (minimum 1).
        #[arg(long, default_value_t = 5)]
        interval: u64,
        /// Stop cleanly after N capture cycles (runs continuously until Ctrl+C if omitted).
        #[arg(long)]
        max_frames: Option<usize>,
        /// Tesseract OCR language pack (default: eng).
        #[arg(long, default_value = "eng")]
        lang: String,
        /// Maximum 64-bit dHash Hamming distance treated as an unchanged frame.
        #[arg(long, default_value_t = DEFAULT_DHASH_THRESHOLD)]
        dhash_threshold: u32,
        /// Also launch the loopback-only HTTP daemon sharing the live vault.
        #[arg(long)]
        serve: bool,
        /// Loopback listen address when `--serve` is enabled.
        #[arg(long, default_value = "127.0.0.1:8742")]
        addr: SocketAddr,
        /// Directory containing community plugin JSON manifests (when `--serve` is enabled).
        #[arg(long, default_value = "plugins")]
        plugins_dir: PathBuf,
    },
    /// Capture the active screen once (with PrivacyGuard blocklist, dHash dedup, and local Tesseract OCR).
    CaptureOnce {
        /// Tesseract language pack (default: eng).
        #[arg(long, default_value = "eng")]
        lang: String,
        /// Optional synthetic app override (useful for headless testing).
        #[arg(long)]
        app: Option<String>,
        /// Optional synthetic window title override.
        #[arg(long)]
        window: Option<String>,
        /// Optional OCR text override when testing without local Tesseract/GUI.
        #[arg(long)]
        text_override: Option<String>,
    },
    /// Ingest local documents, code, bookmarks JSON, terminal history, or opt-in meeting transcripts.
    Ingest {
        /// File or directory path to ingest.
        path: PathBuf,
        /// Source parser: auto, document, bookmarks, terminal, meeting.
        #[arg(long = "type", default_value = "auto")]
        source_kind: String,
        /// Explicit opt-in consent required for audio/meeting transcripts.
        #[arg(long)]
        audio_consent: bool,
    },
    /// Ingest local Git commit history and touched files from a repository.
    IngestGit {
        /// Path to the local Git repository.
        repo: PathBuf,
        /// Maximum number of recent commits to index.
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Hybrid BM25 + 128-dim semantic vector RRF search with natural-language temporal filters.
    Search {
        /// Search query (supports phrases like "last Tuesday", "last week", "today").
        query: String,
        /// Filter by source type (screen_ocr, document, git_commit, bookmark, terminal, meeting).
        #[arg(long)]
        source: Option<String>,
        /// Filter by app name substring.
        #[arg(long)]
        app: Option<String>,
        /// Maximum results to return.
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Ask a natural-language question answered strictly from local memories (Ollama + offline fallback).
    Ask {
        /// Natural-language question about your memories.
        question: String,
        /// Local Ollama model name.
        #[arg(long, default_value = DEFAULT_OLLAMA_MODEL)]
        model: String,
        /// Strictly loopback Ollama base URL.
        #[arg(long, default_value = DEFAULT_OLLAMA_URL)]
        ollama_url: String,
        /// Force deterministic offline extractive synthesis without querying Ollama.
        #[arg(long)]
        offline: bool,
        /// Maximum supporting memories to cite.
        #[arg(long, default_value_t = 5)]
        limit: usize,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Browse chronological memories from the encrypted vault.
    Timeline {
        /// Filter by source type.
        #[arg(long)]
        source: Option<String>,
        /// Filter by app name.
        #[arg(long)]
        app: Option<String>,
        /// Maximum records to display.
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Panic forget: purge recent memories from RAM and atomically re-encrypt the vault.
    Forget {
        /// Delete all memories recorded in the last N minutes.
        #[arg(long, default_value_t = 30)]
        minutes: i64,
    },
    /// Export both `memories.json` and `sovereign_memory.sql` (FTS5 + sqlite-vec) to a directory.
    Export {
        /// Output directory where `memories.json` and `sovereign_memory.sql` will be written.
        #[arg(long)]
        out: PathBuf,
        /// Emit stock SQLite FTS5-only SQL (omitting vec0 virtual table).
        #[arg(long)]
        fts5_only: bool,
    },
    /// Export SQLite FTS5 + sqlite-vec (vec0) DDL and snapshot rows on demand.
    ExportSqlite {
        /// Write SQL output to a file path (prints to stdout if omitted).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Emit stock SQLite FTS5-only SQL (omitting vec0 virtual table for runtimes without sqlite-vec).
        #[arg(long)]
        fts5_only: bool,
    },
    /// Rotate master vault passphrase with a fresh Argon2id salt and AES-256-GCM nonce.
    RotateKey {
        /// New master passphrase (or set SOVEREIGN_MEMORY_NEW_PASSPHRASE in environment).
        #[arg(long)]
        new_passphrase: Option<String>,
    },
    /// Run reproducible local benchmarks (indexing, 100 hybrid queries, Argon2id/AES-256-GCM seal/unlock).
    Bench {
        /// Number of synthetic realistic memories to generate and benchmark.
        #[arg(long, default_value_t = 5_000)]
        memories: usize,
        /// Number of Hybrid BM25 + 128-dim Cosine RRF queries to time.
        #[arg(long, default_value_t = 100)]
        queries: usize,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Start the loopback-only HTTP daemon and minimalist Memory Studio UI.
    Serve {
        /// Loopback listen address (non-loopback addresses are refused).
        #[arg(long, default_value = "127.0.0.1:8742")]
        addr: SocketAddr,
        /// Initialize & seed 24 demo memories automatically when starting a fresh vault.
        #[arg(long)]
        seed_demo: bool,
        /// Directory containing community plugin JSON manifests.
        #[arg(long, default_value = "plugins")]
        plugins_dir: PathBuf,
    },
    /// Validate local community plugin manifests against strict local-only privacy rules.
    ValidatePlugins {
        /// Plugins directory to validate.
        #[arg(long, default_value = "plugins")]
        dir: PathBuf,
    },
    /// Print version, crypto profile, and local capture/OCR probe summary.
    Version,
}

fn default_vault_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".sovereign-memory").join("vault.smem")
}

fn resolve_passphrase(cli_pass: Option<&str>) -> Result<String, String> {
    if let Some(p) = cli_pass {
        if !p.is_empty() {
            return Ok(p.to_string());
        }
    }
    if let Ok(env_p) = std::env::var("SOVEREIGN_MEMORY_PASSPHRASE") {
        if !env_p.is_empty() {
            return Ok(env_p);
        }
    }
    Err(
        "vault passphrase required: pass --passphrase <value> or set SOVEREIGN_MEMORY_PASSPHRASE"
            .to_string(),
    )
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let vault_path = cli.vault.unwrap_or_else(default_vault_path);

    let result = run(cli.command, &vault_path, cli.passphrase.as_deref()).await;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cmd: Commands, vault_path: &Path, pass_opt: Option<&str>) -> Result<(), String> {
    match cmd {
        Commands::Version => {
            let caps = probe_environment();
            println!("sovereign-memory {}", sovereign_core::VERSION);
            println!("crypto: Argon2id + AES-256-GCM (AAD: sovereign-memory:v1)");
            println!("index:  BM25 + 128-dim semantic vector RRF (SQLite FTS5 + sqlite-vec export)");
            println!(
                "capture: os={} backend={} available={} tesseract={}",
                caps.os,
                caps.screen_capture_backend,
                caps.screen_capture_available,
                caps.tesseract_version.as_deref().unwrap_or("not-found")
            );
            println!("network: loopback-only (0 bytes sent to cloud)");
            Ok(())
        }
        Commands::ValidatePlugins { dir } => {
            let results = load_and_validate_plugins(&dir).map_err(|e| e.to_string())?;
            if results.is_empty() {
                return Err(format!("no plugin manifests found in {}", dir.display()));
            }
            let mut passed = 0usize;
            for res in &results {
                if res.valid {
                    passed += 1;
                    println!("PASS  {}", res.file_name);
                } else {
                    eprintln!("FAIL  {}: {}", res.file_name, res.errors.join("; "));
                }
            }
            println!("\nPlugin validation: {passed}/{} PASS", results.len());
            if passed == results.len() {
                Ok(())
            } else {
                Err(format!(
                    "{} plugin manifest(s) failed validation",
                    results.len() - passed
                ))
            }
        }
        Commands::Init { seed_demo, force } => {
            let pass = resolve_passphrase(pass_opt)?;
            let mut vault = Vault::init(vault_path, &pass, KdfParams::owasp_default(), force)
                .map_err(|e| e.to_string())?;
            let seeded = if seed_demo {
                vault.seed_demo_memories().map_err(|e| e.to_string())?
            } else {
                0
            };
            let stats = vault.stats().map_err(|e| e.to_string())?;
            println!("Initialized encrypted vault: {}", vault_path.display());
            println!(
                "Cipher: {} | KDF: {} | Memories: {} (seeded: {}) | Size: {} bytes",
                stats.encryption_cipher,
                stats.kdf_algorithm,
                stats.total_memories,
                seeded,
                stats.vault_size_bytes
            );
            Ok(())
        }
        Commands::Start {
            interval,
            max_frames,
            lang,
            dhash_threshold,
            serve,
            addr,
            plugins_dir,
        } => {
            let pass = resolve_passphrase(pass_opt)?;
            let vault = if vault_path.exists() {
                Vault::open(vault_path, &pass).map_err(|e| e.to_string())?
            } else {
                Vault::init(vault_path, &pass, KdfParams::owasp_default(), false)
                    .map_err(|e| e.to_string())?
            };

            let shared_vault = Arc::new(RwLock::new(vault));
            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let ctrl_tx = shutdown_tx.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = ctrl_tx.send(true);
            });

            let loop_cfg = CaptureLoopConfig {
                interval_secs: interval.max(1),
                max_frames,
                ocr_lang: lang,
                dhash_threshold,
            };

            println!(
                "Starting Sovereign Memory capture loop (vault={}, interval={}s, max_frames={}, serve={})",
                vault_path.display(),
                loop_cfg.interval_secs,
                max_frames
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unlimited".to_string()),
                serve
            );

            if serve {
                let state = AppState {
                    vault: Arc::clone(&shared_vault),
                    plugins_dir,
                    ollama_url: DEFAULT_OLLAMA_URL.to_string(),
                    kdf_params: KdfParams::owasp_default(),
                };
                let server_shutdown = shutdown_rx.clone();
                println!(
                    "Loopback Memory Studio daemon listening on http://{addr} (0 bytes sent to cloud)"
                );
                let server_handle =
                    tokio::spawn(serve_loopback_with_shutdown(addr, state, server_shutdown));

                let stats = run_capture_loop(Arc::clone(&shared_vault), loop_cfg, shutdown_rx).await;
                let _ = shutdown_tx.send(true);
                match server_handle.await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => return Err(err),
                    Err(join_err) => return Err(format!("server task failed: {join_err}")),
                }
                println!(
                    "Capture loop stopped cleanly: ticks={} captured={} skipped_static={} excluded_by_privacy={} skipped_paused={} errors={}",
                    stats.ticks,
                    stats.captured,
                    stats.skipped_static,
                    stats.excluded_by_privacy,
                    stats.skipped_paused,
                    stats.errors
                );
            } else {
                let stats = run_capture_loop(shared_vault, loop_cfg, shutdown_rx).await;
                println!(
                    "Capture loop stopped cleanly: ticks={} captured={} skipped_static={} excluded_by_privacy={} skipped_paused={} errors={}",
                    stats.ticks,
                    stats.captured,
                    stats.skipped_static,
                    stats.excluded_by_privacy,
                    stats.skipped_paused,
                    stats.errors
                );
            }
            Ok(())
        }
        Commands::CaptureOnce {
            lang,
            app,
            window,
            text_override,
        } => {
            let pass = resolve_passphrase(pass_opt)?;
            let mut vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let mut dedup = FrameDeduplicator::default();

            let (app_name, window_title, dhash, ocr_text, ocr_engine) =
                if let Some(text) = text_override {
                    (
                        app.unwrap_or_else(|| "Desktop".to_string()),
                        window.unwrap_or_else(|| "Capture Override".to_string()),
                        0x5073_6575_646f_0001u64,
                        text,
                        "override".to_string(),
                    )
                } else {
                    // Check active window against PrivacyGuard BEFORE capturing any pixel.
                    if let Some((active_app, active_win)) = detect_active_window() {
                        let check_app = app.as_deref().unwrap_or(&active_app);
                        let check_win = window.as_deref().unwrap_or(&active_win);
                        if let Some(reason) = vault
                            .privacy_guard()
                            .map_err(|e| e.to_string())?
                            .should_exclude(check_app, check_win, None)
                        {
                            println!(
                                "Dropped by PrivacyGuard before pixel capture: app='{check_app}' window='{check_win}' rule={}({})",
                                reason.rule_kind, reason.matched_rule
                            );
                            return Ok(());
                        }
                    }

                    let tmp_img = std::env::temp_dir().join(format!(
                        "sovereign-memory-capture-{}.bmp",
                        std::process::id()
                    ));
                    let artifact = capture_screen_to_file(&tmp_img).map_err(|e| e.to_string())?;
                    let ocr = run_tesseract_ocr(&artifact.image_path, &lang);
                    let _ = std::fs::remove_file(&artifact.image_path);
                    let (text, engine) = match ocr {
                        Ok(res) => (res.text, res.engine),
                        Err(err) => (
                            format!(
                                "[OCR unavailable locally: {err}] Window captured: {} — {}",
                                artifact.app_name, artifact.window_title
                            ),
                            "offline-metadata-fallback".to_string(),
                        ),
                    };
                    (
                        app.unwrap_or(artifact.app_name),
                        window.unwrap_or(artifact.window_title),
                        artifact.dhash,
                        text,
                        engine,
                    )
                };

            let outcome = {
                let guard = vault.privacy_guard().map_err(|e| e.to_string())?;
                process_captured_frame(
                    &app_name,
                    &window_title,
                    dhash,
                    &ocr_text,
                    &ocr_engine,
                    &mut dedup,
                    guard,
                )
            };

            match outcome {
                CaptureOutcome::Captured {
                    record,
                    dhash,
                    ocr_engine,
                    ..
                } => {
                    let (inserted, _) = vault.add_records(vec![*record]).map_err(|e| e.to_string())?;
                    println!(
                        "Captured screen memory (inserted={inserted}, engine={ocr_engine}, dhash=0x{dhash:016x})"
                    );
                }
                CaptureOutcome::SkippedStatic {
                    hamming_distance,
                    threshold,
                    ..
                } => {
                    println!(
                        "Skipped unchanged frame (hamming={hamming_distance} <= threshold={threshold})"
                    );
                }
                CaptureOutcome::ExcludedByPrivacy {
                    app_name,
                    window_title,
                    reason,
                } => {
                    println!(
                        "Dropped by PrivacyGuard before OCR/indexing: app='{app_name}' window='{window_title}' rule={}({})",
                        reason.rule_kind, reason.matched_rule
                    );
                }
            }
            Ok(())
        }
        Commands::Ingest {
            path,
            source_kind,
            audio_consent,
        } => {
            let pass = resolve_passphrase(pass_opt)?;
            let mut vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let guard = vault.privacy_guard().map_err(|e| e.to_string())?.clone();

            let detected = if source_kind.eq_ignore_ascii_case("auto") {
                detect_ingest_kind(&path)
            } else {
                source_kind.to_ascii_lowercase()
            };

            let report = match detected.as_str() {
                "bookmarks" | "browser" | "browser_bookmark" => {
                    ingest_browser_bookmarks(&path, &guard)
                }
                "terminal" | "shell" | "terminal_cmd" => ingest_terminal_history(&path, &guard),
                "meeting" | "transcript" | "meeting_transcript" => {
                    ingest_meeting_transcript(&path, audio_consent, &guard)
                }
                _ => ingest_directory(&path, &guard),
            }
            .map_err(|e| e.to_string())?;

            let (inserted, skipped_vault) = vault
                .add_records(report.records)
                .map_err(|e| e.to_string())?;

            println!(
                "Ingested ({detected}) from {}: inserted={inserted}, files_scanned={}, excluded={}, duplicates={}, pii_redactions={}",
                path.display(),
                report.files_scanned,
                report.skipped_excluded,
                report.skipped_duplicates + skipped_vault,
                report.total_redactions
            );
            Ok(())
        }
        Commands::IngestGit { repo, limit } => {
            let pass = resolve_passphrase(pass_opt)?;
            let mut vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let guard = vault.privacy_guard().map_err(|e| e.to_string())?.clone();
            let report = ingest_git_repo(&repo, limit, &guard).map_err(|e| e.to_string())?;
            let (inserted, skipped) = vault
                .add_records(report.records)
                .map_err(|e| e.to_string())?;
            println!(
                "Ingested Git history from {}: inserted={inserted}, skipped={skipped}, pii_redactions={}",
                repo.display(),
                report.total_redactions
            );
            Ok(())
        }
        Commands::Search {
            query,
            source,
            app,
            limit,
            json,
        } => {
            let pass = resolve_passphrase(pass_opt)?;
            let vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let records = vault.records().map_err(|e| e.to_string())?;
            let source_type = source.as_deref().and_then(SourceType::from_str_flexible);
            let resp = search_memories(
                records,
                &SearchQuery {
                    query,
                    source_type,
                    app_name: app,
                    since: None,
                    until: None,
                    limit: Some(limit),
                },
                Utc::now(),
            );
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Search ({:.2}ms | {} candidates | {} hits | 0 bytes sent to cloud)",
                    resp.took_ms,
                    resp.total_candidates,
                    resp.hits.len()
                );
                if let Some(ref phrase) = resp.temporal_filter.matched_phrase {
                    println!("Temporal window parsed from '{phrase}'");
                }
                for hit in &resp.hits {
                    println!(
                        "\n[{}] {} (score={:.4} bm25={:.2} vec={:.2})",
                        hit.citation_index, hit.record.title, hit.score, hit.bm25_score, hit.vector_score
                    );
                    println!(
                        "    {} | {} | {}",
                        hit.record.timestamp.format("%Y-%m-%d %H:%M UTC"),
                        hit.record.app_name,
                        hit.record.source_type
                    );
                    println!("    {}", hit.matched_snippet);
                }
            }
            Ok(())
        }
        Commands::Ask {
            question,
            model,
            ollama_url,
            offline,
            limit,
            json,
        } => {
            let pass = resolve_passphrase(pass_opt)?;
            let vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let records = vault.records().map_err(|e| e.to_string())?.to_vec();
            let resp = answer_memory_question(
                &records,
                &AskRequest {
                    question,
                    model: Some(model),
                    ollama_url: Some(ollama_url),
                    use_ollama: !offline,
                    limit: Some(limit),
                    source_type: None,
                    app_name: None,
                },
                Utc::now(),
            )
            .await
            .map_err(|e| e.to_string())?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Engine: {} ({}) | {:.2}ms | cloud_bytes_sent={}\n",
                    resp.engine, resp.model, resp.took_ms, resp.cloud_bytes_sent
                );
                println!("{}\n", resp.answer);
                if !resp.citations.is_empty() {
                    println!("Citations:");
                    for c in &resp.citations {
                        println!(
                            "  [{}] {} | {} | {} | {}",
                            c.index,
                            c.timestamp.format("%Y-%m-%d %H:%M UTC"),
                            c.app_name,
                            c.source_type,
                            c.title
                        );
                    }
                }
            }
            Ok(())
        }
        Commands::Timeline {
            source,
            app,
            limit,
            json,
        } => {
            let pass = resolve_passphrase(pass_opt)?;
            let vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let source_type = source.as_deref().and_then(SourceType::from_str_flexible);
            let mut records: Vec<_> = vault
                .records()
                .map_err(|e| e.to_string())?
                .iter()
                .filter(|r| source_type.is_none_or(|st| r.source_type == st))
                .filter(|r| {
                    app.as_deref()
                        .is_none_or(|a| r.app_name.to_ascii_lowercase().contains(&a.to_ascii_lowercase()))
                })
                .cloned()
                .collect();
            records.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
            records.truncate(limit);

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&records).map_err(|e| e.to_string())?
                );
            } else {
                println!("Timeline ({} shown):", records.len());
                for rec in &records {
                    println!(
                        "  {}  [{:<18}]  {:<12}  {}",
                        rec.timestamp.format("%Y-%m-%d %H:%M"),
                        rec.source_type.as_str(),
                        rec.app_name,
                        rec.title
                    );
                }
            }
            Ok(())
        }
        Commands::Forget { minutes } => {
            let pass = resolve_passphrase(pass_opt)?;
            let mut vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let removed = vault.forget_recent(minutes).map_err(|e| e.to_string())?;
            println!(
                "Purged {removed} memory record(s) from the last {minutes} minute(s) and atomically re-encrypted {}",
                vault_path.display()
            );
            Ok(())
        }
        Commands::Export { out, fts5_only } => {
            let pass = resolve_passphrase(pass_opt)?;
            let vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let summary = vault
                .export_all(&out, !fts5_only)
                .map_err(|e| e.to_string())?;
            println!(
                "Exported {} memories to {} (0 cloud bytes sent):",
                summary.total_memories,
                summary.out_dir.display()
            );
            println!(
                "  JSON:   {} ({} bytes)",
                summary.json_path.display(),
                summary.json_bytes
            );
            println!(
                "  SQLite: {} ({} bytes, vec0={})",
                summary.sql_path.display(),
                summary.sql_bytes,
                summary.include_vec0
            );
            Ok(())
        }
        Commands::ExportSqlite { output, fts5_only } => {
            let pass = resolve_passphrase(pass_opt)?;
            let vault = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
            let records = vault.records().map_err(|e| e.to_string())?;
            let sql = export_sqlite_sql(records, !fts5_only);
            if let Some(out_path) = output {
                std::fs::write(&out_path, sql).map_err(|e| e.to_string())?;
                println!(
                    "Exported {} memories to {} (vec0={})",
                    records.len(),
                    out_path.display(),
                    !fts5_only
                );
            } else {
                print!("{sql}");
            }
            Ok(())
        }
        Commands::RotateKey { new_passphrase } => {
            let current_pass = resolve_passphrase(pass_opt)?;
            let next_pass = new_passphrase
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    std::env::var("SOVEREIGN_MEMORY_NEW_PASSPHRASE")
                        .ok()
                        .filter(|s| !s.is_empty())
                })
                .ok_or_else(|| {
                    "new passphrase required: pass --new-passphrase <value> or set SOVEREIGN_MEMORY_NEW_PASSPHRASE"
                        .to_string()
                })?;

            let mut vault = Vault::open(vault_path, &current_pass).map_err(|e| e.to_string())?;
            let new_salt_b64 = vault
                .rotate_passphrase(&next_pass, None)
                .map_err(|e| e.to_string())?;
            println!(
                "Rotated master passphrase and atomically re-encrypted {} (new_salt_b64={new_salt_b64})",
                vault_path.display()
            );
            Ok(())
        }
        Commands::Bench {
            memories,
            queries,
            json,
        } => {
            let report = run_benchmark(&BenchmarkConfig {
                memories,
                queries,
                kdf_params: KdfParams::owasp_default(),
            })?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Sovereign Memory v{} Benchmark ({}/{})",
                    report.version, report.os, report.arch
                );
                println!("------------------------------------------------------------");
                println!(
                    "Indexing ({} memories):    {:.2} ms ({:.2} docs/sec)",
                    report.memories_count, report.index_total_ms, report.index_docs_per_sec
                );
                println!(
                    "Hybrid Search ({} queries): p50={:.2} ms | p95={:.2} ms | avg={:.2} ms (min={:.2} ms, max={:.2} ms)",
                    report.queries_count,
                    report.query_p50_ms,
                    report.query_p95_ms,
                    report.query_avg_ms,
                    report.query_min_ms,
                    report.query_max_ms
                );
                println!(
                    "Vault Encrypt ({}):    {:.2} ms",
                    report.encryption_cipher, report.encrypt_ms
                );
                println!(
                    "Vault Decrypt ({}):    {:.2} ms",
                    report.kdf_algorithm, report.decrypt_ms
                );
                println!(
                    "Vault Disk Size:           {:.2} KB ({} bytes)",
                    report.vault_disk_kb, report.vault_disk_bytes
                );
                println!("Cloud Bytes Sent:          {}", report.cloud_bytes_sent);
            }
            Ok(())
        }
        Commands::Serve {
            addr,
            seed_demo,
            plugins_dir,
        } => {
            let vault = if let Ok(pass) = resolve_passphrase(pass_opt) {
                if vault_path.exists() {
                    let mut opened = Vault::open(vault_path, &pass).map_err(|e| e.to_string())?;
                    if seed_demo && opened.records().map(|r| r.is_empty()).unwrap_or(false) {
                        let _ = opened.seed_demo_memories();
                    }
                    opened
                } else {
                    let mut created = Vault::init(vault_path, &pass, KdfParams::owasp_default(), false)
                        .map_err(|e| e.to_string())?;
                    if seed_demo {
                        let _ = created.seed_demo_memories();
                    }
                    created
                }
            } else if seed_demo && !vault_path.exists() {
                let mut created = Vault::init(
                    vault_path,
                    "sovereign-demo-passphrase",
                    KdfParams::owasp_default(),
                    false,
                )
                .map_err(|e| e.to_string())?;
                let _ = created.seed_demo_memories();
                created
            } else {
                Vault::new_locked(vault_path)
            };

            println!(
                "Sovereign Memory daemon listening on http://{addr} (loopback only, 0 bytes sent to cloud)"
            );
            let state = AppState::new(vault, plugins_dir);
            serve_loopback(addr, state).await
        }
    }
}

fn detect_ingest_kind(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if name.contains("history") {
        "terminal".to_string()
    } else if name.contains("bookmark") {
        "bookmarks".to_string()
    } else if matches!(ext.as_str(), "vtt" | "srt") {
        "meeting".to_string()
    } else {
        "document".to_string()
    }
}
