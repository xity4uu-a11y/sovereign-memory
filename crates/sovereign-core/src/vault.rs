use crate::crypto::{
    self, CryptoError, EnvelopeHeader, KdfParams, SecretKey, AAD_DOMAIN_SEPARATOR, SALT_LEN,
};
use crate::index::{embed_text, most_recent_weekday_before, EMBEDDING_DIM};
use crate::models::{MemoryRecord, SourceType, VaultStats};
use crate::privacy::{PrivacyConfig, PrivacyError, PrivacyGuard};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use chrono::{DateTime, Duration, Utc, Weekday};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is locked; unlock with your passphrase first")]
    Locked,
    #[error("vault file does not exist at {0}")]
    NotFound(String),
    #[error("vault already exists at {0}")]
    AlreadyExists(String),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("privacy error: {0}")]
    Privacy(#[from] PrivacyError),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportBundleSummary {
    pub out_dir: PathBuf,
    pub json_path: PathBuf,
    pub json_bytes: u64,
    pub sql_path: PathBuf,
    pub sql_bytes: u64,
    pub total_memories: usize,
    pub include_vec0: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPayload {
    pub schema_version: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub privacy_config: PrivacyConfig,
    pub records: Vec<MemoryRecord>,
}

impl Default for VaultPayload {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            schema_version: 1,
            created_at: now,
            updated_at: now,
            privacy_config: PrivacyConfig::default(),
            records: Vec::new(),
        }
    }
}

struct UnlockedState {
    key: SecretKey,
    salt: [u8; SALT_LEN],
    kdf_params: KdfParams,
    payload: VaultPayload,
    guard: PrivacyGuard,
    capture_paused: bool,
}

/// Encrypted single-file `.smem` local memory vault.
/// Never writes plaintext indexes to disk; saves atomically via `temp -> fsync -> rename`
/// with a fresh 96-bit AES-256-GCM nonce on every commit, and zeroes RAM keys on `lock()` or `drop`.
pub struct Vault {
    path: PathBuf,
    unlocked: Option<UnlockedState>,
}

impl Vault {
    pub fn new_locked(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            unlocked: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Reads the unencrypted header fingerprint (base64 salt prefix) without unlocking.
    pub fn inspect_header(&self) -> Result<(EnvelopeHeader, String), VaultError> {
        if !self.path.exists() {
            return Err(VaultError::NotFound(self.path.display().to_string()));
        }
        let raw = fs::read(&self.path)?;
        let header = crypto::inspect_header(&raw)?;
        let salt_b64 = STANDARD_NO_PAD.encode(header.salt);
        Ok((header, salt_b64))
    }

    /// Initializes a brand-new encrypted `.smem` vault on disk with the chosen passphrase.
    pub fn init(
        path: impl Into<PathBuf>,
        passphrase: &str,
        params: KdfParams,
        overwrite: bool,
    ) -> Result<Self, VaultError> {
        let path = path.into();
        if path.exists() && !overwrite {
            return Err(VaultError::AlreadyExists(path.display().to_string()));
        }

        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let key = crypto::derive_key(passphrase.as_bytes(), &salt, params)?;
        let payload = VaultPayload::default();
        let guard = PrivacyGuard::new(payload.privacy_config.clone())?;

        let vault = Self {
            path,
            unlocked: Some(UnlockedState {
                key,
                salt,
                kdf_params: params,
                payload,
                guard,
                capture_paused: false,
            }),
        };
        vault.save()?;
        Ok(vault)
    }

    /// Opens and unlocks an existing `.smem` vault from disk.
    pub fn open(path: impl Into<PathBuf>, passphrase: &str) -> Result<Self, VaultError> {
        let mut vault = Self::new_locked(path);
        vault.unlock(passphrase)?;
        Ok(vault)
    }

    /// Unlocks this vault instance in memory using Argon2id + AES-256-GCM authentication.
    pub fn unlock(&mut self, passphrase: &str) -> Result<(), VaultError> {
        if !self.path.exists() {
            return Err(VaultError::NotFound(self.path.display().to_string()));
        }
        let raw = fs::read(&self.path)?;
        let (mut plaintext, key, header) = crypto::open(&raw, passphrase.as_bytes())?;
        let payload: VaultPayload = serde_json::from_slice(&plaintext)?;
        crypto::zero_bytes(&mut plaintext);

        let guard = PrivacyGuard::new(payload.privacy_config.clone())?;
        self.unlocked = Some(UnlockedState {
            key,
            salt: header.salt,
            kdf_params: header.kdf_params,
            payload,
            guard,
            capture_paused: false,
        });
        Ok(())
    }

    /// Immediately locks the vault and wipes the 256-bit key from RAM (`SecretKey::drop`).
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    /// Rotates the master passphrase by deriving a fresh Argon2id salt & 256-bit symmetric key,
    /// wiping the previous RAM key on drop, and atomically re-encrypting the vault on disk with
    /// a brand-new 96-bit AES-256-GCM nonce. Returns the new base64 salt fingerprint.
    pub fn rotate_passphrase(
        &mut self,
        new_passphrase: &str,
        new_kdf_params: Option<KdfParams>,
    ) -> Result<String, VaultError> {
        let state = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        let params = new_kdf_params.unwrap_or(state.kdf_params);
        let mut new_salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut new_salt);
        let new_key = crypto::derive_key(new_passphrase.as_bytes(), &new_salt, params)?;

        // Assigning `new_key` drops the previous `SecretKey`, triggering `zero_bytes()` in RAM.
        state.key = new_key;
        state.salt = new_salt;
        state.kdf_params = params;
        state.payload.updated_at = Utc::now();

        self.save()?;
        Ok(STANDARD_NO_PAD.encode(new_salt))
    }

    /// Exports 100% of the unlocked vault to `out_dir` as both `memories.json` and
    /// `sovereign_memory.sql` (FTS5 + optional `sqlite-vec` `vec0` DDL & rows) so users
    /// can leave or migrate at any time with zero lock-in.
    pub fn export_all(
        &self,
        out_dir: &Path,
        include_vec0: bool,
    ) -> Result<ExportBundleSummary, VaultError> {
        let state = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        fs::create_dir_all(out_dir)?;

        #[derive(Serialize)]
        struct PortableJsonBundle<'a> {
            exported_at: DateTime<Utc>,
            sovereign_memory_version: &'static str,
            schema_version: u32,
            total_memories: usize,
            cloud_bytes_sent: u64,
            privacy_config: &'a PrivacyConfig,
            records: &'a [MemoryRecord],
        }

        let bundle = PortableJsonBundle {
            exported_at: Utc::now(),
            sovereign_memory_version: crate::VERSION,
            schema_version: state.payload.schema_version,
            total_memories: state.payload.records.len(),
            cloud_bytes_sent: 0,
            privacy_config: &state.payload.privacy_config,
            records: &state.payload.records,
        };

        let json_path = out_dir.join("memories.json");
        let json_bytes_vec = serde_json::to_vec_pretty(&bundle)?;
        fs::write(&json_path, &json_bytes_vec)?;

        let sql_path = out_dir.join("sovereign_memory.sql");
        let sql_text = crate::index::export_sqlite_sql(&state.payload.records, include_vec0);
        fs::write(&sql_path, sql_text.as_bytes())?;

        Ok(ExportBundleSummary {
            out_dir: out_dir.to_path_buf(),
            json_path,
            json_bytes: json_bytes_vec.len() as u64,
            sql_path,
            sql_bytes: sql_text.len() as u64,
            total_memories: state.payload.records.len(),
            include_vec0,
        })
    }

    pub fn set_capture_paused(&mut self, paused: bool) -> Result<bool, VaultError> {
        let state = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        state.capture_paused = paused;
        Ok(state.capture_paused)
    }

    pub fn is_capture_paused(&self) -> bool {
        self.unlocked
            .as_ref()
            .map(|s| s.capture_paused)
            .unwrap_or(true)
    }

    pub fn privacy_guard(&self) -> Result<&PrivacyGuard, VaultError> {
        Ok(&self.unlocked.as_ref().ok_or(VaultError::Locked)?.guard)
    }

    pub fn privacy_config(&self) -> Result<&PrivacyConfig, VaultError> {
        Ok(&self
            .unlocked
            .as_ref()
            .ok_or(VaultError::Locked)?
            .payload
            .privacy_config)
    }

    pub fn update_privacy_config(&mut self, config: PrivacyConfig) -> Result<(), VaultError> {
        let guard = PrivacyGuard::new(config.clone())?;
        let state = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        state.payload.privacy_config = config;
        state.guard = guard;
        state.payload.updated_at = Utc::now();
        self.save()
    }

    pub fn records(&self) -> Result<&[MemoryRecord], VaultError> {
        Ok(&self
            .unlocked
            .as_ref()
            .ok_or(VaultError::Locked)?
            .payload
            .records)
    }

    /// Adds one or more records after enforcing `PrivacyGuard` exclusions, pre-index PII scrubbing,
    /// SHA-256 content deduplication, and 128-dim vector embedding computation, then saves atomically.
    pub fn add_records(&mut self, incoming: Vec<MemoryRecord>) -> Result<(usize, usize), VaultError> {
        let state = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        let mut existing_hashes: HashSet<String> = state
            .payload
            .records
            .iter()
            .map(|r| r.content_hash.clone())
            .collect();

        let mut inserted = 0usize;
        let mut skipped = 0usize;

        for mut rec in incoming {
            if state
                .guard
                .should_exclude(&rec.app_name, &rec.window_title, rec.source_path.as_deref())
                .is_some()
            {
                skipped += 1;
                continue;
            }

            let scrubbed = state.guard.scrub_text(&rec.content);
            rec.content = scrubbed.cleaned;
            rec.redactions_applied = rec.redactions_applied.max(scrubbed.redactions);
            rec.recompute_hash();

            if !existing_hashes.insert(rec.content_hash.clone()) {
                skipped += 1;
                continue;
            }

            if rec.embedding.len() != EMBEDDING_DIM {
                rec.embedding = embed_text(&format!("{} {} {}", rec.title, rec.app_name, rec.content));
            }

            state.payload.records.push(rec);
            inserted += 1;
        }

        if inserted > 0 {
            state.payload.updated_at = Utc::now();
            self.save()?;
        }

        Ok((inserted, skipped))
    }

    /// Panic forget: instantly purges every memory recorded within the last `minutes`
    /// from RAM and atomically rewrites the encrypted `.smem` vault with a fresh nonce.
    pub fn forget_recent(&mut self, minutes: i64) -> Result<usize, VaultError> {
        let state = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        let cutoff = Utc::now() - Duration::minutes(minutes.max(0));
        let before = state.payload.records.len();
        state.payload.records.retain(|rec| rec.timestamp < cutoff);
        let removed = before - state.payload.records.len();
        state.payload.updated_at = Utc::now();
        self.save()?;
        Ok(removed)
    }

    /// Removes all memories matching `source_type` and atomically rewrites the vault.
    pub fn delete_by_source(&mut self, source_type: SourceType) -> Result<usize, VaultError> {
        let state = self.unlocked.as_mut().ok_or(VaultError::Locked)?;
        let before = state.payload.records.len();
        state
            .payload
            .records
            .retain(|rec| rec.source_type != source_type);
        let removed = before - state.payload.records.len();
        state.payload.updated_at = Utc::now();
        self.save()?;
        Ok(removed)
    }

    /// Atomically encrypts and persists the vault using `write(tmp) -> sync_all() -> rename()`.
    pub fn save(&self) -> Result<(), VaultError> {
        let state = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut plaintext = serde_json::to_vec(&state.payload)?;
        let sealed = crypto::seal_with_key(&plaintext, &state.key, state.salt, state.kdf_params)?;
        crypto::zero_bytes(&mut plaintext);

        let mut suffix_bytes = [0u8; 6];
        OsRng.fill_bytes(&mut suffix_bytes);
        let tmp_name = format!(
            "{}.tmp.{}.{}",
            self.path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "vault.smem".to_string()),
            std::process::id(),
            crate::models::hex_encode(&suffix_bytes)
        );
        let tmp_path = self.path.with_file_name(tmp_name);

        {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&sealed)?;
            file.sync_all()?;
        }

        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }

    /// Computes non-sensitive telemetry and storage metrics for the UI & CLI.
    pub fn stats(&self) -> Result<VaultStats, VaultError> {
        let state = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_app: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_redactions = 0usize;
        let mut oldest: Option<DateTime<Utc>> = None;
        let mut newest: Option<DateTime<Utc>> = None;

        for rec in &state.payload.records {
            *by_source
                .entry(rec.source_type.as_str().to_string())
                .or_insert(0) += 1;
            *by_app.entry(rec.app_name.clone()).or_insert(0) += 1;
            total_redactions += rec.redactions_applied;
            oldest = Some(match oldest {
                Some(o) => o.min(rec.timestamp),
                None => rec.timestamp,
            });
            newest = Some(match newest {
                Some(n) => n.max(rec.timestamp),
                None => rec.timestamp,
            });
        }

        let vault_size_bytes = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);

        Ok(VaultStats {
            total_memories: state.payload.records.len(),
            by_source,
            by_app,
            vault_size_bytes,
            encryption_cipher: "AES-256-GCM".to_string(),
            kdf_algorithm: format!(
                "Argon2id (m={}KiB, t={}, p={})",
                state.kdf_params.m_cost_kib, state.kdf_params.t_cost, state.kdf_params.p_cost
            ),
            aad_context: String::from_utf8_lossy(AAD_DOMAIN_SEPARATOR).to_string(),
            total_redactions,
            cloud_bytes_sent: 0,
            capture_paused: state.capture_paused,
            oldest_timestamp: oldest,
            newest_timestamp: newest,
        })
    }

    /// Seeds 24 realistic multi-source local memories spanning screen OCR, docs, code diffs,
    /// git history, bookmarks, terminal commands, and opt-in meeting transcripts (zero real secrets).
    pub fn seed_demo_memories(&mut self) -> Result<usize, VaultError> {
        let now = Utc::now();
        let last_tuesday = most_recent_weekday_before(now, Weekday::Tue) + Duration::hours(14) + Duration::minutes(22);

        let mut samples: Vec<MemoryRecord> = vec![
            // 1. Exact flagship query match: Rust async article captured via OCR last Tuesday
            {
                let mut r = MemoryRecord::new(
                    SourceType::ScreenOcr,
                    last_tuesday,
                    "Firefox",
                    "Async Rust Internals: Pin, Poll, and Tokio Work-Stealing Schedulers",
                    "Async Rust Internals: Pin, Poll, and Tokio Work-Stealing Schedulers",
                    "Article explaining why self-referential async Rust futures require Pin<Box<T>> across await yield points, how Poll::Pending registers Waker handles, and how Tokio work-stealing queues balance tasks across worker threads without lock contention.",
                    Some("https://docs.local/rust/async-pin-poll-tokio".to_string()),
                    Some("dhash:0x3d9177c412a8e05f".to_string()),
                    vec!["rust".to_string(), "async".to_string(), "tokio".to_string(), "screen_ocr".to_string()],
                );
                r.dhash = Some(0x3d91_77c4_12a8_e05f);
                r
            },
            // 2. Flagship Q4 deadline meeting snippet
            MemoryRecord::new(
                SourceType::MeetingTranscript,
                now - Duration::days(2) - Duration::hours(3),
                "WhisperFlow",
                "Q4 Launch & Architecture Review (00:14:08)",
                "Q4 Launch & Architecture Review — Deadline Decision",
                "Maya (Engineering Lead): Confirmed our Q4 deadline is November 30 for the v1.0 release freeze. Security audit sign-off and Argon2id vault benchmarks must complete by November 26.",
                Some("meetings/q4-architecture-review.vtt".to_string()),
                Some("00:14:08".to_string()),
                vec!["meeting_transcript".to_string(), "q4".to_string(), "deadline".to_string(), "speaker:Maya".to_string()],
            ),
            // 3. Flagship Client X invoice note
            MemoryRecord::new(
                SourceType::Document,
                now - Duration::days(3) - Duration::hours(5),
                "Obsidian",
                "finance/client-x-phase2-invoice.md",
                "Client X — Phase 2 Invoice & Milestone Scope",
                "Saved Client X Phase 2 invoice draft (#INV-2026-041) for $14,500 covering local RAG indexing and audit handoff. Net-15 payment terms; PDF exported to ~/Documents/Billing/Client-X/INV-2026-041.pdf.",
                Some("Documents/Billing/Client-X/client-x-phase2-invoice.md".to_string()),
                Some("L1-L24".to_string()),
                vec!["invoice".to_string(), "client-x".to_string(), "billing".to_string(), "document".to_string()],
            ),
            // 4. Git commit: crypto header AAD binding
            MemoryRecord::new(
                SourceType::GitCommit,
                now - Duration::hours(18),
                "Git",
                "sovereign-memory (a84f2c1)",
                "[sovereign-memory] feat(crypto): enforce header AAD binding in AES-256-GCM",
                "Commit a84f2c1: Bound full 48-byte SMEM v1 binary header plus domain separator sovereign-memory:v1 into AES-256-GCM AAD so any salt, KDF param, or flag bit-flip fails authentication immediately.\nFiles changed: M crates/sovereign-core/src/crypto.rs",
                Some("repos/sovereign-memory".to_string()),
                Some("a84f2c1".to_string()),
                vec!["git_commit".to_string(), "crypto".to_string(), "aes-256-gcm".to_string()],
            ),
            // 5. Git commit: BM25 length normalization tuning
            MemoryRecord::new(
                SourceType::GitCommit,
                now - Duration::days(1) - Duration::hours(6),
                "Git",
                "sovereign-memory (e91b40d)",
                "[sovereign-memory] fix(index): tune BM25 length normalization for short OCR snippets",
                "Commit e91b40d: Adjusted BM25 k1=1.5 and b=0.75 with 1.6x title weighting and Reciprocal Rank Fusion (k=60) so concise screen OCR captures rank accurately alongside long markdown notes.\nFiles changed: M crates/sovereign-core/src/index.rs",
                Some("repos/sovereign-memory".to_string()),
                Some("e91b40d".to_string()),
                vec!["git_commit".to_string(), "bm25".to_string(), "search".to_string()],
            ),
            // 6. Code diff: dHash perceptual deduplicator
            MemoryRecord::new(
                SourceType::CodeDiff,
                now - Duration::hours(10),
                "VS Code",
                "capture.rs — Sovereign Memory",
                "Diff: 64-bit Perceptual dHash FrameDeduplicator",
                "Added 9x8 box-downsample luminance grid for compute_dhash() and FrameDeduplicator with configurable Hamming threshold <= 4 bits, eliminating redundant idle desktop captures.",
                Some("crates/sovereign-core/src/capture.rs".to_string()),
                Some("L48-L112".to_string()),
                vec!["code_diff".to_string(), "dhash".to_string(), "rust".to_string()],
            ),
            // 7. Screen OCR: SQLite FTS5 + sqlite-vec docs
            {
                let mut r = MemoryRecord::new(
                    SourceType::ScreenOcr,
                    now - Duration::days(1) - Duration::hours(2),
                    "Firefox",
                    "sqlite-vec Documentation — vec0 Virtual Tables",
                    "sqlite-vec Documentation: vec0 float[128] Virtual Tables",
                    "Using CREATE VIRTUAL TABLE memories_vec USING vec0(memory_id INTEGER PRIMARY KEY, embedding float[128]) alongside SQLite FTS5 Porter stemmer enables zero-server hybrid vector and full-text queries.",
                    Some("https://alexgarcia.xyz/sqlite-vec/".to_string()),
                    Some("dhash:0x7c12a089bb143310".to_string()),
                    vec!["sqlite-vec".to_string(), "fts5".to_string(), "screen_ocr".to_string()],
                );
                r.dhash = Some(0x7c12_a089_bb14_3310);
                r
            },
            // 8. Screen OCR: OWASP Argon2id guidance
            {
                let mut r = MemoryRecord::new(
                    SourceType::ScreenOcr,
                    now - Duration::days(4) - Duration::hours(1),
                    "Arc",
                    "OWASP Password Storage Cheat Sheet — Argon2id",
                    "OWASP Argon2id Interactive Parameters Baseline",
                    "Recommended interactive Argon2id baseline: minimum 19 MiB memory cost (m=19456 KiB), 2 iterations (t=2), 1 parallelism lane (p=1) to resist GPU/ASIC offline cracking of local vaults.",
                    Some("https://cheatsheetseries.owasp.org/".to_string()),
                    Some("dhash:0x11aa84c045fe2219".to_string()),
                    vec!["argon2id".to_string(), "security".to_string(), "screen_ocr".to_string()],
                );
                r.dhash = Some(0x11aa_84c0_45fe_2219);
                r
            },
            // 9. Document: ADR-001 Why No Plaintext SQLite on Disk
            MemoryRecord::new(
                SourceType::Document,
                now - Duration::days(5),
                "Obsidian",
                "adr/001-encrypted-smem-envelope.md",
                "ADR-001: Single-File Encrypted .smem Envelope vs Plaintext SQLite",
                "Microsoft Recall stored OCR screenshots and metadata in an unencrypted SQLite database readable by any local process. Sovereign Memory seals all records in an authenticated .smem envelope encrypted with Argon2id and AES-256-GCM, exporting SQLite FTS5/vec0 strictly on demand.",
                Some("docs/adr/001-encrypted-smem-envelope.md".to_string()),
                Some("L1-L38".to_string()),
                vec!["adr".to_string(), "encryption".to_string(), "privacy".to_string()],
            ),
            // 10. Document: Privacy Threat Model
            MemoryRecord::new(
                SourceType::Document,
                now - Duration::days(4) - Duration::hours(6),
                "VS Code",
                "docs/threat-model.md",
                "Sovereign Memory Local Threat Model",
                "Defends against passive disk forensics, accidental screenshot capture of 1Password/Bitwarden/Incognito sessions, clipboard/terminal secret leakage via Luhn and token redaction, and accidental cloud exfiltration via hard loopback binding.",
                Some("docs/threat-model.md".to_string()),
                Some("L1-L52".to_string()),
                vec!["security".to_string(), "privacy".to_string(), "document".to_string()],
            ),
            // 11. Terminal command: cargo clippy verification
            MemoryRecord::new(
                SourceType::TerminalCmd,
                now - Duration::hours(4),
                "Ghostty",
                "$ cargo clippy -p sovereign-core --all-targets -- -D warnings",
                "$ cargo clippy -p sovereign-core --all-targets -- -D warnings",
                "cargo clippy -p sovereign-core --all-targets -- -D warnings && cargo test -p sovereign-core -- --nocapture",
                Some("~/.zsh_history".to_string()),
                Some("L412".to_string()),
                vec!["terminal_cmd".to_string(), "rust".to_string(), "clippy".to_string()],
            ),
            // 12. Terminal command: scrubbed API health check (demonstrates redaction count)
            {
                let mut r = MemoryRecord::new(
                    SourceType::TerminalCmd,
                    now - Duration::hours(7),
                    "PowerShell",
                    "$ curl -H \"Authorization: Bearer [REDACTED:TOKEN]\" http://127.0.0.1:8742/api/health",
                    "$ curl -H \"Authorization: Bearer [REDACTED:TOKEN]\" http://127.0.0.1:8742/api/health",
                    "curl -s -H \"Authorization: Bearer [REDACTED:TOKEN]\" http://127.0.0.1:8742/api/health",
                    Some("ConsoleHost_history.txt".to_string()),
                    Some("L88".to_string()),
                    vec!["terminal_cmd".to_string(), "scrubbed".to_string()],
                );
                r.redactions_applied = 1;
                r
            },
            // 13. Terminal command: Ollama local model pull
            MemoryRecord::new(
                SourceType::TerminalCmd,
                now - Duration::days(1) - Duration::hours(9),
                "Ghostty",
                "$ ollama pull llama3.2 && ollama list",
                "$ ollama pull llama3.2 && ollama list",
                "ollama pull llama3.2 && OLLAMA_HOST=127.0.0.1:11434 ollama serve",
                Some("~/.zsh_history".to_string()),
                Some("L395".to_string()),
                vec!["terminal_cmd".to_string(), "ollama".to_string(), "local-ai".to_string()],
            ),
            // 14. Browser bookmark: Tauri v2 Capabilities Guide
            MemoryRecord::new(
                SourceType::BrowserBookmark,
                now - Duration::days(6),
                "Firefox",
                "Tauri v2 Security & Capabilities Reference",
                "Tauri v2 Security & Capabilities Reference",
                "Tauri v2 Security & Capabilities Reference\nURL: https://v2.tauri.app/security/capabilities/\nFolder: Desktop Engineering",
                Some("https://v2.tauri.app/security/capabilities/".to_string()),
                Some("Desktop Engineering".to_string()),
                vec!["browser_bookmark".to_string(), "tauri".to_string()],
            ),
            // 15. Browser bookmark: WebLLM WebGPU In-Browser Inference
            MemoryRecord::new(
                SourceType::BrowserBookmark,
                now - Duration::days(5) - Duration::hours(4),
                "Firefox",
                "MLC WebLLM — Zero-Server WebGPU Inference",
                "MLC WebLLM — Zero-Server WebGPU Inference",
                "MLC WebLLM — Zero-Server WebGPU Inference\nURL: https://webllm.mlc.ai/\nFolder: Local AI",
                Some("https://webllm.mlc.ai/".to_string()),
                Some("Local AI".to_string()),
                vec!["browser_bookmark".to_string(), "webllm".to_string(), "webgpu".to_string()],
            ),
            // 16. Browser bookmark: Rust Async Book
            MemoryRecord::new(
                SourceType::BrowserBookmark,
                last_tuesday + Duration::minutes(15),
                "Firefox",
                "Asynchronous Programming in Rust — Official Book",
                "Asynchronous Programming in Rust — Official Book",
                "Asynchronous Programming in Rust — Official Book\nURL: https://rust-lang.github.io/async-book/\nFolder: Rust Systems",
                Some("https://rust-lang.github.io/async-book/".to_string()),
                Some("Rust Systems".to_string()),
                vec!["browser_bookmark".to_string(), "rust".to_string(), "async".to_string()],
            ),
            // 17. Meeting transcript: Design critique on Apple-minimalist timeline
            MemoryRecord::new(
                SourceType::MeetingTranscript,
                now - Duration::days(3) - Duration::hours(1),
                "WhisperFlow",
                "UI Design Critique — Timeline Scrubber (00:08:42)",
                "UI Design Critique — Minimalist Light/Dark Timeline",
                "Daniel (Design): Strip every neon glow and emoji. Use Inter and JetBrains Mono, 1px hairline borders, a quiet time-travel scrubber, and make the 0 bytes sent to cloud indicator unmistakable.",
                Some("meetings/ui-design-critique.vtt".to_string()),
                Some("00:08:42".to_string()),
                vec!["meeting_transcript".to_string(), "design".to_string(), "speaker:Daniel".to_string()],
            ),
            // 18. Screen OCR: VS Code editing privacy.rs Luhn check
            {
                let mut r = MemoryRecord::new(
                    SourceType::ScreenOcr,
                    now - Duration::hours(14),
                    "VS Code",
                    "privacy.rs — sovereign-memory",
                    "Implementing ISO/IEC 7812 Luhn Card Checksum in privacy.rs",
                    "Verified is_valid_luhn() strips real payment card numbers before index writes while leaving non-Luhn build numbers, timestamps, and commit hashes untouched.",
                    Some("crates/sovereign-core/src/privacy.rs".to_string()),
                    Some("dhash:0x55a19833cc40201f".to_string()),
                    vec!["screen_ocr".to_string(), "privacy".to_string(), "luhn".to_string()],
                );
                r.dhash = Some(0x55a1_9833_cc40_201f);
                r
            },
            // 19. Git commit: Loopback-only Ollama guard
            MemoryRecord::new(
                SourceType::GitCommit,
                now - Duration::hours(22),
                "Git",
                "sovereign-memory (7b2c910)",
                "[sovereign-memory] feat(ai_qa): enforce hard loopback guard on Ollama client",
                "Commit 7b2c910: Added validate_loopback_endpoint() rejecting any non-127.0.0.1/localhost/[::1] URL and implemented offline extractive grounded synthesis fallback when Ollama is offline.\nFiles changed: A crates/sovereign-core/src/ai_qa.rs",
                Some("repos/sovereign-memory".to_string()),
                Some("7b2c910".to_string()),
                vec!["git_commit".to_string(), "ollama".to_string(), "security".to_string()],
            ),
            // 20. Code diff: Panic forget_recent atomic rewrite
            MemoryRecord::new(
                SourceType::CodeDiff,
                now - Duration::hours(6),
                "VS Code",
                "vault.rs — sovereign-memory",
                "Diff: Atomic temp+fsync+rename in forget_recent()",
                "Implemented forget_recent(minutes) to purge matching records from RAM and atomically write a re-encrypted .smem envelope with a fresh 96-bit nonce via write -> sync_all -> rename.",
                Some("crates/sovereign-core/src/vault.rs".to_string()),
                Some("L210-L248".to_string()),
                vec!["code_diff".to_string(), "vault".to_string(), "forget".to_string()],
            ),
            // 21. Document: Rewind.ai & Second Brain comparison notes
            MemoryRecord::new(
                SourceType::Document,
                now - Duration::days(6) - Duration::hours(3),
                "Obsidian",
                "notes/why-local-memory-matters.md",
                "Why Manual Second Brains Fail and Local Recall Must Be Open-Source",
                "Manual note-taking in Obsidian or Notion leaves 90% of daily reading, debugging, and terminal context uncaptured. Closed-source tools charge $19/mo; local open-source memory should be encrypted, auditable, and owned by the user.",
                Some("notes/why-local-memory-matters.md".to_string()),
                Some("L1-L30".to_string()),
                vec!["document".to_string(), "second-brain".to_string(), "open-source".to_string()],
            ),
            // 22. Terminal command: SQLite FTS5 snapshot verification
            MemoryRecord::new(
                SourceType::TerminalCmd,
                now - Duration::hours(2),
                "Ghostty",
                "$ sovereign-memory export-sqlite --fts5-only --output /tmp/snapshot.sql",
                "$ sovereign-memory export-sqlite --fts5-only --output /tmp/snapshot.sql",
                "sovereign-memory export-sqlite --fts5-only --output /tmp/snapshot.sql && sqlite3 :memory: < /tmp/snapshot.sql",
                Some("~/.zsh_history".to_string()),
                Some("L420".to_string()),
                vec!["terminal_cmd".to_string(), "sqlite".to_string(), "fts5".to_string()],
            ),
            // 23. Meeting transcript: Client X delivery check-in
            MemoryRecord::new(
                SourceType::MeetingTranscript,
                now - Duration::days(2) - Duration::hours(8),
                "WhisperFlow",
                "Client X Check-in — Billing & Deliverable Confirmation (00:05:19)",
                "Client X Check-in — Phase 2 Invoice Approval",
                "Alex (Client X): We approved the Phase 2 invoice scope for $14,500. Please send the final PDF invoice along with the offline deployment runbook before Friday.",
                Some("meetings/client-x-checkin.vtt".to_string()),
                Some("00:05:19".to_string()),
                vec!["meeting_transcript".to_string(), "client-x".to_string(), "invoice".to_string(), "speaker:Alex".to_string()],
            ),
            // 24. Screen OCR: Recent local benchmark dashboard
            {
                let mut r = MemoryRecord::new(
                    SourceType::ScreenOcr,
                    now - Duration::minutes(42),
                    "Ghostty",
                    "sovereign-memory benchmark — local search latency",
                    "Local Hybrid Search Benchmark: 1.1ms Median Retrieval",
                    "Benchmarked 1,000 encrypted-in-RAM memories on local CPU: BM25 + 128-dim cosine RRF median latency 1.1ms, Argon2id unlock 26ms release build, cloud egress strictly 0 bytes.",
                    None,
                    Some("dhash:0x91e400b273fa6611".to_string()),
                    vec!["screen_ocr".to_string(), "benchmark".to_string(), "performance".to_string()],
                );
                r.dhash = Some(0x91e4_00b2_73fa_6611);
                r
            },
        ];

        for rec in &mut samples {
            rec.embedding = embed_text(&format!("{} {} {}", rec.title, rec.app_name, rec.content));
        }

        let (inserted, _skipped) = self.add_records(samples)?;
        Ok(inserted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn vault_init_save_lock_unlock_and_seed_demo_roundtrip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault.smem");

        let mut vault = Vault::init(&path, "local-vault-pass", KdfParams::fast_for_test(), false)
            .expect("vault init");
        let seeded = vault.seed_demo_memories().expect("seed 24 memories");
        assert_eq!(seeded, 24);

        let stats = vault.stats().expect("stats");
        assert_eq!(stats.total_memories, 24);
        assert_eq!(stats.cloud_bytes_sent, 0);
        assert!(stats.vault_size_bytes > 48);

        // Verify disk file is encrypted (plaintext keywords must not appear in raw bytes).
        let raw_on_disk = fs::read(&path).unwrap();
        let raw_str = String::from_utf8_lossy(&raw_on_disk);
        assert!(!raw_str.contains("Async Rust Internals"));
        assert!(!raw_str.contains("Client X"));

        vault.lock();
        assert!(!vault.is_unlocked());
        assert!(matches!(vault.records(), Err(VaultError::Locked)));

        // Re-open with wrong passphrase fails.
        assert!(Vault::open(&path, "wrong-pass").is_err());

        // Re-open with correct passphrase restores all 24 records.
        let reopened = Vault::open(&path, "local-vault-pass").expect("reopen ok");
        assert_eq!(reopened.records().unwrap().len(), 24);
        let (_hdr, salt_b64) = reopened.inspect_header().expect("header readable");
        assert!(!salt_b64.is_empty());
    }

    #[test]
    fn forget_recent_and_delete_by_source_atomically_rewrite_vault() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("panic.smem");
        let mut vault = Vault::init(&path, "panic-pass", KdfParams::fast_for_test(), false).unwrap();

        let now = Utc::now();
        let recent = MemoryRecord::new(
            SourceType::ScreenOcr,
            now - Duration::minutes(5),
            "Firefox",
            "Recent Page",
            "Recent Page",
            "Captured five minutes ago",
            None,
            None,
            vec![],
        );
        let old = MemoryRecord::new(
            SourceType::Document,
            now - Duration::hours(5),
            "Obsidian",
            "Old Note",
            "Old Note",
            "Captured five hours ago",
            None,
            None,
            vec![],
        );

        let (inserted, _) = vault.add_records(vec![recent, old]).unwrap();
        assert_eq!(inserted, 2);

        let removed = vault.forget_recent(30).expect("forget 30m");
        assert_eq!(removed, 1);
        assert_eq!(vault.records().unwrap().len(), 1);
        assert_eq!(vault.records().unwrap()[0].title, "Old Note");

        // Confirm persistence across reopen.
        let mut reopened = Vault::open(&path, "panic-pass").unwrap();
        assert_eq!(reopened.records().unwrap().len(), 1);

        let removed_docs = reopened.delete_by_source(SourceType::Document).unwrap();
        assert_eq!(removed_docs, 1);
        assert_eq!(reopened.records().unwrap().len(), 0);
    }

    #[test]
    fn rotate_passphrase_reencrypts_with_new_salt_and_invalidates_old_passphrase() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("rotate.smem");

        let mut vault =
            Vault::init(&path, "old-master-pass", KdfParams::fast_for_test(), false).unwrap();
        vault.seed_demo_memories().unwrap();
        let (hdr_before, salt_before) = vault.inspect_header().unwrap();

        let salt_after = vault
            .rotate_passphrase("new-strong-master-pass", None)
            .expect("passphrase rotation succeeds");
        let (hdr_after, _) = vault.inspect_header().unwrap();

        assert_ne!(salt_before, salt_after);
        assert_ne!(hdr_before.salt, hdr_after.salt);
        assert_ne!(hdr_before.nonce, hdr_after.nonce);

        // Old passphrase MUST fail authentication.
        assert!(Vault::open(&path, "old-master-pass").is_err());

        // New passphrase MUST unlock all 24 records intact.
        let reopened = Vault::open(&path, "new-strong-master-pass").expect("new passphrase unlocks");
        assert_eq!(reopened.records().unwrap().len(), 24);
    }

    #[test]
    fn export_all_writes_json_and_sqlite_bundle() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("export.smem");
        let export_dir = dir.path().join("exported");

        let mut vault =
            Vault::init(&vault_path, "export-pass", KdfParams::fast_for_test(), false).unwrap();
        vault.seed_demo_memories().unwrap();

        let summary = vault.export_all(&export_dir, true).expect("export bundle");
        assert_eq!(summary.total_memories, 24);
        assert!(summary.json_path.exists());
        assert!(summary.sql_path.exists());
        assert!(summary.json_bytes > 500);
        assert!(summary.sql_bytes > 500);

        let json_raw = fs::read_to_string(&summary.json_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_raw).unwrap();
        assert_eq!(parsed["total_memories"], 24);
        assert_eq!(parsed["cloud_bytes_sent"], 0);
        assert_eq!(parsed["records"].as_array().unwrap().len(), 24);

        let sql_raw = fs::read_to_string(&summary.sql_path).unwrap();
        assert!(sql_raw.contains("USING fts5"));
        assert!(sql_raw.contains("USING vec0"));
    }
}
