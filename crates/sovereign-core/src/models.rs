use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Supported local memory ingestion sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    #[serde(alias = "ocr", alias = "screen")]
    ScreenOcr,
    #[serde(alias = "doc", alias = "docs", alias = "code")]
    Document,
    #[serde(alias = "diff")]
    CodeDiff,
    #[serde(alias = "git", alias = "commit")]
    GitCommit,
    #[serde(alias = "bookmark", alias = "bookmarks", alias = "browser")]
    BrowserBookmark,
    #[serde(alias = "terminal", alias = "shell", alias = "cmd")]
    TerminalCmd,
    #[serde(alias = "meeting", alias = "transcript", alias = "audio")]
    MeetingTranscript,
}

impl SourceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ScreenOcr => "screen_ocr",
            Self::Document => "document",
            Self::CodeDiff => "code_diff",
            Self::GitCommit => "git_commit",
            Self::BrowserBookmark => "browser_bookmark",
            Self::TerminalCmd => "terminal_cmd",
            Self::MeetingTranscript => "meeting_transcript",
        }
    }

    pub fn from_str_flexible(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "screen_ocr" | "screen" | "ocr" => Some(Self::ScreenOcr),
            "document" | "doc" | "docs" | "code" => Some(Self::Document),
            "code_diff" | "diff" => Some(Self::CodeDiff),
            "git_commit" | "git" | "commit" => Some(Self::GitCommit),
            "browser_bookmark" | "bookmark" | "bookmarks" | "browser" => {
                Some(Self::BrowserBookmark)
            }
            "terminal_cmd" | "terminal" | "shell" | "cmd" => Some(Self::TerminalCmd),
            "meeting_transcript" | "meeting" | "transcript" | "audio" => {
                Some(Self::MeetingTranscript)
            }
            _ => None,
        }
    }
}

impl fmt::Display for SourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single scrubbed memory record stored exclusively inside an encrypted `.smem` vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub id: String,
    pub source_type: SourceType,
    pub timestamp: DateTime<Utc>,
    pub app_name: String,
    pub window_title: String,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub source_path: Option<String>,
    #[serde(default)]
    pub line_anchor: Option<String>,
    pub content_hash: String,
    #[serde(default)]
    pub dhash: Option<u64>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub redactions_applied: usize,
    #[serde(default)]
    pub embedding: Vec<f32>,
}

impl MemoryRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        source_type: SourceType,
        timestamp: DateTime<Utc>,
        app_name: impl Into<String>,
        window_title: impl Into<String>,
        title: impl Into<String>,
        content: impl Into<String>,
        source_path: Option<String>,
        line_anchor: Option<String>,
        tags: Vec<String>,
    ) -> Self {
        let app_name = app_name.into();
        let window_title = window_title.into();
        let title = title.into();
        let content = content.into();
        let content_hash = compute_content_hash(
            source_type.as_str(),
            &app_name,
            &title,
            &content,
            source_path.as_deref().unwrap_or(""),
        );

        Self {
            id: generate_uuid_v4(),
            source_type,
            timestamp,
            app_name,
            window_title,
            title,
            content,
            source_path,
            line_anchor,
            content_hash,
            dhash: None,
            tags,
            redactions_applied: 0,
            embedding: Vec::new(),
        }
    }

    pub fn recompute_hash(&mut self) {
        self.content_hash = compute_content_hash(
            self.source_type.as_str(),
            &self.app_name,
            &self.title,
            &self.content,
            self.source_path.as_deref().unwrap_or(""),
        );
    }
}

/// Generates a cryptographically random RFC 4122 Version 4 UUID using OS entropy.
pub fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Computes a deterministic SHA-256 hex digest used for deduplication across ingestions.
pub fn compute_content_hash(
    source_type: &str,
    app_name: &str,
    title: &str,
    content: &str,
    source_path: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source_type.as_bytes());
    hasher.update(b"|");
    hasher.update(app_name.as_bytes());
    hasher.update(b"|");
    hasher.update(title.as_bytes());
    hasher.update(b"|");
    hasher.update(source_path.as_bytes());
    hasher.update(b"|");
    hasher.update(content.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Telemetry summary for an encrypted vault (zero plaintext leaks).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStats {
    pub total_memories: usize,
    pub by_source: BTreeMap<String, usize>,
    pub by_app: BTreeMap<String, usize>,
    pub vault_size_bytes: u64,
    pub encryption_cipher: String,
    pub kdf_algorithm: String,
    pub aad_context: String,
    pub total_redactions: usize,
    pub cloud_bytes_sent: u64,
    pub capture_paused: bool,
    pub oldest_timestamp: Option<DateTime<Utc>>,
    pub newest_timestamp: Option<DateTime<Utc>>,
}
