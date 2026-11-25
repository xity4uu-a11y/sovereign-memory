use crate::models::{MemoryRecord, SourceType};
use crate::privacy::{PrivacyError, PrivacyGuard};
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

const SUPPORTED_DOC_EXTENSIONS: &[&str] = &[
    "md", "txt", "rs", "ts", "tsx", "js", "jsx", "py", "go", "json", "toml", "sql",
];

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "dist",
    ".next",
    "__pycache__",
];

#[derive(Debug, Error)]
pub enum IngestError {
    #[error("path does not exist: {0}")]
    PathNotFound(String),
    #[error("privacy policy blocked ingestion: {0}")]
    Privacy(#[from] PrivacyError),
    #[error("git execution failed: {0}")]
    GitFailed(String),
    #[error("failed to parse source file: {0}")]
    ParseFailed(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// Summary of an ingestion pass across any local source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestReport {
    pub records: Vec<MemoryRecord>,
    pub files_scanned: usize,
    pub skipped_excluded: usize,
    pub skipped_duplicates: usize,
    pub total_redactions: usize,
}

/// Recursively crawls a directory or single file for supported documents and code files,
/// chunking with line anchors, SHA-256 content deduplication, and `PrivacyGuard` scrubbing.
pub fn ingest_directory(root: &Path, guard: &PrivacyGuard) -> Result<IngestReport, IngestError> {
    if !root.exists() {
        return Err(IngestError::PathNotFound(root.display().to_string()));
    }

    let mut files = Vec::new();
    collect_files(root, &mut files)?;

    let mut report = IngestReport {
        records: Vec::new(),
        files_scanned: 0,
        skipped_excluded: 0,
        skipped_duplicates: 0,
        total_redactions: 0,
    };
    let mut seen_hashes = HashSet::new();

    for file_path in files {
        let rel = file_path
            .strip_prefix(root)
            .unwrap_or(&file_path)
            .to_string_lossy()
            .replace('\\', "/");
        let display_name = if rel.is_empty() {
            file_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| file_path.to_string_lossy().to_string())
        } else {
            rel
        };

        if guard
            .should_exclude("Filesystem", &display_name, Some(&file_path.to_string_lossy()))
            .is_some()
        {
            report.skipped_excluded += 1;
            continue;
        }

        let Ok(raw_text) = fs::read_to_string(&file_path) else {
            continue;
        };
        if raw_text.trim().is_empty() {
            continue;
        }

        report.files_scanned += 1;
        let mtime = file_modified_utc(&file_path);
        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("txt")
            .to_ascii_lowercase();

        let chunks = chunk_with_line_anchors(&raw_text, 40, 5);
        let total_chunks = chunks.len();

        for (idx, (start_line, end_line, chunk_text)) in chunks.into_iter().enumerate() {
            let scrubbed = guard.scrub_text(&chunk_text);
            let title = if total_chunks == 1 {
                display_name.clone()
            } else {
                format!("{display_name} (chunk {}/{})", idx + 1, total_chunks)
            };

            let mut record = MemoryRecord::new(
                SourceType::Document,
                mtime,
                "Local Docs",
                &display_name,
                title,
                scrubbed.cleaned,
                Some(file_path.to_string_lossy().to_string()),
                Some(format!("L{start_line}-L{end_line}")),
                vec!["document".to_string(), ext.clone()],
            );
            record.redactions_applied = scrubbed.redactions;

            if !seen_hashes.insert(record.content_hash.clone()) {
                report.skipped_duplicates += 1;
                continue;
            }
            report.total_redactions += scrubbed.redactions;
            report.records.push(record);
        }
    }

    Ok(report)
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), IngestError> {
    if path.is_file() {
        if is_supported_doc_file(path) {
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let child = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if child.is_dir() {
            if IGNORED_DIRS.contains(&name.as_str()) {
                continue;
            }
            collect_files(&child, out)?;
        } else if is_supported_doc_file(&child) {
            out.push(child);
        }
    }
    Ok(())
}

fn is_supported_doc_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    SUPPORTED_DOC_EXTENSIONS.contains(&lower.as_str())
}

fn file_modified_utc(path: &Path) -> DateTime<Utc> {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(|_| Utc::now())
}

fn chunk_with_line_anchors(text: &str, max_lines: usize, overlap: usize) -> Vec<(usize, usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return Vec::new();
    }
    let step = max_lines.saturating_sub(overlap).max(1);
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < lines.len() {
        let end = (start + max_lines).min(lines.len());
        let body = lines[start..end].join("\n");
        if !body.trim().is_empty() {
            chunks.push((start + 1, end, body));
        }
        if end == lines.len() {
            break;
        }
        start += step;
    }
    chunks
}

/// Ingests local Git commit history and touched files from any local repository
/// so users can search every historical iteration of code they authored.
pub fn ingest_git_repo(
    repo_path: &Path,
    limit: usize,
    guard: &PrivacyGuard,
) -> Result<IngestReport, IngestError> {
    if !repo_path.exists() {
        return Err(IngestError::PathNotFound(repo_path.display().to_string()));
    }

    let limit_str = limit.max(1).to_string();
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args([
            "log",
            "-n",
            &limit_str,
            "--date=iso-strict",
            "--name-status",
            "--format=%x1e%H%x1f%h%x1f%an%x1f%aI%x1f%s%x1f%b%x1f",
        ])
        .output()
        .map_err(|e| IngestError::GitFailed(e.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(IngestError::GitFailed(stderr.trim().to_string()));
    }

    let repo_name = repo_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "repository".to_string());

    let raw = String::from_utf8_lossy(&output.stdout);
    let mut report = IngestReport {
        records: Vec::new(),
        files_scanned: 1,
        skipped_excluded: 0,
        skipped_duplicates: 0,
        total_redactions: 0,
    };
    let mut seen_hashes = HashSet::new();

    for entry in raw.split('\x1e') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('\x1f').collect();
        if parts.len() < 6 {
            continue;
        }

        let short_hash = parts[1].trim();
        let author = parts[2].trim();
        let date_str = parts[3].trim();
        let subject = parts[4].trim();
        let body = parts[5].trim();
        let files_section = parts.get(6).map(|s| s.trim()).unwrap_or("");

        if guard
            .should_exclude("Git", subject, Some(&repo_path.to_string_lossy()))
            .is_some()
        {
            report.skipped_excluded += 1;
            continue;
        }

        let timestamp = DateTime::parse_from_rfc3339(date_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());

        let mut content = format!("Commit {short_hash} by {author}: {subject}");
        if !body.is_empty() {
            content.push_str("\n\n");
            content.push_str(body);
        }
        if !files_section.is_empty() {
            content.push_str("\n\nFiles changed:\n");
            content.push_str(files_section);
        }

        let scrubbed = guard.scrub_text(&content);
        let mut record = MemoryRecord::new(
            SourceType::GitCommit,
            timestamp,
            "Git",
            format!("{repo_name} ({short_hash})"),
            format!("[{repo_name}] {subject}"),
            scrubbed.cleaned,
            Some(repo_path.to_string_lossy().to_string()),
            Some(short_hash.to_string()),
            vec!["git_commit".to_string(), repo_name.clone()],
        );
        record.redactions_applied = scrubbed.redactions;

        if !seen_hashes.insert(record.content_hash.clone()) {
            report.skipped_duplicates += 1;
            continue;
        }
        report.total_redactions += scrubbed.redactions;
        report.records.push(record);
    }

    Ok(report)
}

/// Imports Chrome/Brave/Edge or Firefox Bookmarks JSON exports and local JSON history lists.
pub fn ingest_browser_bookmarks(
    path: &Path,
    guard: &PrivacyGuard,
) -> Result<IngestReport, IngestError> {
    if !path.exists() {
        return Err(IngestError::PathNotFound(path.display().to_string()));
    }
    let raw = fs::read_to_string(path)?;
    let parsed: Value =
        serde_json::from_str(&raw).map_err(|e| IngestError::ParseFailed(e.to_string()))?;

    let mut extracted = Vec::new();
    collect_bookmark_nodes(&parsed, "Bookmarks", &mut extracted);

    let mut report = IngestReport {
        records: Vec::new(),
        files_scanned: 1,
        skipped_excluded: 0,
        skipped_duplicates: 0,
        total_redactions: 0,
    };
    let mut seen_hashes = HashSet::new();

    for (folder, title, url, ts) in extracted {
        if guard
            .should_exclude("Browser", &title, Some(&url))
            .is_some()
        {
            report.skipped_excluded += 1;
            continue;
        }

        let body = format!("{title}\nURL: {url}\nFolder: {folder}");
        let scrubbed = guard.scrub_text(&body);
        let mut record = MemoryRecord::new(
            SourceType::BrowserBookmark,
            ts,
            "Browser",
            &title,
            &title,
            scrubbed.cleaned,
            Some(url),
            Some(folder.clone()),
            vec!["browser_bookmark".to_string(), folder],
        );
        record.redactions_applied = scrubbed.redactions;

        if !seen_hashes.insert(record.content_hash.clone()) {
            report.skipped_duplicates += 1;
            continue;
        }
        report.total_redactions += scrubbed.redactions;
        report.records.push(record);
    }

    Ok(report)
}

fn collect_bookmark_nodes(
    node: &Value,
    folder: &str,
    out: &mut Vec<(String, String, String, DateTime<Utc>)>,
) {
    match node {
        Value::Array(items) => {
            for item in items {
                collect_bookmark_nodes(item, folder, out);
            }
        }
        Value::Object(map) => {
            // Chrome/Brave `roots` object
            if let Some(roots) = map.get("roots").and_then(Value::as_object) {
                for (root_name, root_val) in roots {
                    collect_bookmark_nodes(root_val, root_name, out);
                }
                return;
            }

            let url = map
                .get("url")
                .or_else(|| map.get("uri"))
                .and_then(Value::as_str);
            let title = map
                .get("name")
                .or_else(|| map.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("Untitled Bookmark");

            if let Some(u) = url {
                if !u.trim().is_empty() {
                    let ts = extract_bookmark_timestamp(map);
                    out.push((folder.to_string(), title.to_string(), u.to_string(), ts));
                }
            }

            if let Some(children) = map.get("children") {
                let next_folder = map
                    .get("name")
                    .or_else(|| map.get("title"))
                    .and_then(Value::as_str)
                    .unwrap_or(folder);
                collect_bookmark_nodes(children, next_folder, out);
            }
        }
        _ => {}
    }
}

fn extract_bookmark_timestamp(map: &serde_json::Map<String, Value>) -> DateTime<Utc> {
    if let Some(iso) = map
        .get("visited_at")
        .or_else(|| map.get("timestamp"))
        .and_then(Value::as_str)
    {
        if let Ok(dt) = DateTime::parse_from_rfc3339(iso) {
            return dt.with_timezone(&Utc);
        }
    }
    // Firefox dateAdded is microseconds since Unix epoch.
    if let Some(micros) = map.get("dateAdded").and_then(Value::as_i64) {
        if let Some(dt) = Utc.timestamp_micros(micros).single() {
            return dt;
        }
    }
    // Chrome date_added is microseconds since 1601-01-01.
    if let Some(chrome_raw) = map.get("date_added").and_then(Value::as_str) {
        if let Ok(chrome_micros) = chrome_raw.parse::<i64>() {
            let unix_micros = chrome_micros - 11_644_473_600_000_000;
            if let Some(dt) = Utc.timestamp_micros(unix_micros).single() {
                return dt;
            }
        }
    }
    Utc::now()
}

/// Imports `.zsh_history`, `.bash_history`, or PowerShell `ConsoleHost_history.txt`,
/// scrubbing EVERY command line through `PrivacyGuard` BEFORE indexing so secrets in CLI
/// flags never enter the encrypted vault.
pub fn ingest_terminal_history(
    path: &Path,
    guard: &PrivacyGuard,
) -> Result<IngestReport, IngestError> {
    if !path.exists() {
        return Err(IngestError::PathNotFound(path.display().to_string()));
    }

    let raw = fs::read_to_string(path)?;
    let shell_name = detect_shell_name(path);
    let mut report = IngestReport {
        records: Vec::new(),
        files_scanned: 1,
        skipped_excluded: 0,
        skipped_duplicates: 0,
        total_redactions: 0,
    };
    let mut seen_hashes = HashSet::new();
    let mut pending_bash_ts: Option<DateTime<Utc>> = None;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        // Bash extended history timestamp comment `#1700000000`.
        if let Some(rest) = line.strip_prefix('#') {
            if let Ok(secs) = rest.trim().parse::<i64>() {
                pending_bash_ts = Utc.timestamp_opt(secs, 0).single();
                continue;
            }
        }

        // Zsh extended format `: 1700000000:0;command`
        let (ts, cmd) = if let Some(rest) = line.strip_prefix(": ") {
            if let Some((meta, command)) = rest.split_once(';') {
                let epoch = meta
                    .split(':')
                    .next()
                    .and_then(|s| s.trim().parse::<i64>().ok())
                    .and_then(|secs| Utc.timestamp_opt(secs, 0).single())
                    .unwrap_or_else(Utc::now);
                (epoch, command.trim())
            } else {
                (Utc::now(), line)
            }
        } else {
            (pending_bash_ts.take().unwrap_or_else(Utc::now), line)
        };

        if cmd.is_empty() {
            continue;
        }

        if guard
            .should_exclude(&shell_name, cmd, Some(&path.to_string_lossy()))
            .is_some()
        {
            report.skipped_excluded += 1;
            continue;
        }

        let scrubbed = guard.scrub_text(cmd);
        let preview: String = scrubbed.cleaned.chars().take(72).collect();
        let mut record = MemoryRecord::new(
            SourceType::TerminalCmd,
            ts,
            &shell_name,
            format!("$ {preview}"),
            format!("$ {preview}"),
            scrubbed.cleaned,
            Some(path.to_string_lossy().to_string()),
            Some(format!("L{}", line_idx + 1)),
            vec!["terminal_cmd".to_string(), shell_name.to_ascii_lowercase()],
        );
        record.redactions_applied = scrubbed.redactions;

        if !seen_hashes.insert(record.content_hash.clone()) {
            report.skipped_duplicates += 1;
            continue;
        }
        report.total_redactions += scrubbed.redactions;
        report.records.push(record);
    }

    Ok(report)
}

fn detect_shell_name(path: &Path) -> String {
    let lower = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.contains("zsh") {
        "Zsh".to_string()
    } else if lower.contains("bash") {
        "Bash".to_string()
    } else if lower.contains("consolehost") || lower.contains("powershell") {
        "PowerShell".to_string()
    } else {
        "Terminal".to_string()
    }
}

/// Opt-in importer for `.vtt`, `.srt`, or `.txt` meeting transcripts (e.g. from WhisperFlow).
/// Strictly requires explicit consent (`consent_confirmed == true` or `audio_consent_granted == true`).
pub fn ingest_meeting_transcript(
    path: &Path,
    consent_confirmed: bool,
    guard: &PrivacyGuard,
) -> Result<IngestReport, IngestError> {
    guard.require_audio_consent(consent_confirmed)?;

    if !path.exists() {
        return Err(IngestError::PathNotFound(path.display().to_string()));
    }

    let raw = fs::read_to_string(path)?;
    let title_stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "Meeting Transcript".to_string());

    if guard
        .should_exclude("Meeting Transcript", &title_stem, Some(&path.to_string_lossy()))
        .is_some()
    {
        return Ok(IngestReport {
            records: Vec::new(),
            files_scanned: 1,
            skipped_excluded: 1,
            skipped_duplicates: 0,
            total_redactions: 0,
        });
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("txt")
        .to_ascii_lowercase();

    let segments = match ext.as_str() {
        "vtt" | "srt" => parse_caption_segments(&raw),
        _ => parse_plain_transcript_segments(&raw),
    };

    let mtime = file_modified_utc(path);
    let mut report = IngestReport {
        records: Vec::new(),
        files_scanned: 1,
        skipped_excluded: 0,
        skipped_duplicates: 0,
        total_redactions: 0,
    };
    let mut seen_hashes = HashSet::new();

    for (idx, (cue_ts, speaker, text)) in segments.into_iter().enumerate() {
        let scrubbed = guard.scrub_text(&text);
        let formatted_body = if let Some(ref sp) = speaker {
            format!("{sp}: {}", scrubbed.cleaned)
        } else {
            scrubbed.cleaned.clone()
        };

        let mut tags = vec!["meeting_transcript".to_string(), ext.clone()];
        if let Some(sp) = speaker {
            tags.push(format!("speaker:{sp}"));
        }

        let mut record = MemoryRecord::new(
            SourceType::MeetingTranscript,
            mtime,
            "WhisperFlow",
            format!("{title_stem} ({cue_ts})"),
            format!("{title_stem} — Segment {}", idx + 1),
            formatted_body,
            Some(path.to_string_lossy().to_string()),
            Some(cue_ts),
            tags,
        );
        record.redactions_applied = scrubbed.redactions;

        if !seen_hashes.insert(record.content_hash.clone()) {
            report.skipped_duplicates += 1;
            continue;
        }
        report.total_redactions += scrubbed.redactions;
        report.records.push(record);
    }

    Ok(report)
}

fn parse_caption_segments(raw: &str) -> Vec<(String, Option<String>, String)> {
    let mut segments = Vec::new();
    let lines: Vec<&str> = raw.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i].trim();
        if line.contains("-->") {
            let cue_ts = line.split("-->").next().unwrap_or("00:00:00").trim().to_string();
            i += 1;
            let mut body_lines = Vec::new();
            while i < lines.len() && !lines[i].trim().is_empty() {
                body_lines.push(lines[i].trim());
                i += 1;
            }
            let joined = body_lines.join(" ");
            if !joined.is_empty() {
                let (speaker, cleaned_line) = extract_speaker(&joined);
                segments.push((cue_ts, speaker, cleaned_line));
            }
        } else {
            i += 1;
        }
    }
    segments
}

fn parse_plain_transcript_segments(raw: &str) -> Vec<(String, Option<String>, String)> {
    let mut segments = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (cue_ts, rest) = if let Some(after_open) = trimmed.strip_prefix('[') {
            if let Some((ts_part, remainder)) = after_open.split_once(']') {
                (ts_part.trim().to_string(), remainder.trim())
            } else {
                (format!("L{}", idx + 1), trimmed)
            }
        } else {
            (format!("L{}", idx + 1), trimmed)
        };
        let (speaker, text) = extract_speaker(rest);
        if !text.is_empty() {
            segments.push((cue_ts, speaker, text));
        }
    }
    segments
}

fn extract_speaker(line: &str) -> (Option<String>, String) {
    // WebVTT voice tag `<v Alice>Hello world</v>`
    if let Some(after_v) = line.strip_prefix("<v ") {
        if let Some((sp, rest)) = after_v.split_once('>') {
            let clean = rest.replace("</v>", "").trim().to_string();
            return (Some(sp.trim().to_string()), clean);
        }
    }
    if let Some((sp, rest)) = line.split_once(':') {
        let candidate = sp.trim();
        if !candidate.is_empty()
            && candidate.len() <= 32
            && !candidate.contains("http")
            && candidate.chars().all(|c| c.is_alphanumeric() || c == ' ' || c == '_' || c == '-')
        {
            return (Some(candidate.to_string()), rest.trim().to_string());
        }
    }
    (None, line.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn document_crawler_indexes_with_line_anchors_and_scrubbing() {
        let dir = tempdir().unwrap();
        let note_path = dir.path().join("architecture.md");
        let pw_line = ["password", "=", "demo_secret_pw_99"].concat();
        fs::write(
            &note_path,
            format!("# Vault Architecture\nArgon2id + AES-256-GCM.\n{pw_line}\n"),
        )
        .unwrap();

        let guard = PrivacyGuard::default();
        let report = ingest_directory(dir.path(), &guard).expect("ingest directory");

        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.records[0].line_anchor.as_deref(), Some("L1-L3"));
        assert_eq!(report.total_redactions, 1);
        assert!(report.records[0].content.contains("[REDACTED:PASSWORD]"));
        assert!(!report.records[0].content.contains("demo_secret_pw_99"));
    }

    #[test]
    fn git_history_ingestor_reads_real_temp_repository() {
        let dir = tempdir().unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .current_dir(dir.path())
                .args(args)
                .status()
                .expect("git command runs");
            assert!(status.success(), "git {:?} failed", args);
        };

        run(&["init", "-b", "main"]);
        run(&["config", "user.name", "Test Engineer"]);
        run(&["config", "user.email", "test@example.local"]);
        fs::write(dir.path().join("lib.rs"), "pub fn recall() -> u32 { 1 }\n").unwrap();
        run(&["add", "lib.rs"]);
        run(&["commit", "-m", "feat: initial recall function"]);

        fs::write(dir.path().join("lib.rs"), "pub fn recall() -> u32 { 2 }\n").unwrap();
        run(&["add", "lib.rs"]);
        run(&["commit", "-m", "refactor: optimize recall index"]);

        let guard = PrivacyGuard::default();
        let report = ingest_git_repo(dir.path(), 10, &guard).expect("git ingest succeeds");
        assert_eq!(report.records.len(), 2);
        assert_eq!(report.records[0].source_type, SourceType::GitCommit);
        assert!(report.records[0].title.contains("optimize recall index"));
        assert!(report.records[0].content.contains("lib.rs"));
    }

    #[test]
    fn browser_bookmarks_parser_handles_chrome_json() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("Bookmarks");
        fs::write(
            &path,
            r#"{
              "roots": {
                "bookmark_bar": {
                  "name": "Bookmarks Bar",
                  "children": [
                    {
                      "name": "Async Rust Book",
                      "type": "url",
                      "url": "https://rust-lang.github.io/async-book/",
                      "date_added": "13370000000000000"
                    },
                    {
                      "name": "Private Window Banking",
                      "type": "url",
                      "url": "https://bank.example.local/private"
                    }
                  ]
                }
              }
            }"#,
        )
        .unwrap();

        let guard = PrivacyGuard::default();
        let report = ingest_browser_bookmarks(&path, &guard).expect("bookmarks parsed");
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.skipped_excluded, 1);
        assert_eq!(report.records[0].title, "Async Rust Book");
    }

    #[test]
    fn terminal_history_importer_scrubs_secrets_before_indexing() {
        let dir = tempdir().unwrap();
        let hist = dir.path().join(".zsh_history");
        let bearer = ["Bearer ", "local_demo_tok_88776655"].concat();
        fs::write(
            &hist,
            format!(
                ": 1731840000:0;cargo test -p sovereign-core\n: 1731840060:0;curl -H \"Authorization: {bearer}\" http://127.0.0.1:8742/api/health\n"
            ),
        )
        .unwrap();

        let guard = PrivacyGuard::default();
        let report = ingest_terminal_history(&hist, &guard).expect("terminal history parsed");
        assert_eq!(report.records.len(), 2);
        assert_eq!(report.total_redactions, 1);
        assert!(report.records[1].content.contains("Bearer [REDACTED:TOKEN]"));
        assert!(!report.records[1].content.contains("local_demo_tok_88776655"));
    }

    #[test]
    fn meeting_transcript_enforces_opt_in_consent_and_parses_vtt() {
        let dir = tempdir().unwrap();
        let vtt = dir.path().join("q4-planning.vtt");
        fs::write(
            &vtt,
            "WEBVTT\n\n00:01:12.000 --> 00:01:18.500\n<v Maya>Our Q4 deadline is November 30 after security sign-off.</v>\n",
        )
        .unwrap();

        let guard = PrivacyGuard::default();
        let blocked = ingest_meeting_transcript(&vtt, false, &guard);
        assert!(matches!(
            blocked,
            Err(IngestError::Privacy(PrivacyError::AudioConsentRequired))
        ));

        let report = ingest_meeting_transcript(&vtt, true, &guard).expect("consented vtt parses");
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.records[0].line_anchor.as_deref(), Some("00:01:12.000"));
        assert!(report.records[0].content.contains("Maya:"));
        assert!(report.records[0].tags.contains(&"speaker:Maya".to_string()));
    }
}
