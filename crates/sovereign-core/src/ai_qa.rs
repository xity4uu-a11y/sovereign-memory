use crate::index::{search_memories, tokenize_query, SearchHit, SearchQuery};
use crate::models::{MemoryRecord, SourceType};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
pub const DEFAULT_OLLAMA_MODEL: &str = "llama3.2";

#[derive(Debug, Error)]
pub enum QaError {
    #[error("blocked non-loopback AI endpoint `{0}`: Sovereign Memory allows only 127.0.0.1, localhost, or [::1]")]
    NonLoopbackEndpointBlocked(String),
    #[error("invalid loopback endpoint URL `{0}`")]
    InvalidEndpoint(String),
    #[error("local Ollama daemon unreachable or timed out: {0}")]
    OllamaUnavailable(String),
    #[error("unexpected Ollama HTTP response: {0}")]
    InvalidResponse(String),
}

/// Request options for natural-language grounded memory Q&A.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AskRequest {
    pub question: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub ollama_url: Option<String>,
    #[serde(default = "default_true")]
    pub use_ollama: bool,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub source_type: Option<SourceType>,
    #[serde(default)]
    pub app_name: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Single numbered provenance citation referenced in an answer (`[1]`, `[2]`, ...).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Citation {
    pub index: usize,
    pub record_id: String,
    pub title: String,
    pub app_name: String,
    pub source_type: SourceType,
    pub timestamp: DateTime<Utc>,
    pub source_path: Option<String>,
    pub line_anchor: Option<String>,
    pub snippet: String,
    pub score: f64,
}

/// Grounded natural-language answer returned by local Ollama or offline extractive fallback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AskResponse {
    pub question: String,
    pub answer: String,
    pub engine: String,
    pub model: String,
    pub ollama_fallback_reason: Option<String>,
    pub took_ms: f64,
    pub cloud_bytes_sent: u64,
    pub citations: Vec<Citation>,
}

/// Parsed loopback TCP target (`host`, `port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackTarget {
    pub host: String,
    pub port: u16,
    pub host_header: String,
}

/// Strictly validates that `url` targets loopback (`127.0.0.1`, `localhost`, or `[::1]`) over HTTP.
/// Any remote domain or LAN IP is rejected at the network boundary to enforce `0 bytes sent to cloud`.
pub fn validate_loopback_endpoint(url: &str) -> Result<LoopbackTarget, QaError> {
    let trimmed = url.trim();
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("http://") {
        rest
    } else if trimmed.starts_with("https://") {
        return Err(QaError::NonLoopbackEndpointBlocked(trimmed.to_string()));
    } else {
        return Err(QaError::InvalidEndpoint(trimmed.to_string()));
    };

    let authority = without_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .trim();

    if authority.is_empty() || authority.contains('@') {
        return Err(QaError::InvalidEndpoint(trimmed.to_string()));
    }

    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after_bracket)) = rest.split_once(']') else {
            return Err(QaError::InvalidEndpoint(trimmed.to_string()));
        };
        let port = if let Some(port_str) = after_bracket.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| QaError::InvalidEndpoint(trimmed.to_string()))?
        } else if after_bracket.is_empty() {
            11434
        } else {
            return Err(QaError::InvalidEndpoint(trimmed.to_string()));
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| QaError::InvalidEndpoint(trimmed.to_string()))?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), 11434)
    };

    let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if !is_loopback {
        return Err(QaError::NonLoopbackEndpointBlocked(trimmed.to_string()));
    }

    let connect_host = if host == "[::1]" {
        "::1".to_string()
    } else {
        host.clone()
    };

    Ok(LoopbackTarget {
        host: connect_host,
        port,
        host_header: format!("{host}:{port}"),
    })
}

/// Answers a natural-language memory question strictly grounded in top-K retrieved memories.
/// Uses local loopback Ollama when available and enabled, otherwise seamlessly falls back
/// to the deterministic offline extractive synthesizer (never fails when Ollama is offline).
pub async fn answer_memory_question(
    records: &[MemoryRecord],
    req: &AskRequest,
    now: DateTime<Utc>,
) -> Result<AskResponse, QaError> {
    let ollama_url = req
        .ollama_url
        .as_deref()
        .unwrap_or(DEFAULT_OLLAMA_URL);
    // Validate loopback policy even before attempting any socket connection.
    let target = if req.use_ollama {
        Some(validate_loopback_endpoint(ollama_url)?)
    } else {
        None
    };

    let search_resp = search_memories(
        records,
        &SearchQuery {
            query: req.question.clone(),
            source_type: req.source_type,
            app_name: req.app_name.clone(),
            since: None,
            until: None,
            limit: Some(req.limit.unwrap_or(5).clamp(1, 12)),
        },
        now,
    );

    let citations: Vec<Citation> = search_resp
        .hits
        .iter()
        .map(|h| Citation {
            index: h.citation_index,
            record_id: h.record.id.clone(),
            title: h.record.title.clone(),
            app_name: h.record.app_name.clone(),
            source_type: h.record.source_type,
            timestamp: h.record.timestamp,
            source_path: h.record.source_path.clone(),
            line_anchor: h.record.line_anchor.clone(),
            snippet: h.matched_snippet.clone(),
            score: h.score,
        })
        .collect();

    if search_resp.hits.is_empty() {
        return Ok(AskResponse {
            question: req.question.clone(),
            answer: "No matching local memories were found for that query or time range.".to_string(),
            engine: "offline_extractive".to_string(),
            model: "deterministic-extractive-v1".to_string(),
            ollama_fallback_reason: None,
            took_ms: search_resp.took_ms,
            cloud_bytes_sent: 0,
            citations,
        });
    }

    let model_name = req
        .model
        .clone()
        .unwrap_or_else(|| DEFAULT_OLLAMA_MODEL.to_string());

    if let Some(loopback_target) = target {
        let prompt = build_grounded_prompt(&req.question, &search_resp.hits);
        match call_local_ollama(&loopback_target, &model_name, &prompt).await {
            Ok(generated) if !generated.trim().is_empty() => {
                return Ok(AskResponse {
                    question: req.question.clone(),
                    answer: generated.trim().to_string(),
                    engine: "ollama_local".to_string(),
                    model: model_name,
                    ollama_fallback_reason: None,
                    took_ms: search_resp.took_ms,
                    cloud_bytes_sent: 0,
                    citations,
                });
            }
            Ok(_) => {
                let answer = synthesize_offline_extractive(&req.question, &search_resp.hits);
                return Ok(AskResponse {
                    question: req.question.clone(),
                    answer,
                    engine: "offline_extractive".to_string(),
                    model: "deterministic-extractive-v1".to_string(),
                    ollama_fallback_reason: Some("Ollama returned an empty response".to_string()),
                    took_ms: search_resp.took_ms,
                    cloud_bytes_sent: 0,
                    citations,
                });
            }
            Err(err) => {
                let answer = synthesize_offline_extractive(&req.question, &search_resp.hits);
                return Ok(AskResponse {
                    question: req.question.clone(),
                    answer,
                    engine: "offline_extractive".to_string(),
                    model: "deterministic-extractive-v1".to_string(),
                    ollama_fallback_reason: Some(err.to_string()),
                    took_ms: search_resp.took_ms,
                    cloud_bytes_sent: 0,
                    citations,
                });
            }
        }
    }

    let answer = synthesize_offline_extractive(&req.question, &search_resp.hits);
    Ok(AskResponse {
        question: req.question.clone(),
        answer,
        engine: "offline_extractive".to_string(),
        model: "deterministic-extractive-v1".to_string(),
        ollama_fallback_reason: None,
        took_ms: search_resp.took_ms,
        cloud_bytes_sent: 0,
        citations,
    })
}

fn build_grounded_prompt(question: &str, hits: &[SearchHit]) -> String {
    let mut context = String::new();
    for hit in hits {
        context.push_str(&format!(
            "[{}] ({} | {} | {}) Title: {}\nContent: {}\n\n",
            hit.citation_index,
            hit.record.timestamp.format("%Y-%m-%d %H:%M UTC"),
            hit.record.app_name,
            hit.record.source_type.as_str(),
            hit.record.title,
            hit.record.content
        ));
    }
    format!(
        "You are Sovereign Memory, a 100% local personal recall assistant. \
         Answer the user's question ONLY using the numbered local memory excerpts below. \
         Cite supporting memories inline with [1], [2], etc. and mention exact dates or apps when relevant. \
         Do not invent facts outside the provided memories.\n\n\
         Memories:\n{context}\
         Question: {question}\n\
         Grounded Answer:"
    )
}

/// Pure-Rust HTTP/1.1 client strictly targeting a validated loopback Ollama socket.
async fn call_local_ollama(
    target: &LoopbackTarget,
    model: &str,
    prompt: &str,
) -> Result<String, QaError> {
    let addr = format!("{}:{}", target.host, target.port);
    let mut stream = tokio::time::timeout(Duration::from_millis(900), TcpStream::connect(&addr))
        .await
        .map_err(|_| QaError::OllamaUnavailable(format!("connect timeout on {addr}")))?
        .map_err(|e| QaError::OllamaUnavailable(e.to_string()))?;

    let body = serde_json::json!({
        "model": model,
        "prompt": prompt,
        "stream": false,
        "options": {
            "temperature": 0.1
        }
    })
    .to_string();

    let request = format!(
        "POST /api/generate HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {}",
        target.host_header,
        body.len(),
        body
    );

    tokio::time::timeout(Duration::from_secs(12), async {
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| QaError::OllamaUnavailable(e.to_string()))?;

        let mut raw_resp = Vec::new();
        stream
            .read_to_end(&mut raw_resp)
            .await
            .map_err(|e| QaError::OllamaUnavailable(e.to_string()))?;

        parse_ollama_http_response(&raw_resp)
    })
    .await
    .map_err(|_| QaError::OllamaUnavailable("read timeout waiting for local Ollama".to_string()))?
}

fn parse_ollama_http_response(raw: &[u8]) -> Result<String, QaError> {
    let text = String::from_utf8_lossy(raw);
    let Some((headers_part, body_part)) = text.split_once("\r\n\r\n") else {
        return Err(QaError::InvalidResponse("missing HTTP header terminator".to_string()));
    };

    let status_line = headers_part.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        return Err(QaError::InvalidResponse(format!("HTTP status: {status_line}")));
    }

    let is_chunked = headers_part
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));

    let json_body = if is_chunked {
        decode_chunked_body(body_part)?
    } else {
        body_part.to_string()
    };

    let parsed: serde_json::Value = serde_json::from_str(json_body.trim())
        .map_err(|e| QaError::InvalidResponse(e.to_string()))?;

    parsed
        .get("response")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| QaError::InvalidResponse("missing `response` string field".to_string()))
}

fn decode_chunked_body(input: &str) -> Result<String, QaError> {
    let mut out = String::new();
    let mut rest = input;
    while let Some((len_line, after_len)) = rest.split_once("\r\n") {
        let hex_len = len_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_len, 16)
            .map_err(|_| QaError::InvalidResponse(format!("invalid chunk size `{hex_len}`")))?;
        if size == 0 {
            break;
        }
        if after_len.len() < size {
            return Err(QaError::InvalidResponse("truncated chunked body".to_string()));
        }
        out.push_str(&after_len[..size]);
        rest = after_len[size..].strip_prefix("\r\n").unwrap_or(&after_len[size..]);
    }
    Ok(out)
}

/// Deterministic offline grounded answer synthesizer selecting the highest-relevance sentences
/// from top-K retrieved memories and citing exact `[1]`, `[2]` timestamps and source apps.
pub fn synthesize_offline_extractive(question: &str, hits: &[SearchHit]) -> String {
    if hits.is_empty() {
        return "No matching local memories found.".to_string();
    }

    let q_terms = tokenize_query(question);
    let mut lines = Vec::new();

    for hit in hits.iter().take(3) {
        let best_sentence = pick_best_sentence(&hit.record.content, &q_terms);
        let ts = hit.record.timestamp.format("%Y-%m-%d %H:%M UTC");
        let loc = hit
            .record
            .source_path
            .as_deref()
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        lines.push(format!(
            "[{}] {} in {}{}: {} — {}",
            hit.citation_index, ts, hit.record.app_name, loc, hit.record.title, best_sentence
        ));
    }

    format!(
        "Based on {} local encrypted {}:\n{}",
        hits.len(),
        if hits.len() == 1 { "memory" } else { "memories" },
        lines.join("\n")
    )
}

fn pick_best_sentence(content: &str, query_terms: &[String]) -> String {
    let normalized = content.split_whitespace().collect::<Vec<_>>().join(" ");
    let sentences: Vec<&str> = normalized
        .split(['.', '\n'])
        .map(str::trim)
        .filter(|s| s.len() >= 12)
        .collect();

    if sentences.is_empty() {
        return normalized.chars().take(220).collect();
    }

    let mut best = sentences[0];
    let mut best_score = 0usize;

    for sentence in sentences {
        let lower = sentence.to_ascii_lowercase();
        let matches = query_terms
            .iter()
            .filter(|term| lower.contains(term.as_str()))
            .count();
        if matches > best_score {
            best_score = matches;
            best = sentence;
        }
    }

    let clipped: String = best.chars().take(240).collect();
    if clipped.ends_with('.') {
        clipped
    } else {
        format!("{clipped}.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::embed_text;
    use tokio::net::TcpListener;

    #[test]
    fn loopback_guard_blocks_remote_and_lan_endpoints() {
        assert!(validate_loopback_endpoint("http://127.0.0.1:11434").is_ok());
        assert!(validate_loopback_endpoint("http://localhost:11434").is_ok());
        assert!(validate_loopback_endpoint("http://[::1]:11434").is_ok());

        for blocked in [
            "https://api.openai.com/v1",
            "http://192.168.1.50:11434",
            "http://10.0.0.5:11434",
            "http://ollama.example.com:11434",
        ] {
            assert!(
                matches!(
                    validate_loopback_endpoint(blocked),
                    Err(QaError::NonLoopbackEndpointBlocked(_))
                ),
                "expected `{blocked}` to be blocked"
            );
        }
    }

    #[tokio::test]
    async fn mock_loopback_ollama_and_offline_fallback_both_work() {
        let now = Utc::now();
        let mut rec = MemoryRecord::new(
            SourceType::MeetingTranscript,
            now,
            "WhisperFlow",
            "Q4 Planning",
            "Q4 Launch & Architecture Review",
            "Maya confirmed our Q4 deadline is November 30 after security sign-off.",
            Some("meetings/q4.vtt".to_string()),
            Some("00:14:08".to_string()),
            vec!["q4".to_string(), "deadline".to_string()],
        );
        rec.embedding = embed_text(&format!("{} {}", rec.title, rec.content));
        let records = vec![rec];

        // 1. Live mock loopback Ollama TCP server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"response":"The Q4 deadline is November 30 after security sign-off [1]."}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let ollama_resp = answer_memory_question(
            &records,
            &AskRequest {
                question: "What did the meeting say about Q4 deadline?".to_string(),
                model: Some("llama3.2".to_string()),
                ollama_url: Some(format!("http://127.0.0.1:{port}")),
                use_ollama: true,
                limit: Some(3),
                source_type: None,
                app_name: None,
            },
            now,
        )
        .await
        .expect("ollama mock succeeds");
        server_task.await.unwrap();

        assert_eq!(ollama_resp.engine, "ollama_local");
        assert_eq!(ollama_resp.cloud_bytes_sent, 0);
        assert!(ollama_resp.answer.contains("November 30"));
        assert!(ollama_resp.answer.contains("[1]"));
        assert_eq!(ollama_resp.citations.len(), 1);

        // 2. Offline fallback when port is closed (never fails!)
        let offline_resp = answer_memory_question(
            &records,
            &AskRequest {
                question: "What did the meeting say about Q4 deadline?".to_string(),
                model: None,
                ollama_url: Some("http://127.0.0.1:1".to_string()),
                use_ollama: true,
                limit: Some(3),
                source_type: None,
                app_name: None,
            },
            now,
        )
        .await
        .expect("offline fallback succeeds cleanly");

        assert_eq!(offline_resp.engine, "offline_extractive");
        assert_eq!(offline_resp.cloud_bytes_sent, 0);
        assert!(offline_resp.ollama_fallback_reason.is_some());
        assert!(offline_resp.answer.contains("[1]"));
        assert!(offline_resp.answer.contains("November 30"));
    }
}
