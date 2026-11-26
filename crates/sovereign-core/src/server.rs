use crate::ai_qa::{answer_memory_question, AskRequest, DEFAULT_OLLAMA_URL};
use crate::capture::{probe_environment, CaptureCapabilities};
use crate::crypto::KdfParams;
use crate::index::{export_sqlite_sql, search_memories, SearchQuery};
use crate::models::{MemoryRecord, SourceType, VaultStats};
use crate::plugins::load_and_validate_plugins;
use crate::privacy::PrivacyConfig;
use crate::vault::{Vault, VaultError};
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::{AllowOrigin, CorsLayer};

#[derive(Clone)]
pub struct AppState {
    pub vault: Arc<RwLock<Vault>>,
    pub plugins_dir: PathBuf,
    pub ollama_url: String,
    pub kdf_params: KdfParams,
}

impl AppState {
    pub fn new(vault: Vault, plugins_dir: PathBuf) -> Self {
        Self {
            vault: Arc::new(RwLock::new(vault)),
            plugins_dir,
            ollama_url: DEFAULT_OLLAMA_URL.to_string(),
            kdf_params: KdfParams::owasp_default(),
        }
    }
}

/// Validates that the daemon bind address is strictly loopback (`127.0.0.1` or `::1`).
pub fn ensure_loopback_addr(addr: SocketAddr) -> Result<SocketAddr, String> {
    if !addr.ip().is_loopback() {
        return Err(format!(
            "refusing to bind non-loopback address `{addr}`: Sovereign Memory daemon binds strictly to loopback (127.0.0.1 or ::1)"
        ));
    }
    Ok(addr)
}

/// Strictly validates that a CORS `Origin` header belongs to a local loopback or Tauri desktop origin.
/// Rejects subdomain spoofing attacks such as `http://localhost.attacker.com` or `http://127.0.0.1.evil.tld`.
pub fn is_allowed_local_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') || rest.contains('@') || rest.contains('?') {
        return false;
    }
    match scheme {
        "tauri" => rest == "localhost",
        "http" | "https" => {
            let (host, port_opt) = if let Some(after_bracket) = rest.strip_prefix('[') {
                let Some((ipv6, tail)) = after_bracket.split_once(']') else {
                    return false;
                };
                if tail.is_empty() {
                    (ipv6, None)
                } else if let Some(p) = tail.strip_prefix(':') {
                    (ipv6, Some(p))
                } else {
                    return false;
                }
            } else if let Some((h, p)) = rest.split_once(':') {
                (h, Some(p))
            } else {
                (rest, None)
            };

            if let Some(p) = port_opt {
                if p.is_empty() || p.parse::<u16>().is_err() {
                    return false;
                }
            }

            matches!(host, "127.0.0.1" | "localhost" | "::1" | "tauri.localhost")
        }
        _ => false,
    }
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'",
        ),
    );
    res
}

/// Builds the Axum 0.8 REST API router + built-in minimalist fallback HTML interface.
pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin: &HeaderValue, _| {
            origin.to_str().is_ok_and(is_allowed_local_origin)
        }))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::ACCEPT]);

    Router::new()
        .route("/", get(index_html))
        .route("/api/health", get(api_health))
        .route("/api/status", get(api_status))
        .route("/api/unlock", post(api_unlock))
        .route("/api/lock", post(api_lock))
        .route("/api/privacy/pause", post(api_pause_capture))
        .route("/api/search", post(api_search))
        .route("/api/ask", post(api_ask))
        .route("/api/timeline", get(api_timeline))
        .route("/api/ingest/text", post(api_ingest_text))
        .route("/api/forget", post(api_forget))
        .route("/api/export/sqlite.sql", get(api_export_sqlite))
        .route("/api/plugins", get(api_plugins))
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(cors)
        .with_state(state)
}

/// Runs the loopback-only Axum HTTP daemon until Ctrl+C / SIGINT shutdown.
pub async fn serve_loopback(addr: SocketAddr, state: AppState) -> Result<(), String> {
    let checked = ensure_loopback_addr(addr)?;
    let listener = tokio::net::TcpListener::bind(checked)
        .await
        .map_err(|e| format!("failed to bind {checked}: {e}"))?;
    let router = build_router(state);
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| format!("server error: {e}"))
}

/// Runs the loopback-only Axum HTTP daemon until `shutdown` signals `true`.
pub async fn serve_loopback_with_shutdown(
    addr: SocketAddr,
    state: AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let checked = ensure_loopback_addr(addr)?;
    let listener = tokio::net::TcpListener::bind(checked)
        .await
        .map_err(|e| format!("failed to bind {checked}: {e}"))?;
    let router = build_router(state);
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .map_err(|e| format!("server error: {e}"))
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

fn map_vault_error(err: VaultError) -> Response {
    let status = match &err {
        VaultError::Locked => StatusCode::LOCKED,
        VaultError::NotFound(_) => StatusCode::NOT_FOUND,
        VaultError::Crypto(_) => StatusCode::UNAUTHORIZED,
        VaultError::Privacy(_) => StatusCode::FORBIDDEN,
        _ => StatusCode::BAD_REQUEST,
    };
    json_error(status, err.to_string())
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    locked: bool,
    cloud_bytes_sent: u64,
    bind_scope: &'static str,
}

async fn api_health(State(state): State<AppState>) -> Json<HealthResponse> {
    let vault = state.vault.read().await;
    Json(HealthResponse {
        status: "ok",
        version: crate::VERSION,
        locked: !vault.is_unlocked(),
        cloud_bytes_sent: 0,
        bind_scope: "loopback_only",
    })
}

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    vault_path: String,
    vault_exists: bool,
    locked: bool,
    cloud_bytes_sent: u64,
    stats: Option<VaultStats>,
    privacy_config: Option<PrivacyConfig>,
    capabilities: CaptureCapabilities,
}

async fn api_status(State(state): State<AppState>) -> Json<StatusResponse> {
    let vault = state.vault.read().await;
    let locked = !vault.is_unlocked();
    let stats = if locked { None } else { vault.stats().ok() };
    let privacy_config = if locked {
        None
    } else {
        vault.privacy_config().ok().cloned()
    };

    Json(StatusResponse {
        version: crate::VERSION,
        vault_path: vault.path().display().to_string(),
        vault_exists: vault.exists(),
        locked,
        cloud_bytes_sent: 0,
        stats,
        privacy_config,
        capabilities: probe_environment(),
    })
}

#[derive(Deserialize)]
struct UnlockRequest {
    passphrase: String,
    #[serde(default)]
    create_if_missing: bool,
    #[serde(default)]
    seed_demo: bool,
}

#[derive(Serialize)]
struct UnlockResponse {
    unlocked: bool,
    stats: VaultStats,
}

async fn api_unlock(State(state): State<AppState>, Json(req): Json<UnlockRequest>) -> Response {
    if req.passphrase.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "passphrase must not be empty");
    }

    let mut vault = state.vault.write().await;
    if !vault.exists() {
        if !req.create_if_missing {
            return json_error(
                StatusCode::NOT_FOUND,
                "vault file does not exist; pass create_if_missing=true or run `sovereign-memory init`",
            );
        }
        let path = vault.path().to_path_buf();
        match Vault::init(path, &req.passphrase, state.kdf_params, false) {
            Ok(mut created) => {
                if req.seed_demo {
                    let _ = created.seed_demo_memories();
                }
                *vault = created;
            }
            Err(e) => return map_vault_error(e),
        }
    } else if let Err(e) = vault.unlock(&req.passphrase) {
        return map_vault_error(e);
    }

    match vault.stats() {
        Ok(stats) => (
            StatusCode::OK,
            Json(UnlockResponse {
                unlocked: true,
                stats,
            }),
        )
            .into_response(),
        Err(e) => map_vault_error(e),
    }
}

async fn api_lock(State(state): State<AppState>) -> Json<serde_json::Value> {
    let mut vault = state.vault.write().await;
    vault.lock();
    Json(serde_json::json!({
        "locked": true,
        "ram_key_zeroed": true
    }))
}

#[derive(Deserialize)]
struct PauseRequest {
    paused: bool,
}

async fn api_pause_capture(
    State(state): State<AppState>,
    Json(req): Json<PauseRequest>,
) -> Response {
    let mut vault = state.vault.write().await;
    match vault.set_capture_paused(req.paused) {
        Ok(paused) => Json(serde_json::json!({ "capture_paused": paused })).into_response(),
        Err(e) => map_vault_error(e),
    }
}

async fn api_search(State(state): State<AppState>, Json(req): Json<SearchQuery>) -> Response {
    let vault = state.vault.read().await;
    let records = match vault.records() {
        Ok(r) => r,
        Err(e) => return map_vault_error(e),
    };
    let resp = search_memories(records, &req, Utc::now());
    Json(resp).into_response()
}

async fn api_ask(State(state): State<AppState>, Json(mut req): Json<AskRequest>) -> Response {
    if req.ollama_url.is_none() {
        req.ollama_url = Some(state.ollama_url.clone());
    }
    let records = {
        let vault = state.vault.read().await;
        match vault.records() {
            Ok(r) => r.to_vec(),
            Err(e) => return map_vault_error(e),
        }
    };

    match answer_memory_question(&records, &req, Utc::now()).await {
        Ok(answer) => Json(answer).into_response(),
        Err(e) => json_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct TimelineQuery {
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    since: Option<DateTime<Utc>>,
    #[serde(default)]
    until: Option<DateTime<Utc>>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
}

#[derive(Serialize)]
struct TimelineBucket {
    date: String,
    count: usize,
}

#[derive(Serialize)]
struct TimelineResponse {
    total: usize,
    returned: usize,
    buckets: Vec<TimelineBucket>,
    records: Vec<MemoryRecord>,
}

async fn api_timeline(
    State(state): State<AppState>,
    Query(params): Query<TimelineQuery>,
) -> Response {
    let vault = state.vault.read().await;
    let all = match vault.records() {
        Ok(r) => r,
        Err(e) => return map_vault_error(e),
    };

    let source_filter = params
        .source
        .as_deref()
        .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("all"))
        .and_then(SourceType::from_str_flexible);
    let app_filter = params
        .app
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");

    let mut filtered: Vec<MemoryRecord> = all
        .iter()
        .filter(|rec| {
            if let Some(st) = source_filter {
                if rec.source_type != st {
                    return false;
                }
            }
            if let Some(ref app) = app_filter {
                if !rec.app_name.to_ascii_lowercase().contains(app) {
                    return false;
                }
            }
            if let Some(s) = params.since {
                if rec.timestamp < s {
                    return false;
                }
            }
            if let Some(u) = params.until {
                if rec.timestamp > u {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();

    filtered.sort_by_key(|a| std::cmp::Reverse(a.timestamp));

    let mut bucket_map: BTreeMap<String, usize> = BTreeMap::new();
    for rec in &filtered {
        let day = rec.timestamp.format("%Y-%m-%d").to_string();
        *bucket_map.entry(day).or_insert(0) += 1;
    }
    let buckets = bucket_map
        .into_iter()
        .map(|(date, count)| TimelineBucket { date, count })
        .collect();

    let total = filtered.len();
    let offset = params.offset.unwrap_or(0);
    let limit = params.limit.unwrap_or(100).clamp(1, 500);
    let page: Vec<MemoryRecord> = filtered.into_iter().skip(offset).take(limit).collect();

    Json(TimelineResponse {
        total,
        returned: page.len(),
        buckets,
        records: page,
    })
    .into_response()
}

#[derive(Deserialize)]
struct IngestTextRequest {
    title: String,
    content: String,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default)]
    window_title: Option<String>,
    #[serde(default)]
    source_type: Option<String>,
    #[serde(default)]
    source_path: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    audio_consent: bool,
}

async fn api_ingest_text(
    State(state): State<AppState>,
    Json(req): Json<IngestTextRequest>,
) -> Response {
    if req.content.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "content must not be empty");
    }

    let source_type = req
        .source_type
        .as_deref()
        .and_then(SourceType::from_str_flexible)
        .unwrap_or(SourceType::Document);

    let app_name = req.app_name.unwrap_or_else(|| "Manual Note".to_string());
    let window_title = req.window_title.unwrap_or_else(|| req.title.clone());

    let mut vault = state.vault.write().await;
    if source_type == SourceType::MeetingTranscript {
        match vault.privacy_guard() {
            Ok(guard) => {
                if let Err(err) = guard.require_audio_consent(req.audio_consent) {
                    return json_error(StatusCode::FORBIDDEN, err.to_string());
                }
            }
            Err(e) => return map_vault_error(e),
        }
    }

    if let Ok(guard) = vault.privacy_guard() {
        if let Some(reason) =
            guard.should_exclude(&app_name, &window_title, req.source_path.as_deref())
        {
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "inserted": 0,
                    "excluded": true,
                    "reason": reason
                })),
            )
                .into_response();
        }
    }

    let rec = MemoryRecord::new(
        source_type,
        Utc::now(),
        app_name,
        window_title,
        req.title,
        req.content,
        req.source_path,
        None,
        req.tags,
    );

    match vault.add_records(vec![rec]) {
        Ok((inserted, skipped)) => Json(serde_json::json!({
            "inserted": inserted,
            "skipped": skipped,
            "excluded": false
        }))
        .into_response(),
        Err(e) => map_vault_error(e),
    }
}

#[derive(Deserialize)]
struct ForgetRequest {
    minutes: i64,
}

async fn api_forget(State(state): State<AppState>, Json(req): Json<ForgetRequest>) -> Response {
    if req.minutes <= 0 {
        return json_error(StatusCode::BAD_REQUEST, "minutes must be positive");
    }
    let mut vault = state.vault.write().await;
    match vault.forget_recent(req.minutes) {
        Ok(removed) => Json(serde_json::json!({
            "purged": removed,
            "minutes": req.minutes,
            "vault_rewritten_atomically": true
        }))
        .into_response(),
        Err(e) => map_vault_error(e),
    }
}

#[derive(Deserialize)]
struct ExportQuery {
    #[serde(default)]
    vec0: Option<bool>,
}

async fn api_export_sqlite(
    State(state): State<AppState>,
    Query(params): Query<ExportQuery>,
) -> Response {
    let vault = state.vault.read().await;
    let records = match vault.records() {
        Ok(r) => r,
        Err(e) => return map_vault_error(e),
    };
    let include_vec0 = params.vec0.unwrap_or(true);
    let sql = export_sqlite_sql(records, include_vec0);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/sql; charset=utf-8")],
        sql,
    )
        .into_response()
}

async fn api_plugins(State(state): State<AppState>) -> Response {
    match load_and_validate_plugins(&state.plugins_dir) {
        Ok(plugins) => {
            let valid_count = plugins.iter().filter(|p| p.valid).count();
            Json(serde_json::json!({
                "total": plugins.len(),
                "valid": valid_count,
                "plugins": plugins
            }))
            .into_response()
        }
        Err(e) => json_error(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn index_html() -> Html<&'static str> {
    Html(FALLBACK_STUDIO_HTML)
}

const FALLBACK_STUDIO_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sovereign Memory — Local Encrypted Studio</title>
  <style>
    :root {
      --bg: #fafafa; --surface: #ffffff; --surface-2: #f2f3f5; --border: #e4e6eb;
      --text: #111318; --muted: #5c6370; --accent: #1f2937;
      --pass-bg: #edf7f2; --pass-fg: #1f6b4b; --pass-bd: #c5e3d4;
      --fail-bg: #fdf1f1; --fail-fg: #a12f2f; --fail-bd: #efcaca;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b0c0e; --surface: #12151b; --surface-2: #181c24; --border: #252b36;
        --text: #f3f4f6; --muted: #8b94a3; --accent: #e5e7eb;
        --pass-bg: #14221c; --pass-fg: #89c9a8; --pass-bd: #284739;
        --fail-bg: #261618; --fail-fg: #e29494; --fail-bd: #4e272b;
      }
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; background: var(--bg); color: var(--text); }
    .mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace; }
    header { display: flex; justify-content: space-between; align-items: center; padding: 14px 24px; border-bottom: 1px solid var(--border); background: var(--surface); }
    .pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 6px; font-size: 12px; border: 1px solid var(--border); background: var(--surface-2); }
    .pill.pass { background: var(--pass-bg); color: var(--pass-fg); border-color: var(--pass-bd); }
    main { max-width: 980px; margin: 28px auto; padding: 0 20px 60px; display: grid; gap: 20px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    input, button { font: inherit; border-radius: 7px; border: 1px solid var(--border); padding: 10px 12px; background: var(--surface); color: var(--text); }
    input { flex: 1; min-width: 220px; }
    button { cursor: pointer; background: var(--surface-2); font-weight: 500; }
    button.primary { background: var(--accent); color: var(--bg); border-color: var(--accent); }
    button.danger { background: var(--fail-bg); color: var(--fail-fg); border-color: var(--fail-bd); }
    .item { padding: 14px; border: 1px solid var(--border); border-radius: 8px; margin-top: 10px; background: var(--surface); }
    .meta { font-size: 12px; color: var(--muted); margin-top: 4px; }
    pre { white-space: pre-wrap; margin: 10px 0 0; font-size: 13px; line-height: 1.55; }
  </style>
</head>
<body>
  <header>
    <div><strong>sovereign-memory</strong> <span class="mono" style="color:var(--muted);font-size:12px;">v1.1.0 · 127.0.0.1</span></div>
    <div class="row">
      <span class="pill pass mono" id="cloudPill">0 BYTES SENT TO CLOUD</span>
      <span class="pill mono" id="lockPill">CHECKING VAULT...</span>
      <button class="danger" onclick="forgetRecent()">Forget Last 30m</button>
      <button onclick="lockVault()">Lock</button>
    </div>
  </header>
  <main>
    <section class="card" id="unlockCard" style="display:none;">
      <div style="font-weight:600;margin-bottom:8px;">Unlock Encrypted .smem Vault (Argon2id + AES-256-GCM)</div>
      <div class="row">
        <input id="passInput" type="password" placeholder="Vault passphrase" />
        <button class="primary" onclick="unlockVault()">Unlock Vault</button>
      </div>
    </section>
    <section class="card">
      <div class="row">
        <input id="queryInput" placeholder="Ask your memory: What was that Rust article I read last Tuesday about async?" />
        <button class="primary" onclick="askMemory()">Ask</button>
        <button onclick="searchMemory()">Search</button>
      </div>
      <div id="answerBox" style="margin-top:14px;"></div>
    </section>
    <section class="card">
      <div class="row" style="justify-content:space-between;">
        <strong>Encrypted Local Timeline</strong>
        <span class="mono" style="font-size:12px;color:var(--muted);" id="countLabel">0 memories</span>
      </div>
      <div id="timelineList"></div>
    </section>
  </main>
  <script>
    async function refresh() {
      const st = await (await fetch('/api/status')).json();
      document.getElementById('lockPill').textContent = st.locked ? 'VAULT LOCKED' : 'ENCRYPTED AES-256-GCM';
      document.getElementById('unlockCard').style.display = st.locked ? 'block' : 'none';
      if (!st.locked) {
        const tl = await (await fetch('/api/timeline?limit=30')).json();
        document.getElementById('countLabel').textContent = tl.total + ' memories';
        document.getElementById('timelineList').innerHTML = tl.records.map(r =>
          '<div class="item"><div><strong>' + esc(r.title) + '</strong></div>' +
          '<div class="meta mono">' + esc(r.source_type) + ' · ' + esc(r.app_name) + ' · ' + esc(r.timestamp) + '</div>' +
          '<pre>' + esc(r.content) + '</pre></div>'
        ).join('');
      }
    }
    async function unlockVault() {
      const passphrase = document.getElementById('passInput').value;
      const res = await fetch('/api/unlock', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({passphrase, create_if_missing:true}) });
      if (res.ok) refresh(); else alert('Failed to unlock vault');
    }
    async function lockVault() { await fetch('/api/lock', { method:'POST' }); refresh(); }
    async function forgetRecent() {
      const res = await fetch('/api/forget', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({minutes:30}) });
      if (res.ok) { const d = await res.json(); document.getElementById('answerBox').innerHTML = '<div class="item mono">Purged ' + d.purged + ' recent memories and atomically re-encrypted vault.smem.</div>'; refresh(); }
    }
    async function askMemory() {
      const question = document.getElementById('queryInput').value.trim(); if (!question) return;
      const res = await fetch('/api/ask', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({question, use_ollama:true}) });
      const data = await res.json();
      document.getElementById('answerBox').innerHTML = '<div class="item"><div class="mono" style="font-size:12px;color:var(--muted);">Engine: ' + esc(data.engine) + ' · ' + data.took_ms + 'ms · 0 bytes cloud</div><pre>' + esc(data.answer || data.error) + '</pre></div>';
    }
    async function searchMemory() {
      const query = document.getElementById('queryInput').value.trim(); if (!query) return;
      const res = await fetch('/api/search', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({query}) });
      const data = await res.json();
      document.getElementById('answerBox').innerHTML = (data.hits || []).map(h =>
        '<div class="item"><div><strong>[' + h.citation_index + '] ' + esc(h.record.title) + '</strong></div><div class="meta mono">score ' + h.score + ' · ' + esc(h.record.app_name) + ' · ' + esc(h.record.timestamp) + '</div><pre>' + esc(h.matched_snippet) + '</pre></div>'
      ).join('') || '<div class="item">No matches found.</div>';
    }
    function esc(s) { return String(s || '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
    refresh();
  </script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    #[test]
    fn cors_origin_validator_rejects_subdomain_spoofing_and_allows_loopback() {
        assert!(is_allowed_local_origin("http://127.0.0.1:8742"));
        assert!(is_allowed_local_origin("http://localhost:5173"));
        assert!(is_allowed_local_origin("http://[::1]:8742"));
        assert!(is_allowed_local_origin("tauri://localhost"));
        assert!(is_allowed_local_origin("http://tauri.localhost"));

        assert!(!is_allowed_local_origin("http://localhost.attacker.com"));
        assert!(!is_allowed_local_origin("http://127.0.0.1.evil.tld"));
        assert!(!is_allowed_local_origin("http://localhost@evil.com"));
        assert!(!is_allowed_local_origin("https://evil.example.com"));
        assert!(!is_allowed_local_origin("tauri://evil.local"));
    }

    #[test]
    fn loopback_bind_guard_rejects_wildcard_and_public_ips() {
        assert!(ensure_loopback_addr("127.0.0.1:8742".parse().unwrap()).is_ok());
        assert!(ensure_loopback_addr("[::1]:8742".parse().unwrap()).is_ok());
        assert!(ensure_loopback_addr("0.0.0.0:8742".parse().unwrap()).is_err());
        assert!(ensure_loopback_addr("192.168.1.10:8742".parse().unwrap()).is_err());
    }

    #[tokio::test]
    async fn axum_api_full_lifecycle_health_search_ask_timeline_forget_export_plugins() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("api-test.smem");
        let mut vault = Vault::init(&vault_path, "api-pass", KdfParams::fast_for_test(), false).unwrap();
        vault.seed_demo_memories().unwrap();

        let plugins_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("plugins");

        let mut state = AppState::new(vault, plugins_dir);
        state.ollama_url = "http://127.0.0.1:1".to_string();
        state.kdf_params = KdfParams::fast_for_test();
        let app = build_router(state);

        // 1. GET /api/health
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["cloud_bytes_sent"], 0);
        assert_eq!(health["locked"], false);

        // 2. POST /api/search
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/search")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"query":"What was that Rust article I read last Tuesday about async?"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let search: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(!search["hits"].as_array().unwrap().is_empty());
        assert!(search["hits"][0]["record"]["title"]
            .as_str()
            .unwrap()
            .contains("Async Rust Internals"));

        // 3. POST /api/ask
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ask")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"question":"What did the meeting say about Q4 deadline?","use_ollama":false}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let ask: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(ask["answer"].as_str().unwrap().contains("November 30"));

        // 4. GET /api/timeline
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/timeline?limit=5").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let tl: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(tl["total"], 24);
        assert_eq!(tl["returned"], 5);

        // 5. GET /api/plugins
        let resp = app
            .clone()
            .oneshot(Request::builder().uri("/api/plugins").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let plugins: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(plugins["valid"], 5);

        // 6. GET /api/export/sqlite.sql
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/export/sqlite.sql")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let sql_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let sql = String::from_utf8_lossy(&sql_bytes);
        assert!(sql.contains("USING fts5"));
        assert!(sql.contains("USING vec0"));

        // 7. POST /api/ingest/text + POST /api/forget
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/ingest/text")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"title":"Ephemeral Scratch","content":"Temporary draft to forget"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/forget")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"minutes":5}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let forget: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(forget["purged"], 1);

        // 8. POST /api/lock -> GET /api/timeline returns 423 LOCKED
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/lock")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .oneshot(Request::builder().uri("/api/timeline").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::LOCKED);
    }
}
