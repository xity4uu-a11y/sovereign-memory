use chrono::Utc;
use serde::Serialize;
use sovereign_core::ai_qa::{answer_memory_question, AskRequest, AskResponse, DEFAULT_OLLAMA_URL};
use sovereign_core::capture::{probe_environment, CaptureCapabilities};
use sovereign_core::crypto::KdfParams;
use sovereign_core::index::{export_sqlite_sql, search_memories, SearchQuery, SearchResponse};
use sovereign_core::models::{MemoryRecord, SourceType, VaultStats};
use sovereign_core::plugins::{load_and_validate_plugins, PluginValidationResult};
use sovereign_core::privacy::PrivacyConfig;
use sovereign_core::vault::Vault;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::State;
use tokio::sync::RwLock;

pub struct DesktopState {
    vault: Arc<RwLock<Vault>>,
    plugins_dir: PathBuf,
}

#[derive(Serialize)]
pub struct DesktopVaultStatus {
    pub version: &'static str,
    pub vault_path: String,
    pub vault_exists: bool,
    pub locked: bool,
    pub cloud_bytes_sent: u64,
    pub stats: Option<VaultStats>,
    pub privacy_config: Option<PrivacyConfig>,
    pub capabilities: CaptureCapabilities,
}

fn default_vault_path() -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".sovereign-memory").join("vault.smem")
}

#[tauri::command]
async fn vault_status(state: State<'_, DesktopState>) -> Result<DesktopVaultStatus, String> {
    let vault = state.vault.read().await;
    let locked = !vault.is_unlocked();
    Ok(DesktopVaultStatus {
        version: sovereign_core::VERSION,
        vault_path: vault.path().display().to_string(),
        vault_exists: vault.exists(),
        locked,
        cloud_bytes_sent: 0,
        stats: if locked { None } else { vault.stats().ok() },
        privacy_config: if locked {
            None
        } else {
            vault.privacy_config().ok().cloned()
        },
        capabilities: probe_environment(),
    })
}

#[tauri::command]
async fn unlock_vault(
    state: State<'_, DesktopState>,
    passphrase: String,
    create_if_missing: bool,
    seed_demo: bool,
) -> Result<VaultStats, String> {
    let mut vault = state.vault.write().await;
    if !vault.exists() {
        if !create_if_missing {
            return Err("vault file does not exist".to_string());
        }
        let path = vault.path().to_path_buf();
        let mut created = Vault::init(path, &passphrase, KdfParams::owasp_default(), false)
            .map_err(|e| e.to_string())?;
        if seed_demo {
            let _ = created.seed_demo_memories();
        }
        *vault = created;
    } else {
        vault.unlock(&passphrase).map_err(|e| e.to_string())?;
    }
    vault.stats().map_err(|e| e.to_string())
}

#[tauri::command]
async fn lock_vault(state: State<'_, DesktopState>) -> Result<bool, String> {
    let mut vault = state.vault.write().await;
    vault.lock();
    Ok(true)
}

#[tauri::command]
async fn search_local_memories(
    state: State<'_, DesktopState>,
    query: SearchQuery,
) -> Result<SearchResponse, String> {
    let vault = state.vault.read().await;
    let records = vault.records().map_err(|e| e.to_string())?;
    Ok(search_memories(records, &query, Utc::now()))
}

#[tauri::command]
async fn ask_local_memories(
    state: State<'_, DesktopState>,
    mut request: AskRequest,
) -> Result<AskResponse, String> {
    if request.ollama_url.is_none() {
        request.ollama_url = Some(DEFAULT_OLLAMA_URL.to_string());
    }
    let records = {
        let vault = state.vault.read().await;
        vault.records().map_err(|e| e.to_string())?.to_vec()
    };
    answer_memory_question(&records, &request, Utc::now())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_timeline(
    state: State<'_, DesktopState>,
    source: Option<String>,
    app: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<MemoryRecord>, String> {
    let vault = state.vault.read().await;
    let source_filter = source
        .as_deref()
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .and_then(SourceType::from_str_flexible);
    let app_filter = app
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");

    let mut items: Vec<MemoryRecord> = vault
        .records()
        .map_err(|e| e.to_string())?
        .iter()
        .filter(|r| source_filter.is_none_or(|st| r.source_type == st))
        .filter(|r| {
            app_filter
                .as_deref()
                .is_none_or(|a| r.app_name.to_ascii_lowercase().contains(a))
        })
        .cloned()
        .collect();
    items.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
    items.truncate(limit.unwrap_or(100).clamp(1, 500));
    Ok(items)
}

#[tauri::command]
async fn forget_recent(state: State<'_, DesktopState>, minutes: i64) -> Result<usize, String> {
    let mut vault = state.vault.write().await;
    vault.forget_recent(minutes).map_err(|e| e.to_string())
}

#[tauri::command]
async fn toggle_capture_pause(
    state: State<'_, DesktopState>,
    paused: bool,
) -> Result<bool, String> {
    let mut vault = state.vault.write().await;
    vault.set_capture_paused(paused).map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_sqlite_snapshot(
    state: State<'_, DesktopState>,
    include_vec0: bool,
) -> Result<String, String> {
    let vault = state.vault.read().await;
    let records = vault.records().map_err(|e| e.to_string())?;
    Ok(export_sqlite_sql(records, include_vec0))
}

#[tauri::command]
async fn list_plugins(
    state: State<'_, DesktopState>,
) -> Result<Vec<PluginValidationResult>, String> {
    load_and_validate_plugins(&state.plugins_dir).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let vault = Vault::new_locked(default_vault_path());
    let plugins_dir = PathBuf::from("plugins");

    tauri::Builder::default()
        .manage(DesktopState {
            vault: Arc::new(RwLock::new(vault)),
            plugins_dir,
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            unlock_vault,
            lock_vault,
            search_local_memories,
            ask_local_memories,
            get_timeline,
            forget_recent,
            toggle_capture_pause,
            export_sqlite_snapshot,
            list_plugins
        ])
        .run(tauri::generate_context!())
        .expect("failed to start Sovereign Memory Tauri application");
}
