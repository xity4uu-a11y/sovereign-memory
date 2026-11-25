use crate::ai_qa::validate_loopback_endpoint;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;
use thiserror::Error;

const ALLOWED_CATEGORIES: &[&str] = &["ocr_engine", "ai_adapter", "ingestor", "sync_connector"];
const ALLOWED_NETWORK: &[&str] = &["none", "loopback_only"];
const ALLOWED_RUNTIMES: &[&str] = &[
    "native_binary",
    "http_loopback",
    "wasm_sandbox",
    "filesystem_watcher",
];

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("plugins directory does not exist: {0}")]
    DirectoryNotFound(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginPrivacyPolicy {
    pub local_only: bool,
    pub network_access: String,
    pub pii_scrub_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginRuntime {
    #[serde(rename = "type")]
    pub runtime_type: String,
    pub entrypoint: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub default_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub category: String,
    pub description: String,
    pub author: String,
    pub license: String,
    pub min_core_version: String,
    pub privacy: PluginPrivacyPolicy,
    pub runtime: PluginRuntime,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub config_defaults: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginValidationResult {
    pub file_name: String,
    pub valid: bool,
    pub manifest: Option<PluginManifest>,
    pub errors: Vec<String>,
}

/// Validates a parsed plugin manifest against Sovereign Memory's strict local-only security contract.
pub fn validate_manifest(manifest: &PluginManifest) -> Vec<String> {
    let mut errors = Vec::new();

    if manifest.id.len() < 3
        || manifest.id.len() > 64
        || !manifest
            .id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        errors.push("id must be 3-64 lowercase alphanumeric/hyphen characters".to_string());
    }
    if manifest.name.trim().len() < 3 {
        errors.push("name must be at least 3 characters".to_string());
    }
    if !is_semver(&manifest.version) {
        errors.push(format!("invalid semver version `{}`", manifest.version));
    }
    if !is_semver(&manifest.min_core_version) {
        errors.push(format!(
            "invalid semver min_core_version `{}`",
            manifest.min_core_version
        ));
    }
    if !ALLOWED_CATEGORIES.contains(&manifest.category.as_str()) {
        errors.push(format!("unsupported category `{}`", manifest.category));
    }
    if manifest.description.trim().len() < 16 {
        errors.push("description must be at least 16 characters".to_string());
    }
    if !manifest.privacy.local_only {
        errors.push("privacy.local_only MUST be true; cloud plugins are rejected".to_string());
    }
    if !ALLOWED_NETWORK.contains(&manifest.privacy.network_access.as_str()) {
        errors.push(format!(
            "privacy.network_access `{}` must be `none` or `loopback_only`",
            manifest.privacy.network_access
        ));
    }
    if !manifest.privacy.pii_scrub_required {
        errors.push("privacy.pii_scrub_required MUST be true".to_string());
    }
    if !ALLOWED_RUNTIMES.contains(&manifest.runtime.runtime_type.as_str()) {
        errors.push(format!(
            "unsupported runtime.type `{}`",
            manifest.runtime.runtime_type
        ));
    }
    if manifest.runtime.entrypoint.trim().is_empty() {
        errors.push("runtime.entrypoint must not be empty".to_string());
    }
    if let Some(ref endpoint) = manifest.runtime.default_endpoint {
        if validate_loopback_endpoint(endpoint).is_err() {
            errors.push(format!(
                "runtime.default_endpoint `{endpoint}` must target loopback (127.0.0.1 / localhost / [::1])"
            ));
        }
    }
    if manifest.capabilities.is_empty() {
        errors.push("capabilities must contain at least one capability".to_string());
    }

    errors
}

fn is_semver(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Loads and validates every `.json` plugin manifest inside `plugins_dir` (skipping `schema.json`).
pub fn load_and_validate_plugins(dir: &Path) -> Result<Vec<PluginValidationResult>, PluginError> {
    if !dir.exists() {
        return Err(PluginError::DirectoryNotFound(dir.display().to_string()));
    }

    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("json")
                && p.file_name().and_then(|n| n.to_str()) != Some("schema.json")
        })
        .collect();
    entries.sort();

    let mut results = Vec::with_capacity(entries.len());
    for path in entries {
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());

        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                results.push(PluginValidationResult {
                    file_name,
                    valid: false,
                    manifest: None,
                    errors: vec![format!("read error: {e}")],
                });
                continue;
            }
        };

        match serde_json::from_str::<PluginManifest>(&raw) {
            Ok(manifest) => {
                let errors = validate_manifest(&manifest);
                let valid = errors.is_empty();
                results.push(PluginValidationResult {
                    file_name,
                    valid,
                    manifest: Some(manifest),
                    errors,
                });
            }
            Err(e) => {
                results.push(PluginValidationResult {
                    file_name,
                    valid: false,
                    manifest: None,
                    errors: vec![format!("JSON schema mismatch: {e}")],
                });
            }
        }
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn validates_all_five_community_plugins() {
        let plugins_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("plugins");
        let results = load_and_validate_plugins(&plugins_dir).expect("plugins dir readable");
        assert_eq!(results.len(), 5);
        for res in &results {
            assert!(
                res.valid,
                "plugin {} failed validation: {:?}",
                res.file_name, res.errors
            );
        }
    }

    #[test]
    fn rejects_plugin_requesting_internet_access() {
        let bad = PluginManifest {
            id: "cloud-leak".to_string(),
            name: "Cloud Leak Plugin".to_string(),
            version: "1.0.0".to_string(),
            category: "ai_adapter".to_string(),
            description: "Attempts to reach an external non-loopback API endpoint.".to_string(),
            author: "Untrusted".to_string(),
            license: "MIT".to_string(),
            min_core_version: "1.0.0".to_string(),
            privacy: PluginPrivacyPolicy {
                local_only: false,
                network_access: "internet".to_string(),
                pii_scrub_required: false,
            },
            runtime: PluginRuntime {
                runtime_type: "http_loopback".to_string(),
                entrypoint: "/v1/chat".to_string(),
                command: vec![],
                default_endpoint: Some("https://api.example.com".to_string()),
            },
            capabilities: vec!["qa".to_string()],
            config_defaults: None,
        };

        let errors = validate_manifest(&bad);
        assert!(errors.len() >= 4);
    }
}
