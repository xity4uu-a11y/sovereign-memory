export type SourceType =
  | "screen_ocr"
  | "document"
  | "code_diff"
  | "git_commit"
  | "browser_bookmark"
  | "terminal_cmd"
  | "meeting_transcript";

export type SourceFilter = "all" | SourceType;

export type InferenceEngine = "ollama_local" | "webllm_webgpu" | "offline_extractive";

export interface MemoryRecord {
  id: string;
  source_type: SourceType;
  timestamp: string;
  app_name: string;
  window_title: string;
  title: string;
  content: string;
  source_path?: string | null;
  line_anchor?: string | null;
  content_hash: string;
  dhash?: number | null;
  tags: string[];
  redactions_applied: number;
}

export interface SearchHit {
  citation_index: number;
  score: number;
  bm25_score: number;
  vector_score: number;
  matched_snippet: string;
  record: MemoryRecord;
}

export interface TemporalWindow {
  since: string | null;
  until: string | null;
  matched_phrase: string | null;
  cleaned_query: string;
}

export interface SearchResponse {
  query: string;
  effective_query: string;
  temporal_filter: TemporalWindow;
  total_candidates: number;
  took_ms: number;
  hits: SearchHit[];
}

export interface Citation {
  index: number;
  record_id: string;
  title: string;
  app_name: string;
  source_type: SourceType;
  timestamp: string;
  source_path?: string | null;
  line_anchor?: string | null;
  snippet: string;
  score: number;
}

export interface AskResponse {
  question: string;
  answer: string;
  engine: string;
  model: string;
  ollama_fallback_reason?: string | null;
  took_ms: number;
  cloud_bytes_sent: number;
  citations: Citation[];
}

export interface TimelineBucket {
  date: string;
  count: number;
}

export interface PrivacyConfig {
  excluded_apps: string[];
  excluded_window_patterns: string[];
  custom_regex_exclusions: string[];
  redact_pii: boolean;
  audio_consent_granted: boolean;
}

export interface VaultStats {
  total_memories: number;
  by_source: Record<string, number>;
  by_app: Record<string, number>;
  vault_size_bytes: number;
  encryption_cipher: string;
  kdf_algorithm: string;
  aad_context: string;
  total_redactions: number;
  cloud_bytes_sent: number;
  capture_paused: boolean;
  oldest_timestamp?: string | null;
  newest_timestamp?: string | null;
}

export interface PluginManifest {
  id: string;
  name: string;
  version: string;
  category: "ocr_engine" | "ai_adapter" | "ingestor" | "sync_connector";
  description: string;
  author: string;
  license: string;
  min_core_version: string;
  privacy: {
    local_only: boolean;
    network_access: "none" | "loopback_only";
    pii_scrub_required: boolean;
  };
  runtime: {
    type: string;
    entrypoint: string;
    command: string[];
    default_endpoint?: string;
  };
  capabilities: string[];
}

export interface PluginValidationItem {
  file_name: string;
  valid: boolean;
  manifest?: PluginManifest | null;
  errors: string[];
}

export type ConnectionMode = "tauri_native" | "daemon_loopback" | "local_preview";
