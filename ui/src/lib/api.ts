import type {
  AskResponse,
  ConnectionMode,
  InferenceEngine,
  MemoryRecord,
  PluginValidationItem,
  PrivacyConfig,
  SearchResponse,
  SourceFilter,
  VaultStats
} from "../types";
import { buildDemoMemories, DEMO_PLUGINS } from "./demoData";
import {
  generateLocalSqliteExport,
  localAskMemories,
  localSearchMemories
} from "./memoryUtils";
import { DEFAULT_PRIVACY_CONFIG } from "./privacyPreview";

const LOOPBACK_DAEMON_BASE = "http://127.0.0.1:8742";

interface TauriWindow {
  __TAURI_INTERNALS__?: {
    invoke?: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
}

function getTauriInvoke() {
  if (typeof window === "undefined") return null;
  const w = window as unknown as TauriWindow;
  return w.__TAURI_INTERNALS__?.invoke ?? null;
}

export interface StudioBootstrap {
  mode: ConnectionMode;
  locked: boolean;
  stats: VaultStats;
  privacyConfig: PrivacyConfig;
  records: MemoryRecord[];
  plugins: PluginValidationItem[];
}

export async function bootstrapStudio(): Promise<StudioBootstrap> {
  const tauriInvoke = getTauriInvoke();
  if (tauriInvoke) {
    try {
      const st = await tauriInvoke<{
        locked: boolean;
        stats?: VaultStats | null;
        privacy_config?: PrivacyConfig | null;
      }>("vault_status");
      const records = st.locked ? [] : await tauriInvoke<MemoryRecord[]>("get_timeline", { limit: 150 });
      const plugins = await tauriInvoke<PluginValidationItem[]>("list_plugins").catch(() => DEMO_PLUGINS);
      return {
        mode: "tauri_native",
        locked: st.locked,
        stats: st.stats ?? defaultStats(records),
        privacyConfig: st.privacy_config ?? DEFAULT_PRIVACY_CONFIG,
        records,
        plugins
      };
    } catch {
      // Fall through to loopback daemon check
    }
  }

  try {
    const res = await fetch(`${LOOPBACK_DAEMON_BASE}/api/status`, {
      signal: AbortSignal.timeout(900)
    });
    if (res.ok) {
      const st = await res.json();
      const locked = Boolean(st.locked);
      let records: MemoryRecord[] = [];
      if (!locked) {
        const tlRes = await fetch(`${LOOPBACK_DAEMON_BASE}/api/timeline?limit=200`);
        if (tlRes.ok) {
          const tl = await tlRes.json();
          records = tl.records ?? [];
        }
      }
      let plugins = DEMO_PLUGINS;
      const plRes = await fetch(`${LOOPBACK_DAEMON_BASE}/api/plugins`).catch(() => null);
      if (plRes && plRes.ok) {
        const pl = await plRes.json();
        if (Array.isArray(pl.plugins)) plugins = pl.plugins;
      }
      return {
        mode: "daemon_loopback",
        locked,
        stats: st.stats ?? defaultStats(records),
        privacyConfig: st.privacy_config ?? DEFAULT_PRIVACY_CONFIG,
        records,
        plugins
      };
    }
  } catch {
    // Offline local preview mode
  }

  const demo = buildDemoMemories();
  return {
    mode: "local_preview",
    locked: false,
    stats: defaultStats(demo),
    privacyConfig: DEFAULT_PRIVACY_CONFIG,
    records: demo,
    plugins: DEMO_PLUGINS
  };
}

function defaultStats(records: MemoryRecord[]): VaultStats {
  const bySource: Record<string, number> = {};
  const byApp: Record<string, number> = {};
  let redactions = 0;
  for (const r of records) {
    bySource[r.source_type] = (bySource[r.source_type] ?? 0) + 1;
    byApp[r.app_name] = (byApp[r.app_name] ?? 0) + 1;
    redactions += r.redactions_applied;
  }
  return {
    total_memories: records.length,
    by_source: bySource,
    by_app: byApp,
    vault_size_bytes: records.length * 640 + 48,
    encryption_cipher: "AES-256-GCM",
    kdf_algorithm: "Argon2id (m=19456KiB, t=2, p=1)",
    aad_context: "sovereign-memory:v1",
    total_redactions: redactions,
    cloud_bytes_sent: 0,
    capture_paused: false
  };
}

export async function runSearch(
  mode: ConnectionMode,
  records: MemoryRecord[],
  query: string,
  source: SourceFilter,
  app: string
): Promise<SearchResponse> {
  if (mode === "daemon_loopback") {
    const res = await fetch(`${LOOPBACK_DAEMON_BASE}/api/search`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        query,
        source_type: source === "all" ? null : source,
        app_name: app === "all" ? null : app,
        limit: 12
      })
    });
    if (res.ok) return res.json();
  }
  return localSearchMemories(records, query, source, app);
}

export async function runAsk(
  mode: ConnectionMode,
  records: MemoryRecord[],
  question: string,
  engine: InferenceEngine
): Promise<AskResponse> {
  if (mode === "daemon_loopback" && engine !== "webllm_webgpu") {
    const res = await fetch(`${LOOPBACK_DAEMON_BASE}/api/ask`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        question,
        use_ollama: engine === "ollama_local",
        limit: 5
      })
    });
    if (res.ok) return res.json();
  }
  return localAskMemories(records, question, engine);
}

export async function runForgetRecent(
  mode: ConnectionMode,
  minutes: number
): Promise<{ purged: number } | null> {
  if (mode === "daemon_loopback") {
    const res = await fetch(`${LOOPBACK_DAEMON_BASE}/api/forget`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ minutes })
    });
    if (res.ok) return res.json();
  }
  return null;
}

export async function runExportSqlite(
  mode: ConnectionMode,
  records: MemoryRecord[],
  includeVec0: boolean
): Promise<string> {
  if (mode === "daemon_loopback") {
    const res = await fetch(`${LOOPBACK_DAEMON_BASE}/api/export/sqlite.sql?vec0=${includeVec0}`);
    if (res.ok) return res.text();
  }
  return generateLocalSqliteExport(records, includeVec0);
}

export async function runUnlock(
  mode: ConnectionMode,
  passphrase: string
): Promise<boolean> {
  if (mode === "daemon_loopback") {
    const res = await fetch(`${LOOPBACK_DAEMON_BASE}/api/unlock`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ passphrase, create_if_missing: true, seed_demo: true })
    });
    return res.ok;
  }
  return passphrase.trim().length > 0;
}

export async function runLock(mode: ConnectionMode): Promise<void> {
  if (mode === "daemon_loopback") {
    await fetch(`${LOOPBACK_DAEMON_BASE}/api/lock`, { method: "POST" }).catch(() => {});
  }
}

export async function runTogglePause(mode: ConnectionMode, paused: boolean): Promise<void> {
  if (mode === "daemon_loopback") {
    await fetch(`${LOOPBACK_DAEMON_BASE}/api/privacy/pause`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ paused })
    }).catch(() => {});
  }
}
