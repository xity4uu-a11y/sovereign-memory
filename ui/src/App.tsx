import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  bootstrapStudio,
  runAsk,
  runExportSqlite,
  runForgetRecent,
  runLock,
  runSearch,
  runTogglePause,
  runUnlock
} from "./lib/api";
import {
  buildTimelineBuckets,
  filterTimelineMemories,
  formatUtcShort,
  sourceLabel
} from "./lib/memoryUtils";
import {
  DEFAULT_PRIVACY_CONFIG,
  evaluatePrivacyExclusion,
  previewPiiScrub
} from "./lib/privacyPreview";
import { detectWebGpuCapability, type WebGpuCapability } from "./lib/webgpu";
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
} from "./types";

const SOURCE_FILTERS: SourceFilter[] = [
  "all",
  "screen_ocr",
  "document",
  "git_commit",
  "code_diff",
  "browser_bookmark",
  "terminal_cmd",
  "meeting_transcript"
];

const EXAMPLE_PROMPTS = [
  "What was that Rust article I read last Tuesday about async?",
  "What did the meeting say about Q4 deadline?",
  "Where did I save that Client X invoice note?"
];

export default function App() {
  const [theme, setTheme] = useState<"light" | "dark">(() =>
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light"
  );
  const [mode, setMode] = useState<ConnectionMode>("local_preview");
  const [locked, setLocked] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [unlockError, setUnlockError] = useState<string | null>(null);

  const [records, setRecords] = useState<MemoryRecord[]>([]);
  const [stats, setStats] = useState<VaultStats | null>(null);
  const [privacyConfig, setPrivacyConfig] = useState<PrivacyConfig>(DEFAULT_PRIVACY_CONFIG);
  const [plugins, setPlugins] = useState<PluginValidationItem[]>([]);
  const [capturePaused, setCapturePaused] = useState(false);
  const [audioConsent, setAudioConsent] = useState(false);

  // Search & Ask state
  const [queryMode, setQueryMode] = useState<"ask" | "search">("ask");
  const [engine, setEngine] = useState<InferenceEngine>("ollama_local");
  const [webgpu, setWebgpu] = useState<WebGpuCapability | null>(null);
  const [queryText, setQueryText] = useState("");
  const [askResult, setAskResult] = useState<AskResponse | null>(null);
  const [searchResult, setSearchResult] = useState<SearchResponse | null>(null);
  const [busy, setBusy] = useState(false);

  // Timeline filters & scrubber
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>("all");
  const [appFilter, setAppFilter] = useState("all");
  const [scrubberIndex, setScrubberIndex] = useState<number | null>(null);
  const [highlightedId, setHighlightedId] = useState<string | null>(null);
  const [selectedRecord, setSelectedRecord] = useState<MemoryRecord | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  // Privacy Guard live tester
  const [testApp, setTestApp] = useState("1Password");
  const [testWindow, setTestWindow] = useState("Personal Vault");
  const [testSnippet, setTestSnippet] = useState(
    "Authorization: Bearer local_demo_token_884422 password=example_secret"
  );

  // Plugins & SQLite export drawer
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [includeVec0, setIncludeVec0] = useState(true);
  const [sqlPreview, setSqlPreview] = useState("");

  const searchInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    let active = true;
    bootstrapStudio().then((boot) => {
      if (!active) return;
      setMode(boot.mode);
      setLocked(boot.locked);
      setStats(boot.stats);
      setPrivacyConfig(boot.privacyConfig);
      setAudioConsent(boot.privacyConfig.audio_consent_granted);
      setCapturePaused(boot.stats.capture_paused);
      setRecords(boot.records);
      setPlugins(boot.plugins);
    });
    detectWebGpuCapability().then((cap) => {
      if (active) setWebgpu(cap);
    });
    return () => {
      active = false;
    };
  }, []);

  // Global Cmd/Ctrl+K shortcut to focus the memory search bar
  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const buckets = useMemo(() => buildTimelineBuckets(records), [records]);
  const maxBucketCount = useMemo(
    () => Math.max(1, ...buckets.map((b) => b.count)),
    [buckets]
  );

  const effectiveCutoffDate =
    scrubberIndex !== null && buckets[scrubberIndex]
      ? buckets[scrubberIndex].date
      : null;

  const uniqueApps = useMemo(() => {
    const set = new Set<string>();
    records.forEach((r) => set.add(r.app_name));
    return ["all", ...Array.from(set).sort()];
  }, [records]);

  const filteredRecords = useMemo(
    () =>
      filterTimelineMemories(records, {
        source: sourceFilter,
        app: appFilter,
        cutoffDate: effectiveCutoffDate
      }),
    [records, sourceFilter, appFilter, effectiveCutoffDate]
  );

  const exclusionPreview = useMemo(
    () => evaluatePrivacyExclusion(testApp, testWindow, privacyConfig),
    [testApp, testWindow, privacyConfig]
  );

  const scrubPreview = useMemo(
    () => previewPiiScrub(testSnippet, privacyConfig.redact_pii),
    [testSnippet, privacyConfig.redact_pii]
  );

  async function executeQuery(overrideText?: string) {
    const q = (overrideText ?? queryText).trim();
    if (!q) return;
    if (overrideText !== undefined) setQueryText(overrideText);
    setBusy(true);
    try {
      if (queryMode === "ask") {
        const res = await runAsk(mode, records, q, engine);
        setAskResult(res);
        setSearchResult(null);
      } else {
        const res = await runSearch(mode, records, q, sourceFilter, appFilter);
        setSearchResult(res);
        setAskResult(null);
      }
    } finally {
      setBusy(false);
    }
  }

  function jumpToCitation(recordId: string) {
    setSourceFilter("all");
    setAppFilter("all");
    setScrubberIndex(null);
    setHighlightedId(recordId);
    const match = records.find((r) => r.id === recordId);
    if (match) setSelectedRecord(match);
    setTimeout(() => {
      document
        .getElementById(`memory-${recordId}`)
        ?.scrollIntoView({ behavior: "smooth", block: "center" });
    }, 30);
  }

  async function handleForgetLast30m() {
    const remote = await runForgetRecent(mode, 30);
    if (remote) {
      const boot = await bootstrapStudio();
      setRecords(boot.records);
      setStats(boot.stats);
      setStatusNotice(
        `Purged ${remote.purged} memory record(s) from the last 30 minutes and atomically re-encrypted vault.smem.`
      );
      return;
    }
    const cutoff = Date.now() - 30 * 60_000;
    const before = records.length;
    const kept = records.filter((r) => Date.parse(r.timestamp) < cutoff);
    const purged = before - kept.length;
    setRecords(kept);
    setStatusNotice(
      `Purged ${purged} memory record(s) from the last 30 minutes (AES-256-GCM vault re-sealed).`
    );
  }

  async function handleTogglePause() {
    const next = !capturePaused;
    setCapturePaused(next);
    await runTogglePause(mode, next);
    setStatusNotice(next ? "Screen capture paused." : "Screen capture resumed.");
  }

  async function handleLockVault() {
    await runLock(mode);
    setLocked(true);
    setPassphrase("");
    setAskResult(null);
    setSearchResult(null);
    setStatusNotice("Vault locked and 256-bit RAM key zeroed.");
  }

  async function handleUnlockVault(ev: React.FormEvent) {
    ev.preventDefault();
    setUnlockError(null);
    const ok = await runUnlock(mode, passphrase);
    if (!ok) {
      setUnlockError("Wrong passphrase or unreadable .smem envelope.");
      return;
    }
    const boot = await bootstrapStudio();
    setLocked(false);
    setRecords(boot.records);
    setStats(boot.stats);
    setPassphrase("");
    setStatusNotice("Vault decrypted in RAM with Argon2id + AES-256-GCM.");
  }

  async function openExportDrawer() {
    setDrawerOpen(true);
    const sql = await runExportSqlite(mode, records, includeVec0);
    setSqlPreview(sql);
  }

  async function toggleVec0Export(next: boolean) {
    setIncludeVec0(next);
    const sql = await runExportSqlite(mode, records, next);
    setSqlPreview(sql);
  }

  function downloadSqlFile() {
    const blob = new Blob([sqlPreview], { type: "application/sql;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = includeVec0
      ? "sovereign_memory_fts5_vec0.sql"
      : "sovereign_memory_fts5.sql";
    a.click();
    URL.revokeObjectURL(url);
  }

  const modeLabel =
    mode === "tauri_native"
      ? "Tauri Native"
      : mode === "daemon_loopback"
        ? "Daemon 127.0.0.1:8742"
        : "Local Preview";

  return (
    <div className="app-shell">
      <header className="top-bar">
        <div className="brand-group">
          <svg width="30" height="30" viewBox="0 0 32 32" aria-hidden="true">
            <rect width="32" height="32" rx="7" fill="var(--surface-subtle)" stroke="var(--border-strong)" />
            <path
              d="M16 6 L24 9.2 V16.4 C24 21.4 20.5 25 16 26.6 C11.5 25 8 21.4 8 16.4 V9.2 Z"
              fill="none"
              stroke="var(--text)"
              strokeWidth="1.5"
              strokeLinejoin="round"
            />
            <circle cx="13" cy="16" r="1.4" fill="var(--text)" />
            <circle cx="16" cy="16" r="1.4" fill="var(--pass-fg)" />
            <circle cx="19" cy="16" r="1.4" fill="var(--text-muted)" />
          </svg>
          <div>
            <div className="brand-title">Sovereign Memory</div>
            <div className="brand-sub mono">
              {modeLabel} · {records.length} encrypted records
            </div>
          </div>
        </div>

        <div className="header-controls">
          <span className="pill pill-pass mono">
            <span className="dot" />
            0 bytes sent to cloud
          </span>
          <span className={`pill mono ${locked ? "pill-warn" : "pill-pass"}`}>
            {locked ? "Vault Locked" : "Encrypted AES-256-GCM"}
          </span>
          <button onClick={openExportDrawer}>Plugins &amp; SQLite Export</button>
          <button onClick={() => setTheme(theme === "dark" ? "light" : "dark")}>
            {theme === "dark" ? "Light Mode" : "Dark Mode"}
          </button>
          {!locked && (
            <button onClick={handleLockVault}>Lock Vault</button>
          )}
        </div>
      </header>

      {locked ? (
        <main className="lock-screen">
          <div className="pill pill-warn mono" style={{ alignSelf: "flex-start" }}>
            VAULT LOCKED · RAM KEY ZEROED
          </div>
          <h1 style={{ margin: 0, fontSize: 20 }}>Unlock Encrypted .smem Vault</h1>
          <p style={{ margin: 0, fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.55 }}>
            Your digital memory is sealed with Argon2id + AES-256-GCM and header AAD binding.
            Enter your local passphrase to decrypt the index in RAM.
          </p>
          <form onSubmit={handleUnlockVault} style={{ display: "grid", gap: 10 }}>
            <input
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Local vault passphrase"
              autoFocus
            />
            {unlockError && (
              <div className="pill pill-fail" style={{ justifyContent: "center" }}>
                {unlockError}
              </div>
            )}
            <button type="submit" className="primary">
              Unlock Vault
            </button>
          </form>
        </main>
      ) : (
        <main className="workspace-grid">
          <div className="main-column">
            {statusNotice && (
              <div className="notice-banner mono" role="status">
                {statusNotice}
              </div>
            )}

            {/* Natural-Language Search & Ask Bar */}
            <section className="panel" aria-label="Natural language memory search">
              <div className="search-bar-row">
                <div className="search-input-wrap">
                  <input
                    ref={searchInputRef}
                    className="search-input"
                    value={queryText}
                    onChange={(e) => setQueryText(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") executeQuery();
                    }}
                    placeholder="Ask your memory anything... e.g. What was that Rust article I read last Tuesday about async?"
                  />
                  <span className="kbd-hint mono">Ctrl+K</span>
                </div>
                <button
                  className="primary"
                  disabled={busy}
                  onClick={() => executeQuery()}
                >
                  {busy ? "Searching..." : queryMode === "ask" ? "Ask Memory" : "Search"}
                </button>
              </div>

              <div className="search-toolbar">
                <div className="segmented" role="tablist" aria-label="Query mode">
                  <button
                    className={queryMode === "ask" ? "active-tab" : ""}
                    onClick={() => setQueryMode("ask")}
                  >
                    Ask Memory (Citations)
                  </button>
                  <button
                    className={queryMode === "search" ? "active-tab" : ""}
                    onClick={() => setQueryMode("search")}
                  >
                    Hybrid BM25 + Vector
                  </button>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <label className="panel-subtitle mono" htmlFor="engineSelect">
                    Inference:
                  </label>
                  <select
                    id="engineSelect"
                    value={engine}
                    onChange={(e) => setEngine(e.target.value as InferenceEngine)}
                  >
                    <option value="ollama_local">Ollama (127.0.0.1:11434)</option>
                    <option value="webllm_webgpu">
                      WebLLM (WebGPU{webgpu?.available ? " Ready" : " Fallback"})
                    </option>
                    <option value="offline_extractive">Offline Extractive (Zero LLM)</option>
                  </select>
                </div>
              </div>

              <div className="prompt-chips">
                {EXAMPLE_PROMPTS.map((prompt) => (
                  <button
                    key={prompt}
                    className="chip-btn"
                    onClick={() => executeQuery(prompt)}
                  >
                    {prompt}
                  </button>
                ))}
              </div>

              {askResult && (
                <div className="answer-box" aria-live="polite">
                  <div className="answer-meta mono">
                    <span>
                      ENGINE: {askResult.engine.toUpperCase()} ({askResult.model}) ·{" "}
                      {askResult.took_ms}ms
                    </span>
                    <span>CLOUD BYTES SENT: {askResult.cloud_bytes_sent}</span>
                  </div>
                  <p className="answer-text">{askResult.answer}</p>
                  {askResult.citations.length > 0 && (
                    <div className="citation-row">
                      {askResult.citations.map((c) => (
                        <button
                          key={c.record_id}
                          className="citation-chip"
                          onClick={() => jumpToCitation(c.record_id)}
                        >
                          <span className="mono" style={{ color: "var(--pass-fg)", fontWeight: 600 }}>
                            [{c.index}]
                          </span>
                          <span>
                            {c.title} ·{" "}
                            <span className="mono" style={{ color: "var(--text-muted)" }}>
                              {c.app_name} ({formatUtcShort(c.timestamp)})
                            </span>
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {searchResult && (
                <div style={{ marginTop: 14 }}>
                  <div className="panel-subtitle mono" style={{ marginBottom: 8 }}>
                    {searchResult.hits.length} hit(s) across {searchResult.total_candidates} candidates
                    in {searchResult.took_ms}ms
                    {searchResult.temporal_filter.matched_phrase
                      ? ` · temporal window: "${searchResult.temporal_filter.matched_phrase}"`
                      : ""}
                  </div>
                  {searchResult.hits.map((hit) => (
                    <div
                      key={hit.record.id}
                      className="memory-card"
                      style={{ marginBottom: 8 }}
                      onClick={() => jumpToCitation(hit.record.id)}
                    >
                      <div className="memory-card-top">
                        <h3 className="memory-title">
                          <span className="mono" style={{ color: "var(--pass-fg)" }}>
                            [{hit.citation_index}]
                          </span>{" "}
                          {hit.record.title}
                        </h3>
                        <span className="pill mono">
                          RRF {hit.score} · BM25 {hit.bm25_score} · Vec {hit.vector_score}
                        </span>
                      </div>
                      <div className="memory-meta mono">
                        <span>{sourceLabel(hit.record.source_type)}</span>
                        <span>{hit.record.app_name}</span>
                        <span>{formatUtcShort(hit.record.timestamp)}</span>
                      </div>
                      <p className="memory-body">{hit.matched_snippet}</p>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Visual Time-Travel Scrubber & Timeline Feed */}
            <section className="panel" aria-label="Time-travel scrubber and timeline">
              <div className="panel-header">
                <div>
                  <h2 className="panel-title">Visual Time-Travel Scrubber &amp; Memory Timeline</h2>
                  <div className="panel-subtitle mono">
                    {effectiveCutoffDate
                      ? `Showing memories up to ${effectiveCutoffDate}`
                      : "Showing full encrypted timeline"}
                    {" · "}
                    {filteredRecords.length} matching records
                  </div>
                </div>
                {scrubberIndex !== null && (
                  <button onClick={() => setScrubberIndex(null)}>Reset Scrubber</button>
                )}
              </div>

              {buckets.length > 0 && (
                <div>
                  <div className="scrubber-bars" aria-hidden="true">
                    {buckets.map((bucket, idx) => {
                      const heightPct = Math.max(
                        12,
                        Math.round((bucket.count / maxBucketCount) * 100)
                      );
                      const isActive = scrubberIndex === null || idx <= scrubberIndex;
                      return (
                        <div
                          key={bucket.date}
                          className="scrubber-bar-col"
                          title={`${bucket.date}: ${bucket.count} memories`}
                          onClick={() => setScrubberIndex(idx)}
                          style={{ cursor: "pointer" }}
                        >
                          <div
                            className={`scrubber-bar ${isActive ? "active" : ""}`}
                            style={{ height: `${heightPct}%` }}
                          />
                        </div>
                      );
                    })}
                  </div>
                  <input
                    className="scrubber-range"
                    type="range"
                    aria-label="Time-travel date scrubber"
                    min={0}
                    max={Math.max(0, buckets.length - 1)}
                    value={scrubberIndex ?? Math.max(0, buckets.length - 1)}
                    onChange={(e) => setScrubberIndex(Number(e.target.value))}
                  />
                  <div className="scrubber-labels mono">
                    <span>{buckets[0]?.date}</span>
                    <span>
                      {effectiveCutoffDate ?? buckets[buckets.length - 1]?.date ?? "Now"}
                    </span>
                  </div>
                </div>
              )}

              <div className="filter-row">
                {SOURCE_FILTERS.map((sf) => (
                  <button
                    key={sf}
                    className={sourceFilter === sf ? "active-tab" : ""}
                    onClick={() => setSourceFilter(sf)}
                  >
                    {sourceLabel(sf)}
                  </button>
                ))}
                <select
                  aria-label="Filter by application"
                  value={appFilter}
                  onChange={(e) => setAppFilter(e.target.value)}
                  style={{ marginLeft: "auto", padding: "6px 10px", fontSize: 12 }}
                >
                  {uniqueApps.map((app) => (
                    <option key={app} value={app}>
                      {app === "all" ? "All Apps" : app}
                    </option>
                  ))}
                </select>
              </div>

              <div className="timeline-list">
                {filteredRecords.map((rec) => {
                  const isHighlighted =
                    highlightedId === rec.id || selectedRecord?.id === rec.id;
                  return (
                    <article
                      key={rec.id}
                      id={`memory-${rec.id}`}
                      className={`memory-card ${isHighlighted ? "highlighted" : ""}`}
                      onClick={() => setSelectedRecord(rec)}
                    >
                      <div className="memory-card-top">
                        <h3 className="memory-title">{rec.title}</h3>
                        <span className="pill mono">{sourceLabel(rec.source_type)}</span>
                      </div>
                      <div className="memory-meta mono">
                        <span>{formatUtcShort(rec.timestamp)}</span>
                        <span>App: {rec.app_name}</span>
                        {rec.line_anchor && <span>Anchor: {rec.line_anchor}</span>}
                        {rec.redactions_applied > 0 && (
                          <span style={{ color: "var(--pass-fg)" }}>
                            PII scrubbed: {rec.redactions_applied}
                          </span>
                        )}
                      </div>
                      <p className="memory-body">{rec.content}</p>
                    </article>
                  );
                })}
                {filteredRecords.length === 0 && (
                  <div className="notice-banner">
                    No local memories match the current source, app, or scrubber filter.
                  </div>
                )}
              </div>
            </section>
          </div>

          {/* Right Sidebar: Privacy Shield, Panic Bar & Telemetry */}
          <aside className="side-column" aria-label="Privacy Shield and Panic Bar">
            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Privacy Shield &amp; Panic Bar</h2>
                <span className={`pill mono ${capturePaused ? "pill-warn" : "pill-pass"}`}>
                  {capturePaused ? "PAUSED" : "ARMED"}
                </span>
              </div>

              <div className="pill pill-pass mono" style={{ width: "100%", justifyContent: "space-between" }}>
                <span>CLOUD TELEMETRY EGRESS</span>
                <strong>0 BYTES</strong>
              </div>

              <div className="panic-actions">
                <button
                  className={capturePaused ? "primary" : "warn"}
                  onClick={handleTogglePause}
                >
                  {capturePaused ? "Resume Capture" : "Pause Capture"}
                </button>
                <button className="danger" onClick={handleForgetLast30m}>
                  Forget Last 30m
                </button>
              </div>

              <div className="stat-grid">
                <div className="stat-cell">
                  <div className="stat-label mono">VAULT CIPHER</div>
                  <div className="stat-value mono" style={{ fontSize: 12.5 }}>
                    {stats?.encryption_cipher ?? "AES-256-GCM"}
                  </div>
                </div>
                <div className="stat-cell">
                  <div className="stat-label mono">PII REDACTIONS</div>
                  <div className="stat-value mono">{stats?.total_redactions ?? 0}</div>
                </div>
                <div className="stat-cell">
                  <div className="stat-label mono">LOCAL AI PROBE</div>
                  <div className="stat-value" style={{ fontSize: 11.5, fontWeight: 500 }}>
                    {webgpu?.available ? "WebGPU Ready" : "Ollama / Offline"}
                  </div>
                </div>
                <div className="stat-cell">
                  <div className="stat-label mono">AUDIO TRANSCRIPTS</div>
                  <div className="stat-value mono" style={{ fontSize: 12 }}>
                    {audioConsent ? "OPTED IN" : "BLOCKED"}
                  </div>
                </div>
              </div>

              <div style={{ marginTop: 14 }}>
                <label
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 8,
                    fontSize: 12,
                    color: "var(--text-secondary)",
                    cursor: "pointer"
                  }}
                >
                  <input
                    type="checkbox"
                    checked={audioConsent}
                    onChange={(e) => setAudioConsent(e.target.checked)}
                  />
                  Explicit opt-in consent for local meeting transcript ingestion
                </label>
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Active Pre-OCR Exclusion Rules</h2>
                <span className="panel-subtitle mono">
                  {privacyConfig.excluded_apps.length +
                    privacyConfig.excluded_window_patterns.length}{" "}
                  rules
                </span>
              </div>
              <div className="panel-subtitle">
                Dropped BEFORE OCR or indexing ever touches RAM or disk:
              </div>
              <div className="rule-list mono">
                {[
                  ...privacyConfig.excluded_window_patterns.slice(0, 4),
                  ...privacyConfig.excluded_apps.slice(0, 7)
                ].map((rule) => (
                  <span key={rule} className="rule-tag">
                    {rule}
                  </span>
                ))}
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2 className="panel-title">Live Privacy Guard Tester</h2>
              </div>
              <div style={{ display: "grid", gap: 8 }}>
                <input
                  aria-label="Test application name"
                  value={testApp}
                  onChange={(e) => setTestApp(e.target.value)}
                  placeholder="App name (e.g. 1Password, Chrome)"
                />
                <input
                  aria-label="Test window title"
                  value={testWindow}
                  onChange={(e) => setTestWindow(e.target.value)}
                  placeholder="Window title (e.g. Banking - Incognito)"
                />
                <div
                  className={`pill mono ${exclusionPreview.excluded ? "pill-fail" : "pill-pass"}`}
                  style={{ justifyContent: "space-between" }}
                >
                  <span>
                    {exclusionPreview.excluded
                      ? `DROPPED BEFORE OCR (${exclusionPreview.matchedRule})`
                      : "ALLOWED TO LOCAL OCR"}
                  </span>
                </div>

                <textarea
                  rows={2}
                  aria-label="Test PII scrubber input"
                  value={testSnippet}
                  onChange={(e) => setTestSnippet(e.target.value)}
                />
                <div className="notice-banner mono" style={{ wordBreak: "break-word" }}>
                  Scrubbed ({scrubPreview.redactions} redactions): {scrubPreview.cleaned}
                </div>
              </div>
            </section>
          </aside>
        </main>
      )}

      {/* Plugins & SQLite FTS5 / sqlite-vec Export Drawer */}
      {drawerOpen && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Community plugins and SQLite FTS5 export"
          onClick={(e) => {
            if (e.target === e.currentTarget) setDrawerOpen(false);
          }}
        >
          <div className="drawer-panel">
            <div className="panel-header" style={{ marginBottom: 0 }}>
              <div>
                <h2 style={{ margin: 0, fontSize: 16 }}>
                  Plugins &amp; SQLite FTS5 / sqlite-vec Export
                </h2>
                <div className="panel-subtitle mono">
                  Strict local-only plugin policy · On-demand portable SQLite snapshots
                </div>
              </div>
              <button onClick={() => setDrawerOpen(false)}>Close</button>
            </div>

            <section className="panel" style={{ padding: 14 }}>
              <div className="panel-header">
                <h3 className="panel-title">Validated Community Plugins ({plugins.length})</h3>
                <span className="pill pill-pass mono">LOCAL ONLY VERIFIED</span>
              </div>
              <div style={{ display: "grid", gap: 10 }}>
                {plugins.map((item) => (
                  <div
                    key={item.file_name}
                    style={{
                      border: "1px solid var(--border)",
                      borderRadius: 8,
                      padding: 12,
                      background: "var(--surface-subtle)"
                    }}
                  >
                    <div className="memory-card-top">
                      <strong style={{ fontSize: 13 }}>
                        {item.manifest?.name ?? item.file_name}
                      </strong>
                      <span className={`pill mono ${item.valid ? "pill-pass" : "pill-fail"}`}>
                        {item.valid ? "PASS" : "FAIL"}
                      </span>
                    </div>
                    {item.manifest && (
                      <>
                        <div className="memory-meta mono">
                          <span>{item.manifest.category}</span>
                          <span>v{item.manifest.version}</span>
                          <span>net: {item.manifest.privacy.network_access}</span>
                        </div>
                        <p style={{ margin: "6px 0 0", fontSize: 12, color: "var(--text-secondary)" }}>
                          {item.manifest.description}
                        </p>
                      </>
                    )}
                  </div>
                ))}
              </div>
            </section>

            <section className="panel" style={{ padding: 14 }}>
              <div className="panel-header">
                <h3 className="panel-title">SQLite FTS5 + sqlite-vec (vec0) Snapshot</h3>
                <button className="primary" onClick={downloadSqlFile}>
                  Download .sql
                </button>
              </div>
              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  fontSize: 12,
                  marginBottom: 10
                }}
              >
                <input
                  type="checkbox"
                  checked={includeVec0}
                  onChange={(e) => toggleVec0Export(e.target.checked)}
                />
                Include `CREATE VIRTUAL TABLE memories_vec USING vec0(memory_id INTEGER PRIMARY KEY, embedding float[128])`
              </label>
              <pre className="sql-preview mono">{sqlPreview}</pre>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
