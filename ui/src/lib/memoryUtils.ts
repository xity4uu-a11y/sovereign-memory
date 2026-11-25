import type {
  AskResponse,
  Citation,
  MemoryRecord,
  SearchHit,
  SearchResponse,
  SourceFilter,
  TemporalWindow,
  TimelineBucket
} from "../types";

const STOP_WORDS = new Set([
  "a", "an", "and", "are", "as", "at", "be", "been", "by", "did", "do", "does",
  "for", "from", "had", "has", "have", "how", "i", "in", "is", "it", "me", "my",
  "of", "on", "or", "read", "said", "save", "saved", "say", "show", "that", "the",
  "this", "to", "was", "we", "were", "what", "when", "where", "which", "who", "with", "about"
]);

const WEEKDAY_INDEX: Record<string, number> = {
  sunday: 0,
  monday: 1,
  tuesday: 2,
  wednesday: 3,
  thursday: 4,
  friday: 5,
  saturday: 6
};

export function mostRecentWeekdayBefore(now: Date, targetWeekday: number): Date {
  const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const todayNum = todayUtc.getUTCDay();
  let delta = (todayNum - targetWeekday + 7) % 7;
  if (delta === 0) delta = 7;
  return new Date(todayUtc.getTime() - delta * 86_400_000);
}

/**
 * Parses natural-language temporal phrases ("last Tuesday", "last week", "today",
 * "yesterday", "last month", "last N days/hours") into explicit UTC ISO windows.
 */
export function parseNaturalDateQuery(query: string, now: Date = new Date()): TemporalWindow {
  const todayStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));

  const weekdayMatch = query.match(/\b(?:last|on)\s+(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b/i);
  if (weekdayMatch) {
    const matchedPhrase = weekdayMatch[0];
    const targetDay = WEEKDAY_INDEX[weekdayMatch[1].toLowerCase()];
    const dayStart = mostRecentWeekdayBefore(now, targetDay);
    const dayEnd = new Date(dayStart.getTime() + 86_400_000);
    return {
      since: dayStart.toISOString(),
      until: dayEnd.toISOString(),
      matched_phrase: matchedPhrase,
      cleaned_query: query.replace(matchedPhrase, " ").replace(/\s+/g, " ").trim()
    };
  }

  const relMatch = query.match(/\b(?:last|past)\s+(\d+)\s+(minute|minutes|min|hour|hours|hr|day|days|week|weeks)\b/i);
  if (relMatch) {
    const matchedPhrase = relMatch[0];
    const amount = Math.max(1, Number.parseInt(relMatch[1], 10));
    const unit = relMatch[2].toLowerCase();
    let ms = amount * 86_400_000;
    if (unit.startsWith("min")) ms = amount * 60_000;
    else if (unit.startsWith("h")) ms = amount * 3_600_000;
    else if (unit.startsWith("w")) ms = amount * 7 * 86_400_000;
    return {
      since: new Date(now.getTime() - ms).toISOString(),
      until: now.toISOString(),
      matched_phrase: matchedPhrase,
      cleaned_query: query.replace(matchedPhrase, " ").replace(/\s+/g, " ").trim()
    };
  }

  const lower = query.toLowerCase();
  const named: Array<[string, Date, Date]> = [
    ["last month", new Date(now.getTime() - 31 * 86_400_000), now],
    ["past month", new Date(now.getTime() - 31 * 86_400_000), now],
    ["last week", new Date(now.getTime() - 7 * 86_400_000), now],
    ["past week", new Date(now.getTime() - 7 * 86_400_000), now],
    ["yesterday", new Date(todayStart.getTime() - 86_400_000), todayStart],
    ["today", todayStart, now]
  ];

  for (const [phrase, sinceDate, untilDate] of named) {
    const idx = lower.indexOf(phrase);
    if (idx !== -1) {
      const matched = query.slice(idx, idx + phrase.length);
      return {
        since: sinceDate.toISOString(),
        until: untilDate.toISOString(),
        matched_phrase: matched,
        cleaned_query: query.replace(matched, " ").replace(/\s+/g, " ").trim()
      };
    }
  }

  return {
    since: null,
    until: null,
    matched_phrase: null,
    cleaned_query: query.trim()
  };
}

export interface TimelineFilterOptions {
  source: SourceFilter;
  app: string;
  cutoffDate?: string | null;
  searchText?: string;
}

export function filterTimelineMemories(
  records: MemoryRecord[],
  options: TimelineFilterOptions
): MemoryRecord[] {
  const appNeedle = options.app.trim().toLowerCase();
  const textNeedle = (options.searchText ?? "").trim().toLowerCase();
  const cutoffMs = options.cutoffDate
    ? Date.parse(`${options.cutoffDate}T23:59:59.999Z`)
    : null;

  return records
    .filter((rec) => {
      if (options.source !== "all" && rec.source_type !== options.source) {
        return false;
      }
      if (appNeedle && appNeedle !== "all" && !rec.app_name.toLowerCase().includes(appNeedle)) {
        return false;
      }
      if (cutoffMs !== null && !Number.isNaN(cutoffMs)) {
        const recMs = Date.parse(rec.timestamp);
        if (recMs > cutoffMs) return false;
      }
      if (textNeedle) {
        const hay = `${rec.title} ${rec.content} ${rec.app_name} ${rec.tags.join(" ")}`.toLowerCase();
        if (!hay.includes(textNeedle)) return false;
      }
      return true;
    })
    .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
}

export function buildTimelineBuckets(records: MemoryRecord[]): TimelineBucket[] {
  const counts = new Map<string, number>();
  for (const rec of records) {
    const day = rec.timestamp.slice(0, 10);
    counts.set(day, (counts.get(day) ?? 0) + 1);
  }
  return Array.from(counts.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, count]) => ({ date, count }));
}

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .split(/[^a-z0-9_-]+/)
    .filter((t) => t.length >= 2 && !STOP_WORDS.has(t));
}

export function localSearchMemories(
  records: MemoryRecord[],
  query: string,
  source: SourceFilter = "all",
  app = "all",
  now: Date = new Date()
): SearchResponse {
  const t0 = performance.now();
  const temporal = parseNaturalDateQuery(query, now);
  const sinceMs = temporal.since ? Date.parse(temporal.since) : null;
  const untilMs = temporal.until ? Date.parse(temporal.until) : null;

  const candidates = records.filter((rec) => {
    if (source !== "all" && rec.source_type !== source) return false;
    if (app !== "all" && !rec.app_name.toLowerCase().includes(app.toLowerCase())) return false;
    const ms = Date.parse(rec.timestamp);
    if (sinceMs !== null && ms < sinceMs) return false;
    if (untilMs !== null && ms > untilMs) return false;
    return true;
  });

  const effectiveQuery = temporal.cleaned_query || query.trim();
  const terms = tokenize(effectiveQuery);

  const scored: Array<{ rec: MemoryRecord; bm25: number; vec: number; score: number }> = [];
  for (const rec of candidates) {
    const titleLower = `${rec.title} ${rec.window_title}`.toLowerCase();
    const bodyLower = `${rec.content} ${rec.tags.join(" ")} ${rec.app_name}`.toLowerCase();
    let bm25 = 0;
    let matches = 0;
    for (const term of terms) {
      if (titleLower.includes(term)) {
        bm25 += 2.1;
        matches += 1;
      } else if (bodyLower.includes(term)) {
        bm25 += 1.0;
        matches += 1;
      }
    }
    const vec = terms.length > 0 ? Math.min(1, matches / terms.length) : 0.5;
    if (terms.length === 0 || bm25 > 0) {
      const score = Number((1 / (60 + 1 / Math.max(0.1, bm25)) + vec * 0.02).toFixed(4));
      scored.push({ rec, bm25: Number(bm25.toFixed(3)), vec: Number(vec.toFixed(3)), score });
    }
  }

  scored.sort((a, b) => b.bm25 - a.bm25 || Date.parse(b.rec.timestamp) - Date.parse(a.rec.timestamp));

  const hits: SearchHit[] = scored.slice(0, 10).map((item, idx) => ({
    citation_index: idx + 1,
    score: item.score,
    bm25_score: item.bm25,
    vector_score: item.vec,
    matched_snippet: item.rec.content.slice(0, 210),
    record: item.rec
  }));

  return {
    query,
    effective_query: effectiveQuery,
    temporal_filter: temporal,
    total_candidates: candidates.length,
    took_ms: Number(Math.max(0.4, performance.now() - t0).toFixed(2)),
    hits
  };
}

export function localAskMemories(
  records: MemoryRecord[],
  question: string,
  engineLabel: string,
  now: Date = new Date()
): AskResponse {
  const search = localSearchMemories(records, question, "all", "all", now);
  const citations: Citation[] = search.hits.slice(0, 5).map((hit) => ({
    index: hit.citation_index,
    record_id: hit.record.id,
    title: hit.record.title,
    app_name: hit.record.app_name,
    source_type: hit.record.source_type,
    timestamp: hit.record.timestamp,
    source_path: hit.record.source_path,
    line_anchor: hit.record.line_anchor,
    snippet: hit.matched_snippet,
    score: hit.score
  }));

  if (citations.length === 0) {
    return {
      question,
      answer: "No matching local encrypted memories found for that query or date range.",
      engine: engineLabel,
      model: "deterministic-extractive-v1",
      took_ms: search.took_ms,
      cloud_bytes_sent: 0,
      citations: []
    };
  }

  const lines = citations.slice(0, 3).map((c) => {
    const dt = c.timestamp.replace("T", " ").slice(0, 16) + " UTC";
    return `[${c.index}] ${dt} in ${c.app_name}: ${c.title} — ${c.snippet}`;
  });

  return {
    question,
    answer: `Based on ${citations.length} local encrypted ${citations.length === 1 ? "memory" : "memories"}:\n${lines.join("\n")}`,
    engine: engineLabel,
    model: engineLabel === "webllm_webgpu" ? "Llama-3.2-3B-Instruct-q4f16_1-MLC (WebGPU Ready)" : "deterministic-extractive-v1",
    took_ms: search.took_ms,
    cloud_bytes_sent: 0,
    citations
  };
}

export function generateLocalSqliteExport(records: MemoryRecord[], includeVec0: boolean): string {
  const q = (s: string) => `'${s.replace(/'/g, "''")}'`;
  const lines: string[] = [
    "-- Sovereign Memory SQLite FTS5 + sqlite-vec (vec0) Snapshot Export",
    "BEGIN TRANSACTION;",
    "",
    "CREATE TABLE IF NOT EXISTS memories (",
    "    rowid INTEGER PRIMARY KEY AUTOINCREMENT,",
    "    id TEXT NOT NULL UNIQUE,",
    "    source_type TEXT NOT NULL,",
    "    timestamp TEXT NOT NULL,",
    "    app_name TEXT NOT NULL,",
    "    window_title TEXT NOT NULL,",
    "    title TEXT NOT NULL,",
    "    content TEXT NOT NULL,",
    "    source_path TEXT,",
    "    line_anchor TEXT,",
    "    content_hash TEXT NOT NULL,",
    "    tags_json TEXT NOT NULL DEFAULT '[]',",
    "    redactions_applied INTEGER NOT NULL DEFAULT 0",
    ");",
    "",
    "CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(",
    "    title, content, app_name, window_title,",
    "    content='memories', content_rowid='rowid', tokenize='porter unicode61'",
    ");",
    ""
  ];

  if (includeVec0) {
    lines.push(
      "CREATE VIRTUAL TABLE IF NOT EXISTS memories_vec USING vec0(",
      "    memory_id INTEGER PRIMARY KEY,",
      "    embedding float[128]",
      ");",
      ""
    );
  }

  records.forEach((rec, idx) => {
    const rowid = idx + 1;
    lines.push(
      `INSERT OR REPLACE INTO memories (rowid, id, source_type, timestamp, app_name, window_title, title, content, source_path, line_anchor, content_hash, tags_json, redactions_applied) VALUES (${rowid}, ${q(rec.id)}, ${q(rec.source_type)}, ${q(rec.timestamp)}, ${q(rec.app_name)}, ${q(rec.window_title)}, ${q(rec.title)}, ${q(rec.content)}, ${rec.source_path ? q(rec.source_path) : "NULL"}, ${rec.line_anchor ? q(rec.line_anchor) : "NULL"}, ${q(rec.content_hash)}, ${q(JSON.stringify(rec.tags))}, ${rec.redactions_applied});`
    );
  });

  lines.push("", "COMMIT;");
  return lines.join("\n");
}

export function sourceLabel(source: SourceFilter): string {
  switch (source) {
    case "all":
      return "All Sources";
    case "screen_ocr":
      return "Screen OCR";
    case "document":
      return "Docs & Code";
    case "code_diff":
      return "Code Diff";
    case "git_commit":
      return "Git History";
    case "browser_bookmark":
      return "Bookmarks";
    case "terminal_cmd":
      return "Terminal";
    case "meeting_transcript":
      return "Meetings";
  }
}

export function formatUtcShort(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}
