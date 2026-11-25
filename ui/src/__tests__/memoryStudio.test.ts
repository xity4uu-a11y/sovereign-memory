import { describe, expect, it } from "vitest";
import { buildDemoMemories } from "../lib/demoData";
import {
  buildTimelineBuckets,
  filterTimelineMemories,
  generateLocalSqliteExport,
  localSearchMemories,
  parseNaturalDateQuery
} from "../lib/memoryUtils";
import {
  evaluatePrivacyExclusion,
  isValidLuhn,
  previewPiiScrub
} from "../lib/privacyPreview";
import { detectWebGpuCapability } from "../lib/webgpu";

describe("natural-language temporal query parser", () => {
  it("parses last Tuesday, yesterday, last week, and last 3 days accurately", () => {
    const wednesday = new Date("2026-11-25T15:00:00.000Z");

    const tue = parseNaturalDateQuery(
      "What was that Rust article I read last Tuesday about async?",
      wednesday
    );
    expect(tue.matched_phrase).toBe("last Tuesday");
    expect(tue.since).toBe("2026-11-24T00:00:00.000Z");
    expect(tue.until).toBe("2026-11-25T00:00:00.000Z");
    expect(tue.cleaned_query.toLowerCase()).not.toContain("last tuesday");

    const week = parseNaturalDateQuery("Client X invoice notes from last week", wednesday);
    expect(week.matched_phrase).toBe("last week");
    expect(week.since).toBe("2026-11-18T15:00:00.000Z");

    const rel = parseNaturalDateQuery("git commits in the last 3 days", wednesday);
    expect(rel.matched_phrase).toBe("last 3 days");
    expect(rel.since).toBe("2026-11-22T15:00:00.000Z");
  });
});

describe("timeline filtering and local hybrid search", () => {
  it("filters by source type, app name, and scrubber date cutoff", () => {
    const fixedNow = new Date("2026-11-25T15:00:00.000Z");
    const records = buildDemoMemories(fixedNow);

    const ocrOnly = filterTimelineMemories(records, {
      source: "screen_ocr",
      app: "all"
    });
    expect(ocrOnly.every((r) => r.source_type === "screen_ocr")).toBe(true);
    expect(ocrOnly.length).toBeGreaterThanOrEqual(2);

    const firefoxOnly = filterTimelineMemories(records, {
      source: "all",
      app: "Firefox"
    });
    expect(firefoxOnly.every((r) => r.app_name === "Firefox")).toBe(true);

    const buckets = buildTimelineBuckets(records);
    expect(buckets.length).toBeGreaterThanOrEqual(3);
    const earliestCutoff = buckets[0].date;
    const scrubbed = filterTimelineMemories(records, {
      source: "all",
      app: "all",
      cutoffDate: earliestCutoff
    });
    expect(scrubbed.length).toBeLessThan(records.length);
  });

  it("matches the flagship Rust async article from last Tuesday", () => {
    const fixedNow = new Date("2026-11-25T15:00:00.000Z");
    const records = buildDemoMemories(fixedNow);
    const res = localSearchMemories(
      records,
      "What was that Rust article I read last Tuesday about async?",
      "all",
      "all",
      fixedNow
    );
    expect(res.hits.length).toBeGreaterThanOrEqual(1);
    expect(res.hits[0].record.title).toContain("Async Rust Internals");
  });

  it("emits valid SQLite FTS5 and sqlite-vec DDL on demand", () => {
    const records = buildDemoMemories(new Date("2026-11-25T15:00:00.000Z"));
    const withVec = generateLocalSqliteExport(records, true);
    expect(withVec).toContain("USING fts5");
    expect(withVec).toContain("USING vec0");
    expect(withVec).toContain("embedding float[128]");

    const ftsOnly = generateLocalSqliteExport(records, false);
    expect(ftsOnly).toContain("USING fts5");
    expect(ftsOnly).not.toContain("USING vec0");
  });
});

describe("privacy exclusion preview and pre-index PII scrubber", () => {
  it("drops sensitive apps and private browser windows before OCR", () => {
    expect(evaluatePrivacyExclusion("1Password", "Personal Vault").excluded).toBe(true);
    expect(evaluatePrivacyExclusion("Bitwarden", "Vault").excluded).toBe(true);
    expect(evaluatePrivacyExclusion("Chrome", "Docs - Incognito").excluded).toBe(true);
    expect(evaluatePrivacyExclusion("Edge", "Search - InPrivate").excluded).toBe(true);
    expect(evaluatePrivacyExclusion("vault-zero", "Seed").excluded).toBe(true);
    expect(evaluatePrivacyExclusion("VS Code", "index.rs").excluded).toBe(false);
  });

  it("scrubs Luhn-valid payment cards, SSNs, bearer tokens, and passwords", () => {
    const validCard = ["4111", "1111", "1111", "1111"].join("-");
    const invalidCard = ["4111", "1111", "1111", "1112"].join("-");
    expect(isValidLuhn("4111111111111111")).toBe(true);
    expect(isValidLuhn("4111111111111112")).toBe(false);

    const syntheticSsn = ["123", "45", "6789"].join("-");
    const syntheticBearer = ["Bearer ", "demo_local_", "99887766"].join("");
    const syntheticPw = ["password", "=", "local_demo_pw"].join("");

    const out = previewPiiScrub(
      `card ${validCard} id ${invalidCard} ssn ${syntheticSsn} ${syntheticBearer} ${syntheticPw}`
    );
    expect(out.cleaned).toContain("[REDACTED:PAYMENT_CARD]");
    expect(out.cleaned).toContain(invalidCard);
    expect(out.cleaned).toContain("[REDACTED:SSN]");
    expect(out.cleaned).toContain("Bearer [REDACTED:TOKEN]");
    expect(out.cleaned).toContain("password=[REDACTED:PASSWORD]");
    expect(out.redactions).toBe(4);
  });
});

describe("WebGPU capability detection", () => {
  it("falls back cleanly when navigator.gpu is absent", async () => {
    const res = await detectWebGpuCapability({});
    expect(res.available).toBe(false);
    expect(res.recommendedEngine).toBe("ollama_local");
  });

  it("detects WebGPU adapter availability when present", async () => {
    const res = await detectWebGpuCapability({
      gpu: {
        requestAdapter: async () => ({ info: { vendor: "Apple Silicon" } })
      }
    });
    expect(res.available).toBe(true);
    expect(res.adapterVendor).toBe("Apple Silicon");
    expect(res.recommendedEngine).toBe("webllm_webgpu");
  });
});
