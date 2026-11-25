import type { MemoryRecord, PluginValidationItem } from "../types";
import { mostRecentWeekdayBefore } from "./memoryUtils";

export function buildDemoMemories(now: Date = new Date()): MemoryRecord[] {
  const lastTue = new Date(mostRecentWeekdayBefore(now, 2).getTime() + (14 * 60 + 22) * 60_000);
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3_600_000).toISOString();
  const daysAgo = (d: number, extraHours = 0) =>
    new Date(now.getTime() - (d * 24 + extraHours) * 3_600_000).toISOString();

  return [
    {
      id: "demo-01",
      source_type: "screen_ocr",
      timestamp: lastTue.toISOString(),
      app_name: "Firefox",
      window_title: "Async Rust Internals: Pin, Poll, and Tokio Work-Stealing Schedulers",
      title: "Async Rust Internals: Pin, Poll, and Tokio Work-Stealing Schedulers",
      content:
        "Article explaining why self-referential async Rust futures require Pin<Box<T>> across await yield points, how Poll::Pending registers Waker handles, and how Tokio work-stealing queues balance tasks without lock contention.",
      source_path: "https://docs.local/rust/async-pin-poll-tokio",
      line_anchor: "dhash:0x3d9177c412a8e05f",
      content_hash: "demo_hash_01",
      dhash: 4436459400123456,
      tags: ["rust", "async", "tokio", "screen_ocr"],
      redactions_applied: 0
    },
    {
      id: "demo-02",
      source_type: "meeting_transcript",
      timestamp: daysAgo(2, 3),
      app_name: "WhisperFlow",
      window_title: "Q4 Launch & Architecture Review (00:14:08)",
      title: "Q4 Launch & Architecture Review — Deadline Decision",
      content:
        "Maya (Engineering Lead): Confirmed our Q4 deadline is November 30 for the v1.0 release freeze. Security audit sign-off and Argon2id vault benchmarks must complete by November 26.",
      source_path: "meetings/q4-architecture-review.vtt",
      line_anchor: "00:14:08",
      content_hash: "demo_hash_02",
      tags: ["meeting_transcript", "q4", "deadline", "speaker:Maya"],
      redactions_applied: 0
    },
    {
      id: "demo-03",
      source_type: "document",
      timestamp: daysAgo(3, 5),
      app_name: "Obsidian",
      window_title: "finance/client-x-phase2-invoice.md",
      title: "Client X — Phase 2 Invoice & Milestone Scope",
      content:
        "Saved Client X Phase 2 invoice draft (#INV-2026-041) for $14,500 covering local RAG indexing and audit handoff. Net-15 payment terms; PDF exported to ~/Documents/Billing/Client-X/INV-2026-041.pdf.",
      source_path: "Documents/Billing/Client-X/client-x-phase2-invoice.md",
      line_anchor: "L1-L24",
      content_hash: "demo_hash_03",
      tags: ["invoice", "client-x", "billing", "document"],
      redactions_applied: 0
    },
    {
      id: "demo-04",
      source_type: "git_commit",
      timestamp: hoursAgo(18),
      app_name: "Git",
      window_title: "sovereign-memory (a84f2c1)",
      title: "[sovereign-memory] feat(crypto): enforce header AAD binding in AES-256-GCM",
      content:
        "Commit a84f2c1: Bound full 48-byte SMEM v1 binary header plus domain separator sovereign-memory:v1 into AES-256-GCM AAD so any salt, KDF param, or flag bit-flip fails authentication immediately.",
      source_path: "repos/sovereign-memory",
      line_anchor: "a84f2c1",
      content_hash: "demo_hash_04",
      tags: ["git_commit", "crypto", "aes-256-gcm"],
      redactions_applied: 0
    },
    {
      id: "demo-05",
      source_type: "code_diff",
      timestamp: hoursAgo(10),
      app_name: "VS Code",
      window_title: "capture.rs — Sovereign Memory",
      title: "Diff: 64-bit Perceptual dHash FrameDeduplicator",
      content:
        "Added 9x8 box-downsample luminance grid for compute_dhash() and FrameDeduplicator with configurable Hamming threshold <= 4 bits, eliminating redundant idle desktop captures.",
      source_path: "crates/sovereign-core/src/capture.rs",
      line_anchor: "L48-L112",
      content_hash: "demo_hash_05",
      tags: ["code_diff", "dhash", "rust"],
      redactions_applied: 0
    },
    {
      id: "demo-06",
      source_type: "terminal_cmd",
      timestamp: hoursAgo(4),
      app_name: "Ghostty",
      window_title: "$ curl -H \"Authorization: Bearer [REDACTED:TOKEN]\" http://127.0.0.1:8742/api/health",
      title: "$ curl -H \"Authorization: Bearer [REDACTED:TOKEN]\" http://127.0.0.1:8742/api/health",
      content:
        "curl -s -H \"Authorization: Bearer [REDACTED:TOKEN]\" http://127.0.0.1:8742/api/health",
      source_path: "~/.zsh_history",
      line_anchor: "L412",
      content_hash: "demo_hash_06",
      tags: ["terminal_cmd", "scrubbed"],
      redactions_applied: 1
    },
    {
      id: "demo-07",
      source_type: "browser_bookmark",
      timestamp: daysAgo(5, 2),
      app_name: "Firefox",
      window_title: "MLC WebLLM — Zero-Server WebGPU Inference",
      title: "MLC WebLLM — Zero-Server WebGPU Inference",
      content:
        "MLC WebLLM — Zero-Server WebGPU Inference\nURL: https://webllm.mlc.ai/\nFolder: Local AI",
      source_path: "https://webllm.mlc.ai/",
      line_anchor: "Local AI",
      content_hash: "demo_hash_07",
      tags: ["browser_bookmark", "webllm", "webgpu"],
      redactions_applied: 0
    },
    {
      id: "demo-08",
      source_type: "screen_ocr",
      timestamp: new Date(now.getTime() - 12 * 60_000).toISOString(),
      app_name: "Ghostty",
      window_title: "sovereign-memory benchmark — local search latency",
      title: "Local Hybrid Search Benchmark: 1.1ms Median Retrieval",
      content:
        "Benchmarked 1,000 encrypted-in-RAM memories on local CPU: BM25 + 128-dim cosine RRF median latency 1.1ms, Argon2id unlock 26ms release build, cloud egress strictly 0 bytes.",
      source_path: null,
      line_anchor: "dhash:0x91e400b273fa6611",
      content_hash: "demo_hash_08",
      dhash: 9918237123001,
      tags: ["screen_ocr", "benchmark"],
      redactions_applied: 0
    }
  ];
}

export const DEMO_PLUGINS: PluginValidationItem[] = [
  {
    file_name: "tesseract-local-ocr.json",
    valid: true,
    errors: [],
    manifest: {
      id: "tesseract-local-ocr",
      name: "Tesseract Local OCR Engine",
      version: "1.0.0",
      category: "ocr_engine",
      description: "Offline CPU optical character recognition using local Tesseract LSTM models with single-block layout mode (--psm 6).",
      author: "Sovereign Memory Core",
      license: "MIT",
      min_core_version: "1.0.0",
      privacy: { local_only: true, network_access: "none", pii_scrub_required: true },
      runtime: { type: "native_binary", entrypoint: "tesseract", command: ["tesseract", "{image_path}", "stdout", "--psm", "6"] },
      capabilities: ["screen_ocr", "multilingual_lstm", "offline_cpu"]
    }
  },
  {
    file_name: "paddleocr-gpu-adapter.json",
    valid: true,
    errors: [],
    manifest: {
      id: "paddleocr-gpu-adapter",
      name: "PaddleOCR Local GPU Adapter",
      version: "1.0.0",
      category: "ocr_engine",
      description: "High-accuracy local ONNX/CUDA/Metal OCR pipeline wrapping PaddleOCR v4 models for dense code editors.",
      author: "Sovereign Memory Community",
      license: "Apache-2.0",
      min_core_version: "1.0.0",
      privacy: { local_only: true, network_access: "none", pii_scrub_required: true },
      runtime: { type: "native_binary", entrypoint: "paddleocr-bridge", command: ["paddleocr-bridge", "--offline"] },
      capabilities: ["screen_ocr", "code_font_optimized", "gpu_acceleration"]
    }
  },
  {
    file_name: "ollama-llama3-recall-qa.json",
    valid: true,
    errors: [],
    manifest: {
      id: "ollama-llama3-recall-qa",
      name: "Ollama Llama 3 Local Recall Q&A",
      version: "1.0.0",
      category: "ai_adapter",
      description: "Strictly loopback-bound Ollama adapter answering natural-language memory queries grounded in vault citations.",
      author: "Sovereign Memory Core",
      license: "MIT",
      min_core_version: "1.0.0",
      privacy: { local_only: true, network_access: "loopback_only", pii_scrub_required: true },
      runtime: { type: "http_loopback", entrypoint: "/api/generate", command: ["ollama", "serve"], default_endpoint: "http://127.0.0.1:11434" },
      capabilities: ["grounded_qa", "citation_provenance", "temporal_synthesis"]
    }
  },
  {
    file_name: "git-code-evolution-parser.json",
    valid: true,
    errors: [],
    manifest: {
      id: "git-code-evolution-parser",
      name: "Git Code Evolution Parser",
      version: "1.0.0",
      category: "ingestor",
      description: "Indexes local git commit messages, touched files, and diff summaries across repositories.",
      author: "Sovereign Memory Core",
      license: "MIT",
      min_core_version: "1.0.0",
      privacy: { local_only: true, network_access: "none", pii_scrub_required: true },
      runtime: { type: "native_binary", entrypoint: "git", command: ["git", "log", "--stat", "--name-status"] },
      capabilities: ["git_commit", "code_diff", "function_history"]
    }
  },
  {
    file_name: "obsidian-vault-sync.json",
    valid: true,
    errors: [],
    manifest: {
      id: "obsidian-vault-sync",
      name: "Obsidian Local Vault Sync",
      version: "1.0.0",
      category: "sync_connector",
      description: "Watches local Obsidian markdown folders on disk, parsing YAML frontmatter and wikilinks into the .smem index.",
      author: "Sovereign Memory Community",
      license: "MIT",
      min_core_version: "1.0.0",
      privacy: { local_only: true, network_access: "none", pii_scrub_required: true },
      runtime: { type: "filesystem_watcher", entrypoint: "obsidian-watcher", command: ["sovereign-memory", "ingest"] },
      capabilities: ["document", "markdown_frontmatter", "wikilink_graph"]
    }
  }
];
