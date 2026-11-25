<p align="center">
  <img src="assets/banner.svg" alt="Sovereign Memory — Encrypted Local-First Digital Memory and Timeline Search" width="100%" />
</p>

# Microsoft tried to record your screen. Everyone panicked. We built the version you can actually trust.

> **Your computer remembers everything. For you. Not for Microsoft. Not for Google. For YOU.**

**Sovereign Memory (`v1.0.0`)** is a standalone, pure-Rust + Tauri v2 local-first digital memory engine and timeline search studio. It indexes what you read, write, commit, run in your terminal, and opt into recording — sealing everything inside an **Argon2id + AES-256-GCM** encrypted `.smem` vault on your own disk with **strictly zero cloud egress**.

---

## 15-Second Architecture Walkthrough

<p align="center">
  <img src="assets/demo-recall-search.svg" alt="15-second animated demo showing Screen Capture with dHash deduplication, Local OCR and PII scrubbing, AES-256-GCM encrypted indexing, and Natural Language Search returning exact timestamped provenance in 1.1ms with 0 bytes sent to cloud" width="100%" />
</p>

<!-- Drop-in screencast slot: replace with `assets/demo.gif` when capturing desktop footage -->

---

## Why This Exists

Three broken paradigms led to Sovereign Memory:

1. **Microsoft Recall's security disaster.** Microsoft proved people genuinely want instant recall of everything they saw on screen — and immediately terrified the entire security community by dumping unencrypted OCR histories into plaintext SQLite databases tied to a closed-source OS ecosystem.
2. **Rewind.ai's `$19/mo` paywall and closed-source lock-in.** Paying a recurring subscription to hand proprietary closed-source software continuous access to your screen, audio, and work history is a non-starter for engineers, founders, researchers, and security teams.
3. **The "Second Brain" manual note-taking tax.** Tools like Obsidian, Notion, and Roam are powerful, yet 90% of what you actually need to recall — the Rust async article you skimmed last Tuesday, the exact `git` refactor you wrote two weeks ago, the Client X invoice path, or the terminal command that fixed production — was never manually filed into a folder.

Sovereign Memory bridges the gap with open-source, auditable Rust cryptography and zero external network dependencies.

---

## System Architecture

```mermaid
flowchart LR
    A["Local Capture (dHash + Tesseract OCR)"] --> P["Privacy Shield (App Blocklist + Luhn/PII Scrubber)"]
    B["Multi-Source Ingestors (Docs, Git, Bookmarks, Terminal, Opt-In VTT/SRT)"] --> P
    P --> V["Encrypted .smem Vault (Argon2id + AES-256-GCM + AAD)"]
    V --> I["Hybrid Index (BM25 + 128-Dim Semantic Vector RRF)"]
    I --> S["On-Demand SQLite FTS5 + sqlite-vec (vec0) Export"]
    I --> Q["Loopback-Only AI Q&A (Ollama 127.0.0.1 / WebLLM WebGPU / Offline Extractive)"]
    Q --> U["Apple-Minimalist Timeline & Memory Studio (Tauri v2 + React 19)"]
```

---

## Privacy First

Every security decision fixes Microsoft Recall's exact failure modes at the architecture layer:

- **Encrypted at Rest (Argon2id + AES-256-GCM with Header AAD):** Plaintext SQLite Recall databases are never written to disk. Every record (`screen_ocr`, `document`, `code_diff`, `git_commit`, `browser_bookmark`, `terminal_cmd`, `meeting_transcript`) is sealed inside a single atomic `.smem` file using OWASP Argon2id key derivation (`m=19456 KiB, t=2, p=1`), fresh cryptographically random 96-bit nonces on every commit, 48-byte binary header AAD binding (`sovereign-memory:v1`), atomic `temp -> fsync -> rename` persistence, and volatile RAM key wiping (`zero_bytes()`) on lock or drop.
- **Automatic Sensitive-App and Private-Window Blocklist (`privacy.rs`):** Drops captures from `Incognito`, `InPrivate`, `Private Browsing`, `1Password`, `Bitwarden`, `KeePass`, `KeePassXC`, `Keychain`, `vault-zero`, and custom user regex exclusions **before** OCR or indexing ever touches RAM.
- **Pre-Index PII and Secret Scrubber (`privacy.rs`):** Validates and strips ISO/IEC 7812 Luhn payment cards, US SSNs, `Bearer` and JWT tokens, URL credentials, and `password=` assignments before writing anything to the encrypted index.
- **1-Click Panic Pause and Instant Forget:** Run `sovereign-memory forget --minutes 30` (or click **Forget Last 30m** in the Privacy Shield sidebar) to purge recent records from RAM and atomically re-encrypt `vault.smem` with a fresh nonce.
- **Strict Loopback Enforcement (`0 bytes sent to cloud`):** Both the HTTP daemon (`127.0.0.1:8742`) and the pure-Rust Ollama HTTP/1.1 client (`127.0.0.1:11434`) enforce hard loopback address guards. Non-loopback bind addresses and external AI endpoints are rejected by design.
- **Explicit Opt-In Consent for Audio:** Meeting transcript ingestion (`.vtt`, `.srt`, `.txt`) is disabled by default and requires explicit `--audio-consent` or UI opt-in confirmation.

---

## Key Capabilities

| Layer | Implementation | Module |
| :--- | :--- | :--- |
| Authenticated Vault Crypto | Pure-Rust Argon2id KDF + AES-256-GCM + Header AAD + volatile `zero_bytes()` | `crates/sovereign-core/src/crypto.rs` |
| Pre-Index Privacy Firewall | Sensitive app/window blocklist + custom regex + Luhn/SSN/Bearer/password redactor | `crates/sovereign-core/src/privacy.rs` |
| Perceptual Frame Dedup & OCR | 64-bit `dHash` (`9x8` grid) Hamming deduplicator (`<= 4` bits) + native OS capture + local Tesseract `--psm 6` | `crates/sovereign-core/src/capture.rs` |
| Multi-Source Local Ingestors | Docs/code chunker with line anchors, `git log` history, Chrome/Firefox bookmarks JSON, `.zsh`/`.bash`/PowerShell history, opt-in VTT/SRT transcripts | `crates/sovereign-core/src/ingestors.rs` |
| Hybrid Search & Temporal Parser | BM25 (`k1=1.5, b=0.75`) + 128-dim semantic vector RRF + natural UTC dates (`"last Tuesday"`, `"last week"`, `"today"`, `"last 3 days"`) | `crates/sovereign-core/src/index.rs` |
| SQLite FTS5 + `sqlite-vec` Interop | On-demand exporter emitting `memories_fts USING fts5(...)` and `memories_vec USING vec0(memory_id INTEGER PRIMARY KEY, embedding float[128])` | `schema/sovereign_memory.sql` |
| Grounded Local Q&A | Loopback-only Ollama HTTP/1.1 client with `[1] [2]` provenance + zero-failure deterministic offline extractive fallback | `crates/sovereign-core/src/ai_qa.rs` |
| Desktop & Web Control Panel | Tauri v2 native IPC bridge + React 19 / TypeScript Apple-minimalist Light/Dark Memory Studio with `Cmd/Ctrl+K` search and time-travel scrubber | `src-tauri/` + `ui/` |

---

## Quick Start

### 1. Initialize Local Config (`npx`, Zero Dependencies)

```bash
npx create-sovereign-memory --dry-run
npx create-sovereign-memory
```

This creates `~/.sovereign-memory/config.json` with default privacy exclusions, `audio_consent_granted: false`, `dhash_threshold: 4`, and strict loopback settings.

### 2. Install or Build the Single Rust Binary

#### Windows (Prebuilt Binary or Source)
Download `sovereign-memory-windows-amd64.exe` from the [v1.0.0 GitHub Release](https://github.com/xity4uu-a11y/sovereign-memory/releases/tag/v1.0.0) and verify `SHA256SUMS.txt`, or compile from source:

```powershell
git clone https://github.com/xity4uu-a11y/sovereign-memory.git
cd sovereign-memory
cargo build --release -p sovereign-core
.\target\release\sovereign-memory.exe version
```

#### macOS and Linux (From Source)

```bash
git clone https://github.com/xity4uu-a11y/sovereign-memory.git
cd sovereign-memory
cargo build --release -p sovereign-core
./target/release/sovereign-memory version
```

Optional local OCR dependency: install `tesseract` (`brew install tesseract`, `sudo apt install tesseract-ocr`, or `winget install UB-Mannheim.TesseractOCR`). Sovereign Memory works completely offline even without Tesseract installed.

#### Docker (100% Loopback Container)

```bash
docker build -t sovereign-memory:1.0.0 .
docker run --rm -p 127.0.0.1:8742:8742 sovereign-memory:1.0.0
```

---

## CLI Usage

```bash
# 1. Initialize an Argon2id + AES-256-GCM encrypted vault (optional 24 demo memories)
export SOVEREIGN_MEMORY_PASSPHRASE="your-strong-local-passphrase"
sovereign-memory init --seed-demo

# 2. Ingest local docs, code, git history, bookmarks, or terminal history
sovereign-memory ingest ./notes --type document
sovereign-memory ingest-git ./my-rust-project --limit 100
sovereign-memory ingest ~/.zsh_history --type terminal

# 3. Opt-in meeting transcript ingestion (requires explicit --audio-consent)
sovereign-memory ingest ./meetings/q4-review.vtt --type meeting --audio-consent

# 4. Hybrid BM25 + 128-dim semantic search with natural-language dates
sovereign-memory search "What was that Rust article I read last Tuesday about async?"

# 5. Grounded natural-language Q&A (local Ollama 127.0.0.1:11434 + offline extractive fallback)
sovereign-memory ask "What did the meeting say about Q4 deadline?"
sovereign-memory ask "Where did I save that Client X invoice note?" --offline

# 6. Panic forget: erase the last 30 minutes and atomically re-encrypt vault.smem
sovereign-memory forget --minutes 30

# 7. Export portable SQLite FTS5 + sqlite-vec (vec0) SQL snapshot on demand
sovereign-memory export-sqlite --output ./snapshot.sql
sovereign-memory export-sqlite --fts5-only --output ./snapshot_fts5.sql

# 8. Validate community plugin manifests against local-only privacy rules
sovereign-memory validate-plugins --dir ./plugins

# 9. Launch the loopback-only HTTP daemon + minimalist Memory Studio UI
sovereign-memory serve --addr 127.0.0.1:8742 --seed-demo
```

---

## Desktop Control Panel (Tauri v2 + React 19)

```bash
cd ui
npm install
npm run dev
```

Open `http://127.0.0.1:5173` (automatically connects to `http://127.0.0.1:8742` when `sovereign-memory serve` is running, or launches an interactive local preview with zero cloud calls).

For the native desktop bundle:

```bash
cd src-tauri
cargo tauri dev
```

---

## Loopback REST API (`127.0.0.1:8742`)

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Loopback health check and `cloud_bytes_sent: 0` verification |
| `GET` | `/api/status` | Vault lock state, crypto telemetry, privacy config, and OS OCR probe |
| `POST` | `/api/unlock` | Unlock or initialize `.smem` vault in RAM using Argon2id + AES-256-GCM |
| `POST` | `/api/lock` | Lock vault and wipe 256-bit key from RAM |
| `POST` | `/api/privacy/pause` | Toggle instant capture pause |
| `POST` | `/api/search` | Hybrid BM25 + 128-dim vector RRF search with temporal NL parsing |
| `POST` | `/api/ask` | Grounded natural-language Q&A (`ollama_local` or `offline_extractive`) |
| `GET` | `/api/timeline` | Chronological records + daily scrubber buckets (`?source=&app=&limit=`) |
| `POST` | `/api/ingest/text` | Privacy-checked ingestion of notes, OCR snippets, or opt-in transcripts |
| `POST` | `/api/forget` | Panic purge of last `N` minutes + atomic `.smem` rewrite |
| `GET` | `/api/export/sqlite.sql` | On-demand SQLite FTS5 + `sqlite-vec` (`vec0`) SQL snapshot (`?vec0=false` for FTS5-only) |
| `GET` | `/api/plugins` | Lists and validates local community plugins |

---

## Community Plugin Ecosystem (`plugins/`)

Every plugin manifest is validated against `plugins/schema.json` and rejected unless `privacy.local_only == true`, `privacy.pii_scrub_required == true`, and `privacy.network_access` is strictly `"none"` or `"loopback_only"`.

- `plugins/tesseract-local-ocr.json` — Local CPU Tesseract LSTM OCR (`--psm 6`)
- `plugins/paddleocr-gpu-adapter.json` — Local GPU/ONNX PaddleOCR adapter for code editors
- `plugins/ollama-llama3-recall-qa.json` — Loopback-only Ollama Llama 3.2 grounded Q&A
- `plugins/git-code-evolution-parser.json` — Local Git commit and diff history indexer
- `plugins/obsidian-vault-sync.json` — Local Obsidian markdown and frontmatter watcher

See [CONTRIBUTING.md](CONTRIBUTING.md) to add new OCR engines, local model adapters, or file parsers.

---

## Repository Structure

```text
sovereign-memory/
├── Cargo.toml                        # Pure-Rust workspace (excludes src-tauri)
├── crates/sovereign-core/
│   └── src/
│       ├── crypto.rs                 # Argon2id + AES-256-GCM + AAD + zero_bytes()
│       ├── privacy.rs                # App/window blocklist + Luhn/SSN/token scrubber
│       ├── capture.rs                # 64-bit dHash dedup + native capture + Tesseract OCR
│       ├── ingestors.rs              # Docs, Git, Bookmarks, Terminal, Opt-in VTT/SRT
│       ├── index.rs                  # Hybrid BM25 + 128d Vector RRF + NL dates + SQLite export
│       ├── vault.rs                  # Atomic encrypted .smem vault + forget_recent + 24 demos
│       ├── ai_qa.rs                  # Loopback-only Ollama client + offline extractive fallback
│       ├── plugins.rs                # Strict local-only plugin validator
│       ├── server.rs                 # Axum 0.8 loopback daemon + fallback minimalist UI
│       └── bin/sovereign-memory.rs   # Single-binary CLI
├── src-tauri/                        # Tauri v2 desktop bridge & strict CSP config
├── ui/                               # React 19 + TypeScript + Vite + Vitest Memory Studio
├── plugins/                          # JSON Schema + 5 validated local-only community plugins
├── schema/sovereign_memory.sql       # Portable SQLite FTS5 + sqlite-vec (vec0) schema
├── bin/create-sovereign-memory.mjs   # Zero-dep 1-click Node initializer
├── scripts/validate-plugins.mjs      # Zero-dep Node plugin validator
├── assets/                           # Architectural banner + 15s animated demo SVG
├── ci/ci.yml                         # Portable CI pipeline definition
├── Dockerfile                        # Multi-stage local-only container build
└── Makefile                          # Unified test, clippy, plugin, and UI commands
```

---

## License

MIT License — see [LICENSE](LICENSE).
