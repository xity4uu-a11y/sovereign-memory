<p align="center">
  <img src="assets/banner.svg" alt="Sovereign Memory — Encrypted Local-First Digital Memory and Timeline Search" width="100%" />
</p>

# Microsoft tried to record your screen. Everyone panicked. We built the version you can actually trust.

> **Your computer remembers everything. For you. Not for Microsoft. Not for Google. For YOU.**

**Sovereign Memory (`v1.1.0`)** is a standalone, pure-Rust + Tauri v2 local-first digital memory engine and timeline search studio. It indexes what you read, write, commit, run in your terminal, and opt into recording — sealing everything inside an **Argon2id + AES-256-GCM** encrypted `.smem` vault on your own disk with **strictly zero cloud egress**.

---

## Comparison: Microsoft Recall vs. Rewind.ai vs. Sovereign Memory

| Criteria | Microsoft Recall | Rewind.ai (Limitless) | Sovereign Memory (`v1.1.0`) |
| :--- | :--- | :--- | :--- |
| **Price** | Bundled (requires Copilot+ NPU PC) | `$19/month` (`$228/year`) | **`$0` forever (MIT License)** |
| **Source** | Closed-source proprietary | Closed-source proprietary | **100% open-source Rust + TypeScript** |
| **Data** | Proprietary OS recall store (Windows 11 only) | Proprietary macOS store + cloud AI options | **Portable `.smem` + 1-command JSON / SQLite FTS5 + `sqlite-vec` export (Win/macOS/Linux)** |
| **Encryption** | Initially plaintext SQLite; OS/TPM-managed | Relies on OS FileVault | **Argon2id (`m=19456 KiB, t=2, p=1`) + AES-256-GCM + 48-byte Header AAD + `rotate-key` + RAM key zeroing** |
| **Trust** | Trust Microsoft OS telemetry & updates | Trust closed vendor & cloud endpoints | **Verify every line of `crypto.rs` & `privacy.rs`; hard loopback lock (`0 bytes sent to cloud`)** |

Deep-dive technical comparisons:
- [Sovereign Memory vs. Microsoft Recall](docs/vs-microsoft-recall.md)
- [Sovereign Memory vs. Rewind.ai](docs/vs-rewind-ai.md)
- [Why I Built Sovereign Memory After Microsoft Recall Scared Me](docs/launch-blog-post.md)

---

## 15-Second Architecture Walkthrough

<p align="center">
  <img src="assets/demo-recall-search.svg" alt="15-second animated demo showing Screen Capture with dHash deduplication, Local OCR and PII scrubbing, AES-256-GCM encrypted indexing, and Natural Language Search returning exact timestamped provenance with 0 bytes sent to cloud" width="100%" />
</p>

<!-- Drop-in screencast slot: replace with `assets/demo.gif` using docs/launch-checklist.md -->

---

## Measured Benchmarks (`5,000` Real Memories on Laptop CPU)

Measured directly with the compiled `v1.1.0` release binary (`sovereign-memory bench --memories 5000`) on an `Intel Core i5-8365U @ 1.60GHz` (`windows/x86_64`):

| Benchmark | Measured (`5,000` Memories) |
| :--- | :--- |
| **Indexing Throughput** (PII scrub + SHA-256 + 128-dim embeddings) | **`20,993.65 docs/sec`** (`238.17 ms` total) |
| **100 Hybrid BM25 + 128-dim Cosine RRF Queries** | **`p50: 32.19 ms`** \| **`p95: 52.68 ms`** \| **`avg: 28.09 ms`** (`min: 1.35 ms`) |
| **Full Vault Seal** (`Argon2id` + `AES-256-GCM` + disk write) | **`114.47 ms`** |
| **Full Vault Unlock** (`Argon2id m=19456KiB, t=2, p=1` + `AES-256-GCM`) | **`161.04 ms`** |
| **Encrypted `.smem` Disk Size** (`5,000` records + vectors) | **`9,022.26 KB`** (`~1.80 KB / memory`) |
| **Cloud Bytes Sent** | **`0`** |

Full reproducible command, methodology, and raw output: **[docs/benchmarks.md](docs/benchmarks.md)**.

---

## System Architecture

```mermaid
flowchart LR
    W["Active Window Title Check (Pre-Capture)"] --> P["Privacy Shield (App Blocklist + Luhn/PII Scrubber)"]
    A["Continuous Capture Loop (dHash + Tesseract OCR)"] --> P
    B["Multi-Source Ingestors (Docs, PDF, Git, Bookmarks, Terminal, Opt-In VTT/SRT)"] --> P
    P --> V["Encrypted .smem Vault (Argon2id + AES-256-GCM + AAD)"]
    V --> I["Hybrid Index (Streaming BM25 + 128-Dim Semantic Vector RRF)"]
    I --> S["1-Command Full Export (memories.json + SQLite FTS5 / sqlite-vec)"]
    I --> Q["Loopback-Only AI Q&A (Ollama 127.0.0.1 / WebLLM WebGPU / Offline Extractive)"]
    Q --> U["Apple-Minimalist Timeline & Memory Studio (Tauri v2 + React 19)"]
```

---

## Privacy First & Security Model

Every security decision fixes Microsoft Recall's exact failure modes at the architecture layer — see **[SECURITY.md](SECURITY.md)** for the full binary specification, threat model, and open invitation for independent security audits:

- **Encrypted at Rest (Argon2id + AES-256-GCM with Header AAD):** Plaintext SQLite Recall databases are never written to disk. Every record is sealed inside an atomic `.smem` file using OWASP Argon2id (`m=19456 KiB, t=2, p=1`), fresh 96-bit nonces on every commit, 48-byte binary header AAD (`sovereign-memory:v1`), atomic `temp -> fsync -> rename`, master passphrase rotation (`rotate-key`), and volatile RAM key wiping (`zero_bytes()`).
- **Pre-Capture Active-Window Exclusion (`capture.rs`, `privacy.rs`):** Inspects the foreground window title **before capturing any pixel** and drops `Incognito`, `InPrivate`, `Private Browsing`, `Tor Browser`, `1Password`, `Bitwarden`, `KeePass`, `KeePassXC`, `Keychain`, `LastPass`, `Dashlane`, `Proton Pass`, `vault-zero`, and custom user regex exclusions.
- **Pre-Index PII and Secret Scrubber (`privacy.rs`):** Validates and strips ISO/IEC 7812 Luhn payment cards, US SSNs, `Bearer` and JWT tokens, URL credentials, and `password=` assignments before encryption.
- **1-Click Panic Forget:** Run `sovereign-memory forget --minutes 30` (or click **Forget Last 30m** in Memory Studio) to purge recent records from RAM and atomically re-encrypt `vault.smem` with a fresh nonce.
- **Strict Loopback Enforcement (`0 bytes sent to cloud`):** Both the HTTP daemon (`127.0.0.1:8742`) and the pure-Rust Ollama HTTP/1.1 client (`127.0.0.1:11434`) refuse non-loopback endpoints.
- **Explicit Opt-In Consent for Audio:** Meeting transcript ingestion (`.vtt`, `.srt`, `.txt`) is disabled by default and requires `--audio-consent`.

---

## Key Capabilities

| Layer | Implementation | Module |
| :--- | :--- | :--- |
| Authenticated Vault Crypto | Pure-Rust Argon2id + AES-256-GCM + Header AAD + `rotate_passphrase()` + volatile `zero_bytes()` | `crates/sovereign-core/src/crypto.rs`, `vault.rs` |
| Pre-Capture Privacy Firewall | Foreground window check before capture + app/window blocklist + custom regex + Luhn/SSN/Bearer/password redactor | `crates/sovereign-core/src/privacy.rs` |
| Continuous Capture & Dedup | `start` daemon loop with Ctrl+C shutdown, OS active-window detection, 64-bit `dHash` dedup (`<= 4` bits), local Tesseract OCR | `crates/sovereign-core/src/capture.rs` |
| Multi-Source Local Ingestors | Docs/code chunker + pure-Rust `.pdf` `BT..ET` text extractor (`Tj`/`TJ`), `git log` history, Chrome/Firefox bookmarks, `.zsh`/`.bash`/PowerShell history, opt-in VTT/SRT | `crates/sovereign-core/src/ingestors.rs` |
| Hybrid Search & Temporal Parser | Streaming BM25 (`k1=1.5, b=0.75`) + 128-dim semantic vector RRF + natural UTC dates (`"last Tuesday"`, `"last week"`, `"today"`, `"last 3 days"`) | `crates/sovereign-core/src/index.rs` |
| Portable Data Export | 1-command `export` emitting `memories.json` + `sovereign_memory.sql` (SQLite FTS5 + `sqlite-vec` `vec0`) | `crates/sovereign-core/src/vault.rs`, `schema/sovereign_memory.sql` |
| Built-In Benchmark Suite | Reproducible `bench --memories 5000 [--json]` measuring indexing, 100 hybrid queries, encrypt/decrypt, and disk size | `crates/sovereign-core/src/bench.rs` |
| Grounded Local Q&A | Loopback-only Ollama HTTP/1.1 client with `[1] [2]` citations + zero-failure deterministic offline extractive fallback | `crates/sovereign-core/src/ai_qa.rs` |
| Desktop & Web Control Panel | Tauri v2 native IPC bridge + React 19 / TypeScript Apple-minimalist Light/Dark Memory Studio (`Cmd/Ctrl+K` search + time-travel scrubber) | `src-tauri/` + `ui/` |

---

## Quick Start

### 1. Initialize Local Config (`npx`, Zero Dependencies)

```bash
npx create-sovereign-memory --dry-run
npx create-sovereign-memory
```

### 2. Install or Build the Single Rust Binary

#### Windows (Prebuilt Binary or Source)
Download `sovereign-memory-windows-amd64.exe` from the [v1.1.0 GitHub Release](https://github.com/xity4uu-a11y/sovereign-memory/releases/tag/v1.1.0) and verify `SHA256SUMS.txt`, or compile from source:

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
docker build -t sovereign-memory:1.1.0 .
docker run --rm -p 127.0.0.1:8742:8742 sovereign-memory:1.1.0
```

---

## CLI Usage

```bash
export SOVEREIGN_MEMORY_PASSPHRASE="your-strong-local-passphrase"

# 1. Initialize an Argon2id + AES-256-GCM encrypted vault (optional 24 demo memories)
sovereign-memory init --seed-demo

# 2. Start continuous local capture daemon (pre-capture PrivacyGuard + dHash + OCR + Ctrl+C shutdown)
sovereign-memory start --interval 5 --serve
sovereign-memory start --interval 5 --max-frames 10

# 3. Ingest local documents (.md, .txt, .pdf, code), git history, bookmarks, or shell history
sovereign-memory ingest ./notes --type document
sovereign-memory ingest-git ./my-rust-project --limit 100
sovereign-memory ingest ~/.zsh_history --type terminal
sovereign-memory ingest ./meetings/q4-review.vtt --type meeting --audio-consent

# 4. Hybrid BM25 + 128-dim semantic search with natural-language dates
sovereign-memory search "What was that Rust article I read last Tuesday about async?"

# 5. Grounded local Q&A (loopback Ollama 127.0.0.1:11434 + offline extractive fallback)
sovereign-memory ask "What did the meeting say about Q4 deadline?"
sovereign-memory ask "Where did I save that Client X invoice note?" --offline

# 6. Rotate master passphrase (fresh Argon2id salt + AES-256-GCM nonce + atomic rewrite)
sovereign-memory rotate-key --vault ~/.sovereign-memory/vault.smem --new-passphrase "your-next-strong-passphrase"

# 7. Leave anytime with 100% of your data (writes memories.json + sovereign_memory.sql)
sovereign-memory export --vault ~/.sovereign-memory/vault.smem --out ./my-exported-memories

# 8. Panic forget: purge the last 30 minutes and atomically re-encrypt vault.smem
sovereign-memory forget --minutes 30

# 9. Run reproducible local performance benchmarks on your own CPU
sovereign-memory bench --memories 5000
sovereign-memory bench --memories 5000 --json

# 10. Validate community plugin manifests & launch standalone loopback Memory Studio daemon
sovereign-memory validate-plugins --dir ./plugins
sovereign-memory serve --addr 127.0.0.1:8742 --seed-demo
```

---

## Desktop Control Panel (Tauri v2 + React 19)

```bash
cd ui
npm install
npm run dev
```

Open `http://127.0.0.1:5173` (automatically connects to `http://127.0.0.1:8742` when `sovereign-memory serve` or `sovereign-memory start --serve` is running).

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

## Community, Security Audits & Contributing

Sovereign Memory is actively welcoming contributors and co-maintainers across multi-language OCR packs (Arabic, Urdu, CJK, Devanagari, Cyrillic, European), native OS capture backends (Windows Graphics Capture, macOS ScreenCaptureKit, Linux Wayland PipeWire), read-only browser importers, encrypted peer-to-peer mobile sync, and independent cryptographic audits:

- Security policy, threat model & audit call: **[SECURITY.md](SECURITY.md)**
- Contribution guide & co-maintainer path: **[CONTRIBUTING.md](CONTRIBUTING.md)**
- Community Roadmap & `good first issue` board: **[GitHub Issues](https://github.com/xity4uu-a11y/sovereign-memory/issues)**
- Open Q&A & RFCs: **[GitHub Discussions](https://github.com/xity4uu-a11y/sovereign-memory/discussions)**

---

## License

MIT License — see [LICENSE](LICENSE).
