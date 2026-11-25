# Sovereign Memory — 2-Week Open-Source Launch Checklist

A practical, non-spammy execution plan for sharing Sovereign Memory (`v1.1.0`) with privacy, self-hosted, and Rust engineering communities.

---

## Phase 1: Capture a Real 15-Second Desktop Demo (`assets/demo.gif`)

Before posting to Hacker News or Reddit, replace or complement the architectural SVG in `README.md` with a real 15-second screen capture showing live end-to-end execution.

### Recording Script (15 Seconds Total)

Prepare two clean windows side by side (1280x720 or 1440x900, readable 15px font, zero personal notifications or sensitive data visible):

- **Seconds 0-4:** Show VS Code open on a sample code file or notes file (e.g., `async-rust-notes.md` containing `"Pin<Box<T>> and Tokio work-stealing scheduler"`).
- **Seconds 4-8:** Switch to terminal and run:
  ```bash
  sovereign-memory start --interval 2 --max-frames 1
  ```
  Show the clean output: active window verified -> dHash -> OCR -> scrubbed -> sealed into `vault.smem`.
- **Seconds 8-12:** Run live natural-language search:
  ```bash
  sovereign-memory search "Tokio work-stealing"
  ```
  Show the exact match returning in single-digit milliseconds with `0 bytes sent to cloud`.
- **Seconds 12-15:** Run `sovereign-memory forget --minutes 5` or show the Memory Studio UI badge (`0 BYTES SENT TO CLOUD` + `ENCRYPTED AES-256-GCM`).

### How to Record and Convert to `assets/demo.gif`

#### Option A: Windows 11 Snipping Tool + FFmpeg

1. Press `Win + Shift + R` to open Snipping Tool video recording, drag over the 1280x720 window region, and record the 15-second walkthrough as `demo.mp4`.
2. Convert to a crisp, lightweight palette-optimized GIF (target `< 4 MB` for fast GitHub README loading):
   ```powershell
   ffmpeg -i demo.mp4 -vf "fps=12,scale=1100:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=128[p];[s1][p]paletteuse=dither=bayer" -loop 0 assets/demo.gif
   ```

#### Option B: OBS Studio (Windows / macOS / Linux)

1. Set Canvas and Output resolution to `1280x720`, `30 fps`, Window Capture or Display Crop.
2. Record to `.mp4` or `.mkv`, trim start/end cleanly, and convert with the `ffmpeg` palette command above.
3. Update `README.md` to embed `assets/demo.gif` right above the comparison table and verify it renders cleanly on GitHub.

---

## Phase 2: 2-Week Launch Schedule

### Week 1 — Technical Communities & Feedback Loops

- **Day 1 (Pre-Flight Check):**
  - Confirm `v1.1.0` release binaries and `SHA256SUMS.txt` download cleanly.
  - Verify `docs/benchmarks.md`, `SECURITY.md`, and all 6 open roadmap issues are live.
  - Ensure GitHub Discussions is enabled for Q&A and feature feedback.
- **Day 2 (Show HN — Tuesday/Wednesday 08:30-10:00 US Eastern):**
  - Post `Show HN` with the repository link and immediately leave a grounded, concise first comment explaining architecture, honest limitations, and real benchmark numbers.
  - Stay online for 4 hours to answer every cryptographic, Rust, and OS-capture question thoughtfully.
- **Day 4 (`r/rust`):**
  - Focus strictly on the Rust engineering angle: pure-Rust Argon2id + AES-256-GCM header AAD, streaming zero-alloc-per-token BM25 + 128-dim cosine RRF, pure-Rust PDF `BT ... ET` extraction, and reproducible `bench --memories 5000` numbers.
- **Day 6 (`r/selfhosted` and `r/opensource`):**
  - Focus on self-sovereignty, `0 bytes sent to cloud`, Docker loopback deployment, `export` portability (`memories.json` + SQLite FTS5/`sqlite-vec`), and MIT license.

### Week 2 — Privacy, Product & Ecosystem Outreach

- **Day 8 (`r/privacy`):**
  - Share the threat model (`SECURITY.md`), pre-capture active-window blocklist, Luhn/SSN/token scrubber, panic forget, and open call for cryptographic review.
- **Day 10 (Blog Post Cross-Post):**
  - Publish `docs/launch-blog-post.md` on personal blog, Dev.to, or Hashnode linking back to GitHub and `docs/benchmarks.md`.
- **Day 11 (X / Twitter / Mastodon Thread):**
  - Attach the 15-second `demo.mp4` / `assets/demo.gif`, the 3-column comparison table (Recall vs Rewind vs Sovereign Memory), and real benchmark numbers.
- **Day 13 (Product Hunt):**
  - Schedule for Tuesday or Wednesday 00:01 PT with the 15-second video demo, crisp Light/Dark Memory Studio screenshots, and clear positioning ("Open-source, encrypted local-first alternative to Microsoft Recall & Rewind.ai").
- **Day 14 (Triage & v1.1.1 / v1.2.0 Planning):**
  - Merge early community PRs, label newly reported OS quirks, and invite top contributors as co-maintainers.

---

## Phase 3: Clean, Non-Spammy Launch Drafts

### Show HN

- **Title:** `Show HN: Sovereign Memory – Open-source, encrypted local alternative to Recall/Rewind (Rust)`
- **URL:** `https://github.com/xity4uu-a11y/sovereign-memory`
- **Opening Comment:**
  > Hi HN, I built Sovereign Memory after Microsoft Recall's plaintext SQLite rollout made it clear that continuous personal recall should never live inside a closed-source OS black box or a $19/mo proprietary app.
  >
  > Technical highlights in v1.1.0:
  > - Single encrypted `.smem` vault on disk: OWASP Argon2id (`m=19456 KiB, t=2, p=1`) + AES-256-GCM with 48-byte header AAD binding (`sovereign-memory:v1`), fresh 96-bit nonces per commit, atomic `tmp -> fsync -> rename`, passphrase rotation (`rotate-key`), and volatile RAM key zeroing.
  > - Pre-capture privacy shield: checks active window title against password managers and Incognito/Private windows BEFORE capturing pixels, deduplicates static frames with 64-bit dHash before OCR, and strips Luhn-valid cards, SSNs, JWT/Bearer tokens, and `password=` strings before indexing.
  > - Multi-source local ingestors: screen OCR (local Tesseract), docs/code/PDF (pure-Rust `BT..ET` extractor), Git commit history, Chrome/Firefox bookmarks, terminal history, and strictly opt-in VTT/SRT transcripts.
  > - Pure-Rust hybrid search (BM25 + 128-dim semantic vector RRF + natural UTC dates like "last Tuesday"), loopback-only Ollama Q&A with deterministic offline fallback, and 1-command export to `memories.json` + SQLite FTS5/`sqlite-vec`.
  >
  > Honest current limitations: screen capture still invokes OS utilities rather than native DXGI/ScreenCaptureKit/PipeWire APIs, pure-Rust PDF extraction handles uncompressed text streams only, and the unlocked working set lives in RAM.
  >
  > Reproducible benchmarks (`sovereign-memory bench --memories 5000`) and full threat model (`SECURITY.md`) are in the repo. Would especially welcome cryptographers and Rust engineers auditing `crypto.rs` and `privacy.rs`.

### r/privacy

- **Title:** `I built an MIT-licensed, Argon2id + AES-256-GCM local alternative to Microsoft Recall & Rewind.ai (0 bytes sent to cloud)`
- **Body:**
  > After Microsoft Recall's plaintext SQLite issues, I wanted a local digital memory tool where every privacy guarantee can be verified in source code:
  > - Zero plaintext index on disk (`.smem` vault encrypted with Argon2id + AES-256-GCM + header AAD)
  > - Active window check before pixel capture drops 1Password, Bitwarden, KeePassXC, Incognito, InPrivate, and Tor Browser automatically
  > - Pre-index PII redactor strips Luhn-valid payment cards, SSNs, JWT/Bearer tokens, and `password=` assignments
  > - Loopback-only HTTP daemon (`127.0.0.1`) and loopback-only Ollama client; zero telemetry
  > - `sovereign-memory forget --minutes 30` purges recent memories and atomically re-encrypts the vault
  > - Full threat model and open invitation for security researchers to audit `crypto.rs` and `privacy.rs` in `SECURITY.md`
  >
  > Repo: https://github.com/xity4uu-a11y/sovereign-memory

### r/selfhosted & r/opensource

- **Title:** `Sovereign Memory v1.1.0: Self-hosted, encrypted local digital memory & timeline search in a single Rust binary`
- **Body:**
  > Sovereign Memory indexes local screen OCR, markdown/code/PDF notes, Git history, browser bookmarks, and shell history into one Argon2id + AES-256-GCM encrypted `.smem` file with zero cloud calls.
  >
  > Key features in v1.1.0:
  > - Continuous capture loop (`sovereign-memory start --interval 5 --serve`) with pre-capture privacy exclusions and dHash deduplication
  > - Hybrid BM25 + 128-dim vector RRF search with natural dates ("last Tuesday", "last week")
  > - Optional loopback Ollama Q&A (`127.0.0.1:11434`) + offline extractive fallback
  > - Leave anytime with `sovereign-memory export --out ./backup` (`memories.json` + SQLite FTS5 / `sqlite-vec`)
  > - Built-in reproducible benchmark (`sovereign-memory bench --memories 5000`) and loopback Docker image
  >
  > MIT-licensed: https://github.com/xity4uu-a11y/sovereign-memory

### r/rust

- **Title:** `Sovereign Memory v1.1.0 — Pure-Rust encrypted local memory engine (Argon2id/AES-256-GCM, streaming BM25 + 128d cosine RRF, pure-Rust PDF parser)`
- **Body:**
  > Sharing `sovereign-core` v1.1.0 — a pure-Rust local-first digital memory engine (zero OpenSSL/C build dependencies in the core crate) paired with an Axum 0.8 loopback daemon and Tauri v2 + React 19 UI.
  >
  > Engineering pieces that might interest Rust folks:
  > - `crypto.rs`: Custom 48-byte `SMEM` binary header authenticated via AES-256-GCM AAD (`sovereign-memory:v1`), Argon2id KDF, fresh nonces per save, and volatile RAM zeroing on drop.
  > - `index.rs`: Zero-allocation-per-token streaming BM25 fused with deterministic 128-dim semantic vectors via Reciprocal Rank Fusion and natural-language UTC date parsing.
  > - `ingestors.rs`: Pure-Rust PDF `BT ... ET` text extractor (`Tj`, `TJ` kerning-aware arrays, hex strings, octal/nested escapes), plus Git/bookmarks/shell history/VTT ingestors.
  > - `bench.rs`: Built-in `sovereign-memory bench --memories 5000` measuring real indexing throughput, 100 hybrid queries (p50/p95/avg), and Argon2id/AES-256-GCM seal/unlock times.
  >
  > Repo: https://github.com/xity4uu-a11y/sovereign-memory — feedback and PRs (especially native DXGI / ScreenCaptureKit / PipeWire backends) very welcome.

### Product Hunt

- **Tagline:** `Open-source, encrypted local memory. Zero cloud. Zero $19/mo.`
- **Short Description:** `Sovereign Memory indexes what you read, write, commit, and run locally into an Argon2id + AES-256-GCM encrypted vault with hybrid BM25/vector search, pre-capture privacy shield, loopback Ollama Q&A, and 1-command full data export.`

### X / Twitter

- **Post 1 (Attach 15s `demo.mp4`):**
  > Microsoft tried to record your screen in plaintext SQLite. Rewind charges $19/mo for closed-source software.
  >
  > We built Sovereign Memory (v1.1.0): an open-source Rust local memory engine.
  > - Argon2id + AES-256-GCM encrypted `.smem` vault
  > - Pre-capture blocklist for password managers & Incognito
  > - Hybrid BM25 + vector search + loopback Ollama
  > - 0 bytes sent to cloud. MIT licensed.
  >
  > https://github.com/xity4uu-a11y/sovereign-memory
- **Post 2 (Reply with comparison & real benchmark numbers):**
  > Benchmarks are built right into the binary (`sovereign-memory bench --memories 5000`) — no marketing claims, run it on your own CPU. Full threat model & audit call in `SECURITY.md`, and leave anytime with `sovereign-memory export` (`memories.json` + SQLite FTS5 / `sqlite-vec`).
