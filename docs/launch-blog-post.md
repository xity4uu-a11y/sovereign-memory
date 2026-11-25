# Why I Built Sovereign Memory After Microsoft Recall Scared Me

When Microsoft announced Recall, my first reaction was conflicted.

As an engineer, I genuinely wanted the *capability*. Every week I lose time trying to find a Rust async article I skimmed last Tuesday, a specific error message that flashed across a terminal three days ago, a line inside a PDF invoice I exported, or the exact commit where I changed a cryptographic parameter. Manual "Second Brain" workflows in Obsidian or Notion help for curated notes, but they miss roughly 90% of daily technical context because nobody stops mid-debugging to file a markdown card for every browser tab and shell command.

Then security researchers inspected Recall's preview build and found OCR histories sitting in a plaintext SQLite database on disk.

That single engineering mistake clarified the entire problem: **continuous personal memory is far too sensitive to live inside closed-source software, plaintext databases, or `$19/mo` cloud-tethered apps.** If software is going to remember everything I read and build, I need to be able to read the exact encryption code, verify zero bytes leave localhost, and export or wipe my history in one second.

So I built **Sovereign Memory**.

---

## Four Architectural Decisions (and Why They Matter)

### 1. No Plaintext SQLite Database on Disk

The easiest way to build a local search tool is to open a `memories.db` SQLite file and call it a day. That is also how you accidentally recreate the exact failure mode that made Recall infamous: any backup tool, sync daemon, or rogue local script can read every note, terminal command, and OCR capture in cleartext.

Instead, Sovereign Memory seals all persistent memories inside a single authenticated `.smem` binary file (`crates/sovereign-core/src/crypto.rs`):

- **Key derivation:** OWASP interactive **Argon2id** (`m=19456 KiB, t=2, p=1`) with a 16-byte `OsRng` salt.
- **Authenticated encryption:** **AES-256-GCM** with a fresh 96-bit random nonce on every single write.
- **Header AAD binding:** The full 48-byte binary header (magic bytes, format version, flags, KDF parameters, salt, nonce) plus domain separator `sovereign-memory:v1` is passed as Associated Authenticated Data. Flip one bit in the KDF parameters or header and decryption fails immediately.
- **Atomic commits and RAM hygiene:** Every save writes to a temp file, calls `sync_all()`, and atomically renames over `vault.smem`. Locking or dropping the vault wipes the 256-bit `SecretKey` via volatile writes and `zeroize`.
- **On-demand SQLite interoperability:** When you actually want SQLite FTS5 + `sqlite-vec` (`vec0`) for external tooling or migration, `sovereign-memory export --out ./backup` generates both `memories.json` and `sovereign_memory.sql` explicitly on your command.

### 2. Privacy Filtering Before a Single Pixel or Token Is Indexed

Redacting secrets *after* storing them in an index is already too late.

In `v1.1.0`, the continuous capture loop (`sovereign-memory start`) checks the foreground active window title against `PrivacyGuard` **before capturing any pixel**. If the active window matches a password manager (`1Password`, `Bitwarden`, `KeePassXC`, `Keychain`, `LastPass`, `Dashlane`, `Proton Pass`) or private browser session (`Incognito`, `InPrivate`, `Private Browsing`, `Tor Browser`) or your custom regexes, the capture callback is never invoked.

When a window is permitted, the frame passes through a 64-bit perceptual difference hash (`dHash`, `9x8` luminance grid) before OCR runs. If your screen did not meaningfully change (Hamming distance `<= 4`), the bitmap is deleted immediately and Tesseract never even spawns.

Any text that does enter the pipeline — whether from screen OCR, local `.pdf`/`.md`/code files, Git commits, bookmarks, or `.zsh`/`.bash`/PowerShell history — is scrubbed by `PrivacyGuard::scrub_text()` before encryption. It validates credit card candidates with the ISO/IEC 7812 Luhn checksum (so build IDs and timestamps stay intact while real card numbers become `[REDACTED:PAYMENT_CARD]`), strips US SSNs, Bearer tokens, JWTs, URL credentials, and inline `password=` assignments.

### 3. Hybrid Search Without Cloud Embedding APIs

A local memory tool that needs an OpenAI embeddings key defeats the entire point.

Sovereign Memory runs a pure-Rust hybrid retrieval engine (`crates/sovereign-core/src/index.rs`) combining:

- **Streaming BM25 lexical ranking** (`k1=1.5, b=0.75`, `1.6x` title weighting)
- **Deterministic 128-dimensional local semantic vectors** (concept cluster projection + signed token hashing + character trigrams, L2-normalized)
- **Reciprocal Rank Fusion (`k=60`)**
- **Natural-language UTC date parsing** (`"last Tuesday"`, `"last week"`, `"today"`, `"yesterday"`, `"last 3 days"`)

For conversational Q&A (`sovereign-memory ask`), the client connects strictly to loopback Ollama (`127.0.0.1:11434`) and refuses any non-loopback hostname. If Ollama is not installed or stopped, it falls back seamlessly to a deterministic offline extractive synthesizer with exact `[1] [2]` source citations.

### 4. You Can Leave Anytime

Proprietary recall tools lock your history inside opaque formats. In `v1.1.0`:

- `sovereign-memory export --out ./export` dumps 100% of your records as both `memories.json` and `sovereign_memory.sql`.
- `sovereign-memory rotate-key` re-encrypts your vault under a new master passphrase and fresh Argon2id salt without losing a single record.
- `sovereign-memory forget --minutes 30` purges recent memories from RAM and atomically re-encrypts the vault on disk.
- `sovereign-memory bench --memories 5000` lets anyone verify real indexing throughput, hybrid query latency, and Argon2id/AES-256-GCM timings directly on their own CPU.

---

## Honest Limitations Today

I do not believe in hiding rough edges in launch posts. Here is what still needs work in Sovereign Memory as of `v1.1.0`:

1. **OS Screen Capture Backends Are Still Shell-Bridged:** Right now screen capture invokes native OS utilities (`powershell` on Windows, `screencapture` on macOS, `grim`/`scrot` on Linux). They work without heavy C/platform build dependencies, but native Windows Graphics Capture (DXGI/WinRT), macOS `ScreenCaptureKit`, and Linux Wayland PipeWire portals will cut capture overhead dramatically.
2. **Pure-Rust PDF Extraction Covers Uncompressed Text Streams:** `extract_pdf_text()` parses standard `BT ... ET` blocks (`Tj`, `TJ`, hex strings, nested escapes) in pure Rust with zero external C libraries, which covers simple and uncompressed PDFs. Compressed `FlateDecode` PDF streams and scanned PDFs still need either deflate decompression or OCR fallback.
3. **In-Memory Working Set:** While unlocked, decrypted records live in RAM for fast single-millisecond search. That works comfortably for tens of thousands of text memories, but scaling to millions of records over many years will eventually call for an encrypted SQLCipher-style paged store or sharded `.smem` monthly segments.
4. **Independent Security Audit Needed:** I wrote the cryptography wrapper around audited RustCrypto crates (`argon2`, `aes-gcm`, `zeroize`) and verified tampering, nonce uniqueness, and AAD binding in unit tests, but no author should be the sole auditor of their own security code. I have published [SECURITY.md](../SECURITY.md) and opened a public security audit issue inviting cryptographers and Rust engineers to tear `crypto.rs` and `privacy.rs` apart.

---

## Try It Locally (Zero Cloud, Zero Accounts)

```bash
git clone https://github.com/xity4uu-a11y/sovereign-memory.git
cd sovereign-memory
cargo build --release -p sovereign-core

export SOVEREIGN_MEMORY_PASSPHRASE="change-this-to-a-strong-passphrase"
./target/release/sovereign-memory init --seed-demo
./target/release/sovereign-memory search "What was that Rust article I read last Tuesday about async?"
./target/release/sovereign-memory bench --memories 5000
```

If you care about local-first software, multi-language OCR, native OS capture backends, or cryptographic auditing, the repository is MIT-licensed and open for PRs and co-maintainers.
