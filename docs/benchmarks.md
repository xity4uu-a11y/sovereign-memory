# Sovereign Memory Benchmarks (`v1.1.0`)

Sovereign Memory ships with a built-in reproducible benchmark suite (`sovereign-memory bench`) so you never have to trust marketing claims. Every metric below was measured directly from the compiled `v1.1.0` release binary with zero mocked timings and zero cloud dependencies.

---

## Reproducing Locally

Run the exact 5,000-memory benchmark on your own hardware:

```bash
# Build optimized release binary (or use a release binary from GitHub Releases)
cargo build --release -p sovereign-core

# Human-readable summary
./target/release/sovereign-memory bench --memories 5000

# Machine-readable JSON output for automated tracking
./target/release/sovereign-memory bench --memories 5000 --json
```

### What `bench --memories 5000` Measures

1. **Full Ingestion & Indexing (`5,000` memories):** Generates 5,000 realistic multi-source records (`screen_ocr`, `document`, `code_diff`, `git_commit`, `browser_bookmark`, `terminal_cmd`, `meeting_transcript`), runs `PrivacyGuard::scrub_text()` on every record, computes SHA-256 content hashes, and computes L2-normalized 128-dimensional semantic vectors (`embed_text`).
2. **100 Natural-Language Hybrid Queries:** Times 100 consecutive queries across all 5,000 records using streaming BM25 (`k1=1.5, b=0.75`, `1.6x` title boost) + 128-dim cosine similarity + Reciprocal Rank Fusion (`k=60`) + natural-language UTC temporal filtering (`"last Tuesday"`, `"last week"`, `"today"`).
3. **Full Encrypted `.smem` Vault Seal & Unlock:** Serializes all 5,000 memories + embeddings, derives a 256-bit key with OWASP interactive **Argon2id (`m=19456 KiB, t=2, p=1`)**, seals with **AES-256-GCM + 48-byte header AAD**, writes to disk, measures exact disk footprint, reads back from disk, re-derives the Argon2id key, verifies the GCM tag, deserializes all 5,000 records, and verifies record integrity.

---

## Measured Results (`v1.1.0` Release Binary)

**Test Host:**
- **CPU:** `Intel(R) Core(TM) i5-8365U CPU @ 1.60GHz` (8 logical cores, mobile ultrabook CPU)
- **OS / Arch:** `windows/x86_64`
- **Build Profile:** `cargo build --release -p sovereign-core` (`sovereign-memory v1.1.0`)
- **Command:** `.\dist\sovereign-memory-windows-amd64.exe bench --memories 5000`

### Summary Table

| Metric | Measured Result (`5,000` Memories) | Notes |
| :--- | :--- | :--- |
| **Indexing Throughput** | **`20,993.65 docs/sec`** (`238.17 ms` total) | Includes PII scrubbing, SHA-256 hashing, and 128-dim semantic embeddings |
| **Hybrid Search — Median (`p50`)** | **`32.19 ms`** | 100 natural-language BM25 + 128-dim Cosine RRF queries over 5,000 records |
| **Hybrid Search — `p95`** | **`52.68 ms`** | 95th percentile query latency |
| **Hybrid Search — Average (`avg`)** | **`28.09 ms`** (`min: 1.35 ms`, `max: 62.90 ms`) | Temporal-filtered queries (`"today"`, `"last Tuesday"`) resolve in `~1.35 ms` |
| **Vault Seal (`Argon2id` + `AES-256-GCM`)** | **`114.47 ms`** | Full JSON serialize + Argon2id KDF + AES-256-GCM AAD encrypt + disk write |
| **Vault Unlock (`Argon2id` + `AES-256-GCM`)** | **`161.04 ms`** | Disk read + Argon2id (`m=19456 KiB, t=2, p=1`) + GCM verify + JSON parse |
| **Encrypted `.smem` Disk Size** | **`9,022.26 KB`** (`9,238,797 bytes`) | `~1.80 KB` per memory including full 128-float semantic vector |
| **Cloud Bytes Sent** | **`0 bytes`** | Strictly zero external network calls |

### Raw Verbatim Output

```text
Sovereign Memory v1.1.0 Benchmark (windows/x86_64)
------------------------------------------------------------
Indexing (5000 memories):    238.17 ms (20993.65 docs/sec)
Hybrid Search (100 queries): p50=32.19 ms | p95=52.68 ms | avg=28.09 ms (min=1.35 ms, max=62.90 ms)
Vault Encrypt (AES-256-GCM):    114.47 ms
Vault Decrypt (Argon2id (m=19456KiB, t=2, p=1)):    161.04 ms
Vault Disk Size:           9022.26 KB (9238797 bytes)
Cloud Bytes Sent:          0
```

---

## Notes on Methodology & Variance

- Query latency spans from `1.35 ms` (when natural-language date filters like `"today"` or `"last Tuesday"` narrow the candidate set before BM25/vector scoring) up to `62.90 ms` (full-corpus scan across all 5,000 memories on a low-power 15W laptop CPU).
- On desktop Ryzen / Apple Silicon / modern Intel CPUs, single-thread indexing throughput and query latencies are typically 2-3x faster; users are encouraged to share their `--json` outputs in GitHub Discussions.
- Argon2id (`m=19456 KiB, t=2, p=1`) intentionally consumes ~19 MiB RAM and tens of milliseconds per unlock to resist offline GPU/ASIC brute-force attacks while staying responsive for interactive use.
