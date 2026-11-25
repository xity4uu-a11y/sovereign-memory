# Contributing to Sovereign Memory

We welcome contributions across local OCR engines, on-device AI model adapters, file-format parsers, sync connectors, security audits, and UI refinements.

## Non-Negotiable Privacy & Security Contract

Every pull request and community plugin MUST uphold these invariants:

1. **Zero Cloud Egress:** No telemetry, analytics, crash reporting, update pings, or remote API calls. Network listeners and AI adapters must bind strictly to loopback (`127.0.0.1`, `localhost`, or `[::1]`).
2. **Encrypted at Rest Only:** Plaintext SQLite or JSON memory stores must never be persisted automatically to disk. All persistent memories belong inside the authenticated `.smem` envelope (`Argon2id` + `AES-256-GCM` + header AAD).
3. **Pre-Index Privacy Filtering:** Every new ingestor or capture adapter must route candidates through `PrivacyGuard::should_exclude()` and `PrivacyGuard::scrub_text()` before indexing.
4. **Explicit Consent for Audio:** Any audio or transcript parser must invoke `PrivacyGuard::require_audio_consent()`.
5. **Pure-Rust Core:** Avoid introducing C/OpenSSL link dependencies into `crates/sovereign-core` so cross-platform single-binary builds remain reproducible and auditable.

---

## Adding a Community Plugin

Place a manifest in `plugins/<plugin-id>.json` conforming to `plugins/schema.json`.

### Plugin Manifest Template

```json
{
  "id": "my-local-parser",
  "name": "My Local Document Parser",
  "version": "1.0.0",
  "category": "ingestor",
  "description": "Extracts local structured text from domain-specific files strictly offline before PII scrubbing.",
  "author": "Your Name",
  "license": "MIT",
  "min_core_version": "1.0.0",
  "privacy": {
    "local_only": true,
    "network_access": "none",
    "pii_scrub_required": true
  },
  "runtime": {
    "type": "native_binary",
    "entrypoint": "my-local-parser",
    "command": ["my-local-parser", "--input", "{path}", "--offline"]
  },
  "capabilities": ["document", "offline_parser"],
  "config_defaults": {
    "max_file_mb": 16
  }
}
```

### Rust Ingestor Integration Pattern

```rust
use crate::models::{MemoryRecord, SourceType};
use crate::privacy::PrivacyGuard;
use chrono::Utc;

pub fn parse_custom_source(
    title: &str,
    raw_body: &str,
    source_path: &str,
    guard: &PrivacyGuard,
) -> Option<MemoryRecord> {
    if guard.should_exclude("CustomParser", title, Some(source_path)).is_some() {
        return None;
    }

    let scrubbed = guard.scrub_text(raw_body);
    let mut record = MemoryRecord::new(
        SourceType::Document,
        Utc::now(),
        "CustomParser",
        title,
        title,
        scrubbed.cleaned,
        Some(source_path.to_string()),
        None,
        vec!["document".to_string(), "custom".to_string()],
    );
    record.redactions_applied = scrubbed.redactions;
    Some(record)
}
```

---

## Verification Checklist Before Opening a PR

Run the complete verification suite locally:

```bash
# Rust core tests & strict clippy (must produce 0 warnings)
cargo test -p sovereign-core -- --nocapture
cargo clippy -p sovereign-core --all-targets -- -D warnings

# Plugin schema validation (must pass 100%)
node scripts/validate-plugins.mjs
cargo run -p sovereign-core -- validate-plugins --dir ./plugins

# React Memory Studio typecheck, Vitest unit suite, and production build
cd ui
npm run typecheck
npm test
npm run build
```

All tests must pass with zero warnings and zero emojis in code, logs, or documentation.
