## Summary

Briefly describe what this pull request changes and why.

Closes #(issue number, if applicable)

## Change Type

- [ ] Rust core feature or fix (`crates/sovereign-core/`)
- [ ] Desktop / Memory Studio UI (`src-tauri/`, `ui/`)
- [ ] Community plugin (`plugins/`)
- [ ] Security hardening or audit fix
- [ ] Documentation or benchmarks (`docs/`, `README.md`, `SECURITY.md`)

## Non-Negotiable Privacy & Security Checklist

- [ ] Zero outbound network calls or telemetry added (`cloud_bytes_sent` remains `0`)
- [ ] No plaintext memory indexes or unencrypted temp files left on disk
- [ ] New capture or ingestion paths enforce `PrivacyGuard::should_exclude()` and `PrivacyGuard::scrub_text()`
- [ ] Audio or transcript ingestion remains strictly opt-in via `require_audio_consent()`
- [ ] Zero hardcoded secrets, local paths, or emojis in code, logs, or docs

## Verification Run Locally

- [ ] `cargo test -p sovereign-core -- --nocapture` passes 100%
- [ ] `cargo clippy -p sovereign-core --all-targets -- -D warnings` passes with 0 warnings
- [ ] `node scripts/validate-plugins.mjs` passes 100%
- [ ] UI changes verified with `npm run typecheck`, `npm test`, and `npm run build` in `ui/`
