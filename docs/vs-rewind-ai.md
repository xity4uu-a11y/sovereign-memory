# Sovereign Memory vs. Rewind.ai (Limitless)

Rewind.ai (now part of Limitless) proved that engineers, founders, and researchers will gladly use a local timeline search engine for everything they saw, read, and discussed. However, a `$19/month` closed-source subscription that requires macOS-only lock-in and cloud-connected accounts leaves privacy-conscious users — and everyone on Windows or Linux — without an auditable alternative.

---

## Side-by-Side Comparison

| Dimension | Rewind.ai / Limitless | Sovereign Memory (`v1.1.0`) |
| :--- | :--- | :--- |
| **Price** | `$19/month` (`$228/year`) subscription | **`$0` forever** (MIT open-source license) |
| **Source Code** | Closed-source proprietary desktop app | 100% open-source pure Rust core + TypeScript/React 19 Memory Studio |
| **Operating Systems** | Primarily macOS (Apple Silicon focus; limited/no native Linux support) | **Windows, macOS, and Linux** single compiled binary + Tauri v2 desktop bridge |
| **Cloud & Account Dependency** | Requires vendor account, licensing checks, and optional cloud AI/sync pipelines | **Zero accounts, zero license servers, 0 bytes sent to cloud.** Works completely air-gapped. |
| **Encryption at Rest** | Relies on macOS FileVault / OS filesystem encryption | Independent application-layer **Argon2id + AES-256-GCM** `.smem` vault with header AAD (`sovereign-memory:v1`), passphrase rotation (`rotate-key`), and RAM key zeroing (`zero_bytes()`). |
| **Local AI & Q&A** | Cloud LLM endpoints (OpenAI/Anthropic) for Ask Rewind features | Strictly loopback **Ollama (`127.0.0.1:11434`)**, in-browser **WebLLM WebGPU**, plus deterministic **offline extractive Q&A** that works with zero LLM installed. |
| **Audio & Meeting Capture** | Always-on microphone/system audio capture workflows | **Strictly opt-in.** Audio/transcript ingestion (`.vtt`, `.srt`, `.txt`) is disabled by default and blocked unless `--audio-consent` is explicitly passed. |
| **Developer-Native Sources** | Screen + audio capture focus | Screen OCR (`dHash` dedup) **plus** local `.pdf`/`.md`/code files with line anchors, `git log` commit history, Chrome/Firefox bookmarks, and scrubbed `.zsh`/`.bash`/PowerShell terminal history. |
| **Data Export & Lock-In** | Proprietary local storage format | 1-command full export (`sovereign-memory export --out ./backup`) generating standard `memories.json` and SQLite FTS5 + `sqlite-vec` (`sovereign_memory.sql`). |
| **Extensibility** | Closed platform | Open JSON-schema community plugin ecosystem (`plugins/`) enforcing `local_only: true` and `pii_scrub_required: true`. |

---

## Honest Tradeoffs

- **Compressed Video Playback vs. Text & Provenance Vault:** Rewind.ai specializes in high-compression continuous screen video recording (using macOS VideoToolbox hardware encoders) so you can scrub video frames like a DVR. Sovereign Memory deliberately avoids storing raw video archives on disk; instead it deduplicates frames via 64-bit `dHash`, extracts OCR text locally, scrubs PII/secrets, and seals structured, searchable text + embeddings inside a compact, fast, encrypted `.smem` vault.
- **Zero-Config Audio Transcription:** Limitless bundles built-in audio recording and cloud-assisted diarization. Sovereign Memory treats microphone capture as a high-risk privacy boundary and keeps meeting ingestion strictly opt-in via local Whisper/WhisperFlow `.vtt`/`.srt` exports.

## Bottom Line

If you want a `$0`, MIT-licensed, cross-platform digital memory that works on Windows, macOS, and Linux without an account, subscription, or cloud AI API key, Sovereign Memory gives you full control over both the code and your `.smem` vault.
