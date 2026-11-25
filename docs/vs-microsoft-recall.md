# Sovereign Memory vs. Microsoft Recall

Microsoft Recall demonstrated a genuinely compelling idea: your computer should help you remember what you saw, read, and worked on without manual note-taking. Its original security rollout also exposed every reason why continuous recall cannot be shipped as a closed-source OS black box.

This document compares **Microsoft Recall** and **Sovereign Memory (`v1.1.0`)** strictly on technical architecture, cryptography, auditability, OS support, and user control.

---

## Side-by-Side Technical Comparison

| Dimension | Microsoft Recall | Sovereign Memory (`v1.1.0`) |
| :--- | :--- | :--- |
| **Source Code & Auditability** | Closed-source proprietary Windows component; users and security researchers cannot inspect capture, OCR, or storage code. | 100% MIT-licensed open-source Rust + TypeScript; every line of `crypto.rs`, `privacy.rs`, `capture.rs`, and `server.rs` is publicly auditable. |
| **Storage Encryption Architecture** | Originally stored OCR text and screenshot metadata in a plaintext SQLite database accessible to any process running as the logged-in user (later redesigned around Windows Hello / VBS enclaves after public backlash). | Never writes plaintext memory indexes to disk. Seals all records inside an authenticated `.smem` binary envelope using **Argon2id (`m=19456 KiB, t=2, p=1`) + AES-256-GCM** with 48-byte header AAD binding (`sovereign-memory:v1`) and fresh 96-bit nonces on every commit. |
| **Passphrase Rotation & Key Ownership** | Tied to OS user session / Microsoft account / Windows Hello TPM unlock flow. | User owns the master passphrase directly; rotate at any time with `sovereign-memory rotate-key` (derives fresh Argon2id salt, wipes previous RAM key via `zero_bytes()`, atomically re-encrypts `.smem`). |
| **Network & Telemetry Guarantee** | Embedded inside Windows telemetry ecosystem; requires trusting OS-level policy toggles not to regress across updates. | Hard-coded loopback-only network architecture (`127.0.0.1` / `::1`). Zero telemetry, zero analytics, zero update checks, zero cloud APIs. Both the HTTP daemon and Ollama client reject non-loopback endpoints. |
| **Pre-Capture Privacy Shield** | OS-managed filter rules that are closed-source and not customizable via user regex rules in an auditable file. | Open, auditable `PrivacyGuard` checks the active foreground window **before capturing any pixel** against built-in password manager (`1Password`, `Bitwarden`, `KeePassXC`, `Keychain`, `LastPass`, `Dashlane`, `Proton Pass`) and private-browsing (`Incognito`, `InPrivate`, `Private Browsing`, `Tor Browser`) rules plus user-defined regexes. |
| **Pre-Index PII & Secret Scrubbing** | Closed heuristic filter (early previews famously leaked credit cards and passwords into the local SQLite database). | Deterministic pre-index redactor running ISO/IEC 7812 Luhn card validation, US SSN validation, Bearer/JWT token stripping, URL credential stripping, and `password=` assignment redaction before encryption. |
| **Hardware & OS Support** | Restricted to Windows 11 Copilot+ PCs with certified 40+ TOPS NPU hardware. | Runs on **Windows, macOS, and Linux** on ordinary CPUs (no NPU required). Optional local GPU acceleration via Ollama or WebLLM. |
| **Data Sources Beyond Screenshots** | Primarily screen snapshots and OCR. | Screen OCR (64-bit `dHash` dedup) **plus** local documents (`.md`, `.txt`, `.pdf`, code), Git commit history, Chrome/Firefox bookmarks, `.zsh`/`.bash`/PowerShell terminal history, and strictly opt-in meeting transcripts (`.vtt`/`.srt`). |
| **Panic Wipe / Instant Forget** | GUI deletion window in Windows Settings. | Instant 1-command purge (`sovereign-memory forget --minutes 30`) or 1-click UI panic button that deletes recent records from RAM and atomically re-encrypts `vault.smem` with a fresh nonce. |
| **Data Portability (Zero Lock-In)** | Proprietary OS database schema tied to Windows Recall internals. | Leave anytime with 100% of your data via `sovereign-memory export --out ./my-data`, emitting portable `memories.json` and standard `sovereign_memory.sql` (SQLite FTS5 + `sqlite-vec`). |

---

## Where Microsoft Recall Still Has an OS-Level Advantage

Honest engineering comparisons acknowledge tradeoffs:

- **Native OS Compositor Integration:** Because Microsoft owns the Windows Desktop Window Manager (DWM), Recall can tap directly into OS compositor buffers with very low CPU overhead and deep OS-level DRM flags. Sovereign Memory currently relies on standard OS utilities (`powershell` / `screencapture` / `grim` / `scrot`) and is actively building native Windows Graphics Capture, macOS ScreenCaptureKit, and Linux Wayland PipeWire bridges (tracked in GitHub Issues).
- **Zero-Install Hardware Integration:** Copilot+ PCs ship with Recall pre-bundled and tuned for dedicated NPU inference. Sovereign Memory runs everywhere on CPU out of the box and pairs with local `tesseract` and `ollama` when you want OCR and LLM synthesis.

## Bottom Line

If you refuse to hand continuous screen recall to a closed-source OS vendor and want verifiable **Argon2id + AES-256-GCM** encryption, cross-platform support (Windows, macOS, Linux), zero NPU requirement, and 100% data ownership, Sovereign Memory is built for you.
