# Security Policy

Sovereign Memory is engineered for users who want continuous personal recall without trusting cloud providers or plaintext OS recall databases. Security and auditability are first-class design invariants, not post-hoc features.

---

## Cryptographic Architecture

All persistent memory records are stored inside a single authenticated `.smem` binary envelope (`crates/sovereign-core/src/crypto.rs`, `crates/sovereign-core/src/vault.rs`).

| Component | Specification | Implementation |
| :--- | :--- | :--- |
| Key Derivation Function | Argon2id (`Version::V0x13`), OWASP interactive default (`m=19456 KiB`, `t=2`, `p=1`), 16-byte `OsRng` salt | `crypto::derive_key` |
| Authenticated Encryption | AES-256-GCM (256-bit derived symmetric key, fresh 96-bit `OsRng` nonce on every write) | `crypto::seal_with_key` |
| Header Authentication (AAD) | Full 48-byte binary header (`SMEM` magic, version, flags, KDF params, salt, nonce) prefixed with domain separator `sovereign-memory:v1` | `crypto::build_aad` |
| Key Rotation | Fresh 16-byte Argon2id salt, newly derived 256-bit key, immediate zeroing of previous RAM key, fresh 96-bit nonce, atomic rewrite | `Vault::rotate_passphrase` |
| Atomic Persistence | `write(tmp) -> sync_all() -> rename()` preventing torn writes or plaintext temp artifacts | `Vault::save` |
| RAM Key Hygiene | `SecretKey` zeroed on `lock()` and `Drop` using `ptr::write_volatile`, `zeroize`, and `SeqCst` compiler fence | `crypto::zero_bytes` |
| Pre-Index Privacy Firewall | Active window & app blocklist checked before pixel capture; ISO/IEC 7812 Luhn payment cards, US SSNs, JWTs, Bearer tokens, URL passwords, and `password=` assignments redacted before encryption | `privacy::PrivacyGuard` |
| Network Isolation | HTTP daemon (`127.0.0.1:8742`) and Ollama client (`127.0.0.1:11434`) enforce hard loopback address checks; non-loopback endpoints are rejected | `server::ensure_loopback_addr`, `ai_qa::validate_loopback_endpoint` |

### Binary Envelope Format (`SMEM` v1)

```text
Offset  Size  Field
0       4     Magic bytes: "SMEM"
4       2     Format version (u16 big-endian, currently 1)
6       2     Reserved flags (u16 big-endian, currently 0)
8       4     Argon2id memory cost m_cost_kib (u32 big-endian)
12      4     Argon2id iterations t_cost (u32 big-endian)
16      4     Argon2id parallelism p_cost (u32 big-endian)
20      16    Cryptographically random salt (OsRng)
36      12    Cryptographically random AES-256-GCM nonce (OsRng)
48      N+16  AES-256-GCM ciphertext + 128-bit Poly/GHASH authentication tag
```

Any single-bit modification to the magic, version, KDF parameters, salt, nonce, or ciphertext fails GCM tag verification before any plaintext is returned.

---

## Threat Model

### What Sovereign Memory Protects Against

1. **Passive Disk Access and Backup Exposure:** Unlike unencrypted SQLite recall databases, copying `vault.smem` from disk, backup drives, or stolen hardware reveals zero readable memories without the master passphrase.
2. **Ciphertext and Header Tampering:** Bit-flips or KDF downgrade attacks against the `.smem` header are rejected via AES-256-GCM AAD authentication.
3. **Accidental Capture of Sensitive Windows:** Password managers (`1Password`, `Bitwarden`, `KeePass`, `KeePassXC`, `Keychain`, `LastPass`, `Dashlane`, `Proton Pass`, `Enpass`, `vault-zero`) and private browsing windows (`Incognito`, `InPrivate`, `Private Browsing`, `Private Window`, `Tor Browser`) are checked against the foreground window title and dropped **before** screen pixels are captured.
4. **Accidental Secret Indexing:** Luhn-valid payment cards, SSNs, Bearer/JWT tokens, embedded URL credentials, and inline `password=` strings are scrubbed before entering RAM indexes or the `.smem` vault.
5. **Cloud Telemetry and Exfiltration:** The core binary initiates zero outbound internet connections. Both the REST server and local LLM Q&A client reject non-loopback hosts.
6. **Rapid Local Incident Containment:** `sovereign-memory forget --minutes N` purges recent records from RAM and atomically re-encrypts `vault.smem` with a new nonce.

### What Requires OS Disk and RAM Hygiene (Out of Scope)

No user-space application can defend against a compromised host OS. Users should maintain standard platform hygiene for the following threats:

1. **Active Root / Admin Compromise While Unlocked:** While the vault is unlocked in RAM, decrypted `MemoryRecord` structs reside in process memory so search and Q&A work instantaneously. A privileged local attacker with debugger/memory-read permissions (`ptrace`, `ReadProcessMemory`) can inspect live process memory. Lock the vault when stepping away (`POST /api/lock` or closing the CLI/daemon).
2. **Unencrypted OS Swap / Hibernation Files:** Enable OS full-disk encryption (BitLocker, FileVault, LUKS) so pages swapped to disk by the OS kernel cannot persist decrypted application memory.
3. **Hardware / Kernel Keyloggers and Screen Recorders:** Malicious kernel drivers or physical taps bypass user-space privacy guards.
4. **Explicitly Exported Plaintext Files:** Running `sovereign-memory export --out <dir>` or `sovereign-memory export-sqlite` intentionally writes plaintext `memories.json` and `sovereign_memory.sql` for data portability. Store or delete exported plaintext artifacts securely.
5. **Weak Passphrases:** Argon2id slows brute-force attempts significantly, but an attacker with a copy of `vault.smem` can still run offline dictionary attacks against trivial passphrases. Use a strong passphrase (16+ random characters or a 5+ word diceware phrase) and rotate periodically via `sovereign-memory rotate-key`.

---

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.1.x` | Yes |
| `1.0.x` | Security fixes backported or upgrade to `1.1.x` |

---

## Reporting a Vulnerability

Please do **not** open public GitHub issues for unpatched cryptographic, authentication, privacy-bypass, or arbitrary-code-execution vulnerabilities.

1. **Preferred Channel — GitHub Private Vulnerability Reporting:**
   Use the **Security -> Advisories -> Report a vulnerability** workflow on [xity4uu-a11y/sovereign-memory](https://github.com/xity4uu-a11y/sovereign-memory/security/advisories).
2. **What to Include:**
   - Affected module and commit hash or release tag
   - Minimal reproduction steps or proof-of-concept test case
   - Impact assessment (confidentiality, integrity, privacy guard bypass, or loopback bypass)
3. **Response Commitments:**
   - Acknowledgement within 48 hours
   - Triage and remediation plan within 7 days
   - Coordinated disclosure and credit in release notes once a patched build is published

---

## Open Invitation for Independent Security Audits

We explicitly invite independent security researchers, cryptographers, and Rust systems engineers to audit Sovereign Memory — especially:

- `crates/sovereign-core/src/crypto.rs` — Argon2id KDF parameters, `SMEM` v1 header serialization, AES-256-GCM AAD construction, nonce uniqueness, and `SecretKey` memory zeroing.
- `crates/sovereign-core/src/privacy.rs` — Foreground app/window exclusion matching, custom regex handling, ISO/IEC 7812 Luhn validation, and secret/PII redaction edge cases.
- `crates/sovereign-core/src/capture.rs` — Pre-capture window inspection, temporary bitmap cleanup, and OS command invocation safety.
- `crates/sovereign-core/src/server.rs` and `crates/sovereign-core/src/ai_qa.rs` — Loopback-only binding and CORS/host enforcement.

Public audit findings, hardening suggestions, and formal verification notes are welcomed in our open cryptographic audit tracking issue on GitHub.
