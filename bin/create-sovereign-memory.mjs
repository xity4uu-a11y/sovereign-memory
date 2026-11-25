#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const VERSION = "1.1.0";

function printHelp() {
  process.stdout.write(`create-sovereign-memory v${VERSION}
Encrypted, 100% local open-source digital memory initializer.

Usage:
  npx create-sovereign-memory [options]

Options:
  --dir <path>    Target config directory (default: ~/.sovereign-memory)
  --dry-run       Print generated config without writing files to disk
  --force         Overwrite existing config.json if present
  --version, -v   Print version and exit
  --help, -h      Show this help message
`);
}

function defaultConfig(targetDir) {
  return {
    schema_version: 1,
    vault_path: path.join(targetDir, "vault.smem"),
    daemon: {
      bind_addr: "127.0.0.1:8742",
      loopback_only: true
    },
    encryption: {
      cipher: "AES-256-GCM",
      kdf: "Argon2id",
      aad_context: "sovereign-memory:v1"
    },
    capture: {
      enabled: false,
      interval_seconds: 5,
      dhash_threshold: 4,
      ocr_lang: "eng"
    },
    ai: {
      provider: "ollama",
      ollama_url: "http://127.0.0.1:11434",
      model: "llama3.2",
      offline_extractive_fallback: true
    },
    privacy: {
      excluded_apps: [
        "1password",
        "bitwarden",
        "keepass",
        "keepassxc",
        "keychain",
        "keychain access",
        "vault-zero",
        "lastpass",
        "dashlane",
        "proton pass",
        "enpass"
      ],
      excluded_window_patterns: [
        "incognito",
        "inprivate",
        "private browsing",
        "private window",
        "tor browser",
        "password manager",
        "vault-zero"
      ],
      custom_regex_exclusions: [],
      redact_pii: true,
      audio_consent_granted: false
    },
    telemetry: {
      enabled: false,
      cloud_bytes_sent: 0
    }
  };
}

function main() {
  const args = process.argv.slice(2);
  let targetDir = path.join(os.homedir(), ".sovereign-memory");
  let dryRun = false;
  let force = false;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--help" || arg === "-h") {
      printHelp();
      process.exit(0);
    } else if (arg === "--version" || arg === "-v") {
      process.stdout.write(`create-sovereign-memory ${VERSION}\n`);
      process.exit(0);
    } else if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--force") {
      force = true;
    } else if (arg === "--dir") {
      const next = args[i + 1];
      if (!next) {
        process.stderr.write("Error: --dir requires a path argument.\n");
        process.exit(1);
      }
      targetDir = path.resolve(next);
      i += 1;
    } else {
      process.stderr.write(`Error: unknown option '${arg}'. Run with --help.\n`);
      process.exit(1);
    }
  }

  const configPath = path.join(targetDir, "config.json");
  const config = defaultConfig(targetDir);
  const serialized = `${JSON.stringify(config, null, 2)}\n`;

  if (dryRun) {
    process.stdout.write(`[DRY-RUN] Target directory: ${targetDir}\n`);
    process.stdout.write(`[DRY-RUN] Config file:      ${configPath}\n`);
    process.stdout.write(`[DRY-RUN] Privacy rules:    ${config.privacy.excluded_apps.length} apps, ${config.privacy.excluded_window_patterns.length} window patterns, PII scrubber enabled, audio opt-in=false\n`);
    process.stdout.write(serialized);
    process.exit(0);
  }

  fs.mkdirSync(targetDir, { recursive: true });
  if (fs.existsSync(configPath) && !force) {
    process.stdout.write(`Config already exists at ${configPath} (pass --force to overwrite).\n`);
  } else {
    fs.writeFileSync(configPath, serialized, { encoding: "utf8", mode: 0o600 });
    process.stdout.write(`Initialized Sovereign Memory config at ${configPath}\n`);
  }

  process.stdout.write(`
Next steps:
  1. Initialize your encrypted .smem vault:
     sovereign-memory init --vault "${config.vault_path}" --seed-demo
  2. Start the loopback-only Memory Studio daemon:
     sovereign-memory serve --vault "${config.vault_path}" --addr 127.0.0.1:8742
  3. Search or ask questions completely offline:
     sovereign-memory ask --vault "${config.vault_path}" "What was that Rust article I read last Tuesday about async?"
`);
}

main();
