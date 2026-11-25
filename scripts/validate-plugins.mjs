#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const pluginsDir = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(rootDir, "plugins");

const ALLOWED_CATEGORIES = new Set([
  "ocr_engine",
  "ai_adapter",
  "ingestor",
  "sync_connector"
]);
const ALLOWED_NETWORK = new Set(["none", "loopback_only"]);
const ALLOWED_RUNTIMES = new Set([
  "native_binary",
  "http_loopback",
  "wasm_sandbox",
  "filesystem_watcher"
]);
const ALLOWED_TOP_KEYS = new Set([
  "id",
  "name",
  "version",
  "category",
  "description",
  "author",
  "license",
  "min_core_version",
  "privacy",
  "runtime",
  "capabilities",
  "config_defaults"
]);
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const ID_RE = /^[a-z0-9][a-z0-9-]{2,63}$/;

function validateManifest(filePath) {
  const errors = [];
  let data;
  try {
    data = JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (err) {
    return [`invalid JSON: ${err.message}`];
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return ["manifest root must be a JSON object"];
  }

  for (const key of Object.keys(data)) {
    if (!ALLOWED_TOP_KEYS.has(key)) {
      errors.push(`unexpected property '${key}'`);
    }
  }

  if (typeof data.id !== "string" || !ID_RE.test(data.id)) {
    errors.push("id must match ^[a-z0-9][a-z0-9-]{2,63}$");
  }
  if (typeof data.name !== "string" || data.name.length < 3 || data.name.length > 80) {
    errors.push("name must be a string between 3 and 80 characters");
  }
  if (typeof data.version !== "string" || !SEMVER_RE.test(data.version)) {
    errors.push("version must be semver (X.Y.Z)");
  }
  if (!ALLOWED_CATEGORIES.has(data.category)) {
    errors.push(`invalid category '${data.category}'`);
  }
  if (typeof data.description !== "string" || data.description.length < 16) {
    errors.push("description must be at least 16 characters");
  }
  if (typeof data.author !== "string" || data.author.length < 2) {
    errors.push("author is required");
  }
  if (typeof data.license !== "string" || data.license.length < 2) {
    errors.push("license is required");
  }
  if (typeof data.min_core_version !== "string" || !SEMVER_RE.test(data.min_core_version)) {
    errors.push("min_core_version must be semver (X.Y.Z)");
  }

  if (!data.privacy || typeof data.privacy !== "object") {
    errors.push("privacy object is required");
  } else {
    if (data.privacy.local_only !== true) {
      errors.push("privacy.local_only must be strictly true");
    }
    if (!ALLOWED_NETWORK.has(data.privacy.network_access)) {
      errors.push("privacy.network_access must be 'none' or 'loopback_only'");
    }
    if (data.privacy.pii_scrub_required !== true) {
      errors.push("privacy.pii_scrub_required must be strictly true");
    }
  }

  if (!data.runtime || typeof data.runtime !== "object") {
    errors.push("runtime object is required");
  } else {
    if (!ALLOWED_RUNTIMES.has(data.runtime.type)) {
      errors.push(`invalid runtime.type '${data.runtime.type}'`);
    }
    if (typeof data.runtime.entrypoint !== "string" || data.runtime.entrypoint.length === 0) {
      errors.push("runtime.entrypoint must be a non-empty string");
    }
    if (!Array.isArray(data.runtime.command)) {
      errors.push("runtime.command must be a string array");
    }
    if (
      data.runtime.default_endpoint &&
      !/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(\/.*)?$/i.test(
        data.runtime.default_endpoint
      )
    ) {
      errors.push("runtime.default_endpoint must target loopback (127.0.0.1 / localhost / [::1])");
    }
  }

  if (!Array.isArray(data.capabilities) || data.capabilities.length === 0) {
    errors.push("capabilities must be a non-empty string array");
  }

  return errors;
}

const schemaPath = path.join(pluginsDir, "schema.json");
if (!fs.existsSync(schemaPath)) {
  process.stderr.write(`FAIL: missing plugin schema at ${schemaPath}\n`);
  process.exit(1);
}
JSON.parse(fs.readFileSync(schemaPath, "utf8"));

const files = fs
  .readdirSync(pluginsDir)
  .filter((name) => name.endsWith(".json") && name !== "schema.json")
  .sort();

if (files.length === 0) {
  process.stderr.write("FAIL: no plugin manifests found.\n");
  process.exit(1);
}

let passed = 0;
let failed = 0;

for (const file of files) {
  const fullPath = path.join(pluginsDir, file);
  const errors = validateManifest(fullPath);
  if (errors.length === 0) {
    passed += 1;
    process.stdout.write(`PASS  ${file}\n`);
  } else {
    failed += 1;
    process.stderr.write(`FAIL  ${file}\n`);
    for (const err of errors) {
      process.stderr.write(`      - ${err}\n`);
    }
  }
}

process.stdout.write(`\nSummary: ${passed}/${files.length} PASS (${failed} failed)\n`);
process.exit(failed === 0 ? 0 : 1);
