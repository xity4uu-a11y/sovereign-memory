---
name: Community Plugin Proposal
about: Propose a local-only OCR engine, AI model adapter, or file/source ingestor plugin
title: "plugin: "
labels: enhancement
assignees: ''
---

## Plugin Overview

- **Plugin ID:** (lowercase slug, e.g. `paddleocr-multilang-pack`)
- **Category:** `ocr` | `ai_qa` | `ingestor` | `export`
- **Target Platforms:** Windows / macOS / Linux

## Description

What local source, OCR backend, or on-device model does this plugin integrate?

## Draft Manifest (`plugins/<id>.json`)

```json
{
  "id": "example-local-plugin",
  "name": "Example Local Plugin",
  "version": "1.0.0",
  "category": "ingestor",
  "description": "Concise description of offline behavior.",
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
    "entrypoint": "example-bin",
    "command": ["example-bin", "--offline"]
  },
  "capabilities": ["offline_parser"],
  "config_defaults": {}
}
```

## Privacy Compliance Verification

- [ ] `privacy.local_only` is `true`
- [ ] `privacy.network_access` is `"none"` or `"loopback_only"`
- [ ] `privacy.pii_scrub_required` is `true`
- [ ] Verified with `node scripts/validate-plugins.mjs` and `sovereign-memory validate-plugins`
