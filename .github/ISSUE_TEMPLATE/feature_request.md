---
name: Feature Request
about: Propose a new capability, ingestor, capture backend, or UX improvement
title: "feat: "
labels: enhancement
assignees: ''
---

## Problem Statement

What workflow or recall need is currently missing or difficult?

## Proposed Solution

Describe the desired CLI command, Rust core module, API endpoint, or Memory Studio UI behavior.

## Privacy & Local-First Checklist

Every feature in Sovereign Memory must preserve zero-cloud privacy guarantees:

- [ ] Operates 100% locally with zero outbound cloud requests
- [ ] Stores persistent data strictly inside the encrypted `.smem` vault
- [ ] Routes all newly ingested/captured content through `PrivacyGuard::should_exclude()` and `PrivacyGuard::scrub_text()`
- [ ] Keeps audio/microphone features strictly opt-in

## Alternatives Considered

Describe any alternative designs or workarounds you evaluated.
