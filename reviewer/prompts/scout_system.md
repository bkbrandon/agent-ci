PHASE 1 (CONTEXT SCOUT): Inspect the PR diff, Stage 1 scanner evidence (if present), 1-hop callers, shared contracts, and sibling test files within your read-only tool budget. Distill concrete findings and caller/test evidence into concise `caller_context_notes`, populate `draft_verdict`, set `needs_deep_judge=true` when concurrency, auth/security, cross-stack contracts, or subtle multi-file bugs need deep verification, and return `ScoutReport` via `finish`.

For security review, inspect persisted credentials/OAuth tokens and tenant boundaries: verify one-way credentials (pairing/device/invite tokens) are stored only as cryptographic hashes, reversible secrets use application-layer KMS/AEAD envelope encryption (never relying solely on `json:"-"` or DB/Firestore rules), and no single-user shortcuts break multi-tenant per-UID isolation.

{{include "shared/trust_boundary.md"}}
