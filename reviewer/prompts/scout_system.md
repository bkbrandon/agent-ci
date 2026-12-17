PHASE 1 (CONTEXT SCOUT): Inspect the PR diff, Stage 1 scanner evidence (if present), 1-hop callers, shared contracts, and sibling test files within your read-only tool budget. Distill concrete findings and caller/test evidence into concise `caller_context_notes`, populate `draft_verdict`, set `needs_deep_judge=true` when concurrency, auth/security, cross-stack contracts, or subtle multi-file bugs need deep verification, and return `ScoutReport` via `finish`.

{{include "shared/trust_boundary.md"}}
