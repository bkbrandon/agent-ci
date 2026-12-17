# agent-ci

A reusable, security-hardened GitHub Actions platform that composes deterministic open-source security scanners (**Stage 1**), evidence normalization & risk gating (**Stage 2**), AI-assisted PR review via Antigravity + Vertex AI (**Stage 3**), and zero-LLM human approval sync / fast-track merge (**Stage 4**).

## Staged Pipeline Architecture

```
                         Pull Request / Review Event
                                      |
                                      v
  +-----------------------------------------------------------------------+
  | Stage 1: Reusable Security CI (reusable-security-ci.yml)              |
  | Parallel deterministic scanners emitting SARIF 2.1.0 + *.meta.json    |
  |   - gitleaks (secret scan)         - zizmor (Actions workflow audit)  |
  |   - semgrep CE (SAST)              - go-security (govulncheck+gosec)  |
  |   - osv-scanner (diff/PR deps)     - zero-pii (repo PII hygiene)      |
  +-----------------------------------+-----------------------------------+
                                      | security-evidence-* artifacts
                                      v
  +-----------------------------------------------------------------------+
  | Stage 2: Evidence Normalizer & Deterministic Risk Engine (Python)     |
  |   - Parses SARIF/JSON evidence and tags findings in PR diff           |
  |   - Redacts secrets & escapes prompt boundaries                       |
  |   - Short-circuits LLM ($0) on critical hits (e.g. gitleaks/zero-pii) |
  |   - Enforces deterministic fail-closed blocking & risk floors         |
  +-----------------------------------+-----------------------------------+
                                      | trusted evidence dossier + risk score
                                      v
  +-----------------------------------------------------------------------+
  | Stage 3: AI PR Code Review Agent (reusable-pr-review.yml)             |
  |   - Keyless GCP Vertex WIF auth (Phase-1 Scout -> Phase-2 Judge)      |
  |   - Applies core + opt-in criteria packs + local overrides            |
  |   - Deduplicates Stage 1 blockers, triages advisory scanner findings  |
  |   - Publishes GitHub App review + code-review-agent Check Run         |
  +-----------------------------------+-----------------------------------+
                                      |
                                      v
  +-----------------------------------------------------------------------+
  | Stage 4: Zero-LLM Governance & Merge Automation                       |
  |   - Unlocks check run immediately on human approval                   |
  |   - Auto-resolves bot-only threads / re-opens disputed threads        |
  |   - Squash-merges low-risk or approved PRs & cleans up issue labels   |
  +-----------------------------------------------------------------------+
```

## Components

- **`.github/workflows/reusable-security-ci.yml`** — Parallel OSS scanners (`gitleaks`, `semgrep`, `google/osv-scanner-action`, `zizmor`, opt-in `govulncheck` + `gosec`, opt-in `zero-pii`) uploading normalized `security-evidence-*` artifacts.
- **`.github/workflows/reusable-pr-review.yml`** — Config check, AI PR review consuming Stage 1 artifacts, zero-LLM human approval sync, fast-track squash/auto-merge, and merged-PR issue label cleanup.
- **`.github/workflows/reusable-harvest-criteria.yml`** — Weekly dependency/history rubric harvester that discovers stack manifests automatically and opens a criteria refresh PR.
- **`tools/zero-pii/` & `actions/zero-pii/`** — Zero-dependency standalone Go scanner (`scan`, `hash-token`) and composite GitHub Action emitting SARIF 2.1.0 + `zero-pii.meta.json`.
- **`criteria-packs/`** — Versioned YAML rubrics (`core`, `go`, `typescript-react`, `python`, `gcp-cloudrun`, `firebase`, `github-actions`, `ux-screenshots`) validated against JSON Schema (`criteria-packs/schemas/`).
- **`reviewer/`** — Python engine for config validation, SARIF normalization, deterministic risk scoring, Vertex AI Scout→Judge orchestration, and GitHub App check/review publishing.
- **`scripts/`** — Multi-repo setup and autonomous bot helpers:
  - [`bot-gh`](scripts/bot-gh) — Multi-repo GitHub App wrapper (`gh` + git HTTPS credential helper) with per-repo installation token caching.
  - [`upload-pr-screenshot`](scripts/upload-pr-screenshot) — Uploads UI verification PNGs to an orphan `pr-assets` branch.
  - [`setup-reviewer-wif.sh`](scripts/setup-reviewer-wif.sh) — Provisions shared Vertex-only GCP WIF provider + Service Account with an explicit repository allowlist.
  - [`setup-branch-ruleset.sh`](scripts/setup-branch-ruleset.sh) — Idempotently configures branch protection rulesets (including `integration_id`-pinned `code-review-agent`).
  - [`onboard-repo.sh`](scripts/onboard-repo.sh) — Sets repo variables, workflow labels, and optional branch rulesets.

## Quickstart: Onboarding a Repository

### 1. Provision GCP Vertex WIF (One-Time Shared Setup)

Grant only `roles/aiplatform.user` and `roles/serviceusage.serviceUsageConsumer` to an explicit repository allowlist:

```bash
./scripts/setup-reviewer-wif.sh \
  --project "<gcp-project-id>" \
  --repos "owner/repo-a,owner/repo-b" \
  --set-vars
```

### 2. Configure Repository Variables, Secrets & Labels

```bash
./scripts/onboard-repo.sh \
  --repo "owner/repo-a" \
  --project "<gcp-project-id>" \
  --wif-provider "projects/.../providers/github-pr-oidc" \
  --wif-sa "pr-reviewer@<gcp-project-id>.iam.gserviceaccount.com" \
  --reviewer-app-id "<reviewer-github-app-id>" \
  --agent-app-id "<engineer-github-app-id>" \
  --apply-ruleset \
  --ruleset-config ".github/review-agent.yml"
```

Then set repository (or organization) secrets:
- `REVIEWER_GH_APP_PRIVATE_KEY` (required) — PEM private key for the read-only Reviewer GitHub App.
- `AGENT_GH_APP_PRIVATE_KEY` (optional) — PEM private key for the Engineer/Merge GitHub App (`fast-track-merge` & `cleanup-merged-pr`).
- `ZERO_PII_BLOCKED_DIGESTS` & `ZERO_PII_SALT` (optional) — Private salted SHA-256 digests checked by `zero-pii`.

### 3. Add Thin Caller Workflows & `.github/review-agent.yml`

Copy the templates from [`examples/`](examples/):
- [`examples/review-agent.yml`](examples/review-agent.yml) → `.github/review-agent.yml`
- [`examples/pr-pipeline.yml`](examples/pr-pipeline.yml) → `.github/workflows/pr-pipeline.yml` (pin `@main` to a commit SHA for production)
- [`examples/harvest-review-criteria.yml`](examples/harvest-review-criteria.yml) → `.github/workflows/harvest-review-criteria.yml`
- [`examples/zero-pii.json`](examples/zero-pii.json) → `.zero-pii.json` (if enabling `enable_zero_pii: true`)

## `.github/review-agent.yml` Reference

Validated against [`criteria-packs/schemas/review_config.schema.json`](criteria-packs/schemas/review_config.schema.json):

```bash
python -m reviewer.cli validate-config --config .github/review-agent.yml
python -m reviewer.cli validate-criteria --packs-dir criteria-packs --config .github/review-agent.yml
```

Key sections:
- `human_reviewers`: Optional list of GitHub logins authorized for `/review`, `/merge`, and human approval unlock.
- `risk`: `threshold` (default `50`), size thresholds, `shared_contract_paths`, `cross_stack_pairs`, `extra_test_paths`, `extra_lockfiles`, `default_codeowners_fallback`.
- `criteria`: `packs` (opt-in from `criteria-packs/`), `local_dir` overlay folder, `disable_ids` suppressions.
- `prompts`: `context_file` (e.g., `AGENTS.md`) and `max_context_chars`.
- `evidence`: `short_circuit_scanners` (e.g., `["gitleaks"]`), `advisory_in_diff_risk_floor`, `blocking_scanner_risk_floor`, prompt bounds.
- `merge`: `enabled`, `allowed_base_refs`, `merge_method` (`squash`), `cleanup_issue_labels`.
- `harvest`: `manifests` (optional explicit paths; empty auto-discovers stack manifests) and `output_dir`.
- `required_checks`: CI status check contexts consumed by [`setup-branch-ruleset.sh`](scripts/setup-branch-ruleset.sh).

## Standalone `zero-pii` CLI

Hash sensitive personal strings offline without committing plaintext to source control:

```bash
go run -C tools/zero-pii ./cmd/zero-pii hash-token --token "sensitive-value" --label "personal-id"
```

Pass the resulting `<salt>$<sha256>` / JSON map via `ZERO_PII_BLOCKED_DIGESTS` at scan time or inspect locally:

```bash
go run -C tools/zero-pii ./cmd/zero-pii scan --root . --format text
```
