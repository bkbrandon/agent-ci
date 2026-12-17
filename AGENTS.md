# agent-ci Repository Guidelines

`agent-ci` is a **public**, multi-repository GitHub Actions platform providing Stage 1 deterministic security scanning (`reusable-security-ci.yml`), Stage 2/3 AI PR code review (`reusable-pr-review.yml`), periodic rubric harvesting (`reusable-harvest-criteria.yml`), a standalone Zero-PII scanner (`tools/zero-pii/`), and repo-agnostic bot helper scripts (`scripts/`).

## Non-Negotiable Invariants

1. **Public Zero-PII & Repo-Neutrality:**
   - Never commit personal email addresses, personal token SHA-256 digests, GCP project IDs, GitHub App private keys, or project-specific internal symbols.
   - All shared logic under `reviewer/`, `criteria-packs/`, `tools/zero-pii/`, `actions/`, `.github/workflows/`, and `scripts/` must remain repository-agnostic.
   - All test fixtures must use synthetic placeholder domains (`example.com`, `example.org`, `users.noreply.github.com`) and fake tokens.

2. **GitHub Actions Security (`zizmor` Clean):**
   - Every workflow must define top-level `permissions: {}` and least-privilege per-job permissions.
   - All third-party actions must be pinned to full-length 40-character commit SHAs with version comments.
   - Internal same-repository workflow/action references must use GitHub's `$/...` self-repository syntax.
   - Never interpolate `${{ inputs.* }}`, `${{ github.event.* }}`, or untrusted strings directly into shell `run:` scripts; pass them via `env:`.
   - Always set `persist-credentials: false` on `actions/checkout` (and checkout trusted config/CODEOWNERS from `github.event.repository.default_branch` when evaluating untrusted fork PRs).

3. **Prompt-Injection & Evidence Trust Boundaries:**
   - Stage 1 scanner SARIF/JSON evidence, PR titles/bodies, and code diffs are untrusted data. Always normalize through `reviewer/evidence.py`, escape closing boundary tags, redact secrets before constructing prompts, and enforce fail-closed deterministic blocking floors in `reviewer/risk.py`.

4. **Verification Before Merging:**
   - Run Python unit tests and schema validation (`pytest reviewer/tests -v`, `python -m reviewer.cli validate-criteria`, `validate-config`).
   - Run Go scanner tests with `-race` and execute `zero-pii scan` against the repository.
   - Run `zizmor --strict-collection --no-online-audits .github/workflows actions/zero-pii/action.yml`.
