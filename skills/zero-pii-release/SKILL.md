---
name: zero-pii-release
description: Roll out a new prebuilt Linux amd64 release of the Zero-PII scanner binary (dispatch or tag release-zero-pii.yml, verify SHA256SUMS, update agent-ci and consumer repository pins, verify Stage 1 CI, and clean up worktrees). Use whenever tools/zero-pii changes or a new prebuilt zero-pii binary version is being released and rolled out.
---

# Zero-PII Binary Release & Rollout

Repeatable, fail-closed procedure for publishing a new reproducible Linux `amd64` release of the standalone `tools/zero-pii` scanner from `bkbrandon/agent-ci` and rolling the pinned version + SHA-256 checksum out to `agent-ci` and all downstream caller repositories.

## Non-Negotiable Invariants

1. **Always pin version and SHA-256 together:** `actions/zero-pii/action.yml` fails closed if only one of `binary-version` / `binary-sha256` is supplied.
2. **Verify checksums independently:** Always cross-check `SHA256SUMS` from the release against GitHub's release asset digest (`sha256:...`) before updating any workflow.
3. **Public Zero-PII & repo-neutrality:** Never commit private repository names, personal emails, tokens, or GCP project IDs into `bkbrandon/agent-ci`.
4. **Identity & approval gates:** Use `bot-gh` (Engineer GitHub App) for commits, PR creation, and comments. Only use the owner `gh` CLI for (a) `workflow_dispatch` on `release-zero-pii.yml` if the App lacks `actions: write` (HTTP 403), and (b) `git push` on branches modifying `.github/workflows/*.yml`. Never self-approve or run `gh pr merge --admin`.

## Step 1 — Preconditions & Version Selection

1. Confirm `tools/zero-pii` changes are merged on `bkbrandon/agent-ci` `main` and CI (`Zero-PII Scanner Go Tests`, `Reviewer Engine & Criteria Packs`, `Scripts Syntax & Hygiene`) is green.
2. List existing releases to pick the next semver version (`vX.Y.Z`, tag `zero-pii-vX.Y.Z`):

```bash
gh release list -R bkbrandon/agent-ci --limit 10
```

Tag/version format rules enforced by `.github/workflows/release-zero-pii.yml` and `actions/zero-pii/action.yml`:
- **Release tag:** `zero-pii-vX.Y.Z` (optional prerelease suffix `-[0-9A-Za-z.-]+`, no `..`)
- **Action/workflow input (`zero_pii_binary_version` / `binary-version`):** `vX.Y.Z` (without the `zero-pii-` prefix)
- **Asset filename:** `zero-pii_vX.Y.Z_linux_amd64.tar.gz`

## Step 2 — Build & Publish the Release

Option A — Dispatch `.github/workflows/release-zero-pii.yml` on `main`:

```bash
# Note: Engineer GitHub Apps typically lack actions:write (HTTP 403).
# Run with the signed-in owner gh CLI when bot-gh returns 403.
gh workflow run release-zero-pii.yml -R bkbrandon/agent-ci --ref main -f tag=zero-pii-vX.Y.Z
```

Option B — Push a `zero-pii-vX.Y.Z` tag pointing to the target `main` commit (triggers the same workflow automatically).

> **Avoid re-running an existing release tag** unless intentionally replacing broken assets: the workflow uploads with `--clobber`, which would invalidate any SHA-256 already pinned in callers. Prefer cutting a new patch version (`vX.Y.(Z+1)`).

Wait for the `Release Zero-PII Binary` run to complete with `conclusion: success` (the workflow runs `go test -race -v ./...`, builds reproducibly with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 -trimpath -ldflags="-s -w"` and `source_date_epoch`, generates `SHA256SUMS`, and publishes the GitHub Release).

## Step 3 — Verify Release Assets & SHA-256 Digest

Record both the release asset digest reported by GitHub and the contents of `SHA256SUMS`, and confirm they match byte-for-byte:

```bash
TAG="zero-pii-vX.Y.Z"
gh api "repos/bkbrandon/agent-ci/releases/tags/${TAG}" \
  | jq -r '.assets[] | "\(.name) \(.digest // "MISSING") \(.browser_download_url)"'

curl -fsSL "https://github.com/bkbrandon/agent-ci/releases/download/${TAG}/SHA256SUMS"
```

Confirm:
- Asset `zero-pii_vX.Y.Z_linux_amd64.tar.gz` exists and matches the 64-char lowercase hex digest in `SHA256SUMS`.
- `targetCommitish` is the expected `bkbrandon/agent-ci` `main` SHA.
- Extract the bare 64-char lowercase hex value (strip any `sha256:` prefix) for `zero_pii_binary_sha256`.

## Step 4 — Roll Out to `bkbrandon/agent-ci`

In an isolated worktree branched from `main`:

1. Update `zero_pii_binary_version` and `zero_pii_binary_sha256` under `jobs.security.with` in:
   - `.github/workflows/pr-pipeline.yml`
   - `.github/workflows/security-ci.yml`
   ```yaml
     zero_pii_binary_version: 'vX.Y.Z'
     zero_pii_binary_sha256: '<64-char-lowercase-hex>'
   ```
2. Validate locally:
   - Parse both YAML files (`yaml.safe_load`).
   - Run `zizmor --strict-collection --no-online-audits .github/workflows actions/zero-pii/action.yml` (if installed; otherwise verify `permissions: {}`, job-level least privilege, `$/...` internal refs, and zero `${{ ... }}` interpolation in `run:`).
   - Run `pytest reviewer/tests -v`, `python -m reviewer.cli validate-criteria`, and `validate-config`.
   - Run `go run -C tools/zero-pii ./cmd/zero-pii scan --root .` (expect 0 violations).
3. Commit with `bot-gh` identity (`chore(ci): bump prebuilt zero-pii binary to vX.Y.Z`).
4. Push using the owner `gh` credential helper ONLY for `git push` (workflow files modified):
   ```bash
   git -c credential.helper= -c credential.helper='!/opt/antigravity/bin/gh auth git-credential' push -u origin <branch>
   ```
5. Open the PR with `bot-gh pr create`, linking the GitHub Release URL and verified SHA-256 checksum.

## Step 5 — Roll Out to Consumer Repositories

1. Identify all caller repositories referencing `bkbrandon/agent-ci/.github/workflows/reusable-security-ci.yml` (search local checkouts or GitHub code search).
2. For each consumer repo, in an isolated worktree branched from its default branch:
   - Confirm both `reusable-security-ci.yml` and `reusable-pr-review.yml` 40-char SHA pins point to an `agent-ci` commit that supports `zero_pii_binary_version` / `zero_pii_binary_sha256` (update both SHA pins together when bumping).
   - Set under `jobs.security.with`:
     ```yaml
       zero_pii_binary_version: 'vX.Y.Z'
       zero_pii_binary_sha256: '<64-char-lowercase-hex>'
     ```
   - Validate YAML syntax, `GHA-SEC-01` invariants (`permissions: {}`, 40-char SHA pins, no new `run:` shell interpolations), and Zero-PII on `git diff`.
   - Commit via `bot-gh`, push via owner `gh` credential helper (workflow push exception), and open the PR via `bot-gh pr create` referencing the release URL and SHA-256.
3. Bookmark all open PRs awaiting review (all touch `CODEOWNERS`-protected `.github/workflows/` paths).

## Step 6 — Verify Live CI & Review

For every opened PR (`agent-ci` and each consumer repo):
1. Wait for `security / Stage 1 Security Scan`, required repo CI checks, and `review / AI PR Code Review` to finish.
2. Confirm `Stage 1 Security Scan` logs show the new `zero_pii_binary_sha256` input and pass with zero findings across `zizmor`, `zero-pii`, `gitleaks`, and `semgrep`.
3. Confirm `review / AI PR Code Review` reports 0 blocking findings and applies `review:needs-human` (expected for `.github/workflows/`).
4. Record the `Stage 1 Security Scan` duration vs. the prior baseline.

## Step 7 — Post-Merge Cleanup

After the human owner approves each PR (triggering `Sync Human Approval (Fast-Path)` and fast-track merge):
1. Verify each PR is `MERGED` and post-merge `main` workflows pass.
2. Retire any engineer subagents, remove isolated worktrees, fast-forward local default branches, delete merged local feature branches, and remove merged PR bookmarks.

## Rollback & Troubleshooting

- **Rollback a single caller or all callers:** Revert the PR (restores the prior pinned version + SHA-256), OR remove **both** `zero_pii_binary_version` and `zero_pii_binary_sha256` together to fall back cleanly to compiling via `go run`.
- **SHA-256 mismatch error in CI:** Never disable verification or edit the checksum blindly. Re-check `SHA256SUMS` and the GitHub release asset digest; if a release was corrupted or clobbered, cut a new patch version (`zero-pii-vX.Y.(Z+1)`).
- **HTTP 403 on `workflow_dispatch`:** Expected for Engineer GitHub App tokens lacking `actions: write`; dispatch with the signed-in owner `gh` CLI instead.
- **Non-Linux or non-X64 runners:** `actions/zero-pii/action.yml` automatically logs a notice and falls back to `go run` when `runner.os != 'Linux'` or `runner.arch != 'X64'`.
- **Partial inputs error:** Supplying only `binary-version` or only `binary-sha256` fails closed immediately (even in `advisory` enforcement mode).
