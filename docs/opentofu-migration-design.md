# Cross-Repository OpenTofu & Cloud Run Migration Design Doc

**Status:** `Approved` | **Date:** 2027-01-02 | **Canonical Location:** `docs/opentofu-migration-design.md`  
**Repositories in Scope:** `bkbrandon/agent-ci`, `bkbrandon/workout-tracker`, `bkbrandon/pack11-ledger`

## 1. Executive Summary & Scope Boundary

Cloud Run runtime configuration (scaling, CPU/memory, timeouts, service accounts, secret mounts, IAM invokers, and env vars) is currently duplicated across GitHub Actions workflows and shell scripts (`^|^` env strings, `gcloud run deploy`, `gcloud run jobs deploy`). This causes drift (`workout-tracker/infra/deploy_api.sh` vs. `deploy-api.yml`), 3× duplicated deploy blocks in `pack11-ledger`, and avoidable `.github/workflows/*.yml` edits touching `CODEOWNERS`/bot boundaries.

This design unifies all three repositories on one control-plane model:
- **`bkbrandon/agent-ci` (Phase 0):** Shared `reviewer-wif` OpenTofu module replacing `scripts/setup-reviewer-wif.sh`, `zizmor`-clean `reusable-tofu-validate.yml`, and `criteria-packs/opentofu.yaml`.
- **`bkbrandon/workout-tracker` (Phase 1 — Pilot):** Promote `infra/tofu/modules/env/` to full Cloud Run spec/env/secret/IAM ownership, slim CI to `@sha256:<digest>` image-only updates, and delete `infra/deploy_api.sh`.
- **`bkbrandon/pack11-ledger` (Phase 2):** Adopt OpenTofu across **3 isolated states inside 1 GCP project** (`shared`, `staging`, `prod`), replacing `bootstrap.sh`, `setup-scheduler.sh`, `ar-cleanup-policy.json`, the alert-budget half of `setup-cost-guardrails.sh`, duplicated CI deploy blocks, and imperative `infra/Makefile` flags.

**In scope:** Moving manageable GCP and Cloud Run config into OpenTofu, switching app CI to direct immutable `@sha256:<digest>` image-only rollouts, Zero-PII Secret Manager boundaries, and reserving the state/tfvars/IAM contract for future CI-managed OpenTofu. **Out of scope (separate follow-ups):** Automated `tofu plan`/`tofu apply` execution in GitHub Actions (Phase 3) and Go/Firestore per-request runtime overrides.

## 2. 3-Tier Config Separation, Goals & Non-Goals

| Tier | Owner | What Lives Here |
| :--- | :--- | :--- |
| **Tier A — Infra Plumbing** | **OpenTofu** | Scaling (`min_instance_count = 0`), CPU/memory, timeouts, runtime SAs, IAM invoker bindings, KMS key IDs, Cloud Tasks, Cloud Scheduler targets/audiences, and Secret Manager mounts |
| **Tier B — App Defaults** | **Go Code + Optional `runtime_env_overrides`** | Operational defaults stay in Go; OpenTofu exposes `runtime_env_overrides = map(string)` (default `{}`) per env (`workout-tracker`: `ANTIGRAVITY_{AGENT_ID,MODEL,CHAT_MODEL,REVIEW_MODEL,DEEP_MODEL}` in [`config.go`](https://github.com/bkbrandon/workout-tracker/blob/main/api/internal/config/config.go#L115-L145); `pack11-ledger`: `MAX_AI_CALLS_PER_RUN=50`, `MAX_AI_OUTPUT_TOKENS=4096` in [`config.go`](https://github.com/bkbrandon/pack11-ledger/blob/main/internal/config/config.go#L76-L77)) |
| **Tier C — Sensitive / Zero-PII Env IDs** | **Secret Manager** | OpenTofu creates empty shells + per-secret `secretAccessor` bindings; values are uploaded out-of-band and mounted via `value_source.secret_key_ref` (never in git, `tfvars`, or `terraform.tfstate`) |

**Goals:** Single source of truth (zero config flags in CI/Makefiles/bash); Zero-PII public-repo safety; zero-downtime `tofu import` with a **0-destroy / 0-replace** plan gate; `min_instance_count = 0` everywhere; and narrowing app deployers from `roles/run.admin` to `roles/run.developer` (+ `roles/iam.serviceAccountUser` on the runtime SA).

**Non-Goals:** Running `tofu apply` in CI during Phases 0–2; adding Go/Firestore per-request model/cap override plumbing (stays in app layer outside this migration); managing Firebase Hosting, `firestore.rules`/`indexes.json`, Apps Script (`clasp`), Google Forms, or GitHub branch rulesets in OpenTofu; adopting Crossplane, Config Connector, or Pulumi; or splitting `pack11-ledger` into two GCP projects now.

## 3. Target Architecture & Responsibility Boundaries

```mermaid
flowchart LR
  subgraph Control["Control Plane: OpenTofu (Manual Now, CI in Phase 3)"]
    TF["infra/tofu/envs/*\n(OpenTofu >= 1.13.0)"]
    STATE[("GCS State Bucket\nIsolated prefix per env\n+ config/<env>.tfvars (SSE-Google)")]
    GCP["GCP Core Infra\n(APIs, IAM, WIF, KMS, Firestore,\nAR + cleanup, GCS, Monitoring,\nBudgets, Scheduler, Cloud Tasks)"]
    SECRETS["Secret Manager Shells\n(Values uploaded out-of-band)"]
    CR_SPEC["Cloud Run v2 Spec + IAM\n(Services & Jobs: CPU/mem, min=0,\ntimeout, Tier A env, overrides, secrets)"]
    TF --> STATE
    TF --> GCP
    TF --> SECRETS
    TF --> CR_SPEC
  end
  subgraph Release["Release Plane: GitHub Actions App CI"]
    BUILD["Build Go binary + image"]
    AR["Push :git-sha -> resolve @sha256:..."]
    UPDATE["Direct 100%-to-latest rollout\ngcloud run {services,jobs} update\n--image ...@sha256:..."]
    VERIFY["Smoke / E2E checks"]
    BUILD --> AR --> UPDATE --> VERIFY
  end
  UPDATE -. "Image only; preserves env/secrets/IAM" .-> CR_SPEC
  SECRETS -. "secret_key_ref (version: latest)" .-> CR_SPEC
```

| Concern | Owner | Notes |
| :--- | :--- | :--- |
| GCP APIs, IAM SAs, WIF pools/providers | **OpenTofu** | Separate deployer, runtime, and future tofu-CI SAs |
| KMS, Firestore DB + TTLs, GCS buckets | **OpenTofu** | `prevent_destroy = true` on stateful resources |
| Artifact Registry repos + cleanup policies | **OpenTofu** | Replaces `pack11-ledger/infra/ar-cleanup-policy.json` |
| Cloud Run v2 Service/Job specs + IAM | **OpenTofu** | Ignores `client`, `client_version`, and container `image` only |
| Cloud Run image rollout | **App CI** | Direct 100%-to-latest using immutable `@sha256:<digest>` |
| App defaults / per-request overrides | **Go / Firestore** | Optional `runtime_env_overrides` map in OpenTofu; per-request outside migration |
| Secret payloads & Zero-PII env IDs | **Secret Manager** | Uploaded out-of-band; shells + per-secret IAM in OpenTofu |
| Scheduler, Cloud Tasks, Monitoring, Alert Budgets | **OpenTofu** | Replaces `setup-scheduler.sh` & alert half of `setup-cost-guardrails.sh` |
| Native Spend Caps (`spendCap`) | **Residual script (temp)** | Until `hashicorp/terraform-provider-google#28575` ships |
| Firebase Hosting, rules/indexes; Apps Script/Forms | **App CI / setup scripts** | No OpenTofu provider (`workout-tracker` / `pack11-ledger`) |
| GitHub branch rulesets | **Admin script** | Avoids storing GitHub admin tokens in CI |

## 4. Shared OpenTofu Standards (CI-Managed Readiness Contract)

- **Toolchain & Lockfiles:** `required_version = ">= 1.13.0"`; pin `1.13.14` via `.opentofu-version` and CI inputs (upgrades `workout-tracker` off EOL `1.9.1`). Pin `hashicorp/google ~> 6.14`. Commit multi-platform `.terraform.lock.hcl` in every `envs/*/` via `tofu providers lock -platform=linux_amd64 -platform=darwin_arm64`.
- **Layout:** `infra/tofu/{.opentofu-version, bootstrap_state_bucket.sh, README.md, modules/<name>/, envs/<stack>/{main,variables,outputs}.tf, backend.hcl.example, terraform.tfvars.example, .terraform.lock.hcl}`.
- **Remote Backend & Encryption:** Use an empty `backend "gcs" {}` block (local `-backend-config=backend.hcl`; future CI passes bucket/prefix from GitHub Environment vars). Isolate state prefixes (`<repo>/shared`, `<repo>/staging`, `<repo>/prod`) with versioning, uniform bucket-level access, public access prevention, and **standard SSE-Google encryption** (safe because Tier C secrets live outside `tfstate`). Never share state between `staging` and `prod`.
- **Private `.tfvars` Contract:** Store each stack's non-public `terraform.tfvars` at `gs://<state-bucket>/config/<env>.tfvars`. Both operators and future CI pull this exact file (supporting complex HCL maps/lists like `envs/dns` and `runtime_env_overrides`) while keeping git Zero-PII and GitHub Environment vars minimal (`TOFU_STATE_BUCKET`, `TOFU_STATE_PREFIX`, `WIF_*`).
- **Rollout & `ignore_changes`:** CI resolves `:git-sha` to `@sha256:<digest>` and runs `gcloud run {services,jobs} update --image "${IMAGE_DIGEST}"` directly (100% to latest; never `:latest`, no traffic tags or revision suffixes). Emergency rollback: `gcloud run services update-traffic --to-revisions=<prev>=100`. Enforce `prevent_destroy = true` on KMS/Firestore/GCS, prefer `for_each`, and forbid `local-exec`.
  ```hcl
  # google_cloud_run_v2_service
  lifecycle {
    ignore_changes = [client, client_version, template[0].containers[0].image]
  }
  # google_cloud_run_v2_job
  lifecycle {
    ignore_changes = [client, client_version, template[0].template[0].containers[0].image]
  }
  ```

> [!WARNING]
> **HTTP `409 Revision already exists` Trap (`hashicorp/terraform-provider-google#17218` / `#14569`):** Never add `template[0].revision` to `ignore_changes`, and never pass `--revision-suffix` or inline `--tag` in CI `gcloud run services update` calls. Revisions are immutable; ignoring `revision` causes perpetual diffs or `409` errors on the next OpenTofu template change.

**Phase 3 CI Identity Stubs (`enable_tofu_ci_wif = false`):** Include opt-in stubs now so Phase 3 needs zero state surgery. App deployers never receive infra-admin roles.

| Service Account | GitHub OIDC Scope | Permissions | Purpose |
| :--- | :--- | :--- | :--- |
| `tofu-planner` | `pull_request` on repo | `roles/viewer`, `roles/iam.securityReviewer`, state bucket `roles/storage.objectUser` | Read-only PR `tofu plan` diffs |
| `tofu-applier` | `refs/heads/main` + Environment (`tofu-{staging,prod,shared}`) | Scoped stack infra-admin roles | Apply plans (auto `staging`; human approval `prod`/`shared`) |

## 5. Per-Repository Migration Blueprints

### 5.1 `bkbrandon/agent-ci` (Phase 0 — Shared WIF, Validator & Criteria)
- **Module (`infra/tofu/modules/reviewer-wif/` + `envs/shared/`):** Replaces [`scripts/setup-reviewer-wif.sh`](../scripts/setup-reviewer-wif.sh) (delete after verified import): APIs (`iamcredentials`, `sts`, `aiplatform`, optional `secretmanager`), `github-actions-pool` + `github-pr-oidc` (`assertion.job_workflow_ref.startsWith(...)`, parameterized `allowed_repos`/`github_owner`), `pr-reviewer` SA (`aiplatform.user`, `serviceUsageConsumer`), optional `enable_secret_manager` (`pr-agent` SA + `reviewer-gh-app-private-key` / `agent-gh-app-private-key` shells with per-secret `secretAccessor`), and `enable_tofu_ci_wif = false`.
- **Reusable Workflow (`.github/workflows/reusable-tofu-validate.yml`):** `zizmor`-clean, top-level `permissions: {}`, 40-char SHA pins, `persist-credentials: false`; runs `tofu fmt -check -diff -recursive`, `tofu init -backend=false -input=false` + `tofu validate` across `modules/*` and `envs/*`, and checks `linux_amd64` hashes in every `envs/*/.terraform.lock.hcl`.
- **Criteria Pack (`criteria-packs/opentofu.yaml`):** Aligns with [`criteria-packs/gcp-cloudrun.yaml`](../criteria-packs/gcp-cloudrun.yaml) and synced `infra-standards` skill—blocks `--set-env-vars`/`--update-env-vars`/`--memory`/`--cpu`/`--min-instances`/`--max-instances`/`--timeout`/`--service-account`/`--allow-unauthenticated`/`--revision-suffix` in app deploy workflows, blocks `template[0].revision` in `ignore_changes`, enforces `min_instance_count = 0`, pinned versions/lockfiles (`>= 1.13.0`), `prevent_destroy = true`, empty `backend "gcs" {}`, and zero secret/PII literals.

### 5.2 `bkbrandon/workout-tracker` (Phase 1 — Pilot)
Touches [`cloud_run.tf`](https://github.com/bkbrandon/workout-tracker/blob/main/infra/tofu/modules/env/cloud_run.tf), [`iam_and_wif.tf`](https://github.com/bkbrandon/workout-tracker/blob/main/infra/tofu/modules/env/iam_and_wif.tf), [`scheduler.tf`](https://github.com/bkbrandon/workout-tracker/blob/main/infra/tofu/modules/env/scheduler.tf), [`data_and_security.tf`](https://github.com/bkbrandon/workout-tracker/blob/main/infra/tofu/modules/env/data_and_security.tf), [`deploy-api.yml`](https://github.com/bkbrandon/workout-tracker/blob/main/.github/workflows/deploy-api.yml), [`tofu-ci.yml`](https://github.com/bkbrandon/workout-tracker/blob/main/.github/workflows/tofu-ci.yml); deletes [`infra/deploy_api.sh`](https://github.com/bkbrandon/workout-tracker/blob/main/infra/deploy_api.sh) after cutover.
- **Deterministic `SCHEDULER_AUDIENCE`:** Break the self-reference cycle (removing the two-pass `describe` → `update-env-vars` workaround) via `data.google_project.current.number` and `"https://${var.service_name}-${data.google_project.current.number}.${var.region}.run.app"`, keeping `var.scheduler_audience` as an optional override for legacy `*-uc.a.run.app` URLs.
- **Full Tier A env, overrides & secret mount:** Wire `GCP_PROJECT_ID`, `SCHEDULER_SERVICE_EMAIL`, `SCHEDULER_AUDIENCE`, `CLOUD_TASKS_{LOCATION,QUEUE,SERVICE_ACCOUNT_EMAIL}`, `ALLOWED_ORIGINS`, `APP_BASE_URL`, `KMS_KEY_NAME`, optional `GITHUB_APP_{ID,INSTALLATION_ID}`, dynamic `runtime_env_overrides = map(string)`, and `TELEMETRY_HASH_SALT` via `value_source.secret_key_ref` (`version = "latest"`). Verify enabled secret version `>= 1` exists in both envs before apply.
- **IAM & `ignore_changes`:** Add `google_cloud_run_v2_service_iam_member.public_invoker` (`allUsers` → `roles/run.invoker`, imported before apply); narrow `ignore_changes` to `[client, client_version, template[0].containers[0].image]`; downgrade deployer `roles/run.admin` → `roles/run.developer` (+ `serviceAccountUser`); add `enable_tofu_ci_wif = false`.
- **Go defaults (unchanged in `config.go`, omitted from CI/TF unless overridden):** `ANTIGRAVITY_AGENT_ID` (`antigravity-preview-09-2026`), `ANTIGRAVITY_MODEL` (`gemini-4-hydrogen`), `ANTIGRAVITY_CHAT_MODEL` (falls back to `ANTIGRAVITY_MODEL`), `ANTIGRAVITY_REVIEW_MODEL` (`gemini-4-neon`), `ANTIGRAVITY_DEEP_MODEL` (`gemini-4-carbon`).
- **CI & vars:** Slim `deploy-api.yml` to build → push `:<sha>` → resolve `@sha256:<digest>` → `gcloud run services update --image "${IMAGE_DIGEST}"`. Update `api_diff` skip check to resolve deployed git SHA via Artifact Registry digest→tag lookup (`gcloud artifacts docker images list-tags --filter="digest=..."`) instead of Cloud Run labels. Switch `tofu-ci.yml` to `reusable-tofu-validate.yml` (`1.13.14`). Retire `SCHEDULER_*`, `CLOUD_TASKS_*`, `KMS_KEY_NAME`, `ANTIGRAVITY_*`, `FEEDBACK_GH_APP_*`, `TELEMETRY_HASH_SALT_SECRET`; keep `GCP_{PROJECT_ID,REGION}`, `WIF_{PROVIDER,SERVICE_ACCOUNT}` (+ Watch/Reviewer/Vite vars).

### 5.3 `bkbrandon/pack11-ledger` (Phase 2 — 1 GCP Project, 3 Isolated States)
Touches [`internal/config/config.go`](https://github.com/bkbrandon/pack11-ledger/blob/main/internal/config/config.go), [`infra/Makefile`](https://github.com/bkbrandon/pack11-ledger/blob/main/infra/Makefile), [`deploy-staging.yml`](https://github.com/bkbrandon/pack11-ledger/blob/main/.github/workflows/deploy-staging.yml), [`deploy-prod.yml`](https://github.com/bkbrandon/pack11-ledger/blob/main/.github/workflows/deploy-prod.yml); deletes [`bootstrap.sh`](https://github.com/bkbrandon/pack11-ledger/blob/main/infra/bootstrap.sh), [`setup-scheduler.sh`](https://github.com/bkbrandon/pack11-ledger/blob/main/infra/setup-scheduler.sh), and [`ar-cleanup-policy.json`](https://github.com/bkbrandon/pack11-ledger/blob/main/infra/ar-cleanup-policy.json) after verified cutover; shrinks [`setup-cost-guardrails.sh`](https://github.com/bkbrandon/pack11-ledger/blob/main/infra/setup-cost-guardrails.sh) to temporary `infra/setup-spend-caps.sh`.
- **`modules/shared/` + `envs/shared/` (`pack11-ledger/shared`):** 12 APIs from `bootstrap.sh` + `secretmanager`, `billingbudgets`, `monitoring`; AR repo porting all 6 `cleanup_policies` verbatim (`pack11`/`buildcache` 7d keep 5/2; `release` `v*` 180d keep ≥5); `locks` bucket (`prevent_destroy = true`, uniform access, public access prevention); `pack11-runner` (`artifactregistry.writer`, `run.developer`, `run.invoker`, `serviceUsageConsumer`, self `serviceAccountTokenCreator`) and `pack11-scheduler` (`run.invoker`); hardened WIF `github-pool`/`github-provider` using `deploy_allowed` condition; `enable_tofu_ci_wif = false`; monitoring channels + `google_billing_budget.monthly` (alerts only). **Temporary script note:** Cloud Billing `spendCap.inputState = "CONFIGURED"` is blocked on `hashicorp/terraform-provider-google#28575`, so `infra/setup-spend-caps.sh` manages Vertex AI (`C7E2-9256-1C43`) and Cloud Run (`152E-C115-5142`) spend caps until provider support ships.
- **`modules/env/` + `envs/{staging,prod}/` (`pack11-ledger/{staging,prod}`):** Runtime SA (`aiplatform.user`, `run.developer`, `run.invoker`, `logWriter`, `serviceUsageConsumer`, bucket-scoped `storage.objectAdmin`, `pack11-runner` `serviceAccountUser`). **3 separate Secret Manager secrets per env** (~\$0.36/mo total; values out-of-band, per-secret IAM strictly scoped to that env's SA): `pack11-<env>-sheet-id` (`SHEET_ID`), `pack11-<env>-drive-root-folder-id` (`DRIVE_ROOT_FOLDER_ID`), `pack11-<env>-allowed-treasurers` (`ALLOWED_TREASURERS`). Add optional comma-separated **`EXTRA_ALLOWED_SA_EMAILS`** in `config.go` (merged into `AllowedTreasurers`) so staging machine SAs (`pack11-staging`, `pack11-runner`) are wired by OpenTofu without mixing into human treasurer secrets.
  - `google_cloud_run_v2_service.api`: `min=0`, `max=2`, `1` CPU, `512Mi`, `60s`; Tier A env (`ENV`, `GCP_{PROJECT,LOCATION}`, `LOCK_BUCKET`, `CLOUD_RUN_JOB_NAME`, `SCHEDULER_SA_EMAIL`, `READONLY_CHECK_SA_EMAIL`, optional `EXTRA_ALLOWED_SA_EMAILS`), `runtime_env_overrides`, 3 secret mounts, `ignore_changes`.
  - `google_cloud_run_v2_job.worker`: `command = ["/worker"]`, `max_retries = 0`, `1Gi`, `600s`; omits Go-defaulted `MAX_AI_{CALLS_PER_RUN,OUTPUT_TOKENS}`, `ignore_changes`.
  - `google_cloud_run_v2_job.e2e` (`count = var.enable_e2e_job ? 1 : 0`, staging only): `command = ["/e2e"]`, `max_retries = 0`, `1Gi`, `1200s`, deterministic `SERVICE_URL`, `ignore_changes`.
  - IAM (`pack11-scheduler` invoker, staging SA invoker, gated `enable_apps_script_ingress`) + Cloud Scheduler (`inbox-poll` `*/15 * * * *`, `monthly-audit` `0 8 1 * *`, `America/New_York`).
- **CI, Makefile & vars:** Replace all 3 `^|^` deploy blocks with `gcloud run {jobs,services} update --image "${IMAGE_DIGEST}"`; update `infra/Makefile` (`deploy-{staging,prod}` image-only; retire `setup-scheduler`/`setup-cost-guardrails` targets); keep `clasp`, `setup-apps-script.sh`, and `setup-expense-form.sh`. Retire `{STAGING,PROD}_{SHEET_ID,DRIVE_FOLDER_ID,SA_EMAIL}`, `ALLOWED_TREASURERS`, `LOCK_BUCKET`; keep `GCP_{PROJECT,REGION}`, `WIF_PROVIDER`, `GCP_SA_EMAIL`, optional `{STAGING,PROD}_SCRIPT_ID` (+ Reviewer vars).

## 6. Phased Rollout Plan (Zero-Downtime)

1. **Archival (`#34`):** Land this doc at `bkbrandon/agent-ci/docs/opentofu-migration-design.md` and link from consumer repos.
2. **Phase 0 — `agent-ci` (`#35`, `#36`):** Ship `reusable-tofu-validate.yml`, `criteria-packs/opentofu.yaml`, and `infra/tofu/modules/reviewer-wif/` + `envs/shared/`; verify `zero-pii scan`, `zizmor`, `pytest`, and `tofu validate`; import live reviewer WIF state (`agent-ci/shared`, `config/shared.tfvars`, 0 destroys); delete `scripts/setup-reviewer-wif.sh`.
3. **Phase 1 — `workout-tracker` pilot (`#555`):** Confirm `telemetry-hash-salt` versions exist; check live `status.url` vs. deterministic URL; update `modules/env/`, pin `1.13.14` + multi-platform lockfile, upload `config/{staging,prod}.tfvars`; import `public_invoker`, verify 0-destroy plan & apply Staging (`/health` + Scheduler smoke) then Prod; land digest-only `deploy-api.yml` (+ AR digest→tag `api_diff`), switch `tofu-ci.yml`, delete `infra/deploy_api.sh`, prune retired GitHub vars, update docs.
4. **Phase 2 — `pack11-ledger` (`#15`, `#16`):** Bootstrap state bucket; ship `EXTRA_ALLOWED_SA_EMAILS` with tests; create 6 Secret Manager shells + upload values out-of-band; author `modules/{shared,env}/` + `envs/{shared,staging,prod}/` + lockfiles + `config/*.tfvars`; import & apply `shared` → `staging` (run `full-e2e`) → `prod` (run read-only `prod-smoke`), all 0 destroys; switch CI + `infra/Makefile` to digest-only updates (verify on Staging push + next `v*` tag); delete `bootstrap.sh`, `setup-scheduler.sh`, `ar-cleanup-policy.json`; shrink to `setup-spend-caps.sh`; prune vars & update docs.
5. **Phase 3 — Separate Follow-Up (CI-Managed OpenTofu):** Flip `enable_tofu_ci_wif = true`; add `reusable-tofu-plan-apply.yml` (pulling `gs://<state-bucket>/config/<env>.tfvars`, PR plans via `tofu-planner`, auto `staging` / gated `prod`+`shared` applies via `tofu-applier`); add weekly `tofu plan -detailed-exitcode` drift-detection Issue job.

## 7. Risk Register & Rollback Plan

| Risk | Impact | Mitigation | Rollback |
| :--- | :--- | :--- | :--- |
| `409 Revision already exists` | Apply fails on config change | Never ignore `template[0].revision`; no `--revision-suffix`/`--tag` in CI | Remove `revision` from `ignore_changes` & re-apply |
| Missing `:latest` secret version | Revision fails startup | Pre-apply check: enabled version `>= 1` on all mounted secrets | `gcloud run services update-traffic --to-revisions=<prev>=100` |
| `SCHEDULER_AUDIENCE` mismatch | Scheduler HTTP `401`/`403` | Inspect live `status.url`; keep `var.scheduler_audience` override | Set override & re-apply |
| Accidental stateful destroy | Data loss / outage | Mandatory 0-destroy plan + `prevent_destroy` / `deletion_protection` | Abort pre-apply; restore versioned GCS state |
| Zero-PII leak into `tfstate` | IDs/emails in GCS state | Tier C values only in Secret Manager; TF stores secret ID + `latest` | Rotate/purge secret; restore clean state version |
| Apps Script ingress `403` | Sidebar `fetch()` blocked | Import `allUsers` binding into `enable_apps_script_ingress` first | Flip `enable_apps_script_ingress = true` & apply |
| WIF hardening locks out CI | Push deploy auth failure | Add `deploy_allowed` alongside legacy condition, verify, then prune | Restore legacy WIF binding & re-apply |

## 8. Settled Decisions (Approved 2027-01-02)

| # | Decision Area | Approved Choice |
| :--- | :--- | :--- |
| 1 | Repo & project scope | All 3 repos: `workout-tracker`, `pack11-ledger` (1 GCP project, 3 isolated states), `agent-ci` (`reviewer-wif`, validator, criteria) |
| 2 | Future CI OpenTofu model | GitHub Actions (`agent-ci` reusable) + GitHub Environments + private `gs://<state-bucket>/config/<env>.tfvars` |
| 3 | Tier B defaults & overrides | Go owns defaults; optional `runtime_env_overrides = map(string)` per env; per-request overrides stay in Go/Firestore outside migration |
| 4 | `pack11-ledger` Tier C secrets | 3 separate Secret Manager secrets/env (`sheet-id`, `drive-root-folder-id`, `allowed-treasurers`, ~\$0.36/mo) + `EXTRA_ALLOWED_SA_EMAILS` |
| 5 | Image reference strategy | Immutable `@sha256:<digest>`; `workout-tracker` `api_diff` uses AR digest→tag lookup (no Cloud Run label drift) |
| 6 | State encryption & WIF stubs | Standard SSE-Google (no secrets in `tfstate`) + opt-in `enable_tofu_ci_wif = false` stubs included now |
| 7 | Rollout strategy | Direct 100%-to-latest (`gcloud run {services,jobs} update --image <digest>`); rollback via `update-traffic` |
| 8 | Order, cleanup & archival | Phase 0 (`agent-ci`) → Phase 1 (`workout-tracker`) → Phase 2 (`pack11-ledger`); delete retired scripts upon cutover; archive here |

## 9. Tracked Issues

- **Archival:** [`bkbrandon/agent-ci#34`](https://github.com/bkbrandon/agent-ci/issues/34)
- **Phase 0a (`agent-ci` reusable validator + criteria pack):** [`bkbrandon/agent-ci#35`](https://github.com/bkbrandon/agent-ci/issues/35)
- **Phase 0b (`agent-ci` `reviewer-wif` module):** [`bkbrandon/agent-ci#36`](https://github.com/bkbrandon/agent-ci/issues/36)
- **Phase 1 (`workout-tracker` pilot):** [`bkbrandon/workout-tracker#555`](https://github.com/bkbrandon/workout-tracker/issues/555)
- **Phase 2a (`pack11-ledger` `EXTRA_ALLOWED_SA_EMAILS`):** [`bkbrandon/pack11-ledger#15`](https://github.com/bkbrandon/pack11-ledger/issues/15)
- **Phase 2b (`pack11-ledger` 3-stack OpenTofu + image-only CI):** [`bkbrandon/pack11-ledger#16`](https://github.com/bkbrandon/pack11-ledger/issues/16)
