# OpenTofu Infrastructure (`infra/tofu`)

Repo-agnostic OpenTofu configuration for the shared GitHub Actions PR Reviewer / Engineer App Workload Identity Federation (WIF) project.

## Toolchain & Layout

- **OpenTofu version:** pinned in `.opentofu-version` (`1.13.14`; module constraint `>= 1.13.0`)
- **Provider:** `hashicorp/google ~> 6.14` (multi-platform `.terraform.lock.hcl` covering `linux_amd64` and `darwin_arm64`)
- **Layout:**
  - `bootstrap_state_bucket.sh` — idempotent GCS state bucket setup (versioned, uniform bucket-level access, public access prevention, standard SSE-Google encryption)
  - `modules/reviewer-wif/` — reusable, repo-agnostic WIF + Vertex AI + optional Secret Manager module
  - `envs/shared/` — root stack with an empty `backend "gcs" {}` block

## Zero-PII & Private `tfvars` Contract

Never commit real GCP project IDs, GitHub owner/repo names, personal emails, state files, or secret payloads to git.

- Store non-public stack variables at:
  ```text
  gs://<state-bucket>/config/shared.tfvars
  ```
- Store secret payloads (GitHub App PEM private keys) **only** in Secret Manager via out-of-band `gcloud secrets versions add` — never in `tfvars` or `tfstate`.
- `infra/tofu/.gitignore` excludes `.terraform/`, `*.tfstate*`, `backend.hcl`, and `*.tfvars` (except `*.tfvars.example`).

## Bootstrap State Bucket

```bash
export GCP_PROJECT_ID="your-reviewer-gcp-project"
export GCP_REGION="us-east4"
# Optional override: export STATE_BUCKET_NAME="custom-state-bucket"
./infra/tofu/bootstrap_state_bucket.sh
```

Create local `backend.hcl` (git-ignored) and pull/upload private `shared.tfvars`:

```bash
cp infra/tofu/envs/shared/backend.hcl.example infra/tofu/envs/shared/backend.hcl
# Edit backend.hcl with your state bucket name, then upload private tfvars:
cp infra/tofu/envs/shared/terraform.tfvars.example /tmp/shared.tfvars
# Edit /tmp/shared.tfvars with real values, then:
gcloud storage cp /tmp/shared.tfvars "gs://<state-bucket>/config/shared.tfvars"
rm -f /tmp/shared.tfvars
```

Initialize the root stack:

```bash
gcloud storage cp "gs://<state-bucket>/config/shared.tfvars" infra/tofu/envs/shared/terraform.tfvars
tofu -chdir=infra/tofu/envs/shared init -backend-config=backend.hcl -lockfile=readonly
```

## Adopting an Existing Project (`scripts/setup-reviewer-wif.sh` Import Runbook)

Export placeholders for your existing project before running `tofu import`:

```bash
export PROJECT_ID="your-reviewer-gcp-project"
export PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
export POOL_ID="github-actions-pool"
export PROVIDER_ID="github-pr-oidc"
export REVIEWER_SA_NAME="pr-reviewer"
export AGENT_SA_NAME="pr-agent"
export REVIEWER_SECRET_NAME="reviewer-gh-app-private-key"
export AGENT_SECRET_NAME="agent-gh-app-private-key"
export REVIEWER_SA="${REVIEWER_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
export AGENT_SA="${AGENT_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
export POOL_NAME="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}"
```

### 1. Core APIs, Pool, Provider & `pr-reviewer` SA

```bash
tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_project_service.apis["iamcredentials.googleapis.com"]' \
  "${PROJECT_ID}/iamcredentials.googleapis.com"
tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_project_service.apis["sts.googleapis.com"]' \
  "${PROJECT_ID}/sts.googleapis.com"
tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_project_service.apis["aiplatform.googleapis.com"]' \
  "${PROJECT_ID}/aiplatform.googleapis.com"

tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_iam_workload_identity_pool.github_actions' \
  "projects/${PROJECT_ID}/locations/global/workloadIdentityPools/${POOL_ID}"
tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_iam_workload_identity_pool_provider.github_pr_oidc' \
  "projects/${PROJECT_ID}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}"

tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_service_account.pr_reviewer' \
  "projects/${PROJECT_ID}/serviceAccounts/${REVIEWER_SA}"

tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_project_iam_member.pr_reviewer_roles["roles/aiplatform.user"]' \
  "${PROJECT_ID} roles/aiplatform.user serviceAccount:${REVIEWER_SA}"
tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_project_iam_member.pr_reviewer_roles["roles/serviceusage.serviceUsageConsumer"]' \
  "${PROJECT_ID} roles/serviceusage.serviceUsageConsumer serviceAccount:${REVIEWER_SA}"
```

### 2. `pr-reviewer` WIF Bindings (match your `github_owner` / `allowed_repos` in `shared.tfvars`)

```bash
# If github_owner is set:
export GH_OWNER="example-org"
tofu -chdir=infra/tofu/envs/shared import \
  "module.reviewer_wif.google_service_account_iam_member.pr_reviewer_wif[\"owner:${GH_OWNER}\"]" \
  "projects/${PROJECT_ID}/serviceAccounts/${REVIEWER_SA} roles/iam.workloadIdentityUser principalSet://iam.googleapis.com/${POOL_NAME}/attribute.repository_owner/${GH_OWNER}"

# Repeat for each entry in allowed_repos:
export REPO="example-org/example-repo"
tofu -chdir=infra/tofu/envs/shared import \
  "module.reviewer_wif.google_service_account_iam_member.pr_reviewer_wif[\"repo:${REPO}\"]" \
  "projects/${PROJECT_ID}/serviceAccounts/${REVIEWER_SA} roles/iam.workloadIdentityUser principalSet://iam.googleapis.com/${POOL_NAME}/attribute.repository/${REPO}"
```

### 3. Optional Secret Manager Resources (when `enable_secret_manager = true`)

```bash
tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_project_service.apis["secretmanager.googleapis.com"]' \
  "${PROJECT_ID}/secretmanager.googleapis.com"

tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_service_account.pr_agent[0]' \
  "projects/${PROJECT_ID}/serviceAccounts/${AGENT_SA}"

# Repeat the owner/repo WIF imports for pr_agent_wif:
tofu -chdir=infra/tofu/envs/shared import \
  "module.reviewer_wif.google_service_account_iam_member.pr_agent_wif[\"repo:${REPO}\"]" \
  "projects/${PROJECT_ID}/serviceAccounts/${AGENT_SA} roles/iam.workloadIdentityUser principalSet://iam.googleapis.com/${POOL_NAME}/attribute.repository/${REPO}"

tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_secret_manager_secret.reviewer_gh_app_key[0]' \
  "projects/${PROJECT_ID}/secrets/${REVIEWER_SECRET_NAME}"
tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_secret_manager_secret_iam_member.reviewer_gh_app_key_accessor[0]' \
  "projects/${PROJECT_ID}/secrets/${REVIEWER_SECRET_NAME} roles/secretmanager.secretAccessor serviceAccount:${REVIEWER_SA}"

tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_secret_manager_secret.agent_gh_app_key[0]' \
  "projects/${PROJECT_ID}/secrets/${AGENT_SECRET_NAME}"
tofu -chdir=infra/tofu/envs/shared import \
  'module.reviewer_wif.google_secret_manager_secret_iam_member.agent_gh_app_key_accessor[0]' \
  "projects/${PROJECT_ID}/secrets/${AGENT_SECRET_NAME} roles/secretmanager.secretAccessor serviceAccount:${AGENT_SA}"
```

Upload or rotate PEM payloads out-of-band (never through OpenTofu):

```bash
gcloud secrets versions add "${REVIEWER_SECRET_NAME}" --project="${PROJECT_ID}" --data-file=/path/to/reviewer.pem
gcloud secrets versions add "${AGENT_SECRET_NAME}" --project="${PROJECT_ID}" --data-file=/path/to/agent.pem
```

### 4. Verify Zero-Destroy Plan Before Cutover

```bash
tofu -chdir=infra/tofu/envs/shared plan -var-file=terraform.tfvars
```

Confirm **0 destroys / 0 replaces** (and inspect any attribute diff on `github_pr_oidc`, such as `restrict_workflow_repo`). Only after live import verification succeeds should `scripts/setup-reviewer-wif.sh` be retired.

## Phase 3 CI-Managed OpenTofu Stub

`enable_tofu_ci_wif` defaults to `false` and creates **zero** resources. When flipped to `true` in Phase 3 (alongside `tofu_ci_state_bucket` and `tofu_ci_repo`), the module creates:

- `tofu-planner` SA with control-plane-only viewer roles (`roles/iam.securityReviewer`, `roles/secretmanager.viewer`, `roles/serviceusage.serviceUsageViewer`), read-only bucket `roles/storage.objectViewer` (use `tofu plan -lock=false` on PRs), and a dedicated `github-tofu-plan-oidc` provider restricted to `pull_request` events on `tofu_ci_repo`.
- `tofu-applier` SA with bucket `roles/storage.objectUser`, optional `tofu_applier_project_roles`, and a dedicated `github-tofu-apply-oidc` provider restricted to `refs/heads/main` and `tofu_ci_environment` (default `tofu-shared`).

## Local Validation

```bash
tofu fmt -check -diff -recursive infra/tofu
tofu -chdir=infra/tofu/modules/reviewer-wif init -backend=false -input=false
tofu -chdir=infra/tofu/modules/reviewer-wif validate
tofu -chdir=infra/tofu/envs/shared init -backend=false -input=false -lockfile=readonly
tofu -chdir=infra/tofu/envs/shared validate
bash -n infra/tofu/bootstrap_state_bucket.sh
```
