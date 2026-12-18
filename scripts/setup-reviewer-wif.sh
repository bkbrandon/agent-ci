#!/usr/bin/env bash
set -euo pipefail

# One-time / idempotent keyless Workload Identity Federation (WIF) setup for:
#   - `pr-reviewer`: Vertex AI + optional read-only access to the Reviewer GitHub App PEM secret
#   - `pr-agent` (when Secret Manager mode is enabled): optional read-only access to the Engineer GitHub App PEM secret
#
# Supports explicit repository allowlists (--repos) and/or GitHub owner allowlists (--owner),
# plus restricting WIF to agent-ci reusable workflows via `job_workflow_ref`.

usage() {
  cat <<'EOF'
Usage: setup-reviewer-wif.sh --project <gcp-project> (--repos <o1/r1,o2/r2> | --owner <gh-owner>) [options]

Options:
  --project <id>                  GCP project ID holding WIF + Vertex AI (or $REVIEWER_GCP_PROJECT_ID / $GCP_PROJECT_ID)
  --repos <csv>                   Comma-separated owner/repo allowlist (repeatable, or $GITHUB_REPOS)
  --owner <owner>                 GitHub owner/org allowlist (grants all repos under owner)
  --pool <id>                     Workload Identity Pool ID (default: github-actions-pool)
  --provider <id>                 OIDC provider ID (default: github-pr-oidc)
  --sa-name <name>                Reviewer Service Account name (default: pr-reviewer)
  --restrict-workflow-repo <slug> Require OIDC tokens to originate from <slug>/.github/workflows/
                                  (default: bkbrandon/agent-ci)
  --no-workflow-restriction       Disable the job_workflow_ref CEL restriction
  --enable-secret-manager         Provision pr-agent SA + GCP Secret Manager secrets for both PEMs
  --agent-sa-name <name>          Engineer Service Account name (default: pr-agent)
  --reviewer-secret-name <name>   Secret Manager secret ID for Reviewer PEM (default: reviewer-gh-app-private-key)
  --agent-secret-name <name>      Secret Manager secret ID for Engineer PEM (default: agent-gh-app-private-key)
  --reviewer-pem <path>           Upload Reviewer PEM file into Secret Manager (implies --enable-secret-manager)
  --agent-pem <path>              Upload Engineer PEM file into Secret Manager (implies --enable-secret-manager)
  --set-vars                      Also push REVIEWER_GCP_PROJECT_ID / WIF_* vars to listed --repos via gh CLI
  -h, --help                      Show help
EOF
}

PROJECT_ID="${REVIEWER_GCP_PROJECT_ID:-${GCP_PROJECT_ID:-}}"
POOL_ID="${WIF_POOL_ID:-github-actions-pool}"
PROVIDER_ID="${WIF_PROVIDER_ID:-github-pr-oidc}"
SA_NAME="${WIF_SA_NAME:-pr-reviewer}"
AGENT_SA_NAME="${WIF_AGENT_SA_NAME:-pr-agent}"
REVIEWER_SECRET_NAME="${REVIEWER_SECRET_NAME:-reviewer-gh-app-private-key}"
AGENT_SECRET_NAME="${AGENT_SECRET_NAME:-agent-gh-app-private-key}"
REPOS_RAW="${GITHUB_REPOS:-}"
GITHUB_OWNER="${GITHUB_OWNER:-}"
RESTRICT_WORKFLOW_REPO="${RESTRICT_WORKFLOW_REPO:-bkbrandon/agent-ci}"
ENABLE_SECRET_MANAGER="false"
REVIEWER_PEM_FILE=""
AGENT_PEM_FILE=""
SET_VARS="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project)
      PROJECT_ID="${2:?--project requires a value}"
      shift 2
      ;;
    --repos|--repo)
      if [[ -n "${REPOS_RAW}" ]]; then
        REPOS_RAW="${REPOS_RAW},${2:?$1 requires a value}"
      else
        REPOS_RAW="${2:?$1 requires a value}"
      fi
      shift 2
      ;;
    --owner)
      GITHUB_OWNER="${2:?--owner requires a value}"
      shift 2
      ;;
    --pool)
      POOL_ID="${2:?--pool requires a value}"
      shift 2
      ;;
    --provider)
      PROVIDER_ID="${2:?--provider requires a value}"
      shift 2
      ;;
    --sa-name)
      SA_NAME="${2:?--sa-name requires a value}"
      shift 2
      ;;
    --agent-sa-name)
      AGENT_SA_NAME="${2:?--agent-sa-name requires a value}"
      shift 2
      ;;
    --restrict-workflow-repo)
      RESTRICT_WORKFLOW_REPO="${2:?--restrict-workflow-repo requires a value}"
      shift 2
      ;;
    --no-workflow-restriction)
      RESTRICT_WORKFLOW_REPO=""
      shift
      ;;
    --enable-secret-manager)
      ENABLE_SECRET_MANAGER="true"
      shift
      ;;
    --reviewer-secret-name)
      REVIEWER_SECRET_NAME="${2:?--reviewer-secret-name requires a value}"
      shift 2
      ;;
    --agent-secret-name)
      AGENT_SECRET_NAME="${2:?--agent-secret-name requires a value}"
      shift 2
      ;;
    --reviewer-pem)
      REVIEWER_PEM_FILE="${2:?--reviewer-pem requires a value}"
      ENABLE_SECRET_MANAGER="true"
      shift 2
      ;;
    --agent-pem)
      AGENT_PEM_FILE="${2:?--agent-pem requires a value}"
      ENABLE_SECRET_MANAGER="true"
      shift 2
      ;;
    --set-vars)
      SET_VARS="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Error: --project (or REVIEWER_GCP_PROJECT_ID / GCP_PROJECT_ID) is required." >&2
  exit 2
fi

if [[ -n "${GITHUB_OWNER}" && ! "${GITHUB_OWNER}" =~ ^[A-Za-z0-9-]+$ ]]; then
  echo "Error: invalid --owner '${GITHUB_OWNER}' (expected GitHub user/org login)." >&2
  exit 2
fi

if [[ -n "${RESTRICT_WORKFLOW_REPO}" && ! "${RESTRICT_WORKFLOW_REPO}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "Error: invalid --restrict-workflow-repo '${RESTRICT_WORKFLOW_REPO}' (expected owner/repo)." >&2
  exit 2
fi

if [[ -n "${REVIEWER_PEM_FILE}" && ! -f "${REVIEWER_PEM_FILE}" ]]; then
  echo "Error: --reviewer-pem file not found: ${REVIEWER_PEM_FILE}" >&2
  exit 2
fi

if [[ -n "${AGENT_PEM_FILE}" && ! -f "${AGENT_PEM_FILE}" ]]; then
  echo "Error: --agent-pem file not found: ${AGENT_PEM_FILE}" >&2
  exit 2
fi

REPOS=()
if [[ -n "${REPOS_RAW}" ]]; then
  IFS=',' read -r -a _split_repos <<< "${REPOS_RAW}"
  for raw in "${_split_repos[@]}"; do
    repo="$(echo "${raw}" | xargs)"
    [[ -z "${repo}" ]] && continue
    if [[ ! "${repo}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
      echo "Error: invalid repository slug '${repo}' (expected owner/repo)." >&2
      exit 2
    fi
    dup="false"
    for existing in "${REPOS[@]+"${REPOS[@]}"}"; do
      if [[ "${existing}" == "${repo}" ]]; then
        dup="true"
        break
      fi
    done
    if [[ "${dup}" == "false" ]]; then
      REPOS+=("${repo}")
    fi
  done
fi

if [[ "${#REPOS[@]}" -eq 0 && -z "${GITHUB_OWNER}" ]]; then
  echo "Error: provide at least one of --repos <owner/repo,...> or --owner <gh-owner>." >&2
  exit 2
fi

REVIEWER_SA="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
AGENT_SA="${AGENT_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud config set project "${PROJECT_ID}" >/dev/null
PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"

APIS=(iamcredentials.googleapis.com sts.googleapis.com aiplatform.googleapis.com)
if [[ "${ENABLE_SECRET_MANAGER}" == "true" ]]; then
  APIS+=(secretmanager.googleapis.com)
fi
echo "==> Ensuring GCP APIs are enabled in ${PROJECT_ID}: ${APIS[*]}"
gcloud services enable "${APIS[@]}"

echo "==> Creating PR Reviewer Service Account (${REVIEWER_SA})"
gcloud iam service-accounts describe "${REVIEWER_SA}" >/dev/null 2>&1 || \
  gcloud iam service-accounts create "${SA_NAME}" \
    --display-name="GitHub PR Code Review Agent (Vertex AI Only)"

echo "==> Granting least-privilege Vertex AI roles to ${REVIEWER_SA}"
for ROLE in \
  "roles/aiplatform.user" \
  "roles/serviceusage.serviceUsageConsumer"
do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${REVIEWER_SA}" \
    --role="${ROLE}" \
    --quiet >/dev/null
done

echo "==> Ensuring Workload Identity Pool (${POOL_ID}) and PR OIDC Provider (${PROVIDER_ID})"
gcloud iam workload-identity-pools describe "${POOL_ID}" --location="global" >/dev/null 2>&1 || \
  gcloud iam workload-identity-pools create "${POOL_ID}" \
    --location="global" \
    --display-name="GitHub Actions Pool"

REPO_CONDITION=""
if [[ "${#REPOS[@]}" -eq 1 ]]; then
  REPO_CONDITION="assertion.repository == '${REPOS[0]}'"
elif [[ "${#REPOS[@]}" -gt 1 ]]; then
  quoted_list=""
  for r in "${REPOS[@]}"; do
    if [[ -n "${quoted_list}" ]]; then
      quoted_list="${quoted_list},'${r}'"
    else
      quoted_list="'${r}'"
    fi
  done
  REPO_CONDITION="assertion.repository in [${quoted_list}]"
fi

if [[ -n "${GITHUB_OWNER}" && -n "${REPO_CONDITION}" ]]; then
  SCOPE_CONDITION="(assertion.repository_owner == '${GITHUB_OWNER}' || ${REPO_CONDITION})"
elif [[ -n "${GITHUB_OWNER}" ]]; then
  SCOPE_CONDITION="assertion.repository_owner == '${GITHUB_OWNER}'"
else
  SCOPE_CONDITION="${REPO_CONDITION}"
fi

if [[ -n "${RESTRICT_WORKFLOW_REPO}" ]]; then
  CEL_CONDITION="(${SCOPE_CONDITION}) && assertion.job_workflow_ref.startsWith('${RESTRICT_WORKFLOW_REPO}/.github/workflows/')"
else
  CEL_CONDITION="${SCOPE_CONDITION}"
fi

ATTRIBUTE_MAPPING="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.repository_owner=assertion.repository_owner,attribute.ref=assertion.ref,attribute.event_name=assertion.event_name,attribute.job_workflow_ref=assertion.job_workflow_ref"

echo "==> OIDC attribute condition: ${CEL_CONDITION}"
if gcloud iam workload-identity-pools providers describe "${PROVIDER_ID}" \
  --location="global" \
  --workload-identity-pool="${POOL_ID}" >/dev/null 2>&1; then
  gcloud iam workload-identity-pools providers update-oidc "${PROVIDER_ID}" \
    --location="global" \
    --workload-identity-pool="${POOL_ID}" \
    --attribute-mapping="${ATTRIBUTE_MAPPING}" \
    --attribute-condition="${CEL_CONDITION}" >/dev/null
else
  gcloud iam workload-identity-pools providers create-oidc "${PROVIDER_ID}" \
    --location="global" \
    --workload-identity-pool="${POOL_ID}" \
    --display-name="GitHub PR Reviewer OIDC" \
    --issuer-uri="https://token.actions.githubusercontent.com" \
    --attribute-mapping="${ATTRIBUTE_MAPPING}" \
    --attribute-condition="${CEL_CONDITION}"
fi

WIF_REVIEWER_PROVIDER="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}"

bind_wif_sa() {
  local sa_email="$1"
  if [[ -n "${GITHUB_OWNER}" ]]; then
    echo "==> Binding roles/iam.workloadIdentityUser on ${sa_email} for owner ${GITHUB_OWNER}"
    gcloud iam service-accounts add-iam-policy-binding "${sa_email}" \
      --role="roles/iam.workloadIdentityUser" \
      --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/attribute.repository_owner/${GITHUB_OWNER}" \
      --quiet >/dev/null
  fi
  for repo in "${REPOS[@]+"${REPOS[@]}"}"; do
    echo "==> Binding roles/iam.workloadIdentityUser on ${sa_email} for ${repo}"
    gcloud iam service-accounts add-iam-policy-binding "${sa_email}" \
      --role="roles/iam.workloadIdentityUser" \
      --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/attribute.repository/${repo}" \
      --quiet >/dev/null
  done
}

bind_wif_sa "${REVIEWER_SA}"

REVIEWER_KEY_GCP_SECRET="${PROJECT_ID}/${REVIEWER_SECRET_NAME}"
AGENT_KEY_GCP_SECRET="${PROJECT_ID}/${AGENT_SECRET_NAME}"

if [[ "${ENABLE_SECRET_MANAGER}" == "true" ]]; then
  echo "==> Creating Engineer Secret Accessor Service Account (${AGENT_SA})"
  gcloud iam service-accounts describe "${AGENT_SA}" >/dev/null 2>&1 || \
    gcloud iam service-accounts create "${AGENT_SA_NAME}" \
      --display-name="GitHub PR Engineer App Key Accessor (Secret Manager Only)"

  bind_wif_sa "${AGENT_SA}"

  ensure_secret_with_binding() {
    local secret_name="$1"
    local accessor_sa="$2"
    local pem_file="$3"

    gcloud secrets describe "${secret_name}" --project="${PROJECT_ID}" >/dev/null 2>&1 || \
      gcloud secrets create "${secret_name}" \
        --project="${PROJECT_ID}" \
        --replication-policy="automatic" >/dev/null

    echo "==> Granting roles/secretmanager.secretAccessor on ${secret_name} to ${accessor_sa}"
    gcloud secrets add-iam-policy-binding "${secret_name}" \
      --project="${PROJECT_ID}" \
      --member="serviceAccount:${accessor_sa}" \
      --role="roles/secretmanager.secretAccessor" \
      --quiet >/dev/null

    if [[ -n "${pem_file}" ]]; then
      echo "==> Uploading new secret version for ${secret_name} from ${pem_file}"
      gcloud secrets versions add "${secret_name}" \
        --project="${PROJECT_ID}" \
        --data-file="${pem_file}" >/dev/null
    fi
  }

  ensure_secret_with_binding "${REVIEWER_SECRET_NAME}" "${REVIEWER_SA}" "${REVIEWER_PEM_FILE}"
  ensure_secret_with_binding "${AGENT_SECRET_NAME}" "${AGENT_SA}" "${AGENT_PEM_FILE}"
fi

echo ""
echo "REVIEWER_GCP_PROJECT_ID=${PROJECT_ID}"
echo "WIF_REVIEWER_PROVIDER=${WIF_REVIEWER_PROVIDER}"
echo "WIF_REVIEWER_SERVICE_ACCOUNT=${REVIEWER_SA}"
if [[ "${ENABLE_SECRET_MANAGER}" == "true" ]]; then
  echo "WIF_AGENT_SERVICE_ACCOUNT=${AGENT_SA}"
  echo "REVIEWER_KEY_GCP_SECRET=${REVIEWER_KEY_GCP_SECRET}"
  echo "AGENT_KEY_GCP_SECRET=${AGENT_KEY_GCP_SECRET}"
fi
echo ""

if [[ "${SET_VARS}" == "true" ]]; then
  if [[ "${#REPOS[@]}" -eq 0 ]]; then
    echo "Note: --set-vars only applies to repositories listed via --repos (none provided)."
    exit 0
  fi
  if ! command -v gh >/dev/null 2>&1 || ! gh auth status >/dev/null 2>&1; then
    echo "Warning: --set-vars requested, but authenticated gh CLI is unavailable." >&2
    exit 1
  fi
  for repo in "${REPOS[@]}"; do
    gh variable set REVIEWER_GCP_PROJECT_ID --repo "${repo}" --body "${PROJECT_ID}"
    gh variable set WIF_REVIEWER_PROVIDER --repo "${repo}" --body "${WIF_REVIEWER_PROVIDER}"
    gh variable set WIF_REVIEWER_SERVICE_ACCOUNT --repo "${repo}" --body "${REVIEWER_SA}"
    if [[ "${ENABLE_SECRET_MANAGER}" == "true" ]]; then
      gh variable set WIF_AGENT_SERVICE_ACCOUNT --repo "${repo}" --body "${AGENT_SA}"
      gh variable set REVIEWER_KEY_GCP_SECRET --repo "${repo}" --body "${REVIEWER_KEY_GCP_SECRET}"
      gh variable set AGENT_KEY_GCP_SECRET --repo "${repo}" --body "${AGENT_KEY_GCP_SECRET}"
    fi
    echo "Configured WIF variables on ${repo}."
  done
else
  if [[ "${#REPOS[@]}" -gt 0 ]]; then
    echo "Run for each onboarded repository (or pass --set-vars):"
    for repo in "${REPOS[@]}"; do
      echo "  gh variable set REVIEWER_GCP_PROJECT_ID --repo ${repo} --body '${PROJECT_ID}'"
      echo "  gh variable set WIF_REVIEWER_PROVIDER --repo ${repo} --body '${WIF_REVIEWER_PROVIDER}'"
      echo "  gh variable set WIF_REVIEWER_SERVICE_ACCOUNT --repo ${repo} --body '${REVIEWER_SA}'"
      if [[ "${ENABLE_SECRET_MANAGER}" == "true" ]]; then
        echo "  gh variable set WIF_AGENT_SERVICE_ACCOUNT --repo ${repo} --body '${AGENT_SA}'"
        echo "  gh variable set REVIEWER_KEY_GCP_SECRET --repo ${repo} --body '${REVIEWER_KEY_GCP_SECRET}'"
        echo "  gh variable set AGENT_KEY_GCP_SECRET --repo ${repo} --body '${AGENT_KEY_GCP_SECRET}'"
      fi
    done
  fi
fi
