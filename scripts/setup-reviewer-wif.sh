#!/usr/bin/env bash
set -euo pipefail

# One-time / idempotent keyless Workload Identity Federation (WIF) setup for
# the shared Vertex-only PR Code Review Service Account across an explicit
# allowlist of GitHub repositories.
#
# Grants ONLY `roles/aiplatform.user` and `roles/serviceusage.serviceUsageConsumer`.

usage() {
  cat <<'EOF'
Usage: setup-reviewer-wif.sh --project <gcp-project> --repos <o1/r1,o2/r2> [options]

Options:
  --project <id>     GCP project ID holding the shared Vertex AI WIF pool (or $GCP_PROJECT_ID)
  --repos <csv>      Comma-separated owner/repo allowlist (repeatable, or $GITHUB_REPOS)
  --pool <id>        Workload Identity Pool ID (default: github-actions-pool)
  --provider <id>    OIDC provider ID (default: github-pr-oidc)
  --sa-name <name>   Service Account name (default: pr-reviewer)
  --set-vars         Also set GCP_PROJECT_ID / WIF_* repo variables via gh CLI
  -h, --help         Show help
EOF
}

PROJECT_ID="${GCP_PROJECT_ID:-}"
POOL_ID="${WIF_POOL_ID:-github-actions-pool}"
PROVIDER_ID="${WIF_PROVIDER_ID:-github-pr-oidc}"
SA_NAME="${WIF_SA_NAME:-pr-reviewer}"
REPOS_RAW="${GITHUB_REPOS:-}"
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
  echo "Error: --project (or GCP_PROJECT_ID) is required." >&2
  exit 2
fi

if [[ -z "${REPOS_RAW}" ]]; then
  echo "Error: --repos <owner/repo,...> (or GITHUB_REPOS) is required." >&2
  exit 2
fi

REPOS=()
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

if [[ "${#REPOS[@]}" -eq 0 ]]; then
  echo "Error: at least one repository must be specified." >&2
  exit 2
fi

REVIEWER_SA="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud config set project "${PROJECT_ID}" >/dev/null
PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"

echo "==> Ensuring IAM Credentials, STS, and Vertex AI APIs are enabled in ${PROJECT_ID}"
gcloud services enable iamcredentials.googleapis.com sts.googleapis.com aiplatform.googleapis.com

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

if [[ "${#REPOS[@]}" -eq 1 ]]; then
  CEL_CONDITION="assertion.repository == '${REPOS[0]}'"
else
  quoted_list=""
  for r in "${REPOS[@]}"; do
    if [[ -n "${quoted_list}" ]]; then
      quoted_list="${quoted_list},'${r}'"
    else
      quoted_list="'${r}'"
    fi
  done
  CEL_CONDITION="assertion.repository in [${quoted_list}]"
fi

echo "==> OIDC attribute condition: ${CEL_CONDITION}"
if gcloud iam workload-identity-pools providers describe "${PROVIDER_ID}" \
  --location="global" \
  --workload-identity-pool="${POOL_ID}" >/dev/null 2>&1; then
  gcloud iam workload-identity-pools providers update-oidc "${PROVIDER_ID}" \
    --location="global" \
    --workload-identity-pool="${POOL_ID}" \
    --attribute-condition="${CEL_CONDITION}" >/dev/null
else
  gcloud iam workload-identity-pools providers create-oidc "${PROVIDER_ID}" \
    --location="global" \
    --workload-identity-pool="${POOL_ID}" \
    --display-name="GitHub PR Reviewer OIDC" \
    --issuer-uri="https://token.actions.githubusercontent.com" \
    --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref,attribute.event_name=assertion.event_name" \
    --attribute-condition="${CEL_CONDITION}"
fi

WIF_REVIEWER_PROVIDER="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/providers/${PROVIDER_ID}"

for repo in "${REPOS[@]}"; do
  echo "==> Binding roles/iam.workloadIdentityUser for ${repo}"
  gcloud iam service-accounts add-iam-policy-binding "${REVIEWER_SA}" \
    --role="roles/iam.workloadIdentityUser" \
    --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/attribute.repository/${repo}" \
    --quiet >/dev/null
done

echo ""
echo "WIF_REVIEWER_PROVIDER=${WIF_REVIEWER_PROVIDER}"
echo "WIF_REVIEWER_SERVICE_ACCOUNT=${REVIEWER_SA}"
echo ""

if [[ "${SET_VARS}" == "true" ]]; then
  if ! command -v gh >/dev/null 2>&1 || ! gh auth status >/dev/null 2>&1; then
    echo "Warning: --set-vars requested, but authenticated gh CLI is unavailable." >&2
    exit 1
  fi
  for repo in "${REPOS[@]}"; do
    gh variable set GCP_PROJECT_ID --repo "${repo}" --body "${PROJECT_ID}"
    gh variable set WIF_REVIEWER_PROVIDER --repo "${repo}" --body "${WIF_REVIEWER_PROVIDER}"
    gh variable set WIF_REVIEWER_SERVICE_ACCOUNT --repo "${repo}" --body "${REVIEWER_SA}"
    echo "Configured WIF variables on ${repo}."
  done
else
  echo "Run for each onboarded repository (or pass --set-vars):"
  for repo in "${REPOS[@]}"; do
    echo "  gh variable set GCP_PROJECT_ID --repo ${repo} --body '${PROJECT_ID}'"
    echo "  gh variable set WIF_REVIEWER_PROVIDER --repo ${repo} --body '${WIF_REVIEWER_PROVIDER}'"
    echo "  gh variable set WIF_REVIEWER_SERVICE_ACCOUNT --repo ${repo} --body '${REVIEWER_SA}'"
  done
fi
