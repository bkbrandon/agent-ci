#!/usr/bin/env bash
set -euo pipefail

# One-time idempotent GCS state bucket bootstrap for OpenTofu (standard SSE-Google encryption).
# Usage:
#   export GCP_PROJECT_ID="your-reviewer-gcp-project"
#   export GCP_REGION="us-east4"
#   ./infra/tofu/bootstrap_state_bucket.sh

PROJECT_ID="${GCP_PROJECT_ID:?Set GCP_PROJECT_ID}"
REGION="${GCP_REGION:-us-east4}"
BUCKET_NAME="${STATE_BUCKET_NAME:-${PROJECT_ID}-tofu-state}"

if [[ ! "${PROJECT_ID}" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
  echo "Error: invalid GCP_PROJECT_ID '${PROJECT_ID}'" >&2
  exit 1
fi
if [[ ! "${REGION}" =~ ^[a-z0-9-]+$ ]]; then
  echo "Error: invalid GCP_REGION '${REGION}'" >&2
  exit 1
fi
if [[ ! "${BUCKET_NAME}" =~ ^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$ ]]; then
  echo "Error: invalid STATE_BUCKET_NAME '${BUCKET_NAME}'" >&2
  exit 1
fi

echo "==> Ensuring Cloud Storage API is enabled on ${PROJECT_ID}"
gcloud services enable storage.googleapis.com --project="${PROJECT_ID}" --quiet >/dev/null

if gcloud storage buckets describe "gs://${BUCKET_NAME}" --project="${PROJECT_ID}" >/dev/null 2>&1; then
  echo "==> State bucket already exists: gs://${BUCKET_NAME}"
else
  echo "==> Creating SSE-Google state bucket: gs://${BUCKET_NAME} (${REGION})"
  gcloud storage buckets create "gs://${BUCKET_NAME}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --default-storage-class=STANDARD \
    --uniform-bucket-level-access \
    --public-access-prevention \
    --quiet
fi

echo "==> Enforcing UBLA, public access prevention, and object versioning on gs://${BUCKET_NAME}"
gcloud storage buckets update "gs://${BUCKET_NAME}" \
  --project="${PROJECT_ID}" \
  --uniform-bucket-level-access \
  --public-access-prevention \
  --versioning \
  --quiet

echo ""
echo "OpenTofu state bucket ready: gs://${BUCKET_NAME}"
echo "Configure infra/tofu/envs/shared/backend.hcl with:"
echo "  bucket = \"${BUCKET_NAME}\""
echo "  prefix = \"agent-ci/shared\""
echo "Upload private tfvars to:"
echo "  gs://${BUCKET_NAME}/config/shared.tfvars"
