#!/usr/bin/env bash
set -euo pipefail

# Idempotent repository onboarding helper for agent-ci:
#   1. Sets GitHub repository variables (WIF + GitHub App IDs)
#   2. Ensures standard review/workflow labels exist on the repo
#   3. Optionally applies the default-branch ruleset via setup-branch-ruleset.sh
#   4. Prints a checklist of secrets and thin workflow files to add

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
Usage: onboard-repo.sh --repo <owner/repo> [options]

Options:
  --repo <owner/repo>              Target repository (required unless inside a GitHub clone)
  --project <gcp-project>          Sets REVIEWER_GCP_PROJECT_ID variable (leaves GCP_PROJECT_ID untouched)
  --wif-provider <resource>        Sets WIF_REVIEWER_PROVIDER variable
  --wif-sa <email>                 Sets WIF_REVIEWER_SERVICE_ACCOUNT variable
  --wif-agent-sa <email>           Sets WIF_AGENT_SERVICE_ACCOUNT variable
  --reviewer-key-secret <ref>      Sets REVIEWER_KEY_GCP_SECRET variable (e.g. project/reviewer-gh-app-private-key)
  --agent-key-secret <ref>         Sets AGENT_KEY_GCP_SECRET variable (e.g. project/agent-gh-app-private-key)
  --reviewer-app-id <id>           Sets REVIEWER_GH_APP_ID variable
  --agent-app-id <id>              Sets AGENT_GH_APP_ID variable (for fast-track merge)
  --human-logins <csv>             Sets HUMAN_REVIEWER_LOGINS variable (optional override)
  --apply-ruleset                  Run setup-branch-ruleset.sh on the repo
  --ruleset-config <path>          Optional .github/review-agent.yml path for required checks
  -h, --help                       Show help
EOF
}

GITHUB_REPO=""
REVIEWER_GCP_PROJECT_ID=""
WIF_PROVIDER=""
WIF_SA=""
WIF_AGENT_SA=""
REVIEWER_KEY_SECRET=""
AGENT_KEY_SECRET=""
REVIEWER_APP_ID=""
AGENT_APP_ID=""
HUMAN_LOGINS=""
APPLY_RULESET="false"
RULESET_CONFIG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      GITHUB_REPO="${2:?--repo requires a value}"
      shift 2
      ;;
    --project)
      REVIEWER_GCP_PROJECT_ID="${2:?--project requires a value}"
      shift 2
      ;;
    --wif-provider)
      WIF_PROVIDER="${2:?--wif-provider requires a value}"
      shift 2
      ;;
    --wif-sa)
      WIF_SA="${2:?--wif-sa requires a value}"
      shift 2
      ;;
    --wif-agent-sa)
      WIF_AGENT_SA="${2:?--wif-agent-sa requires a value}"
      shift 2
      ;;
    --reviewer-key-secret)
      REVIEWER_KEY_SECRET="${2:?--reviewer-key-secret requires a value}"
      shift 2
      ;;
    --agent-key-secret)
      AGENT_KEY_SECRET="${2:?--agent-key-secret requires a value}"
      shift 2
      ;;
    --reviewer-app-id)
      REVIEWER_APP_ID="${2:?--reviewer-app-id requires a value}"
      shift 2
      ;;
    --agent-app-id)
      AGENT_APP_ID="${2:?--agent-app-id requires a value}"
      shift 2
      ;;
    --human-logins)
      HUMAN_LOGINS="${2:?--human-logins requires a value}"
      shift 2
      ;;
    --apply-ruleset)
      APPLY_RULESET="true"
      shift
      ;;
    --ruleset-config)
      RULESET_CONFIG="${2:?--ruleset-config requires a value}"
      shift 2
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

if [[ -z "${GITHUB_REPO}" ]]; then
  origin_url="$(git remote get-url origin 2>/dev/null || true)"
  if [[ -n "${origin_url}" ]]; then
    GITHUB_REPO="$(python3 -c '
import re, sys
s = sys.argv[1].strip()
m = re.search(r"github\.com[:/]([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?/?$", s)
print(m.group(1) if m else "")
' "${origin_url}")"
  fi
fi

if [[ -z "${GITHUB_REPO}" || ! "${GITHUB_REPO}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "Error: --repo <owner/repo> is required." >&2
  exit 2
fi

if ! command -v gh >/dev/null 2>&1 || ! gh auth status >/dev/null 2>&1; then
  echo "Error: authenticated gh CLI is required." >&2
  exit 1
fi

set_var_if_present() {
  local name="$1"
  local val="$2"
  if [[ -n "${val}" ]]; then
    echo "==> Setting repo variable ${name} on ${GITHUB_REPO}"
    gh variable set "${name}" --repo "${GITHUB_REPO}" --body "${val}"
  fi
}

set_var_if_present "REVIEWER_GCP_PROJECT_ID" "${REVIEWER_GCP_PROJECT_ID}"
set_var_if_present "WIF_REVIEWER_PROVIDER" "${WIF_PROVIDER}"
set_var_if_present "WIF_REVIEWER_SERVICE_ACCOUNT" "${WIF_SA}"
set_var_if_present "WIF_AGENT_SERVICE_ACCOUNT" "${WIF_AGENT_SA}"
set_var_if_present "REVIEWER_KEY_GCP_SECRET" "${REVIEWER_KEY_SECRET}"
set_var_if_present "AGENT_KEY_GCP_SECRET" "${AGENT_KEY_SECRET}"
set_var_if_present "REVIEWER_GH_APP_ID" "${REVIEWER_APP_ID}"
set_var_if_present "AGENT_GH_APP_ID" "${AGENT_APP_ID}"
set_var_if_present "HUMAN_REVIEWER_LOGINS" "${HUMAN_LOGINS}"

echo "==> Ensuring standard agent-ci workflow labels exist on ${GITHUB_REPO}"
ensure_label() {
  local name="$1"
  local color="$2"
  local desc="$3"
  gh label create "${name}" --repo "${GITHUB_REPO}" --color "${color}" --description "${desc}" --force >/dev/null
}

ensure_label "agent:ready" "0E8A16" "Task ready for autonomous engineer execution"
ensure_label "agent:in-progress" "1D76DB" "Task actively being worked by engineer agent"
ensure_label "agent:in-review" "FBCA04" "Linked PR awaiting review or merge"
ensure_label "review:needs-human" "D93F0B" "Medium/high-risk PR or dispute requiring human review"
ensure_label "review:human-approved" "0E8A16" "Human reviewer approved PR"
ensure_label "risk:low" "C2E0C6" "Deterministic PR risk score < threshold"
ensure_label "risk:medium" "FEF2C0" "Deterministic PR risk score at/above threshold"
ensure_label "risk:high" "F9D0C4" "Deterministic PR risk score high or sensitive path touched"
ensure_label "auto-merge" "5319E7" "Eligible for zero-LLM fast-track squash merge"

if [[ "${APPLY_RULESET}" == "true" ]]; then
  ruleset_args=(--repo "${GITHUB_REPO}")
  if [[ -n "${REVIEWER_APP_ID}" ]]; then
    ruleset_args+=(--reviewer-app-id "${REVIEWER_APP_ID}")
  fi
  if [[ -n "${RULESET_CONFIG}" ]]; then
    ruleset_args+=(--config "${RULESET_CONFIG}")
  fi
  "${SCRIPT_DIR}/setup-branch-ruleset.sh" "${ruleset_args[@]}"
fi

cat <<EOF

==> Repository ${GITHUB_REPO} variables and labels updated.
Remaining manual / secret steps:
  1. Ensure your Reviewer & Engineer GitHub Apps are installed on ${GITHUB_REPO}.
  2. GitHub App keys:
     - Using GCP Secret Manager (recommended — no per-repo PEM secrets needed):
       Confirm WIF_AGENT_SERVICE_ACCOUNT, REVIEWER_KEY_GCP_SECRET, and AGENT_KEY_GCP_SECRET are set above,
       and that ${GITHUB_REPO} is allowed by your GCP WIF provider.
     - Or using GitHub repo secrets instead of Secret Manager:
       gh secret set REVIEWER_GH_APP_PRIVATE_KEY --repo ${GITHUB_REPO} < path/to/reviewer.pem
       gh secret set AGENT_GH_APP_PRIVATE_KEY --repo ${GITHUB_REPO} < path/to/engineer.pem
     (Optional for zero-pii digests):
       gh secret set ZERO_PII_BLOCKED_DIGESTS --repo ${GITHUB_REPO} --body '...'
       gh secret set ZERO_PII_SALT --repo ${GITHUB_REPO} --body '...'
  3. Add repo configuration & thin caller workflows (see examples/ in agent-ci):
       - .github/review-agent.yml
       - .github/workflows/pr-pipeline.yml
       - .github/workflows/harvest-review-criteria.yml
       - .github/workflows/issue-spec-gate.yml
       - .github/ISSUE_TEMPLATE/agent-task.md
       - .github/CODEOWNERS
       - AGENTS.md
EOF
