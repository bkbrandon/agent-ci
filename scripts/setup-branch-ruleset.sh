#!/usr/bin/env bash
set -euo pipefail

# Idempotent GitHub Repository Ruleset & Auto-Merge setup for `~DEFAULT_BRANCH`.
# Requires an authenticated `gh` CLI with repository admin permissions and
# GitHub plan support for repository rulesets on the target repo visibility.

usage() {
  cat <<'EOF'
Usage: setup-branch-ruleset.sh --repo <owner/repo> [options]

Options:
  --repo <owner/repo>          Target repository (or $GITHUB_REPO / git origin)
  --reviewer-app-id <id>       GitHub App ID for pinning `code-review-agent` check
  --required-check <context>   Required CI status check context (repeatable)
  --config <path>              Read `required_checks` from a review-agent.yml file
  --name <ruleset-name>        Ruleset display name
  -h, --help                   Show help
EOF
}

GITHUB_REPO="${GITHUB_REPO:-}"
REVIEWER_APP_ID="${REVIEWER_APP_ID:-}"
RULESET_NAME="${RULESET_NAME:-Protect default branch (CI + Code Review Agent + CODEOWNERS)}"
CONFIG_PATH=""
REQUIRED_CHECKS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      GITHUB_REPO="${2:?--repo requires a value}"
      shift 2
      ;;
    --reviewer-app-id)
      REVIEWER_APP_ID="${2:?--reviewer-app-id requires a value}"
      shift 2
      ;;
    --required-check)
      REQUIRED_CHECKS+=("${2:?--required-check requires a value}")
      shift 2
      ;;
    --config)
      CONFIG_PATH="${2:?--config requires a value}"
      shift 2
      ;;
    --name)
      RULESET_NAME="${2:?--name requires a value}"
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
  echo "Error: --repo <owner/repo> is required (or run inside a GitHub clone)." >&2
  exit 2
fi

if [[ -z "${REVIEWER_APP_ID}" ]]; then
  REVIEWER_APP_ID="$(gh variable get REVIEWER_GH_APP_ID --repo "${GITHUB_REPO}" 2>/dev/null || true)"
fi

if [[ -n "${CONFIG_PATH}" ]]; then
  if [[ ! -f "${CONFIG_PATH}" ]]; then
    echo "Error: config file not found: ${CONFIG_PATH}" >&2
    exit 2
  fi
  mapfile -t cfg_checks < <(python3 -c '
import sys
path = sys.argv[1]
try:
    import yaml
except ImportError:
    yaml = None

if yaml is not None:
    data = yaml.safe_load(open(path, "r", encoding="utf-8")) or {}
    checks = data.get("required_checks") or []
    for c in checks:
        if isinstance(c, str) and c.strip():
            print(c.strip())
else:
    in_checks = False
    for line in open(path, "r", encoding="utf-8"):
        raw = line.rstrip("\r\n")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_checks = stripped == "required_checks:"
        elif in_checks and stripped.startswith("- "):
            val = stripped[2:].strip().strip("\"\x27")
            if val:
                print(val)
' "${CONFIG_PATH}")
  for c in "${cfg_checks[@]+"${cfg_checks[@]}"}"; do
    REQUIRED_CHECKS+=("${c}")
  done
fi

echo "==> Enabling Auto-Merge, Squash-Merge, and automatic branch deletion on ${GITHUB_REPO}..."
gh api -X PATCH "repos/${GITHUB_REPO}" \
  -F allow_auto_merge=true \
  -F delete_branch_on_merge=true \
  -F allow_squash_merge=true >/dev/null

if [[ -n "${REVIEWER_APP_ID}" ]]; then
  if [[ ! "${REVIEWER_APP_ID}" =~ ^[0-9]+$ ]]; then
    echo "Error: --reviewer-app-id must be numeric (got '${REVIEWER_APP_ID}')." >&2
    exit 2
  fi
  AGENT_CHECK_OBJ=$(jq -n --argjson id "${REVIEWER_APP_ID}" '{context: "code-review-agent", integration_id: $id}')
else
  echo "WARNING: REVIEWER_APP_ID not provided; creating 'code-review-agent' check without integration_id pin."
  AGENT_CHECK_OBJ='{"context": "code-review-agent"}'
fi

DEDUP_CHECKS_JSON="$(printf '%s\n' "${REQUIRED_CHECKS[@]+"${REQUIRED_CHECKS[@]}"}" | jq -R . | jq -s '
  map(select(length > 0 and . != "code-review-agent"))
  | reduce .[] as $item ([]; if index($item) then . else . + [$item] end)
  | map({context: .})
')"

PAYLOAD=$(jq -n \
  --arg name "${RULESET_NAME}" \
  --argjson agent_check "${AGENT_CHECK_OBJ}" \
  --argjson extra_checks "${DEDUP_CHECKS_JSON}" \
  '{
    name: $name,
    target: "branch",
    enforcement: "active",
    bypass_actors: [
      {
        actor_id: 5,
        actor_type: "RepositoryRole",
        bypass_mode: "pull_request"
      }
    ],
    conditions: {
      ref_name: {
        include: ["~DEFAULT_BRANCH"],
        exclude: []
      }
    },
    rules: [
      { type: "deletion" },
      { type: "non_fast_forward" },
      { type: "required_linear_history" },
      {
        type: "pull_request",
        parameters: {
          allowed_merge_methods: ["squash"],
          dismiss_stale_reviews_on_push: true,
          require_code_owner_review: true,
          require_last_push_approval: false,
          required_approving_review_count: 0,
          required_review_thread_resolution: true
        }
      },
      {
        type: "required_status_checks",
        parameters: {
          do_not_enforce_on_create: false,
          strict_required_status_checks_policy: false,
          required_status_checks: ($extra_checks + [$agent_check])
        }
      }
    ]
  }')

EXISTING_ID="$(gh api "repos/${GITHUB_REPO}/rulesets" | jq -r --arg name "${RULESET_NAME}" '.[] | select(.name == $name) | .id' | head -n1 || true)"

if [[ -n "${EXISTING_ID}" ]]; then
  echo "==> Updating existing Ruleset ID ${EXISTING_ID}..."
  gh api -X PUT "repos/${GITHUB_REPO}/rulesets/${EXISTING_ID}" \
    --input - <<<"${PAYLOAD}" >/dev/null
else
  echo "==> Creating new Ruleset '${RULESET_NAME}'..."
  gh api -X POST "repos/${GITHUB_REPO}/rulesets" \
    --input - <<<"${PAYLOAD}" >/dev/null
fi

echo "==> Active ruleset summary for ${GITHUB_REPO} (~DEFAULT_BRANCH):"
gh api "repos/${GITHUB_REPO}/rulesets" --jq '.[] | {id, name, enforcement, target}'
