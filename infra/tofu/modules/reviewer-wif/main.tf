locals {
  allowed_repos = distinct([
    for repo in var.allowed_repos : trimspace(repo)
    if trimspace(repo) != ""
  ])

  base_apis = toset([
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
    "aiplatform.googleapis.com",
  ])

  enabled_apis = var.enable_secret_manager ? setunion(local.base_apis, toset(["secretmanager.googleapis.com"])) : local.base_apis

  reviewer_project_roles = toset([
    "roles/aiplatform.user",
    "roles/serviceusage.serviceUsageConsumer",
  ])

  tofu_planner_project_roles = toset([
    "roles/iam.securityReviewer",
    "roles/secretmanager.viewer",
    "roles/serviceusage.serviceUsageViewer",
  ])

  # Mirrors scripts/setup-reviewer-wif.sh CEL construction verbatim for zero-diff import.
  repo_condition = length(local.allowed_repos) == 1 ? (
    "assertion.repository == '${local.allowed_repos[0]}'"
    ) : length(local.allowed_repos) > 1 ? (
    "assertion.repository in [${join(",", [for r in local.allowed_repos : "'${r}'"])}]"
  ) : ""

  scope_condition = var.github_owner != "" && local.repo_condition != "" ? (
    "(assertion.repository_owner == '${var.github_owner}' || ${local.repo_condition})"
  ) : var.github_owner != "" ? "assertion.repository_owner == '${var.github_owner}'" : local.repo_condition

  pr_oidc_condition = var.restrict_workflow_repo != "" ? (
    "(${local.scope_condition}) && assertion.job_workflow_ref.startsWith('${var.restrict_workflow_repo}/.github/workflows/')"
  ) : local.scope_condition

  pr_oidc_attribute_mapping = {
    "google.subject"             = "assertion.sub"
    "attribute.repository"       = "assertion.repository"
    "attribute.repository_owner" = "assertion.repository_owner"
    "attribute.ref"              = "assertion.ref"
    "attribute.event_name"       = "assertion.event_name"
    "attribute.job_workflow_ref" = "assertion.job_workflow_ref"
  }

  # Static keys satisfy OpenTofu for_each plan-time requirements.
  wif_binding_keys = merge(
    var.github_owner != "" ? {
      "owner:${var.github_owner}" = "attribute.repository_owner/${var.github_owner}"
    } : {},
    {
      for repo in local.allowed_repos : "repo:${repo}" => "attribute.repository/${repo}"
    },
  )

  tofu_plan_condition  = "assertion.repository == '${var.tofu_ci_repo}' && assertion.event_name == 'pull_request'"
  tofu_apply_condition = "assertion.repository == '${var.tofu_ci_repo}' && assertion.ref == 'refs/heads/main' && assertion.environment == '${var.tofu_ci_environment}'"
}

# --- Enabled GCP APIs ---

resource "google_project_service" "apis" {
  for_each = local.enabled_apis

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# --- Workload Identity Pool & PR OIDC Provider ---

resource "google_iam_workload_identity_pool" "github_actions" {
  project                   = var.project_id
  workload_identity_pool_id = var.pool_id
  display_name              = "GitHub Actions Pool"

  depends_on = [
    google_project_service.apis["iamcredentials.googleapis.com"],
    google_project_service.apis["sts.googleapis.com"],
  ]
}

resource "google_iam_workload_identity_pool_provider" "github_pr_oidc" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github_actions.workload_identity_pool_id
  workload_identity_pool_provider_id = var.provider_id
  display_name                       = "GitHub PR Reviewer OIDC"

  attribute_mapping   = local.pr_oidc_attribute_mapping
  attribute_condition = local.pr_oidc_condition

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }

  lifecycle {
    precondition {
      condition     = length(local.allowed_repos) > 0 || var.github_owner != ""
      error_message = "At least one of allowed_repos or github_owner must be non-empty."
    }
  }
}

# --- PR Reviewer Service Account (Vertex AI Only by Default) ---

resource "google_service_account" "pr_reviewer" {
  project      = var.project_id
  account_id   = var.reviewer_sa_name
  display_name = "GitHub PR Code Review Agent (Vertex AI Only)"

  depends_on = [
    google_project_service.apis["iamcredentials.googleapis.com"],
  ]
}

resource "google_project_iam_member" "pr_reviewer_roles" {
  for_each = local.reviewer_project_roles

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.pr_reviewer.email}"
}

resource "google_service_account_iam_member" "pr_reviewer_wif" {
  for_each = local.wif_binding_keys

  service_account_id = google_service_account.pr_reviewer.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github_actions.name}/${each.value}"
}

# --- Optional Secret Manager Shells & Engineer Key Accessor SA ---

resource "google_service_account" "pr_agent" {
  count = var.enable_secret_manager ? 1 : 0

  project      = var.project_id
  account_id   = var.agent_sa_name
  display_name = "GitHub PR Engineer App Key Accessor (Secret Manager Only)"

  depends_on = [
    google_project_service.apis["iamcredentials.googleapis.com"],
  ]
}

resource "google_service_account_iam_member" "pr_agent_wif" {
  for_each = var.enable_secret_manager ? local.wif_binding_keys : {}

  service_account_id = google_service_account.pr_agent[0].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github_actions.name}/${each.value}"
}

resource "google_secret_manager_secret" "reviewer_gh_app_key" {
  count = var.enable_secret_manager ? 1 : 0

  project   = var.project_id
  secret_id = var.reviewer_secret_name

  replication {
    auto {}
  }

  lifecycle {
    prevent_destroy = true
  }

  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_iam_member" "reviewer_gh_app_key_accessor" {
  count = var.enable_secret_manager ? 1 : 0

  project   = var.project_id
  secret_id = google_secret_manager_secret.reviewer_gh_app_key[0].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.pr_reviewer.email}"
}

resource "google_secret_manager_secret" "agent_gh_app_key" {
  count = var.enable_secret_manager ? 1 : 0

  project   = var.project_id
  secret_id = var.agent_secret_name

  replication {
    auto {}
  }

  lifecycle {
    prevent_destroy = true
  }

  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_iam_member" "agent_gh_app_key_accessor" {
  count = var.enable_secret_manager ? 1 : 0

  project   = var.project_id
  secret_id = google_secret_manager_secret.agent_gh_app_key[0].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.pr_agent[0].email}"
}

# --- Phase 3 Opt-In Stub: CI-Managed OpenTofu Identities (0 resources when false) ---

resource "google_service_account" "tofu_planner" {
  count = var.enable_tofu_ci_wif ? 1 : 0

  project      = var.project_id
  account_id   = "tofu-planner"
  display_name = "OpenTofu CI Planner (Read-Only)"

  lifecycle {
    precondition {
      condition     = var.tofu_ci_repo != "" && var.tofu_ci_state_bucket != ""
      error_message = "tofu_ci_repo and tofu_ci_state_bucket must both be set when enable_tofu_ci_wif is true."
    }
  }
}

resource "google_project_iam_member" "tofu_planner_roles" {
  for_each = var.enable_tofu_ci_wif ? local.tofu_planner_project_roles : toset([])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.tofu_planner[0].email}"
}

resource "google_storage_bucket_iam_member" "tofu_planner_state" {
  count = var.enable_tofu_ci_wif ? 1 : 0

  bucket = var.tofu_ci_state_bucket
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.tofu_planner[0].email}"
}

# Dedicated OIDC provider omits attribute.repository so PR tokens cannot impersonate other SAs.
resource "google_iam_workload_identity_pool_provider" "github_tofu_plan_oidc" {
  count = var.enable_tofu_ci_wif ? 1 : 0

  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github_actions.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-tofu-plan-oidc"
  display_name                       = "GitHub OpenTofu Plan OIDC"

  attribute_mapping = {
    "google.subject"              = "assertion.sub"
    "attribute.event_name"        = "assertion.event_name"
    "attribute.tofu_plan_allowed" = "(${local.tofu_plan_condition}) ? 'true' : 'false'"
  }

  attribute_condition = local.tofu_plan_condition

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "tofu_planner_wif" {
  count = var.enable_tofu_ci_wif ? 1 : 0

  service_account_id = google_service_account.tofu_planner[0].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github_actions.name}/attribute.tofu_plan_allowed/true"
}

resource "google_service_account" "tofu_applier" {
  count = var.enable_tofu_ci_wif ? 1 : 0

  project      = var.project_id
  account_id   = "tofu-applier"
  display_name = "OpenTofu CI Applier (Env-Gated)"
}

resource "google_project_iam_member" "tofu_applier_roles" {
  for_each = var.enable_tofu_ci_wif ? toset(var.tofu_applier_project_roles) : toset([])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.tofu_applier[0].email}"
}

resource "google_storage_bucket_iam_member" "tofu_applier_state" {
  count = var.enable_tofu_ci_wif ? 1 : 0

  bucket = var.tofu_ci_state_bucket
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${google_service_account.tofu_applier[0].email}"
}

# Dedicated OIDC provider restricts apply tokens strictly to main + GitHub Environment.
resource "google_iam_workload_identity_pool_provider" "github_tofu_apply_oidc" {
  count = var.enable_tofu_ci_wif ? 1 : 0

  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github_actions.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-tofu-apply-oidc"
  display_name                       = "GitHub OpenTofu Apply OIDC"

  attribute_mapping = {
    "google.subject"               = "assertion.sub"
    "attribute.ref"                = "assertion.ref"
    "attribute.environment"        = "assertion.environment"
    "attribute.tofu_apply_allowed" = "(${local.tofu_apply_condition}) ? 'true' : 'false'"
  }

  attribute_condition = local.tofu_apply_condition

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "tofu_applier_wif" {
  count = var.enable_tofu_ci_wif ? 1 : 0

  service_account_id = google_service_account.tofu_applier[0].name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github_actions.name}/attribute.tofu_apply_allowed/true"
}
