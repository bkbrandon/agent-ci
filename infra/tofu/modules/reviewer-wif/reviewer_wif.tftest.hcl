mock_provider "google" {
  mock_resource "google_service_account" {
    defaults = {
      name  = "projects/example-reviewer-proj/serviceAccounts/pr-reviewer@example-reviewer-proj.iam.gserviceaccount.com"
      email = "pr-reviewer@example-reviewer-proj.iam.gserviceaccount.com"
    }
  }

  mock_resource "google_iam_workload_identity_pool" {
    defaults = {
      name = "projects/123456789012/locations/global/workloadIdentityPools/github-actions-pool"
    }
  }

  mock_resource "google_iam_workload_identity_pool_provider" {
    defaults = {
      name = "projects/123456789012/locations/global/workloadIdentityPools/github-actions-pool/providers/github-pr-oidc"
    }
  }
}

variables {
  project_id = "example-reviewer-proj"
  region     = "us-east4"
}

run "owner_only_default_minimal" {
  command = plan

  variables {
    github_owner           = "example-org"
    allowed_repos          = []
    restrict_workflow_repo = "example-org/agent-ci"
    enable_secret_manager  = false
    enable_tofu_ci_wif     = false
  }

  assert {
    condition     = !contains(keys(google_project_service.apis), "secretmanager.googleapis.com")
    error_message = "secretmanager.googleapis.com must be omitted when enable_secret_manager is false"
  }

  assert {
    condition     = length(google_service_account.pr_agent) == 0 && length(google_secret_manager_secret.reviewer_gh_app_key) == 0 && length(google_secret_manager_secret.agent_gh_app_key) == 0
    error_message = "pr-agent SA and Secret Manager shells must be omitted when enable_secret_manager is false"
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.github_pr_oidc.attribute_condition == "(assertion.repository_owner == 'example-org') && assertion.job_workflow_ref.startsWith('example-org/agent-ci/.github/workflows/')"
    error_message = "Unexpected owner-only CEL condition: ${google_iam_workload_identity_pool_provider.github_pr_oidc.attribute_condition}"
  }

  assert {
    condition     = length(google_service_account.tofu_planner) == 0 && length(google_service_account.tofu_applier) == 0 && length(google_iam_workload_identity_pool_provider.github_tofu_plan_oidc) == 0 && length(google_iam_workload_identity_pool_provider.github_tofu_apply_oidc) == 0
    error_message = "Phase 3 CI WIF resources must not exist when enable_tofu_ci_wif is false"
  }
}

run "repos_only_with_secret_manager" {
  command = plan

  variables {
    github_owner           = ""
    allowed_repos          = ["example-org/repo-a", "example-org/repo-b", "example-org/repo-a"]
    restrict_workflow_repo = "example-org/agent-ci"
    enable_secret_manager  = true
  }

  assert {
    condition     = contains(keys(google_project_service.apis), "secretmanager.googleapis.com")
    error_message = "secretmanager.googleapis.com must be enabled when enable_secret_manager is true"
  }

  assert {
    condition     = length(google_service_account.pr_agent) == 1 && length(google_secret_manager_secret_iam_member.reviewer_gh_app_key_accessor) == 1 && length(google_secret_manager_secret_iam_member.agent_gh_app_key_accessor) == 1
    error_message = "Secret Manager resources and per-secret IAM bindings must be created when enable_secret_manager is true"
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.github_pr_oidc.attribute_condition == "(assertion.repository in ['example-org/repo-a','example-org/repo-b']) && assertion.job_workflow_ref.startsWith('example-org/agent-ci/.github/workflows/')"
    error_message = "Unexpected deduplicated repos CEL condition: ${google_iam_workload_identity_pool_provider.github_pr_oidc.attribute_condition}"
  }

  assert {
    condition     = length(google_service_account_iam_member.pr_reviewer_wif) == 2 && length(google_service_account_iam_member.pr_agent_wif) == 2
    error_message = "Expected deduplicated WIF bindings for 2 unique repos"
  }
}

run "missing_owner_and_repos_fails" {
  command = plan

  variables {
    github_owner  = ""
    allowed_repos = []
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.github_pr_oidc,
  ]
}

run "tofu_ci_wif_requires_repo_and_bucket" {
  command = plan

  variables {
    github_owner       = "example-org"
    enable_tofu_ci_wif = true
  }

  expect_failures = [
    google_service_account.tofu_planner,
  ]
}

run "tofu_ci_wif_enabled_creates_isolated_providers" {
  command = plan

  variables {
    github_owner         = "example-org"
    enable_tofu_ci_wif   = true
    tofu_ci_repo         = "example-org/agent-ci"
    tofu_ci_state_bucket = "example-tofu-state"
  }

  assert {
    condition     = length(google_service_account.tofu_planner) == 1 && length(google_service_account.tofu_applier) == 1
    error_message = "Expected tofu-planner and tofu-applier SAs when enable_tofu_ci_wif is true"
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.github_tofu_plan_oidc[0].attribute_condition == "assertion.repository == 'example-org/agent-ci' && assertion.event_name == 'pull_request'"
    error_message = "Unexpected tofu plan OIDC condition"
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.github_tofu_apply_oidc[0].attribute_condition == "assertion.repository == 'example-org/agent-ci' && assertion.ref == 'refs/heads/main' && assertion.environment == 'tofu-shared'"
    error_message = "Unexpected tofu apply OIDC condition"
  }

  assert {
    condition     = google_storage_bucket_iam_member.tofu_planner_state[0].role == "roles/storage.objectViewer"
    error_message = "tofu_planner_state must be read-only (roles/storage.objectViewer), got ${google_storage_bucket_iam_member.tofu_planner_state[0].role}"
  }

  assert {
    condition     = toset(keys(google_project_iam_member.tofu_planner_roles)) == toset(["roles/iam.securityReviewer", "roles/secretmanager.viewer", "roles/serviceusage.serviceUsageViewer"])
    error_message = "tofu_planner_roles must contain strictly control-plane viewer roles (no broad roles/viewer)"
  }
}
