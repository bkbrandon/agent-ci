output "reviewer_gcp_project_id" {
  description = "GCP project ID hosting WIF and Vertex AI."
  value       = var.project_id
}

output "wif_reviewer_pool_name" {
  description = "Full resource name of the GitHub Actions Workload Identity Pool."
  value       = google_iam_workload_identity_pool.github_actions.name
}

output "wif_reviewer_provider" {
  description = "Full resource name of the GitHub PR Reviewer OIDC provider (maps to WIF_REVIEWER_PROVIDER)."
  value       = google_iam_workload_identity_pool_provider.github_pr_oidc.name
}

output "wif_reviewer_service_account" {
  description = "Email of the PR Reviewer service account (maps to WIF_REVIEWER_SERVICE_ACCOUNT)."
  value       = google_service_account.pr_reviewer.email
}

output "wif_agent_service_account" {
  description = "Email of the Engineer App key accessor service account, or null when Secret Manager is disabled."
  value       = var.enable_secret_manager ? google_service_account.pr_agent[0].email : null
}

output "reviewer_key_gcp_secret" {
  description = "Secret reference (<project>/<secret>) for the Reviewer GitHub App PEM, or null when disabled."
  value       = var.enable_secret_manager ? "${var.project_id}/${google_secret_manager_secret.reviewer_gh_app_key[0].secret_id}" : null
}

output "agent_key_gcp_secret" {
  description = "Secret reference (<project>/<secret>) for the Engineer GitHub App PEM, or null when disabled."
  value       = var.enable_secret_manager ? "${var.project_id}/${google_secret_manager_secret.agent_gh_app_key[0].secret_id}" : null
}

output "tofu_planner_service_account" {
  description = "Email of the Phase 3 read-only tofu-planner service account, or null when enable_tofu_ci_wif is false."
  value       = var.enable_tofu_ci_wif ? google_service_account.tofu_planner[0].email : null
}

output "tofu_applier_service_account" {
  description = "Email of the Phase 3 env-gated tofu-applier service account, or null when enable_tofu_ci_wif is false."
  value       = var.enable_tofu_ci_wif ? google_service_account.tofu_applier[0].email : null
}
