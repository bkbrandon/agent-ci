output "reviewer_gcp_project_id" {
  description = "GCP project ID hosting WIF and Vertex AI."
  value       = module.reviewer_wif.reviewer_gcp_project_id
}

output "wif_reviewer_pool_name" {
  description = "Full resource name of the GitHub Actions Workload Identity Pool."
  value       = module.reviewer_wif.wif_reviewer_pool_name
}

output "wif_reviewer_provider" {
  description = "Full resource name of the GitHub PR Reviewer OIDC provider."
  value       = module.reviewer_wif.wif_reviewer_provider
}

output "wif_reviewer_service_account" {
  description = "Email of the PR Reviewer service account."
  value       = module.reviewer_wif.wif_reviewer_service_account
}

output "wif_agent_service_account" {
  description = "Email of the Engineer App key accessor service account, or null when disabled."
  value       = module.reviewer_wif.wif_agent_service_account
}

output "reviewer_key_gcp_secret" {
  description = "Secret reference (<project>/<secret>) for the Reviewer GitHub App PEM, or null when disabled."
  value       = module.reviewer_wif.reviewer_key_gcp_secret
}

output "agent_key_gcp_secret" {
  description = "Secret reference (<project>/<secret>) for the Engineer GitHub App PEM, or null when disabled."
  value       = module.reviewer_wif.agent_key_gcp_secret
}

output "tofu_planner_service_account" {
  description = "Email of the Phase 3 read-only tofu-planner service account, or null when disabled."
  value       = module.reviewer_wif.tofu_planner_service_account
}

output "tofu_applier_service_account" {
  description = "Email of the Phase 3 env-gated tofu-applier service account, or null when disabled."
  value       = module.reviewer_wif.tofu_applier_service_account
}
