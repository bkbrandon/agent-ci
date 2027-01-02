variable "project_id" {
  description = "GCP project ID hosting the shared Workload Identity Pool, Vertex AI access, and optional Secret Manager shells."
  type        = string
}

variable "region" {
  description = "Default GCP region."
  type        = string
  default     = "us-east4"
}

variable "pool_id" {
  description = "Workload Identity Pool ID for GitHub Actions."
  type        = string
  default     = "github-actions-pool"
}

variable "provider_id" {
  description = "OIDC provider ID inside the Workload Identity Pool."
  type        = string
  default     = "github-pr-oidc"
}

variable "reviewer_sa_name" {
  description = "Account ID for the PR Reviewer service account."
  type        = string
  default     = "pr-reviewer"
}

variable "agent_sa_name" {
  description = "Account ID for the Engineer App key accessor service account."
  type        = string
  default     = "pr-agent"
}

variable "allowed_repos" {
  description = "Explicit owner/repo slugs allowed to exchange GitHub OIDC tokens."
  type        = list(string)
  default     = []
}

variable "github_owner" {
  description = "Optional GitHub user or organization login allowed to exchange GitHub OIDC tokens."
  type        = string
  default     = ""
}

variable "restrict_workflow_repo" {
  description = "Optional owner/repo slug whose /.github/workflows/ must originate OIDC tokens."
  type        = string
  default     = ""
}

variable "enable_secret_manager" {
  description = "Enable secretmanager.googleapis.com, pr-agent SA, Secret Manager shells, and per-secret accessor IAM."
  type        = bool
  default     = false
}

variable "reviewer_secret_name" {
  description = "Secret Manager secret ID holding the Reviewer GitHub App PEM."
  type        = string
  default     = "reviewer-gh-app-private-key"
}

variable "agent_secret_name" {
  description = "Secret Manager secret ID holding the Engineer GitHub App PEM."
  type        = string
  default     = "agent-gh-app-private-key"
}

variable "enable_tofu_ci_wif" {
  description = "Phase 3 stub for CI-managed OpenTofu planner/applier identities (keep false until Phase 3)."
  type        = bool
  default     = false
}

variable "tofu_ci_state_bucket" {
  description = "GCS bucket holding OpenTofu state and private config/shared.tfvars (required when enable_tofu_ci_wif is true)."
  type        = string
  default     = ""
}

variable "tofu_ci_repo" {
  description = "GitHub owner/repo allowed to run Phase 3 OpenTofu workflows (required when enable_tofu_ci_wif is true)."
  type        = string
  default     = ""
}

variable "tofu_ci_environment" {
  description = "GitHub Environment name required for the Phase 3 tofu-applier OIDC condition."
  type        = string
  default     = "tofu-shared"
}

variable "tofu_applier_project_roles" {
  description = "Optional least-privilege project roles granted to tofu-applier when enable_tofu_ci_wif is true."
  type        = list(string)
  default     = []
}
