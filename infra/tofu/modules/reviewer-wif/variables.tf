variable "project_id" {
  description = "GCP project ID hosting the shared Workload Identity Pool, Vertex AI access, and optional Secret Manager shells."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid GCP project ID (6-30 lowercase letters, digits, or hyphens)."
  }
}

variable "region" {
  description = "Default GCP region for regional provider operations."
  type        = string
  default     = "us-east4"

  validation {
    condition     = can(regex("^[a-z0-9-]+$", var.region))
    error_message = "region must contain only lowercase letters, digits, and hyphens."
  }
}

variable "pool_id" {
  description = "Workload Identity Pool ID for GitHub Actions."
  type        = string
  default     = "github-actions-pool"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}[a-z0-9]$", var.pool_id))
    error_message = "pool_id must be 4-32 lowercase letters, digits, or hyphens starting with a letter."
  }
}

variable "provider_id" {
  description = "OIDC provider ID inside the Workload Identity Pool."
  type        = string
  default     = "github-pr-oidc"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}[a-z0-9]$", var.provider_id))
    error_message = "provider_id must be 4-32 lowercase letters, digits, or hyphens starting with a letter."
  }
}

variable "reviewer_sa_name" {
  description = "Account ID for the PR Reviewer service account (Vertex AI + optional Reviewer PEM secret)."
  type        = string
  default     = "pr-reviewer"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.reviewer_sa_name))
    error_message = "reviewer_sa_name must be a valid GCP service account ID (6-30 chars)."
  }
}

variable "agent_sa_name" {
  description = "Account ID for the Engineer App key accessor service account (created when enable_secret_manager is true)."
  type        = string
  default     = "pr-agent"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.agent_sa_name))
    error_message = "agent_sa_name must be a valid GCP service account ID (6-30 chars)."
  }
}

variable "allowed_repos" {
  description = "Explicit owner/repo slugs allowed to exchange GitHub OIDC tokens. At least one of allowed_repos or github_owner must be set."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for repo in var.allowed_repos : can(regex("^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$", trimspace(repo)))
    ])
    error_message = "Every entry in allowed_repos must match owner/repo."
  }
}

variable "github_owner" {
  description = "Optional GitHub user or organization login allowed to exchange GitHub OIDC tokens for any repository under that owner."
  type        = string
  default     = ""

  validation {
    condition     = var.github_owner == "" || can(regex("^[A-Za-z0-9-]+$", var.github_owner))
    error_message = "github_owner must be empty or a valid GitHub user/org login."
  }
}

variable "restrict_workflow_repo" {
  description = "Optional owner/repo slug whose /.github/workflows/ must originate OIDC tokens (adds assertion.job_workflow_ref.startsWith(...)). Empty disables the restriction."
  type        = string
  default     = ""

  validation {
    condition     = var.restrict_workflow_repo == "" || can(regex("^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$", var.restrict_workflow_repo))
    error_message = "restrict_workflow_repo must be empty or match owner/repo."
  }
}

variable "enable_secret_manager" {
  description = "When true, enables secretmanager.googleapis.com, creates the pr-agent SA, creates both empty Secret Manager shells, and binds per-secret secretAccessor."
  type        = bool
  default     = false
}

variable "reviewer_secret_name" {
  description = "Secret Manager secret ID holding the Reviewer GitHub App PEM (payload uploaded out-of-band)."
  type        = string
  default     = "reviewer-gh-app-private-key"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,255}$", var.reviewer_secret_name))
    error_message = "reviewer_secret_name must contain only letters, digits, underscores, or hyphens."
  }
}

variable "agent_secret_name" {
  description = "Secret Manager secret ID holding the Engineer GitHub App PEM (payload uploaded out-of-band)."
  type        = string
  default     = "agent-gh-app-private-key"

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]{1,255}$", var.agent_secret_name))
    error_message = "agent_secret_name must contain only letters, digits, underscores, or hyphens."
  }
}

variable "enable_tofu_ci_wif" {
  description = "Phase 3 stub: when true, provisions dedicated read-only tofu-planner and env-gated tofu-applier service accounts and OIDC providers."
  type        = bool
  default     = false
}

variable "tofu_ci_state_bucket" {
  description = "GCS bucket holding OpenTofu state and private config/shared.tfvars (required when enable_tofu_ci_wif is true)."
  type        = string
  default     = ""

  validation {
    condition     = var.tofu_ci_state_bucket == "" || can(regex("^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$", var.tofu_ci_state_bucket))
    error_message = "tofu_ci_state_bucket must be empty or a valid GCS bucket name."
  }
}

variable "tofu_ci_repo" {
  description = "GitHub owner/repo allowed to run Phase 3 OpenTofu plan/apply workflows (required when enable_tofu_ci_wif is true)."
  type        = string
  default     = ""

  validation {
    condition     = var.tofu_ci_repo == "" || can(regex("^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$", var.tofu_ci_repo))
    error_message = "tofu_ci_repo must be empty or match owner/repo."
  }
}

variable "tofu_ci_environment" {
  description = "GitHub Environment name required for the Phase 3 tofu-applier OIDC condition."
  type        = string
  default     = "tofu-shared"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.tofu_ci_environment))
    error_message = "tofu_ci_environment must contain only letters, digits, dots, underscores, or hyphens."
  }
}

variable "tofu_applier_project_roles" {
  description = "Optional least-privilege project roles granted to tofu-applier when enable_tofu_ci_wif is true."
  type        = list(string)
  default     = []
}
