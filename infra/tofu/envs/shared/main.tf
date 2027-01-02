terraform {
  required_version = ">= 1.13.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.14"
    }
  }

  backend "gcs" {}
}

provider "google" {
  project = var.project_id
  region  = var.region
}

module "reviewer_wif" {
  source = "../../modules/reviewer-wif"

  project_id                 = var.project_id
  region                     = var.region
  pool_id                    = var.pool_id
  provider_id                = var.provider_id
  reviewer_sa_name           = var.reviewer_sa_name
  agent_sa_name              = var.agent_sa_name
  allowed_repos              = var.allowed_repos
  github_owner               = var.github_owner
  restrict_workflow_repo     = var.restrict_workflow_repo
  enable_secret_manager      = var.enable_secret_manager
  reviewer_secret_name       = var.reviewer_secret_name
  agent_secret_name          = var.agent_secret_name
  enable_tofu_ci_wif         = var.enable_tofu_ci_wif
  tofu_ci_state_bucket       = var.tofu_ci_state_bucket
  tofu_ci_repo               = var.tofu_ci_repo
  tofu_ci_environment        = var.tofu_ci_environment
  tofu_applier_project_roles = var.tofu_applier_project_roles
}
