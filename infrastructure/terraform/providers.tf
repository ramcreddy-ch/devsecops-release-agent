terraform {
  required_version = ">= 1.7.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }

  backend "s3" {
    # Configured per-environment via -backend-config; intentionally not
    # hardcoded here so the same module tree serves dev/staging/prod.
    key     = "devsecops-release-agent/terraform.tfstate"
    encrypt = true
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "devsecops-release-agent"
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}
