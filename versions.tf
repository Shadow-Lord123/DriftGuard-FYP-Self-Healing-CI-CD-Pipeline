terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }

  # Remote state in the driftguard-tfstate-bucket S3 bucket.
  # All settings are in backend.hcl:
  #   terraform init -backend-config=backend.hcl
  backend "s3" {}
}
