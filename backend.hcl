# Passed to `terraform init -backend-config=backend.hcl`.
# A backend block cannot use variables, so these values live here.
bucket       = "driftguard-tfstate-bucket"
key          = "sandbox/terraform.tfstate"
region       = "eu-north-1"
encrypt      = true
use_lockfile = true # native S3 state locking (Terraform >= 1.10)
