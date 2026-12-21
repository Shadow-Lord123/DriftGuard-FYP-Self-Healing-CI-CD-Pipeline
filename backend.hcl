# Passed to `terraform init -backend-config=backend.hcl`.
# A backend block cannot use variables, so these values live here.
bucket       = "driftguard-tfstate-bucket-eu-west-2"
key          = "sandbox/terraform.tfstate"
region       = "eu-west-2"
encrypt      = true
use_lockfile = true # native S3 state locking (Terraform >= 1.10)
