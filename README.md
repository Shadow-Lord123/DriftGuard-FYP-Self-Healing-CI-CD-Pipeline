# DRIFT-GUARD baseline (Terraform)

A sandbox VPC (module) holding three resources, each in its own module: an S3
bucket, a security group and an EC2 instance. Every value the remediation script may
change lives in `terraform.tfvars.json`.

## First run
1. The state bucket `driftguard-tfstate-bucket-eu-west-2` (eu-west-2, versioning on)
   must already exist. All backend settings are in `backend.hcl`.
2. In `terraform.tfvars.json`, replace the SSH CIDR with your own IP as
   `x.x.x.x/32`, and check that the application `bucket_name` is globally unique.
3. Run (the tfvars.json file is loaded automatically):
       terraform init -backend-config=backend.hcl
       terraform fmt -check -recursive
       terraform validate
       terraform plan
       terraform apply
4. Run `terraform plan` again. It must say "No changes". Then commit and tag it:
   `git tag baseline-v1`.

## Migrating existing state
The configured backend is the S3 bucket `driftguard-tfstate-bucket-eu-west-2` in
`eu-west-2`. Create that bucket with versioning enabled before initializing Terraform.
When moving state from the previous backend, run
`terraform init -migrate-state -backend-config=backend.hcl` and confirm the migration.

## Policy checks (same ones the pipeline will run)
    tflint --recursive
    trivy config .
    checkov -d .

## Drift PR decisions
The drift remediation PR proposes changes to `terraform.tfvars.json` to adopt
supported manual AWS changes. Merge it to keep those changes. Closing it without
merging runs `.github/workflows/drift-revert.yml`, which checks out the PR's target
branch (normally `main`), plans against that unchanged Terraform configuration,
and automatically applies the plan to restore AWS to match it. This does not edit
the closed PR branch or change the code on `main`.

The revert workflow only runs for a closed, unmerged PR targeting `main` whose
source branch starts with `drift/` and which has the `drift-guard` label. It uses
the `sandbox` GitHub environment and requires the `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` repository or environment secrets to be configured. Because
the apply is automatic, closing a matching PR can change or destroy AWS resources
to match `main`; inspect the workflow run and plan when investigating a rejection.
