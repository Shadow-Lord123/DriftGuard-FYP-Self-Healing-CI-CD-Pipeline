resource "aws_s3_bucket" "this" {
  bucket = var.bucket_name
  # checkov:skip=CKV_AWS_18: access logging adds cost and is out of scope for the sandbox
  # checkov:skip=CKV_AWS_144: cross-region replication is out of scope for the sandbox
  # checkov:skip=CKV_AWS_145: AES256 (SSE-S3) is used instead of a paid KMS key
  # checkov:skip=CKV2_AWS_61: lifecycle rules are out of scope for the sandbox
  # checkov:skip=CKV2_AWS_62: event notifications are out of scope for the sandbox
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket = aws_s3_bucket.this.id

  block_public_acls       = var.block_public_access
  block_public_policy     = var.block_public_access
  ignore_public_acls      = var.block_public_access
  restrict_public_buckets = var.block_public_access
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id

  versioning_configuration {
    status = var.versioning_enabled ? "Enabled" : "Suspended"
  }
}

# SSE-S3 (AES256) is sufficient for the sandbox; a customer-managed KMS key adds cost and is out of scope.
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}
