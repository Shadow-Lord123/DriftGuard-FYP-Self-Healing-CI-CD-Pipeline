variable "region" {
  description = "AWS region for the sandbox."
  type        = string
  default     = "eu-north-1"
}

variable "project" {
  description = "Project name, used in resource names and tags."
  type        = string
  default     = "drift-guard"
}

variable "environment" {
  description = "Environment name."
  type        = string
  default     = "sandbox"
}

# ---- Network ---------------------------------------------------------------
variable "availability_zone" {
  description = "Availability zone for the subnet and instance."
  type        = string
  default     = "eu-north-1a"
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "subnet_cidr" {
  description = "CIDR block for the public subnet."
  type        = string
  default     = "10.20.1.0/24"
}

# ---- S3 bucket -------------------------------------------------------------
variable "bucket_name" {
  description = "Globally unique name for the sandbox bucket."
  type        = string
}

variable "bucket_versioning_enabled" {
  description = "Keep object versions in the bucket."
  type        = bool
  default     = true
}

variable "bucket_block_public_access" {
  description = "Block all public access to the bucket."
  type        = bool
  default     = true
}

# ---- Security group --------------------------------------------------------
variable "ingress_rules" {
  description = "Allowed inbound rules, keyed by a short name."
  type = map(object({
    port        = number
    protocol    = string
    cidr_ipv4   = string
    description = string
  }))
  default = {}
}

# ---- EC2 instance ----------------------------------------------------------
variable "instance_type" {
  description = "EC2 instance type (t3.micro is Free Tier eligible in eu-north-1)."
  type        = string
  default     = "t3.micro"
}

variable "root_volume_size_gb" {
  description = "Root EBS volume size in GB."
  type        = number
  default     = 8
}
