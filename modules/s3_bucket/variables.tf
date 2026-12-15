variable "bucket_name" {
  description = "Globally unique bucket name."
  type        = string
}

variable "versioning_enabled" {
  description = "Keep object versions."
  type        = bool
  default     = true
}

variable "block_public_access" {
  description = "Block all public access."
  type        = bool
  default     = true
}
