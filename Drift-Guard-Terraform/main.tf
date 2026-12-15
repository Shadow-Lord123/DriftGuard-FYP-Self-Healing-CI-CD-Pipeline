module "vpc" {
  source = "./modules/vpc"

  name              = "${var.project}-${var.environment}"
  vpc_cidr          = var.vpc_cidr
  subnet_cidr       = var.subnet_cidr
  availability_zone = var.availability_zone
}

module "s3_bucket" {
  source = "./modules/s3_bucket"

  bucket_name         = var.bucket_name
  versioning_enabled  = var.bucket_versioning_enabled
  block_public_access = var.bucket_block_public_access
}

module "security_group" {
  source = "./modules/security_group"

  name          = "${var.project}-${var.environment}-sg"
  description   = "DRIFT-GUARD sandbox security group"
  vpc_id        = module.vpc.vpc_id
  ingress_rules = var.ingress_rules
}

module "ec2_instance" {
  source = "./modules/ec2_instance"

  name                   = "${var.project}-${var.environment}-ec2"
  instance_type          = var.instance_type
  subnet_id              = module.vpc.subnet_id
  vpc_security_group_ids = [module.security_group.security_group_id]
  root_volume_size_gb    = var.root_volume_size_gb
}
