data "aws_ssm_parameter" "amazon_linux_2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "this" {
  # checkov:skip=CKV_AWS_126: detailed monitoring is not covered by the Free Tier
  # checkov:skip=CKV2_AWS_41: an IAM role is not needed for the baseline instance
  # checkov:skip=CKV_AWS_88: the instance needs a public IP for SSH from the admin address only

  # Resolve the current Amazon Linux 2023 AMI ID from the public SSM parameter.
  ami                         = data.aws_ssm_parameter.amazon_linux_2023_ami.value
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = var.vpc_security_group_ids
  associate_public_ip_address = true
  ebs_optimized               = true

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required" # IMDSv2 only
  }

  root_block_device {
    volume_size = var.root_volume_size_gb
    volume_type = "gp3"
    encrypted   = true
  }

  tags = {
    Name = var.name
  }

  lifecycle {
    # Avoid replacing this instance automatically when the SSM parameter
    # points to a newer AMI after a new image is published.
    ignore_changes = [ami]
  }
}
