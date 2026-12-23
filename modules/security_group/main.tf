resource "aws_security_group" "this" {
  # checkov:skip=CKV2_AWS_5: attached to the EC2 instance in the root module
  name        = var.name
  description = var.description
  vpc_id      = var.vpc_id

  dynamic "ingress" {
    for_each = var.ingress_rules
    content {
      description = ingress.value.description
      from_port   = ingress.value.port
      to_port     = ingress.value.port
      protocol    = ingress.value.protocol
      cidr_blocks = [ingress.value.cidr_ipv4]
    }
  }

  egress = []
}