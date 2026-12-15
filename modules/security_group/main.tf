resource "aws_security_group" "this" {
  # checkov:skip=CKV2_AWS_5: attached to the EC2 instance in the root module
  name        = var.name
  description = var.description
  vpc_id      = var.vpc_id

  egress = []
}

resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each = var.ingress_rules

  security_group_id = aws_security_group.this.id
  from_port         = each.value.port
  to_port           = each.value.port
  ip_protocol       = each.value.protocol
  cidr_ipv4         = each.value.cidr_ipv4
  description       = each.value.description
}
