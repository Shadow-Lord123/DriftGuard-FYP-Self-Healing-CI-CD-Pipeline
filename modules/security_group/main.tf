resource "aws_security_group" "this" {
  # checkov:skip=CKV2_AWS_5: attached to the EC2 instance in the root module
  name        = var.name
  description = var.description
  vpc_id      = var.vpc_id

  # Rules are managed as separate resources below so each one can be
  # detected and patched individually.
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

# Outbound HTTPS only (package downloads and AWS APIs).
# Egress is limited to TCP 443 (package repos, SSM, AWS APIs); the destination cannot be a fixed CIDR.
#trivy:ignore:AWS-0104
resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.this.id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
  description       = "Outbound HTTPS"
}
