| Resource | Changed outside Terraform | Terraform would fix |
|---|---|---|
| security_group | 1 | 1 |
| s3_bucket | 0 | 0 |
| ec2_instance | 0 | 0 |

**security_group** `module.security_group.aws_security_group.this` (DRIFT)
- `ingress[+]`: `null` -> `{"cidr_blocks": ["0.0.0.0/0"], "description": "", "from_port": 22, "ipv6_cidr_blocks": [], "prefix_list_ids": [], "protocol": "tcp", "security_groups": [], "self": false, "to_port": 22}`


detected_at: 2026-12-28T17:18:53Z
