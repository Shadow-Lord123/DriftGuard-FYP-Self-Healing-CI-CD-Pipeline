variable "name" {
  type = string
}

variable "description" {
  type = string
}

variable "vpc_id" {
  type = string
}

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
