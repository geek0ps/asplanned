# terraform-aws-modules/vpc without NAT gateways: VPC, public and private
# subnets, internet gateway and route tables. The module's default security
# group, network ACL and route table are left unmanaged: with --tag asplanned
# refuses to adopt the defaults of a VPC the same plan creates.
# Their mapping is covered by internal/awsmap's module tests.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

module "vpc" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-vpc.git?ref=de96717ffa9ef9315ea14687055c0d53f85db5c6" # v6.9.0

  name = var.prefix
  cidr = "10.42.0.0/16"

  azs             = ["${var.region}a", "${var.region}b"]
  public_subnets  = ["10.42.0.0/24", "10.42.1.0/24"]
  private_subnets = ["10.42.10.0/24", "10.42.11.0/24"]

  enable_nat_gateway = false
  enable_vpn_gateway = false

  manage_default_security_group = false
  manage_default_network_acl    = false
  manage_default_route_table    = false

  # Update: a changed attribute and a new tag on the public subnets.
  map_public_ip_on_launch = local.updated
  public_subnet_tags      = local.updated ? { tier = "public" } : {}
}
