# terraform-aws-modules/vpc WITH a single NAT gateway: everything the vpc
# scenario covers, plus an Elastic IP, a NAT gateway and the private route to
# it. This is the combination that regressed in alpha.6 (asplanned #22):
# creating the EIP, the ec2:DescribeAddressesAttribute read, and detaching the
# EIP when its NAT gateway is destroyed. It is billable (a NAT gateway is
# charged per hour), so it runs only with --include-billable.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

module "vpc" {
  source = "git::https://github.com/terraform-aws-modules/terraform-aws-vpc.git?ref=de96717ffa9ef9315ea14687055c0d53f85db5c6" # v6.9.0

  name = var.prefix
  cidr = "10.43.0.0/16"

  azs             = ["${var.region}a", "${var.region}b"]
  public_subnets  = ["10.43.0.0/24", "10.43.1.0/24"]
  private_subnets = ["10.43.10.0/24", "10.43.11.0/24"]

  enable_nat_gateway = true
  single_nat_gateway = true # one NAT gateway, not one per AZ, to keep it cheap
  enable_vpn_gateway = false

  manage_default_security_group = false
  manage_default_network_acl    = false
  manage_default_route_table    = false

  # Update: a changed attribute and a new tag on the public subnets.
  map_public_ip_on_launch = local.updated
  public_subnet_tags      = local.updated ? { tier = "public" } : {}
}
