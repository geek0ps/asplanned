# Limit by tag

AWS picks the IDs of most resources, such as `vpc-0abc…`, so their ARNs can't be known before the apply. A tag gives asplanned something to check instead.

## Use it

Put a tag on every resource, usually with the provider's `default_tags`:

```hcl
provider "aws" {
  default_tags {
    tags = { "managed-by" = "network-stack" }
  }
}
```

Then pass the same tag to asplanned:

```bash
asplanned exec --tag managed-by=network-stack \
  --role ... --plan plan.tfplan -- terraform apply plan.tfplan
```

## What it enforces

- **New resources** must be created with the tag (`aws:RequestTag`).
- **Changes and deletes** only work on resources that already have it (`aws:ResourceTag`), so the apply can't touch another stack's.
- **Tagging** only works on resources that already have the tag or, for EC2, while creating them. The apply can't take over a resource by tagging it.
- **Everything** stays in the run's account and region.

Use a different value per stack. Two stacks with the same tag can change each other's resources.

## Before you start

asplanned checks the plan first. Every created or changed resource must have the tag in `tags_all`, and every changed or deleted one must have had it before. Tag existing resources once, outside asplanned.

Some AWS actions can't be limited by tag. asplanned lists those as notes, and they stay limited to the account and region.

This was tested with a VPC, subnet, internet gateway, routes and a security group, created, updated and destroyed with Terraform and OpenTofu. In the same run, deleting an untagged VPC, creating a subnet in it, tagging it, and creating a VPC without the tag were all refused.

## A new VPC's default resources

`aws_default_security_group`, `aws_default_route_table` and `aws_default_network_acl` take over resources AWS creates with the VPC. They don't have your tag when Terraform first changes them, so the tag can't limit those writes.

When the same plan creates the VPC, `asplanned exec` lists the VPCs in the region before the run, and only allows changes to the default resources of VPCs that aren't on the list. The defaults of every VPC that already existed stay out of reach. The apply role needs `ec2:DescribeVpcs`.

- If someone else creates a VPC in the same region during the run, its default resources aren't protected from that run.
- The limit is 150 VPCs in the region. Above that, apply the VPC first, with `terraform apply -target=<the VPC>`.
- `asplanned policy` doesn't call AWS, so give it the list: `--existing-vpcs vpc-0123,vpc-4567`, or `--existing-vpcs none`.

This needs a release after v0.1.0-alpha.7. Up to that version, asplanned refuses these plans: apply the VPC first, or stop managing its defaults.

## When an exact ARN isn't known

Some [exactly mapped](limits.md) resources depend on a value asplanned can't follow, such as a `local` or a `data` source. Without `--tag`, those are refused. With it, these types fall back to the tag, with a note:

- S3 bucket versioning, lifecycle, acceleration, request payment and Intelligent-Tiering;
- CloudWatch log streams, metric filters, metric alarms and dashboards;
- DynamoDB table items.

!!! warning
    A lifecycle configuration can expire objects. With this fallback, a provider could set one on any bucket that has the tag.
