# How tightly resources are limited

asplanned limits every write as closely as AWS allows. How closely depends on the resource, and it tells you which of three tiers each one got:

| Tier | Writes are limited to | When |
|---|---|---|
| **Exact** | The ARNs in the plan | About 100 types mapped by hand, and others where the plan has enough information |
| **By tag** | Resources with your tag, in this account and region | Other types, with `--tag` |
| **Actions only** | The actions the type needs, on any resource of that kind | Other types, without `--tag` |

For example, a plan with an EKS cluster at the actions-only tier can create EKS clusters. It can't create IAM users or touch S3.

To see the result for your plan, run `asplanned policy`:

```text
asplanned: 2 resources limited to exact ARNs, 0 by tag, 1 to actions only
  actions only (any resource of this kind): aws_vpc.main
```

[Limit by tag](tags.md) to move resources out of the last tier.

## Narrowing

Types outside the hand-mapped list still often end up exact. AWS publishes which kinds of resource each action works on and what their ARNs look like. asplanned fills those in from the plan, following references through `count`, `for_each` and modules. It only ever makes a permission narrower.

## Security-sensitive types

IAM, KMS, STS, Organizations, CloudTrail, GuardDuty and Config never get a looser tier. They are exact, or the run stops. The same goes for a type asplanned doesn't know at all.

## Customer-managed KMS keys

A resource that uses an existing key gets the KMS actions its service needs, on that key only and only through that service. The key must be in the run's account and region, and known at plan time.

These are refused:

- a key created in the same plan, and creating keys at all;
- decrypting through services that can hand the data back, such as S3, SQS and Secrets Manager.

## Default VPC resources

When the plan knows the ID of a VPC's default security group, route table or network ACL, writes are limited to that resource. Destroying one only removes it from the state, so it needs no permissions. For a VPC created in the same plan, see [limit by tag](tags.md#a-new-vpcs-default-resources).

## Regions

Writes only work in the plan's region and the region AWS uses for global services such as IAM (`us-east-1` in the standard partition).
