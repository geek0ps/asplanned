# IAM roles and boundaries

IAM can limit which roles and policies a session writes, but not what they say. A plan that adds a harmless role gives the provider permission to write that role with a different trust policy. asplanned covers this in two ways.

## The check after every apply

asplanned compares the plan's roles, trust policies, inline policies and managed policies with what's now in AWS. It also checks that new roles have no policies the plan didn't include. Any difference fails the run and is printed next to the plan's version.

Documents that weren't known at plan time, for example because they use another resource's ARN, are listed as not checked.

IAM users and groups, OIDC providers, KMS keys and audit logging get [their own checks](aws-sensitive-types.md#after-the-apply).

## Permissions boundary

The check finds a change after it happened. A boundary limits what the change can do in the first place:

```bash
asplanned exec --boundary arn:aws:iam::111122223333:policy/app-boundary \
  --role arn:aws:iam::111122223333:role/apply --plan plan.tfplan --region eu-west-1 \
  -- terraform apply plan.tfplan
```

With `--boundary`:

- `iam:CreateRole`, `iam:PutRolePolicy`, `iam:AttachRolePolicy` and `iam:PutRolePermissionsBoundary` only work on roles that have this boundary;
- every role in the plan must set `permissions_boundary` to it, or asplanned stops;
- changes to the boundary policy itself are refused.

A provider can then never give a role more than the boundary allows.

## Passing roles

`iam:PassRole` is only allowed for the role ARNs a resource names in the plan, such as a Lambda function's `role`. A policy attachment can only attach the policy in the plan.

## Never granted

asplanned never allows creating access keys or console passwords, whatever the plan says. Resources that need them, such as `aws_iam_access_key`, stop the run.
