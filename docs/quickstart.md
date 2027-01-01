# Quickstart

This takes a small AWS plan, shows the permissions it needs, and applies it with only those. The first two steps change nothing and need no apply role.

## 1. Make a plan

Any Terraform or OpenTofu configuration works. This page uses two resources:

```hcl title="main.tf"
resource "aws_s3_bucket" "reports" {
  bucket = "acme-reports"
}

resource "aws_sqs_queue" "jobs" {
  name = "report-jobs"
}
```

```bash
terraform plan -out=plan.tfplan
```

With OpenTofu, use `tofu` in place of `terraform` throughout.

## 2. See what the plan needs

```bash
asplanned policy plan.tfplan
```

It takes the region from `AWS_REGION` or your provider block, and the account from your AWS credentials. You can also pass `--region` and `--account`.

First, asplanned says how tightly it could limit each resource:

```text
asplanned: 2 resources limited to exact ARNs, 0 by tag, 0 to actions only
```

Then it shows the permissions:

```text
The apply may make these changes:

  arn:aws:s3:::acme-reports
  arn:aws:s3:::acme-reports/*
      s3:CreateBucket, s3:PutBucketOwnershipControls, s3:PutBucketTagging

  arn:aws:sqs:eu-west-1:111122223333:report-jobs
      sqs:CreateQueue, sqs:SetQueueAttributes, sqs:TagQueue

It may read, on any resource:

      s3:Get*, s3:List*, sqs:Get*, sqs:List*, sts:GetCallerIdentity

Everything else is denied. For the IAM policy, add --json.
```

[Reads stay broad](threat-model.md#what-it-doesnt-protect-against).

If the plan has a resource AWS picks the ID for, such as a VPC, you'll see it listed as `actions only`. [Limit it by tag](tags.md) to tighten it.

## 3. Set up an apply role

`apply` assumes an IAM role that has whatever your applies may need. asplanned narrows each session to the plan, so the role is the upper limit.

`asplanned setup` prints the Terraform for it. Use the ARN of the role or user you sign in with:

```bash
asplanned setup --principal arn:aws:iam::111122223333:role/admin --region eu-west-1 > setup.tf
```

Put that file in a new directory, read it, and apply it once with your own credentials. Terraform asks which policies the role gets. Attach the policy in the `runner_policy_arn` output to your own role or user if it isn't an admin.

Then save the settings next to your Terraform code:

```bash
terraform output -raw asplanned_toml > ../my-stack/asplanned.toml
```

If you have a role already, write [`asplanned.toml`](settings.md) yourself and check [the permissions asplanned needs](permissions.md). If your state is in S3, [add it there](state.md).

## 4. Apply

=== "macOS and Windows"

    ```bash
    asplanned apply plan.tfplan
    ```

=== "Linux"

    ```bash
    asplanned apply --allow-same-user plan.tfplan
    ```

    `--allow-same-user` is fine for trying it out on your own machine. For CI and shared machines, [run Terraform as another user](run-as.md) instead.

To see what would be granted without running anything, add `--dry-run`.

asplanned assumes the role, runs `terraform apply`, revokes the credentials when it exits, and checks IAM against the plan.

## Next

- [Put it in GitHub Actions](github-actions.md), with OIDC and no stored keys.
- [Limit by tag](tags.md) for VPCs, instances, clusters and anything else without a predictable ARN.
- [Troubleshooting](troubleshooting.md), if the plan is refused or the apply gets AccessDenied.
