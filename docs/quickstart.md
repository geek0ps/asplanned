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
terraform show -json plan.tfplan > plan.json
asplanned policy --region eu-west-1 --account 111122223333 plan.json
```

First, asplanned says how tightly it could limit each resource:

```text
asplanned: 2 resources limited to exact ARNs, 0 by tag, 0 to actions only
```

Then it prints the session policy. Formatted, the two write statements are:

```json
{
  "Effect": "Allow",
  "Action": ["s3:CreateBucket", "s3:PutBucketOwnershipControls", "s3:PutBucketTagging"],
  "Resource": ["arn:aws:s3:::acme-reports", "arn:aws:s3:::acme-reports/*"]
},
{
  "Effect": "Allow",
  "Action": ["sqs:CreateQueue", "sqs:SetQueueAttributes", "sqs:TagQueue"],
  "Resource": "arn:aws:sqs:eu-west-1:111122223333:report-jobs"
}
```

A third statement allows S3 and SQS reads on everything. [Reads stay broad](threat-model.md#what-it-doesnt-protect-against).

If the plan has a resource AWS picks the ID for, such as a VPC, you'll see it listed as `actions only`. [Limit it by tag](tags.md) to tighten it.

## 3. Set up an apply role

`exec` assumes an IAM role that has whatever your applies may need. It can be the broad role you use today: asplanned narrows each session to the plan, so the role is the upper limit.

You need permission to assume that role and to manage policies under `/asplanned/`. [Permissions asplanned needs](permissions.md) has both policies.

## 4. Apply

=== "macOS and Windows"

    ```bash
    asplanned exec --role arn:aws:iam::111122223333:role/apply \
      --plan plan.tfplan --region eu-west-1 \
      -- terraform apply plan.tfplan
    ```

=== "Linux"

    ```bash
    asplanned exec --role arn:aws:iam::111122223333:role/apply \
      --plan plan.tfplan --region eu-west-1 --allow-same-user \
      -- terraform apply plan.tfplan
    ```

    `--allow-same-user` is fine for trying it out on your own machine. For CI and shared machines, [run Terraform as another user](run-as.md) instead.

To see what would be granted without running anything, add `--dry-run`.

asplanned assumes the role, runs the command after `--`, revokes the credentials when it exits, and checks IAM against the plan.

## Next

- [Put it in GitHub Actions](github-actions.md), with OIDC and no stored keys.
- [Limit by tag](tags.md) for VPCs, instances, clusters and anything else without a predictable ARN.
- [Troubleshooting](troubleshooting.md), if the plan is refused or the apply gets AccessDenied.
