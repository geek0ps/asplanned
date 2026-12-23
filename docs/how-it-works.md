# How it works

1. **You plan as usual:** `terraform plan -out=plan.tfplan`.
2. **asplanned reads the plan.** It runs `terraform show -json` without credentials, because even that starts provider code. It then works out the API actions and resource ARNs each change needs, following references between resources in the plan such as `bucket = aws_s3_bucket.b.id`.
3. **It gets narrowed credentials.** On AWS it assumes the apply role with session policies that allow only those writes, plus reads. AWS gives the session what the role *and* the policies both allow, so asplanned can't add permissions to the role.
4. **It starts Terraform with a clean environment.** AWS profiles, credential files, web identity token files and GitHub's OIDC request variables are removed. On Linux, Terraform runs [as another OS user](run-as.md).
5. **The apply runs.** Calls outside the plan get AccessDenied.
6. **It cleans up and checks.** asplanned [revokes the credentials](revocation.md), then compares [IAM](iam.md) and [audit logging](aws-sensitive-types.md) with the plan. With `--verify-events`, it also [reads CloudTrail](verify-events.md).

Azure has no session policies, so there asplanned [grants temporary roles](azure.md) to an identity that has none, and removes them afterwards.

## Where the permissions come from

- **About 100 AWS resource types are mapped by hand** to exact ARNs. IAM, S3 and Lambda came first, because that's where extra access does the most damage.
- **Nearly 1,500 more** use the actions listed in [pike](https://github.com/JamesWoolfenden/pike), narrowed with AWS's [Service Authorization Reference](https://servicereference.us-east-1.amazonaws.com/).
- **About 670 Azure types** come from the `azurerm` provider's own source and Azure's list of operations.

[How tightly resources are limited](limits.md) explains the difference this makes.

## What early experiments showed

- **New resources have no ARN at plan time.** Exact names from the plan and a required tag both worked to allow only the planned ones, so asplanned uses both.
- **Destroying needs unexpected writes,** such as `s3:PutBucketVersioning` before a bucket is deleted.
- **CloudTrail misses some calls.** No SQS reads appeared in it, so it can't be the only source for working out which actions a provider needs.

## Design choices

- **Stop when unsure.** An unknown resource type ends the run.
- **Broad reads, exact writes.** One S3 bucket makes 16 read calls during an apply, and denying them breaks it. Most of the damage an attacker can do needs writes.
- **Nothing to run or host.** asplanned is a single command. There is no server and no state of its own.
