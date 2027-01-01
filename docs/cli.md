# Command line

```text
asplanned policy [flags] plan.tfplan
asplanned apply  [flags] plan.tfplan
asplanned exec   [flags] -- terraform apply plan.tfplan
asplanned setup  [flags]
asplanned types  [--all]
asplanned version
```

## `asplanned policy`

Shows the permissions an AWS plan needs, and changes nothing:

```bash
asplanned policy plan.tfplan
```

It also reads the JSON from `terraform show -json`, from a file or, with `-`, from standard input. Reading a saved plan starts the plan's providers, without credentials. If `ASPLANNED_RUN_AS` is set, they run as that user.

The permissions go to standard output. Notes go to standard error.

| Flag | What it does |
|---|---|
| `--json` | Print the IAM policy as JSON instead of a summary. |
| `--region` | AWS region the plan applies to. Default: `$AWS_REGION`, then the region in the plan's `aws` provider. |
| `--account` | AWS account ID the plan applies to. Default: the account in `--role`, then the one your AWS credentials are for. |
| `--role ARN` | The apply role, only to take the account from. |
| `--tool` | `terraform` or `tofu`, when both are installed: the one that made the plan. |
| `--config FILE` | [Settings file](settings.md). Default: `asplanned.toml` in the current directory, if there is one. |
| `--state s3://BUCKET/KEY` | [The state object](state.md), if Terraform keeps its state in S3. `none` if the backend has credentials of its own. |
| `--state-region` | Region of the state bucket, if it isn't `--region`. |
| `--state-lock-table` | DynamoDB table that locks the state, if the backend uses one. |
| `--state-kms-key` | ARN of the KMS key that encrypts the state, if it has its own. |
| `--partition` | AWS partition. Default: `aws`. |
| `--tag KEY=VALUE` | [Limit by tag](tags.md). |
| `--boundary ARN` | [Permissions boundary](iam.md#permissions-boundary) every role in the plan must have. |
| `--existing-vpcs IDS` | VPCs that already exist in the region, separated by commas, or `none`. Needed with `--tag` when the plan [creates a VPC and manages its defaults](tags.md#a-new-vpcs-default-resources). |
| `--allow-audit-off` | Resources [allowed to turn off audit logging](aws-sensitive-types.md#turning-off-audit-logging-allow-audit-off-addressaddress), separated by commas. |

## `asplanned apply`

Applies a saved plan with credentials limited to it, and revokes them when it finishes:

```bash
asplanned apply plan.tfplan
```

This is `asplanned exec --plan plan.tfplan -- terraform apply -input=false plan.tfplan`, with `tofu` if that is what's installed. It takes the AWS flags of `exec`, before or after the plan, except `--plan`. It usually gets the role and region from [`asplanned.toml`](settings.md).

## `asplanned exec`

Runs the command after `--` with credentials limited to the plan, and revokes them when it exits.

### AWS

| Flag | What it does |
|---|---|
| `--role ARN` | The apply role. |
| `--plan FILE` | Saved plan, from `terraform plan -out`. |
| `--config FILE` | [Settings file](settings.md). Default: `asplanned.toml` in the current directory, if there is one. |
| `--state s3://BUCKET/KEY` | [The state object](state.md), if Terraform keeps its state in S3. `none` if the backend has credentials of its own. |
| `--state-region` | Region of the state bucket, if it isn't `--region`. |
| `--state-lock-table` | DynamoDB table that locks the state, if the backend uses one. |
| `--state-kms-key` | ARN of the KMS key that encrypts the state, if it has its own. |
| `--tool` | `terraform` or `tofu`: the one that made the plan. `apply` needs it when both are installed. `exec` needs it when the command after `--` is something else, such as a script that runs `tofu`. |
| `--region` | AWS region. Default: `$AWS_REGION`. |
| `--tag KEY=VALUE` | [Limit by tag](tags.md). |
| `--boundary ARN` | [Permissions boundary](iam.md#permissions-boundary) every role in the plan must have. |
| `--duration` | The longest the credentials can last. From 15m to the role's maximum, or 1h when one role assumes another. Default: `15m`. |
| `--github-oidc` | Assume the role [with a GitHub Actions token](github-actions.md). |
| `--web-identity-token-file FILE` | Assume the role [with the OIDC token in this file](other-ci.md). |
| `--verify-events` | [Compare with CloudTrail](verify-events.md) after the run. |
| `--allow-audit-off` | Resources [allowed to turn off audit logging](aws-sensitive-types.md#turning-off-audit-logging-allow-audit-off-addressaddress), separated by commas. |
| `--allow-unchecked` | Warn, instead of failing, about IAM documents and audit settings that weren't known at plan time. |
| `--dry-run` | Show the permissions and stop. |
| `--json` | With `--dry-run`, print the IAM policy as JSON instead of a summary. |

Without `--github-oidc` or `--web-identity-token-file`, asplanned assumes the role with the AWS credentials it finds.

### Azure (preview)

`exec` works on Azure when you pass `--azure-client-id`.

| Flag | What it does |
|---|---|
| `--azure-client-id ID` | The apply identity: an app registration with no role assignments. |
| `--azure-tenant-id ID` | Tenant. Default: `$ARM_TENANT_ID`. |
| `--azure-subscription ID` | Subscription. Default: `$ARM_SUBSCRIPTION_ID`. |
| `--plan FILE` | Saved plan, from `terraform plan -out`. |
| `--github-oidc` | Sign in as the apply identity with a GitHub Actions token. |
| `--web-identity-token-file FILE` | Sign in as the apply identity with the token in this file. |
| `--wait` | How long to wait for role assignments to take effect. Default: `10m`. |
| `--allow-privileged-role-assignments` | Allow the plan to assign [roles that can grant access](azure-types.md#access-control-and-secret-bearing-types), or a role to a group. |
| `--dry-run` | Print the role assignments and stop. |

### Running as another user

These work on both clouds.

| Flag | What it does |
|---|---|
| `--run-as USER` | Linux: [run Terraform as this user](run-as.md). Default: `$ASPLANNED_RUN_AS`. |
| `--run-as-env` | More variables to pass to that user, separated by commas. |
| `--allow-same-user` | Linux: run Terraform as asplanned's own user, and accept the risk. |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The command succeeded, and so did the checks. |
| `1` | asplanned refused the plan, or a check after the apply failed. |
| `2` | No command, or an unknown one. |
| Other | If the command itself failed, `exec` returns its exit code. |

## `asplanned setup`

Prints the Terraform for the roles asplanned needs, and changes nothing. [How to use it](permissions.md#create-them-with-asplanned-setup).

| Flag | What it does |
|---|---|
| `--github OWNER/REPO` | The repository whose GitHub Actions jobs apply. `setup` asks GitHub, through [`gh`](https://cli.github.com), whether its tokens name it with numeric IDs. Without `gh`, pass `OWNER@ID/REPO@ID` yourself if they do. |
| `--branch` | With `--github`: the branch that may apply. Default: `main`. |
| `--environment` | With `--github`: the GitHub environment that may apply, instead of a branch. |
| `--subject` | With `--github`: the exact OIDC subject that may apply, if yours has [another format](github-actions.md#the-apply-role). |
| `--plan-on-pull-requests` | With `--github`: also let pull requests use the read-only plan role. |
| `--existing-oidc-provider` | With `--github`: the account already has GitHub's OIDC provider. |
| `--principal ARN` | The IAM role or user that runs asplanned, when it isn't GitHub Actions. |
| `--name` | Start of the names of the roles and policies. Default: `asplanned`. |
| `--region` | AWS region of your applies. Default: `$AWS_REGION`. |
| `--state s3://BUCKET/KEY` | [The state object](state.md), if Terraform keeps its state in S3. `none` if the backend has credentials of its own. |
| `--state-region` | Region of the state bucket, if it isn't `--region`. |
| `--state-lock-table` | DynamoDB table that locks the state, if the backend uses one. |
| `--state-kms-key` | ARN of the KMS key that encrypts the state, if it has its own. |

## `asplanned types`

Lists the resource types limited to exact ARNs on AWS, and the supported Azure types. `--all` adds the AWS types that are limited by tag or actions only. The same lists are in [supported types](supported-types.md).

## Environment variables

| Variable | What it does |
|---|---|
| `ASPLANNED_RUN_AS` | Default for `--run-as`. |
| `ASPLANNED_AZURE_CLIENT_SECRET` | The Azure apply identity's secret, if you don't use OIDC. |
| `AWS_REGION` | Default for `--region`. |
| `ARM_TENANT_ID`, `ARM_SUBSCRIPTION_ID` | Defaults for the Azure tenant and subscription. |
