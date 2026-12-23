# Command line

```text
asplanned policy [flags] plan.json
asplanned exec   [flags] -- terraform apply plan.tfplan
asplanned types  [--all]
asplanned version
```

## `asplanned policy`

Prints the session policy an AWS plan needs, and changes nothing. It reads the JSON from `terraform show -json`. Use `-` to read standard input:

```bash
terraform show -json plan.tfplan |
  asplanned policy --region eu-west-1 --account 111122223333 -
```

The policy goes to standard output. The summary and notes go to standard error.

| Flag | What it does |
|---|---|
| `--region` | AWS region the plan applies to. Default: `$AWS_REGION`. |
| `--account` | AWS account ID the plan applies to. |
| `--partition` | AWS partition. Default: `aws`. |
| `--tag KEY=VALUE` | [Limit by tag](tags.md). |
| `--boundary ARN` | [Permissions boundary](iam.md#permissions-boundary) every role in the plan must have. |
| `--existing-vpcs IDS` | VPCs that already exist in the region, separated by commas, or `none`. Needed with `--tag` when the plan [creates a VPC and manages its defaults](tags.md#a-new-vpcs-default-resources). |
| `--allow-audit-off` | Resources [allowed to turn off audit logging](aws-sensitive-types.md#turning-off-audit-logging-allow-audit-off-addressaddress), separated by commas. |

## `asplanned exec`

Runs the command after `--` with credentials limited to the plan, and revokes them when it exits.

### AWS

| Flag | What it does |
|---|---|
| `--role ARN` | The apply role. |
| `--plan FILE` | Saved plan, from `terraform plan -out`. |
| `--region` | AWS region. Default: `$AWS_REGION`. |
| `--tag KEY=VALUE` | [Limit by tag](tags.md). |
| `--boundary ARN` | [Permissions boundary](iam.md#permissions-boundary) every role in the plan must have. |
| `--duration` | The longest the credentials can last. From 15m to the role's maximum, or 1h when one role assumes another. Default: `15m`. |
| `--github-oidc` | Assume the role [with a GitHub Actions token](github-actions.md). |
| `--web-identity-token-file FILE` | Assume the role [with the OIDC token in this file](other-ci.md). |
| `--verify-events` | [Compare with CloudTrail](verify-events.md) after the run. |
| `--allow-audit-off` | Resources [allowed to turn off audit logging](aws-sensitive-types.md#turning-off-audit-logging-allow-audit-off-addressaddress), separated by commas. |
| `--allow-unchecked` | Warn, instead of failing, about IAM documents and audit settings that weren't known at plan time. |
| `--dry-run` | Print the session policy and stop. |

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

## `asplanned types`

Lists the resource types limited to exact ARNs on AWS, and the supported Azure types. `--all` adds the AWS types that are limited by tag or actions only. The same lists are in [supported types](supported-types.md).

## Environment variables

| Variable | What it does |
|---|---|
| `ASPLANNED_RUN_AS` | Default for `--run-as`. |
| `ASPLANNED_AZURE_CLIENT_SECRET` | The Azure apply identity's secret, if you don't use OIDC. |
| `AWS_REGION` | Default for `--region`. |
| `ARM_TENANT_ID`, `ARM_SUBSCRIPTION_ID` | Defaults for the Azure tenant and subscription. |
