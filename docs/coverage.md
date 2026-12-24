# Coverage tests

`tests/coverage/` runs popular public Terraform modules through `asplanned exec` against real
AWS and Azure accounts: an apply, a small update and a destroy for each, all with credentials
limited to the plan. It reports which resource types and operations failed and which action was
missing on which scope, so gaps are found before users hit them.

## What runs

Scenarios are listed in [`tests/coverage/scenarios.tsv`](https://github.com/geek0ps/asplanned/blob/main/tests/coverage/scenarios.tsv). Each is
a small root module in `tests/coverage/scenarios/<cloud>/<name>/` that calls a public module
pinned to a commit SHA (not a tag, which can be moved), with providers pinned to exact versions
and an OpenTofu lock file holding their checksums.

- **AWS:** `terraform-aws-modules` vpc (no NAT gateways; it also manages the new VPC's default
  security group, network ACL and route table), vpc-nat (the same module
  with a single NAT gateway and its Elastic IP; billable), security-group, s3-bucket, sqs, sns,
  lambda, dynamodb-table, iam (roles and policies), eventbridge, step-functions, ecr and
  cloudwatch (log group and metric filter; no alarms). Every resource carries the tag
  `asplanned-coverage-run=<run id>` through `default_tags`, and asplanned runs with `--tag` for it
  (`--no-tag` to test the actions-only tier instead).
- **Azure:** plain `azurerm` networking (the types asplanned supports today), the Azure Verified
  Modules for network security groups and user-assigned identities (these use the `azapi`
  provider, which asplanned refuses, so they are expected to stop), and an App Service plan on the free F1 tier with a Log Analytics workspace. All
  scenarios share one resource group, created first through asplanned on its own (asplanned
  refuses a plan that creates a group and resources in it) and destroyed last.

Only scenarios marked `free` run by default; `--include-billable` adds the rest. The weekly CI run
passes `--include-billable`, so `vpc-nat` (a NAT gateway, a few cents an hour) runs there too.
Everything is named `asplanned-coverage-ci-<run id>-…`.

For each scenario `run.sh` runs `plan` → `asplanned exec … apply` → `plan` with `stage=update` →
`asplanned exec … apply` → `plan -destroy` → `asplanned exec … apply`. The destroy runs even if
the apply failed part way. If the scoped destroy fails, it destroys again with the apply role's
unscoped credentials (AWS) or deletes the resource group with the granter's login (Azure), and
records that as the `cleanup` stage. At the end it lists anything still tagged with the run ID or
named with its prefix, and exits 4 if a cleanup failed.

## The report

`run.sh` writes `report.json` and `report.md` in its output directory. Each finding has:

| Field | Meaning |
|---|---|
| `cloud`, `scenario`, `stage` | where it happened (`apply`, `update`, `destroy`, `plan-*`, `init`, `cleanup`) |
| `address`, `resource_type`, `operation` | the Terraform resource and what Terraform was doing (`create`, `update`, `delete`, …), from `apply -json` |
| `kind` | `access_denied` (AWS), `authorization_failed` or `linked_authorization_failed` (Azure), `refused` (asplanned can't scope the type yet) or `error` |
| `action`, `scope` | the missing action and the resource ARN or Azure scope it was refused on |
| `cause` | AWS's reason, such as `no session policy allows` (asplanned's policy left it out) or `explicit deny` |
| `decoded` | the action and scope came from an AWS encoded authorization message, decoded with `sts:DecodeAuthorizationMessage` |

`access_denied` with cause `no session policy allows` is an asplanned gap; anything else (an
identity policy, an SCP) is a problem with the test account. Account IDs, subscription, tenant
and object IDs, principals, request IDs and encoded messages are removed from the report. The raw
logs in `results/` are not redacted; don't publish them.

## Running it locally

You need OpenTofu (the lock files are for it; `--tf terraform` works without them), Go, `jq`, the
AWS CLI and, for Azure, the Azure CLI. Share one provider cache between runs:

```bash
export TF_PLUGIN_CACHE_DIR=~/.cache/asplanned-coverage-providers
```

**AWS.** Create a temporary apply role with the same permissions as the CI one, trusted only by
you, run, and delete it:

```bash
export AWS_PROFILE=my-sandbox
{ read -r role; read -r boundary; } < <(tests/coverage/local-aws-role.sh create 111122223333)
tests/coverage/run.sh --cloud aws --aws-role "$role" --aws-boundary "$boundary" --expect-aws-account 111122223333
tests/coverage/local-aws-role.sh delete 111122223333
```

The helper refuses to run unless you are signed in to the account you name. It also creates the
permissions boundary that the role requires every scenario role to have.

Your current credentials plan, launch asplanned (which assumes the role with the session
policy) and decode authorization messages; `--plan-aws-profile` gives plan its own.

**Azure.** Sign in with `az login` as the granter (you, with Owner or User Access Administrator
on the subscription). Create an apply identity with no role assignments:

```bash
app=$(az ad app create --display-name asplanned-coverage-ci-apply --query appId -o tsv)
az ad sp create --id "$app"
export ASPLANNED_AZURE_CLIENT_SECRET=$(az ad app credential reset --id "$app" --end-date "$(date -u -v+1d +%FT%TZ)" --query password -o tsv)
tests/coverage/run.sh --cloud azure --azure-client-id "$app" \
  --azure-tenant-id "$(az account show --query tenantId -o tsv)" --azure-subscription "$(az account show --query id -o tsv)"
```

Delete the app registration afterwards (`az ad app delete --id "$app"`).

Run single scenarios by name (`tests/coverage/run.sh --cloud aws vpc sqs`). `--update-locks`
rewrites the lock files after you change a provider version or module.

## In GitHub Actions

[`.github/workflows/coverage.yml`](https://github.com/geek0ps/asplanned/blob/main/.github/workflows/coverage.yml) runs every Monday and on
manual dispatch, one job per cloud. It is written so that untrusted code can't reach the cloud
identities:

- It has no `pull_request`, `pull_request_target` or `workflow_run` trigger, so code from forks or
  pull requests never runs in it. Jobs run only for `geek0ps/asplanned` on `refs/heads/main`.
- Both jobs use the `coverage` environment. The cloud identities trust only that environment's
  OIDC subject, and the environment only deploys from `main`, so a workflow on another branch
  can't get a token they accept, even one pushed by someone with write access.
- No credentials are stored. The identity IDs are environment secrets only so that GitHub masks
  them in the logs (variables are printed in plain text); on their own they grant nothing.
- Terraform and the providers (the public code under test) run as a separate OS user, `tfrun`,
  through a `tofu` wrapper that `sudo`s with an allowlist of variables. The runner's home is closed
  to it, so it runs a root-owned copy of the OpenTofu binary in `/usr/local/bin`. That user can't read
  `/proc/<pid>/environ` of the runner's processes, where `ACTIONS_ID_TOKEN_REQUEST_TOKEN` is, so a
  provider can't mint its own OIDC token for the apply role or the granter. Every process of that
  user is killed after each stage, so nothing it starts can watch a later stage's credentials.
  Variables files live in a directory only the runner user writes, and the runner user never
  runs `az` with a config directory `tfrun` can write (Azure CLI loads extensions from it).
  Instance metadata
  (Azure IMDS and WireServer, EC2 IMDS) is blocked for `tfrun` with `iptables`. The setup checks
  both before running.
- Terraform plan gets a read-only identity; only asplanned holds the apply role or the granter.
- In CI a failed scoped destroy is **not** retried with unscoped credentials
  (`--no-cleanup-fallback`): a provider could fail the destroy on purpose to get them. The job
  fails with exit code 4 and the summary lists what was left, for the maintainer to delete.
  The granter's Azure CLI login is in a directory only the runner user can read.
- Actions are pinned to commit SHAs, the checkout doesn't keep the `GITHUB_TOKEN`, the
  `scenarios` input is checked against `^(aws/|azure/)?[a-z0-9][a-z0-9-]*$`, passed through the
  environment rather than interpolated, and given to `run.sh` after `--`, so it can't add options.
- Only `report.md` and `report.json` are uploaded, never logs or state.

### Identities to create (for the maintainer to approve)

The AWS identities below exist in the sandbox account `asplanned-ci-sandbox` (created December
2026); the Azure ones don't yet. The identities are named `asplanned-ci-coverage-*`, outside the
`asplanned-coverage-ci-*` prefix the scenarios may create and change, so the apply role's IAM
permissions can never reach the identities themselves.

**A dedicated AWS account and Azure subscription are required**, with nothing else in them and
nothing that trusts them. The apply role and the granter are broad by design, because asplanned
is what is being tested. Under `--run-as`, the providers under test write the plan file that
asplanned then scopes, so in CI the apply role and the granter, not asplanned, are the boundary
that has to hold. `run.sh --expect-aws-account` and `--expect-azure-subscription` refuse to run
anywhere else.

Replace `ACCOUNT`, `TENANT`, `SUBSCRIPTION` and the object IDs. The default GitHub subject for a
job in an environment is `repo:geek0ps/asplanned:environment:coverage`. This repository uses
GitHub's immutable subject format, with the owner's and repository's IDs, so its subject is
`repo:geek0ps@79061404/asplanned@1493903979:environment:coverage`; the AWS roles trust that.
`gh api repos/OWNER/REPO/actions/oidc/customization/sub` shows a repository's prefix
(`sub_claim_prefix`). The examples below use the short form.

#### GitHub

The default subject accepts any job in the `coverage` environment, so any workflow file on `main`
that names it qualifies. To pin it to this workflow as well, customize the subject (this changes
it for every workflow in the repository) and use the longer subject below in place of
`repo:geek0ps/asplanned:environment:coverage`:

```bash
gh api -X PUT repos/geek0ps/asplanned/actions/oidc/customization/sub --input - <<'JSON'
{"use_default": false, "include_claim_keys": ["repo", "context", "job_workflow_ref"]}
JSON
# subject: repo:geek0ps/asplanned:environment:coverage:job_workflow_ref:geek0ps/asplanned/.github/workflows/coverage.yml@refs/heads/main
```


1. **Settings → Environments → New environment `coverage`.**
   - Deployment branches and tags: **Selected branches**, add `main` only.
   - Required reviewers: the maintainer. Scheduled runs then wait for approval; that is the point.
   - Environment secrets (not variables, so the IDs are masked in the logs):
     `COVERAGE_AWS_ACCOUNT_ID`, `COVERAGE_AWS_READER_ROLE`, `COVERAGE_AWS_APPLY_ROLE`,
     `COVERAGE_AWS_BOUNDARY` (the boundary policy's ARN),
     `COVERAGE_AZURE_TENANT_ID`, `COVERAGE_AZURE_SUBSCRIPTION_ID`,
     `COVERAGE_AZURE_READER_CLIENT_ID`, `COVERAGE_AZURE_GRANTER_CLIENT_ID`,
     `COVERAGE_AZURE_APPLY_CLIENT_ID`.
2. **Settings → Secrets and variables → Actions → Variables (repository):** once a cloud is set
   up, set `COVERAGE_AWS_ENABLED` or `COVERAGE_AZURE_ENABLED` to `true`. Until then that cloud's
   job is skipped, on the weekly schedule and on manual runs. If a cloud is enabled but one of
   its environment secrets is missing, the job fails and names the missing secrets.
3. A ruleset on `main` requiring a pull request and blocking force pushes and deletion, so changes
   to the workflow and the scenarios go through review before they can reach the environment. This
   repository's ruleset (`protect-main`) lets the Admin role bypass it, because the maintainer is
   the only one with write access and GitHub doesn't let you approve your own pull request; the
   environment's required reviewer still gates every run.
4. **Settings → Actions → General:** require approval for workflows from all outside
   collaborators.

#### AWS (sandbox account, eu-west-1)

GitHub's OIDC provider, if the account doesn't have it:

```bash
aws iam create-open-id-connect-provider --url https://token.actions.githubusercontent.com \
  --client-id-list sts.amazonaws.com
```

Both roles trust only the `coverage` environment of this repository:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::ACCOUNT:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:geek0ps/asplanned:environment:coverage"
      }
    }
  }]
}
```

**`asplanned-ci-coverage-reader`** (maximum session 1 hour; used for plan, the leftover check and
decoding): the AWS managed `ReadOnlyAccess` policy plus the inline policy
[`tests/coverage/aws-reader-policy.json`](https://github.com/geek0ps/asplanned/blob/main/tests/coverage/aws-reader-policy.json). That policy
allows `sts:DecodeAuthorizationMessage` and `tag:GetResources` and denies data reads (S3
objects, parameters, secrets, KMS decrypt, DynamoDB items, queue messages, log events). The
providers under test see these credentials during `plan` and can send them out, so they get
metadata only.

**`asplanned-ci-coverage-boundary`**: a managed policy,
[`tests/coverage/aws-boundary-policy.json`](https://github.com/geek0ps/asplanned/blob/main/tests/coverage/aws-boundary-policy.json). It is the
permissions boundary every role a scenario creates must have. Within it a role can do anything in
eu-west-1 except change IAM, assume roles, or touch Organizations or the account.

**`asplanned-ci-coverage-apply`** (maximum session 1 hour). Only asplanned assumes it, with the
plan's session policy. It has the AWS managed `PowerUserAccess` policy (everything except IAM,
Organizations and account management) plus the inline policy
[`tests/coverage/aws-apply-policy.json`](https://github.com/geek0ps/asplanned/blob/main/tests/coverage/aws-apply-policy.json) (replace
`ACCOUNT`):

- IAM roles only named `asplanned-coverage-ci-*`. They can only be created, or given policies,
  with `iam:PermissionsBoundary` equal to the boundary above, and the boundary can't be removed.
- Policies only named `asplanned-coverage-ci-*`, plus asplanned's temporary ones under
  `/asplanned/`.
- Only scenario policies may be attached. The boundary may never be attached as a normal policy,
  which would grant almost everything.
- `iam:PassRole` only for scenario roles, and only to Lambda, Step Functions and EventBridge.
- An explicit Deny on the coverage identities, the boundary and OIDC providers.
- Everything outside IAM and STS only in eu-west-1.

The CI run passes `--aws-boundary` (asplanned `--boundary`), and the iam, lambda and step-functions
scenarios set the boundary on their roles.

A scenario role can still be given a trust policy for another account (IAM can't limit what a
trust policy says). With the boundary, the most such a role could do is what the boundary allows,
in the sandbox account. Also add, in the AWS organization:

- a resource control policy (RCP) on the sandbox account denying `sts:AssumeRole` on its roles to
  principals outside the organization, except AWS services, so a planted trust can't be used from
  outside. An SCP doesn't do this: it only limits principals inside the account. The one in use,
  `asplanned-ci-no-outside-assume`:

  ```json
  {"Version": "2012-10-17", "Statement": [{"Sid": "NoOutsideAssumeRole", "Effect": "Deny",
    "Principal": "*", "Action": "sts:AssumeRole", "Resource": "*",
    "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "ORG-ID"},
                  "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}}]}
  ```

  GitHub's `sts:AssumeRoleWithWebIdentity` isn't affected;
- a budget with an alert (the sandbox uses $5 a month, alerting at 80%). `PowerUserAccess` can
  still start expensive resources in eu-west-1. A full run of the free scenarios costs cents; the
  weekly run also creates one NAT gateway (`vpc-nat`), billed per hour, for a few minutes.

#### Azure (sandbox subscription)

Three app registrations, each with a service principal and one federated credential (issuer
`https://token.actions.githubusercontent.com`, subject
`repo:geek0ps/asplanned:environment:coverage`). No client secrets. **Each has its own audience**,
so a GitHub token for one can't be exchanged for another:

| App | Audience | Role assignments |
|---|---|---|
| `asplanned-ci-coverage-reader` | `api://asplanned-coverage-reader` | `Reader` on the subscription |
| `asplanned-ci-coverage-apply` | `api://AzureADTokenExchange` (what asplanned `--github-oidc` requests) | **none** (asplanned refuses to run if it has any) |
| `asplanned-ci-coverage-granter` | `api://asplanned-coverage-granter` | the custom role below, on the subscription |

This matters because `azure/login` stores the GitHub token in the Azure CLI's config directory,
and `tfrun` gets a copy of the reader's for `terraform plan`. A provider can read that token, but
it only works for the reader. The token asplanned gives Terraform during an apply only works for
the apply identity. The granter's login is used only by asplanned and by `run.sh`, never by
Terraform.

```bash
az ad app federated-credential create --id APP_ID --parameters '{
  "name": "github-coverage", "issuer": "https://token.actions.githubusercontent.com",
  "subject": "repo:geek0ps/asplanned:environment:coverage", "audiences": ["AUDIENCE"] }'
```

Custom role `asplanned-ci-coverage-granter` (create and remove asplanned's temporary roles):

```json
{
  "Name": "asplanned-ci-coverage-granter",
  "Description": "Creates and deletes asplanned's temporary roles for the coverage apply identity.",
  "Actions": [
    "Microsoft.Authorization/roleDefinitions/read",
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Authorization/roleDefinitions/delete",
    "Microsoft.Authorization/roleAssignments/read",
    "Microsoft.Authorization/roleAssignments/write",
    "Microsoft.Authorization/roleAssignments/delete",
    "Microsoft.Resources/subscriptions/resourceGroups/read"
  ],
  "AssignableScopes": ["/subscriptions/SUBSCRIPTION"]
}
```

Assign it to the granter with a condition, so it can only assign roles to, and remove roles from,
the apply identity (constrained delegation):

```bash
az role assignment create --assignee-object-id GRANTER_SP_OBJECT_ID --assignee-principal-type ServicePrincipal \
  --role asplanned-ci-coverage-granter --scope /subscriptions/SUBSCRIPTION --condition-version 2.0 --condition "
((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'}))
 OR (@Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {APPLY_SP_OBJECT_ID}))
AND
((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'}))
 OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAllValues:GuidNotEquals
     {8e3af657-a8ff-443c-a75c-2fe8c4bcb635, 18d7d88d-d35e-4fb5-a5c3-7773c20a72d9, f58310d9-a9f6-439a-9e8d-f62e7b41a168}))
AND
((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'}))
 OR (@Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {APPLY_SP_OBJECT_ID}))"
```

Custom role `asplanned-ci-coverage-cleanup` (delete the run's resource group when a scoped
destroy fails), also assigned to the granter on the subscription:

```json
{
  "Name": "asplanned-ci-coverage-cleanup",
  "Description": "Deletes coverage resource groups left by a failed scoped destroy.",
  "Actions": ["*/read", "*/delete"],
  "NotActions": ["Microsoft.Authorization/*"],
  "AssignableScopes": ["/subscriptions/SUBSCRIPTION"]
}
```

The second clause keeps the granter from assigning Owner, User Access Administrator or Role Based
Access Control Administrator. It can still put any actions in a custom role it creates (Azure
can't limit what a custom role contains), and the cleanup role's `*/delete` makes it close to
Owner for deletes. What keeps that safe is that only asplanned and `run.sh` hold the granter's
login, in a directory `tfrun` can't read; the apply identity's token reaches Terraform only while
asplanned's roles for the plan exist. CI runs with `--no-cleanup-fallback`, so **leave the cleanup role out in
CI** and delete leftovers by hand; it is only for local runs.

asplanned finds the granter with `DefaultAzureCredential`. On a runner with a managed identity
(a self-hosted Azure VM) that identity would come before the Azure CLI login, so use GitHub-hosted
runners or one without a managed identity. Because the granter is a CLI login, it can't renew
once the stored GitHub token has expired (an asplanned follow-up: an explicit granter
credential).

### Limits

- Azure CLI logins from `azure/login` rely on a GitHub token that expires. Entra access tokens
  last about an hour, so keep the Azure job short (it takes about 30 to 45 minutes with four
  scenarios, most of it waiting for role assignments to take effect).
- `run.sh` lists leftovers and writes the report on every exit, including errors, cancels and
  timeouts. It doesn't destroy the scenario that was running, so check the summary after a failed
  or cancelled run.
- With `--run-as`, scenarios don't share a provider cache (the other user could replace a cached
  provider), and each Terraform call gets a fresh home directory and a CLI config file it can't
  change.
- The tagging API can list deleted AWS resources for a while, so the leftover list can have false
  positives right after a run.
