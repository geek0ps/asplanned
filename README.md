# asplanned

**Terraform applies exactly as planned.**

asplanned limits the credentials used for `terraform apply` (or `tofu apply`) to the changes in the reviewed plan, on AWS and (in preview) Azure. Anything the plan didn't mention gets AccessDenied, even if a provider tries it.

> **Status: early development.** `asplanned policy` and `asplanned exec` work. Real applies, updates and destroys have run through `exec` with Terraform and OpenTofu, including an EKS cluster with a node group and a VPC limited by tag, and a weekly CI run applies, updates and destroys 12 `terraform-aws-modules` modules with `--tag` (all passing as of v0.1.0-alpha.6). Don't use it in production yet. v0.1 is planned for January 2027.

## Install

```bash
# Homebrew
brew tap geek0ps/asplanned https://github.com/geek0ps/asplanned
brew trust --formula geek0ps/asplanned/asplanned   # Homebrew 7 asks you to trust third-party formulas
brew install asplanned

# Go
go install github.com/geek0ps/asplanned/cmd/asplanned@latest
```

Or download a binary from [Releases](https://github.com/geek0ps/asplanned/releases). Each release has a `SHA256SUMS` file signed with the maintainer's SSH key, and, from v0.1.0-alpha.3, GitHub build provenance for every archive:

```bash
gh attestation verify asplanned_*_linux_amd64.tar.gz --repo geek0ps/asplanned
```

In GitHub Actions, use the action. It downloads the release for the runner and checks the signature and checksum:

```yaml
- uses: geek0ps/asplanned@v0.1.0-alpha.6
```

## Try it

```bash
terraform plan -out=plan.tfplan

# See the session policy the plan needs, and how tightly each resource is limited
terraform show -json plan.tfplan > plan.json
asplanned policy --region eu-west-1 --account 111122223333 plan.json

# Apply with credentials limited to the plan
asplanned exec --role arn:aws:iam::111122223333:role/apply --plan plan.tfplan --region eu-west-1 \
  -- terraform apply plan.tfplan
```

On Linux, `exec` also needs `--run-as USER` (Terraform as a separate OS user, see [below](#in-ci-with-oidc)) or `--allow-same-user`.

OpenTofu works the same way: use `tofu` in place of `terraform`. For Atlantis, see [docs/atlantis.md](docs/atlantis.md).

## In CI with OIDC

`exec` can start from credentials an earlier step set up, or use an OIDC token itself.

**Directly (one role).** asplanned assumes `--role` with the OIDC token and the plan's session policy in one step:

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: actions/checkout@v4
  # On Linux, creates the user Terraform runs as (tfrun) and sets
  # ASPLANNED_RUN_AS=tfrun.
  - uses: geek0ps/asplanned@v0.1.0-alpha.6
  # A fresh directory for this job, outside the runner's home, handed to
  # tfrun. terraform init and plan run as tfrun too, with their own
  # read-only credentials (for example from
  # aws-actions/configure-aws-credentials with a read-only role).
  - run: |
      work=$(mktemp -d /tmp/tf.XXXXXX) && cp -R infra/. "$work"
      sudo chown -R tfrun "$work" && echo "TF_WORK=$work" >> "$GITHUB_ENV"
      cd "$work"
      sudo -n -u tfrun --preserve-env=AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,AWS_SESSION_TOKEN,AWS_REGION \
        terraform init -input=false
      sudo -n -u tfrun --preserve-env=AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,AWS_SESSION_TOKEN,AWS_REGION \
        terraform plan -input=false -out=plan.tfplan
  - run: |
      cd "$TF_WORK"
      asplanned exec --github-oidc --role arn:aws:iam::111122223333:role/apply \
        --plan plan.tfplan --region eu-west-1 -- terraform apply plan.tfplan
```

tfrun can change everything in that directory, so don't run anything from it as the runner user afterwards.

For other CI systems, write the token to a file and use `--web-identity-token-file FILE`. The file is read again each time, so platforms that refresh it keep working. The apply role's trust policy must allow your OIDC provider, limited to the repository and branch that may apply. GitHub repositories may use the newer subject format with IDs (`repo:OWNER@ID/REPO@ID:ref:refs/heads/main`); if AWS refuses the token, CloudTrail's failed `AssumeRoleWithWebIdentity` event shows the exact subject GitHub sent.

**Through a launcher role.** If an earlier step already assumed a role (for example with `aws-actions/configure-aws-credentials`), leave out the OIDC flags. asplanned uses those credentials to assume `--role`. Keep the launcher role read-only plus `sts:AssumeRole` on the apply role, because `terraform plan` runs providers with its credentials. AWS limits sessions to 1 hour when one role assumes another.

Either way, the OIDC token variables (`ACTIONS_ID_TOKEN_REQUEST_*`) and all `AWS_*` variables are removed before Terraform starts, so a provider can't get its own token or broader credentials. For large plans, asplanned uses a short unscoped session of the apply role, inside its own process only, to create and delete the temporary policies.

**Terraform runs as a separate OS user on Linux (`--run-as USER`).** On Linux, a process can read the environment of every other process of the same user through `/proc/PID/environ`, and the user's files. With `--github-oidc`, asplanned's own process holds the token request variables, so a provider running as the same user could request its own token and assume the apply role without the session policy; without it, the provider could read the base credentials from asplanned's environment or `~/.aws`. With `--run-as USER` (or `ASPLANNED_RUN_AS`), asplanned starts `terraform show` and the apply through `sudo -n -u USER` with an explicit environment: the scoped credentials, `TF_*` variables (except registry tokens `TF_TOKEN_*` and the HTTP backend's `TF_HTTP_USERNAME`/`TF_HTTP_PASSWORD`; name them in `--run-as-env` to pass them on), proxy and locale settings, and a fresh, empty `HOME`. Nothing is passed on the command line, which every user can read.

- On Linux, `exec` refuses to run without `--run-as`, unless you pass `--allow-same-user` to accept the risk. With `--allow-same-user`, Terraform and its providers can also signal or kill asplanned itself (same user), so asplanned may never get to revoke the credentials; they then last until `--duration` ends.
- The user must be dedicated to asplanned: asplanned refuses root, users in groups that lead to root (`sudo`, `wheel`, `admin`, `docker` and others), users with a login shell, and users with any sudo rules. It lists the rules with `sudo -n -l -U USER`, which needs asplanned's user to be root or allowed sudo `ALL`; otherwise it asks as the user itself (`sudo -n -l`), and refuses the user unless sudo says it has no rules.
- Before and after each run, asplanned kills every process the user has, checking with its own reading of `/proc` (not with tools running as the user, which a leftover process could interfere with), until none are left, and fails the run if any survive. It refuses to run if `/proc` is mounted with `hidepid`.
- Two runs, started by any OS user, can't use the same user at once: asplanned takes a lock on `/run/asplanned/USER.lock`, which must exist and be owned by root. `scripts/run-as-setup.sh` creates it; `/run` is cleared on reboot, so run the script again after one.
- The GitHub Action creates a `tfrun` user on Linux runners (no sudo, no login shell, the EC2 and Azure metadata endpoints and Azure's WireServer blocked for it with `iptables`), closes the runner's home to it and sets `ASPLANNED_RUN_AS=tfrun`. It refuses an existing user it didn't create. Set the action's `run-as` input to `""` to turn this off. See [scripts/run-as-setup.sh](scripts/run-as-setup.sh).
- The user must be able to read the working directory and write `.terraform` and the state, and asplanned's user needs passwordless sudo to it (with `SETENV`, unless the sudoers rule is `ALL`).
- Run `terraform init` and `plan` as that user too: `plan` also starts providers while the token variables are in the job's environment.

## How tightly each resource is limited

asplanned works with about 1,560 AWS resource types, in up to three tiers. It tells you which tier each resource in your plan got.

- **Exact (96 types):** writes are limited to the exact ARNs in the plan. These types are mapped by hand: S3 buckets, their settings and objects; SQS and its policies; SNS topics, policies and subscriptions; CloudWatch log groups, streams, filters, alarms and dashboards; EventBridge rules, targets, buses, archives and schedules; DynamoDB; Lambda functions, aliases, URLs, layers and permissions; Step Functions; ECS clusters and services; ECR; SSM parameters; Secrets Manager secrets, versions, policies and rotation; RDS, ElastiCache and Redshift subnet and parameter groups; Route 53 records; IAM roles, users, groups, policies, attachments, OIDC providers and instance profiles; KMS key updates and aliases; and CloudTrail, GuardDuty and Config. A resource may only pass the role it names, and an attachment may only attach the policy in the plan. Run `asplanned types` for the list, and see [docs/aws-exact-types.md](docs/aws-exact-types.md) and [docs/aws-sensitive-types.md](docs/aws-sensitive-types.md) for how each is limited.
- **By tag (with `--tag KEY=VALUE`):** for every other type, writes are limited to resources in this account and region that carry the tag. See below.
- **Actions only (without `--tag`, about 1,520 types, including EKS, VPC, EC2 and RDS):** writes are limited to the actions the resource type needs, on any resource of that kind. For example, a plan with an EKS cluster can create EKS clusters, but it can't create IAM users or touch S3. Run `asplanned types --all` for the list.

The tag and actions-only tiers are then narrowed where the plan allows it. For each action, AWS's Service Authorization Reference says which resource types it acts on and their ARN formats. asplanned fills those formats in from the planned resource and the resources it refers to (following references through `count`, `for_each` and module variables and outputs) and replaces a `*` or a type pattern with the exact ARNs it finds. It only ever replaces resources with a subset and keeps every condition, so narrowing never widens a grant. In the unit test over every non-sensitive type, about 80% of type, operation and tag combinations get narrowed, and about two thirds become fully exact. `asplanned policy` shows the result.

Where the reference is wrong about an action, asplanned corrects it explicitly, and only after a live run has shown the denial (`sarResourceFixes` in [internal/awsmap/tags.go](internal/awsmap/tags.go)). One permission-only action is added by hand: an `aws_cloudwatch_log_delivery_source` gets `<service>:AllowVendedLogDeliveryForResource` on its own `resource_arn`, if that is an exact ARN in the run's account and region.

### Limiting by tag

Most resources get IDs AWS chooses (`vpc-0abc…`), so asplanned can't know their ARNs before the apply. A tag gives it something to check instead. Set the tag on every resource, usually with the provider's `default_tags`, and pass it to asplanned:

```hcl
provider "aws" {
  default_tags { tags = { "managed-by" = "network-stack" } }
}
```

```bash
asplanned exec --tag managed-by=network-stack --role ... --plan plan.tfplan -- terraform apply plan.tfplan
```

Then, using AWS's own list of which actions support which conditions:

- resources the apply creates must be created with the tag (`aws:RequestTag`);
- resources it changes or deletes must already have it (`aws:ResourceTag`), so it can't touch resources other stacks own;
- tags can only be added to resources that already have the tag, or, for EC2, while creating them, so the apply can't tag someone else's resource to take it over;
- every pattern is limited to the run's account and region.

asplanned checks the plan first: every created or changed resource must have the tag in `tags_all`, and every changed or deleted one must have had it before. Resources created before you added the tag need tagging once outside asplanned. Some actions can't be limited by tag (AWS doesn't support it for them); asplanned lists those as notes, and they stay limited to the account and region.

Tested with a VPC, subnet, internet gateway, route table, routes and a security group with rules, created, updated and destroyed with Terraform and OpenTofu. In the same run, deleting an untagged VPC, creating a subnet in it, tagging it, and creating a VPC without the tag were all refused.

For actions-only resources, some actions are too dangerous to allow on any resource:

- `iam:PassRole` is limited to the role ARNs the resource names in the plan (such as `role_arn` or `node_role_arn`).
- Other writes to IAM, STS, Organizations, CloudTrail, GuardDuty and Config are never allowed on any resource. asplanned lists anything it leaves out. If an apply then fails with AccessDenied, please open an issue.

### When an exact type's ARN isn't known at plan time

An exact type whose ARN depends on something asplanned can't follow (a `local`, a `data` source, or a value only known after the apply) is refused without `--tag`. With `--tag`, a short list of types that can't give access or hide activity falls back to the tag tier with a note: S3 bucket versioning, lifecycle, accelerate, request-payment and intelligent-tiering settings, CloudWatch log streams, metric filters, metric alarms and dashboards, and DynamoDB table items. Note that a lifecycle configuration can expire objects, so with the fallback a plan could set one on any bucket that carries the tag. Every other exact type stays refused.

### Customer-managed KMS keys

A resource that names an existing customer key (`kms_key_id`, `kms_master_key_id` and similar) gets the KMS actions its service needs on that key's ARN only, with `kms:ViaService` set to the service in the run's region. The key must be in the run's account and region and known at plan time. `kms:Decrypt` and `kms:ReEncrypt*` through services that can read data back (S3, SQS, SNS, Secrets Manager, SSM, DynamoDB, Lambda, logs and others) are refused, and `kms:CreateGrant` requires `kms:GrantIsForAWSResource`. A key created in the same plan is refused, and so is creating keys.

### Default VPC resources

`aws_default_security_group`, `aws_default_route_table` and `aws_default_network_acl` adopt a VPC's defaults instead of creating them. When the plan knows their ID, writes are limited to that exact resource, and destroying them only removes them from state, so it needs no AWS permissions. With `--tag`, adopting the defaults of a VPC the same plan creates is refused: their IDs aren't known yet and they don't have the tag. Apply the VPC first (`terraform apply -target=<the VPC>`), or stop managing the defaults (in `terraform-aws-modules/vpc`, `manage_default_security_group = false` and the same for the network ACL and route table).

Resource types from those services that aren't mapped exactly (such as `aws_iam_user` or `aws_cloudtrail`) stop the run, because on any resource they would let a provider give itself access or turn off audit logs. Resource types in neither tier stop the run.

### IAM roles and policies

IAM can limit which roles and policies a session writes, but not what they say. So asplanned does two more things:

- **IAM check after every apply.** asplanned compares the roles, trust policies, inline policies and managed policies in AWS with the plan. It also checks that roles the plan created have no inline or attached policies the plan didn't include. Any difference fails the run and is printed next to the plan's version. Documents not known at plan time (for example ones that use another resource's ARN) are listed as not checked.
- **Permissions boundary (`--boundary ARN`, optional).** With this set, asplanned only allows `iam:CreateRole`, `iam:PutRolePolicy`, `iam:AttachRolePolicy` and `iam:PutRolePermissionsBoundary` on roles that have this boundary. Every role in the plan must set `permissions_boundary` to it, or asplanned stops. A provider can then never give a role more than the boundary allows, even with a changed trust policy. Changes to the boundary policy itself are refused.

```bash
asplanned exec --boundary arn:aws:iam::111122223333:policy/app-boundary \
  --role arn:aws:iam::111122223333:role/apply --plan plan.tfplan --region eu-west-1 \
  -- terraform apply plan.tfplan
```

### Users, groups, KMS and audit logging

IAM users and groups, OIDC providers, KMS key updates and aliases, and CloudTrail, GuardDuty and Config are limited exactly and compared after the apply with the plan and with a snapshot taken before it. Users the plan creates must have no credentials. A plan that deletes a trail or turns logging off is refused unless the resource is named in `--allow-audit-off`. When the check finds unplanned changes it can undo, it writes a `restore.sh` for you to review. Creating KMS keys, access keys and login profiles is still refused. Details: [docs/aws-sensitive-types.md](docs/aws-sensitive-types.md).

### Revoking the credentials when the run ends

STS can't end a session early, so asplanned scopes every session with temporary managed policies instead of an inline policy, and deletes them as soon as Terraform exits. Once they're gone, IAM refuses every call the session makes. In testing (eu-west-1) the credentials were refused 6 to 13 seconds after the delete and stayed refused. asplanned checks before the run that a probe call (`iam:ListAccountAliases`, in its own statement in the first policy) works, deletes the policy holding it last, and after the run waits until the probe is refused and prints how long it took, then runs its post-apply checks with read-only sessions of its own. At the end it deletes the policies again, in case something re-created one, and fails the run if it had to. Sessions also last at most `--duration`, 15 minutes by default; pass a longer one for long applies.

A session policy is limited to 2,048 characters inline but 6,144 in a managed policy, and asplanned splits large plans into up to 10 of them.

On Ctrl-C or `SIGTERM`, asplanned gives Terraform 5 seconds to stop, then deletes the policies whether or not it has; a second signal deletes them at once. Revoking can stop Terraform before it has finished in-flight changes and written the state: it then may not record resources it created. After an interrupted apply, run `terraform plan` (with read credentials) and import or delete anything the state is missing, and check for a stale state lock (`terraform force-unlock`). Azure exec does the same with its role assignments. GitHub Actions sends `SIGINT`, then `SIGTERM` 7.5 seconds later and `SIGKILL` 2.5 seconds after that, so a cancelled job is revoked before it's killed. If asplanned is killed with `SIGKILL` before that, the policies stay and the session lasts until it expires. The policies grant nothing on their own: nothing is attached to them.

Writes are limited to the plan's region and the partition's global region (where IAM and other global services are called: us-east-1, cn-north-1 in `aws-cn`, us-gov-west-1 in `aws-us-gov`) with an `aws:RequestedRegion` condition, so a provider can't write in a region asplanned doesn't check.

### Permissions asplanned needs

- **The identity running asplanned** (the launcher role or your own credentials; with `--github-oidc` or `--web-identity-token-file`, the apply role itself): `iam:CreatePolicy`, `iam:TagPolicy` and `iam:DeletePolicy` on `arn:aws:iam::ACCOUNT:policy/asplanned/*`, and `sts:AssumeRole` on the apply role.
- **The apply role:** what applies may need, plus `iam:ListAccountAliases` (the revocation probe) and the reads asplanned's own checks use: `iam:Get*` and `iam:List*`, and for users, groups, KMS and audit logging the KMS, CloudTrail, GuardDuty, Config and EKS reads in `SensitiveReads` ([internal/verify/sensitive.go](internal/verify/sensitive.go)). With `--verify-events`, also `cloudtrail:LookupEvents`. asplanned assumes it with policies limited to each task, so this role is the upper limit.

### Comparing CloudTrail with the plan (`--verify-events`)

With `--verify-events`, after the run asplanned reads the scoped session's CloudTrail events by its access key ID, in the plan's region and in the partition's global region (us-east-1 in `aws`, where IAM logs), and fails if a write succeeded with an action, or on a resource, that the plan's session policy doesn't name. A resource the policy doesn't name for that action still passes if it is an identifier of a planned resource of the same service and kind (an `id`, `arn` or `name`, a `*_id`/`*_arn`/`*_name` attribute, or a `users`/`groups`/`roles` list; not tags or other free text), for example the IAM user a group membership adds. A planned SNS topic named like an IAM group doesn't vouch for the group. This catches a write that was undone before the post-apply check, such as adding a user to a group and removing them again. Events with an error code changed nothing and are never findings: refused write attempts are printed as warnings, other failed calls are skipped.

CloudTrail usually delivers events within 5 minutes. asplanned waits up to 15 for the two calls it makes with the session after Terraform exits, then 2 minutes more, since CloudTrail doesn't deliver in order, and then reads every event of the session (it fails rather than read only part of them). If the calls don't show up in time, the run fails as unchecked.

Limits:
- CloudTrail's event history has management events only, so S3 object writes and other data events aren't seen.
- Policy conditions (such as tag limits) aren't evaluated.
- Only the session's own calls are seen. Writes made by a role the plan passes to a service (a Lambda function's role, for example), or by the service itself, carry other credentials.

Off by default.

## Azure (preview)

Azure has no equivalent of AWS session policies: a token carries all of its identity's permissions. So for Azure, asplanned gives an apply identity exactly the plan's permissions for the run, then takes them away:

1. You create an **apply identity** (an app registration) with **no role assignments**. asplanned refuses to start if it has any.
2. asplanned signs in as you (or your CI's identity), the **granter**, and creates one temporary custom role per scope with the plan's actions, assigned to the apply identity.
3. It asks Azure for the apply identity's effective permissions until every grant shows up. Azure says role assignments can take up to 10 minutes; in testing it took between a few seconds and about 3 minutes.
4. Terraform runs as the apply identity only. All `ARM_*` and `AZURE_*` variables are removed and the Azure CLI points at an empty directory, so a provider can't use the granter's login.
5. The roles and assignments are deleted afterwards. Roles left by a crash expire and are removed by the next run.

How tightly each change is limited:

- **Changes and deletes:** on the exact resource ID from the plan.
- **Creates:** on the resource group (or an existing parent resource), only for that resource type. Types that run code or hold security settings are only created at group level after asplanned checks the group has none it could overwrite. Create resource groups in their own apply first.
- **Links and references** to other resources: `join/action` only on exactly the referenced resource.
- **Role assignments:** only the planned role and principal, enforced by an Azure attribute condition on the assignment write. Owner, User Access Administrator, Contributor and other roles that can grant access, use identities or read keys are refused.
- **Managed identities:** `assign/action` only on the identities the plan uses, and never for resources that run code.
- **Never granted:** other `Microsoft.Authorization` actions, wildcards, and anything outside the target subscription. Key Vault types stop the run for now.

669 of the 1,141 `azurerm` resource types are supported; the rest stop the run with a reason. After the apply, asplanned compares role assignments and storage account settings with the plan and fails the run on anything unplanned. Details and known limits: [docs/azure-types.md](docs/azure-types.md).

```bash
export ASPLANNED_AZURE_CLIENT_SECRET=...    # the apply identity's secret, or use --github-oidc
asplanned exec --azure-client-id APP_ID --azure-tenant-id TENANT --azure-subscription SUB \
  --plan plan.tfplan -- terraform apply plan.tfplan
```

The granter needs to create custom roles and role assignments in the subscription. Limit it with Azure's [constrained delegation](https://learn.microsoft.com/azure/role-based-access-control/delegate-role-assignments-overview) so it can only assign roles to the apply identity. In CI with `--github-oidc`, give the granter's federated credential a different audience from the apply identity's (which uses `api://AzureADTokenExchange`), so Terraform can't swap its token for the granter's. See [docs/design-other-clouds.md](docs/design-other-clouds.md) for the reasoning.

## Coverage tests

[tests/coverage](tests/coverage) applies, updates and destroys popular public modules (`terraform-aws-modules` and common `azurerm` resources) through `asplanned exec` and reports any missing actions. A protected GitHub Actions workflow runs the AWS modules every week in a dedicated sandbox account, with Terraform as a separate OS user and `--tag`; each run waits for the maintainer's approval. See [docs/coverage.md](docs/coverage.md) to run them.

## The problem

Most Terraform pipelines apply with `AdministratorAccess` or something close to it. Scoping the role properly is hard, because nobody knows exactly which API calls a provider makes. Getting it right takes many rounds of trial and error, so teams give up and grant everything.

That makes the apply role the most powerful identity in the account, and every provider runs with it. Providers are programs downloaded from a registry. If one is malicious or compromised, it can do anything the role can: create an IAM user, add a trust policy for an outside account, or turn off CloudTrail. The plan you reviewed never mentioned any of that.

This isn't theoretical. In September 2026 malicious look-alike providers were published to the public Terraform Registry, and in December 2026 HashiCorp reported malicious activity in its CI systems and suspended HCP Terraform after unauthorised access.

## Threat model

**v0.1 protects against** a malicious or compromised provider. The provider only ever sees credentials limited to the plan.

**It does not protect against:**
- **A compromised CI runner.** An attacker on the runner can skip asplanned and use the runner's own credentials. That needs a separate broker, which is future work.
- **A plan changed before review.** asplanned trusts the plan it's given.
- **Reading data the plan touches.** Reads stay broad (see below), so a provider can still read secrets in resources it manages.
- **Changing what a planned IAM role or policy says, without a boundary.** IAM can't limit what a trust policy or policy document says. asplanned's IAM check (below) catches this after the apply, but can't stop it. Use `--boundary` to cap what any planned role can do.
- **Misusing actions-only permissions.** For actions-only resources, a provider can act on any resource of that kind, not only the planned one. For example, a plan with an EKS node group allows `ec2:RunInstances`, so a provider could launch extra instances (though not with a role the plan doesn't name).

## How it works

1. `terraform plan -out=plan.tfplan`
2. asplanned reads the plan as JSON (running `terraform show -json` with no credentials, because it starts provider code) and works out the API actions and resource ARNs each change needs, including delete actions. It follows references between resources created in the same plan, such as `bucket = aws_s3_bucket.b.id`.
3. It assumes the apply role with temporary managed session policies that allow only those writes, plus read-only access.
4. It starts Terraform with a clean environment: only the narrowed credentials. It removes AWS profiles, credential files, web identity token files and GitHub OIDC request variables, so a provider can't find broader credentials. On Linux it runs Terraform as another OS user (`--run-as`). On EC2 runners, the instance metadata service must also be unreachable from the job.
5. `terraform apply plan.tfplan` runs. Anything outside the plan fails.
6. When Terraform exits, asplanned deletes the session policies, which revokes the credentials, and then checks IAM and other sensitive resources against the plan (and, with `--verify-events`, CloudTrail).

## What early experiments showed

- **Policy size:** an inline session policy is limited to 2,048 characters. That fits about 10 resources with one statement each, or about 30 when grouped. Larger plans need splitting or per-run managed policies (up to 10 per session).
- **New resources** have no ARN at plan time. Both exact names from the plan and a required run tag (`aws:RequestTag/asplanned-run`) worked to allow only the planned resources.
- **Reads have to stay broad.** Applying one S3 bucket made 16 read calls, and several are expected to return "not found". Denying reads breaks the apply.
- **Destroy needs unexpected writes,** such as `s3:PutBucketVersioning` before a bucket is deleted.
- **CloudTrail misses some calls** (no SQS reads appeared), so the action mapping will be built from provider debug logs.

## Design choices

- **Fail closed:** an unknown resource type stops the run.
- **Reads broad, writes exact.** Most of the damage an attacker can do needs writes.
- **AWS first,** with Terraform and OpenTofu plan JSON.
- **Exact where it matters:** high-risk types (IAM, Lambda, S3 policies) are mapped by hand first.

## Credits

The actions-only tier uses resource mappings from [pike](https://github.com/JamesWoolfenden/pike) by James Woolfenden (Apache-2.0). See [`third_party/pike`](third_party/pike) for the version and changes. asplanned adds a few fixes of its own on top (in `internal/awsmap/pike.go`), found by testing real applies.

The tag tier uses AWS's [Service Authorization Reference](https://servicereference.us-east-1.amazonaws.com/) (which actions support which resources and condition keys), converted by `tools/gensar`.

## Licence

Apache-2.0
