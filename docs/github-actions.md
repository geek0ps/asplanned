# GitHub Actions

The action plans with a read-only role and applies with credentials limited to that plan, with OIDC and no stored keys.

## Set up AWS once

```bash
asplanned setup --github OWNER/REPO --region eu-west-1 > setup.tf
```

This prints the Terraform for the plan role, the apply role and GitHub's OIDC provider. Only jobs on `main` can use them. Use `--branch` for another branch, or `--environment` for a [GitHub environment](https://docs.github.com/actions/deployment/targeting-different-environments/using-environments-for-deployment), which can require an approval. If your state is in S3, add [`--state`](state.md).

Read it, then apply it with your own admin credentials from a new directory. Terraform asks which policies the apply role gets. Save the settings next to your Terraform code and commit them:

```bash
terraform output -raw asplanned_toml > ../infra/asplanned.toml
```

## The workflow

```yaml title=".github/workflows/apply.yml"
on:
  push:
    branches: [main]
permissions:
  id-token: write
  contents: read
concurrency: terraform
jobs:
  apply:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v4   # or opentofu/setup-opentofu
      - uses: geek0ps/asplanned/apply@v0.1.0-beta.3
        with:
          directory: infra
          plan-role: arn:aws:iam::111122223333:role/asplanned-plan
```

The action runs `init` and `plan` with the plan role, then `asplanned apply`. Terraform and its providers run as a separate user, `tfrun`, in a copy of the repository. They can't read the job's tokens or change the checkout. It works on Linux runners with passwordless `sudo`, such as GitHub's own.

The job plans and applies in one go, so the plan that is applied is the one made after the merge. To approve it first, use a GitHub environment with required reviewers, and the pull request preview below.

## Preview on pull requests

With `apply: "false"`, the action plans, shows the permissions an apply would get, and stops:

```yaml
      - uses: geek0ps/asplanned/apply@v0.1.0-beta.3
        with:
          directory: infra
          plan-role: arn:aws:iam::111122223333:role/asplanned-plan
          apply: "false"
```

For this, create the roles with `--plan-on-pull-requests`. Anyone who can open a pull request from a branch in the repository can then run code with the plan role, which can read the account. Pull requests from forks get no OIDC token.

## Inputs

| Input | Default | What it does |
|---|---|---|
| `directory` | `.` | The Terraform root module. |
| `plan-role` | | Read-only role for `init` and `plan`. Leave it out to use the AWS credentials from an earlier step. |
| `role` | `role` in `asplanned.toml` | The apply role. |
| `region` | `region` in `asplanned.toml` | AWS region. |
| `config` | `asplanned.toml` in `directory` | [Settings file](settings.md), relative to the repository. |
| `apply` | `true` | `"false"` shows the permissions and stops. |
| `tool` | The one installed | `terraform` or `tofu`. |
| `init-args`, `plan-args` | | More arguments, separated by spaces, such as `-var-file=prod.tfvars`. |
| `args` | | More [`asplanned apply` flags](cli.md#asplanned-exec), such as `--duration 45m --verify-events`. |
| `pass-env` | | Names of variables with credentials that Terraform needs, such as `TF_TOKEN_app_terraform_io`. Every provider can read them. |
| `version` | The action's own | Release to install. |

Other `TF_` variables, such as `TF_VAR_name` and `TF_WORKSPACE`, are passed to Terraform from the step's `env`.

Files that Terraform writes to its own directory are deleted with the copy when the action ends.

## The apply role

With `--github-oidc`, asplanned assumes the apply role straight from the OIDC token, with the plan's session policies already on it. The role's trust policy must allow your repository, and only the branch or environment that may apply:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:OWNER/REPO:ref:refs/heads/main"
      }
    }
  }]
}
```

The role also needs [a few permissions for asplanned itself](permissions.md). asplanned uses a short session of this role, inside its own process only, to create and delete the [temporary policies](revocation.md). Terraform never sees that session.

The OIDC request variables (`ACTIONS_ID_TOKEN_REQUEST_*`) and all `AWS_*` variables are removed before Terraform starts, so a provider can't get a token of its own.

!!! note "Newer subject format"
    Newer repositories send a subject with numeric IDs, such as `repo:OWNER@ID/REPO@ID:ref:refs/heads/main`. `asplanned setup --github` looks this up with [`gh`](https://cli.github.com), which has to be installed and signed in. To see your prefix, run `gh api repos/OWNER/REPO/actions/oidc/customization/sub`. If AWS still refuses the token, CloudTrail's failed `AssumeRoleWithWebIdentity` event shows the exact subject GitHub sent.

## Starting from another role

If an earlier step already assumed a role, leave out `--github-oidc` and asplanned uses those credentials to assume `--role`. Keep that first role read-only plus [what asplanned needs](permissions.md), because `terraform plan` runs providers with it. AWS limits a session to 1 hour when one role assumes another.

## Run the steps yourself

If the action doesn't fit your workflow, `geek0ps/asplanned` only installs asplanned and creates the user. `plan` starts providers too, so run it as that user, in a directory outside the runner's home:

```yaml
  - uses: actions/checkout@v4
  - uses: aws-actions/configure-aws-credentials@v6
    with:
      role-to-assume: arn:aws:iam::111122223333:role/plan-readonly
      aws-region: eu-west-1
  - uses: geek0ps/asplanned@v0.1.0-beta.3

  - run: |
      work=$(mktemp -d /tmp/tf.XXXXXX) && cp -R infra/. "$work"
      sudo chown -R tfrun "$work" && echo "TF_WORK=$work" >> "$GITHUB_ENV"
      cd "$work"
      keep=AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,AWS_SESSION_TOKEN,AWS_REGION
      sudo -n -u tfrun --preserve-env=$keep terraform init -input=false
      sudo -n -u tfrun --preserve-env=$keep terraform plan -input=false -out=plan.tfplan

  - run: |
      cd "$TF_WORK"
      asplanned exec --github-oidc --config "$GITHUB_WORKSPACE/infra/asplanned.toml" \
        --plan plan.tfplan -- terraform apply plan.tfplan
```

`tfrun` can change everything in the directory, so don't run anything from it as the runner user afterwards, and pass the settings file from the checkout.

### Inputs of the install action

| Input | Default | What it does |
|---|---|---|
| `version` | `latest` | Release to install, such as `v0.1.0-beta.3`. |
| `run-as` | `tfrun` | Linux only. The OS user Terraform runs as, created if needed. The action refuses an existing user it didn't create, and closes the runner's home directory to it. Set it to `""` to turn this off; `exec` then refuses to run without `--allow-same-user`. |

## Cancelled jobs

GitHub sends `SIGINT`, `SIGTERM` 7.5 seconds later, and `SIGKILL` 2.5 seconds after that. asplanned revokes the credentials 5 seconds after the first signal, so a cancelled job is revoked before it's killed. [What to do after an interrupted apply](revocation.md#after-an-interrupted-apply).
