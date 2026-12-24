# GitHub Actions

This job plans with a read-only role and applies through asplanned, with OIDC and no stored keys.

## The workflow

```yaml title=".github/workflows/apply.yml"
permissions:
  id-token: write
  contents: read
steps:
  - uses: actions/checkout@v4

  # Read-only credentials for init and plan.
  - uses: aws-actions/configure-aws-credentials@v6
    with:
      role-to-assume: arn:aws:iam::111122223333:role/plan-readonly
      aws-region: eu-west-1

  # Installs asplanned. On Linux it also creates the user Terraform runs as
  # (tfrun) and sets ASPLANNED_RUN_AS=tfrun.
  - uses: geek0ps/asplanned@v0.1.0-alpha.9

  # Plan as tfrun, in a fresh directory outside the runner's home.
  - run: |
      work=$(mktemp -d /tmp/tf.XXXXXX) && cp -R infra/. "$work"
      sudo chown -R tfrun "$work" && echo "TF_WORK=$work" >> "$GITHUB_ENV"
      cd "$work"
      keep=AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY,AWS_SESSION_TOKEN,AWS_REGION
      sudo -n -u tfrun --preserve-env=$keep terraform init -input=false
      sudo -n -u tfrun --preserve-env=$keep terraform plan -input=false -out=plan.tfplan

  - run: |
      cd "$TF_WORK"
      asplanned exec --github-oidc --role arn:aws:iam::111122223333:role/apply \
        --plan plan.tfplan --region eu-west-1 -- terraform apply plan.tfplan
```

`plan` starts providers too, which is why it also runs as `tfrun`. That user can change everything in the directory, so don't run anything from it as the runner user afterwards.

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
    Some repositories send a subject with numeric IDs, such as `repo:OWNER@ID/REPO@ID:ref:refs/heads/main`. To see your prefix, run `gh api repos/OWNER/REPO/actions/oidc/customization/sub`. If AWS still refuses the token, CloudTrail's failed `AssumeRoleWithWebIdentity` event shows the exact subject GitHub sent.

## Starting from another role

If an earlier step already assumed a role, leave out `--github-oidc` and asplanned uses those credentials to assume `--role`. Keep that first role read-only plus [what asplanned needs](permissions.md), because `terraform plan` runs providers with it. AWS limits a session to 1 hour when one role assumes another.

## Action inputs

| Input | Default | What it does |
|---|---|---|
| `version` | `latest` | Release to install, such as `v0.1.0-alpha.9`. |
| `run-as` | `tfrun` | Linux only. The OS user Terraform runs as, created if needed. The action refuses an existing user it didn't create, and closes the runner's home directory to it. Set it to `""` to turn this off; `exec` then refuses to run without `--allow-same-user`. |

## Cancelled jobs

GitHub sends `SIGINT`, `SIGTERM` 7.5 seconds later, and `SIGKILL` 2.5 seconds after that. asplanned revokes the credentials 5 seconds after the first signal, so a cancelled job is revoked before it's killed. [What to do after an interrupted apply](revocation.md#after-an-interrupted-apply).
