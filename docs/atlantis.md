# asplanned with Atlantis

Atlantis runs `terraform apply` with its server's credentials. With a custom
workflow, it can run the apply through asplanned instead, so the apply can only
make the changes in the plan the pull request showed.

## Credentials

- **Atlantis server role:** read-only access (for `terraform plan`), plus
  `sts:AssumeRole` on the apply role, and `iam:CreatePolicy`,
  `iam:TagPolicy` and `iam:DeletePolicy` on
  `arn:aws:iam::ACCOUNT:policy/asplanned/*` (asplanned scopes every session
  with temporary managed policies and deletes them to revoke it).
- **Apply role:** the permissions applies may need. asplanned limits each
  session to the plan, so this role is the upper limit, not what each apply
  gets. Its trust policy allows the Atlantis server role.

## Server-side repo config

```yaml
# repos.yaml
repos:
  - id: /.*/
    workflow: asplanned
workflows:
  asplanned:
    apply:
      steps:
        - run: >-
            asplanned exec
            --run-as tfrun
            --role arn:aws:iam::111122223333:role/apply
            --plan $PLANFILE
            --region eu-west-1
            -- terraform apply -input=false $PLANFILE
```

This is the apply step from Atlantis's own custom workflow example, wrapped in
`asplanned exec`. asplanned reads the plan with the same binary it runs (it
also recognises versioned names like `terraform1.9.0`, and `tofu`). You can
add [`--tag KEY=VALUE`](tags.md) or [`--boundary ARN`](iam.md#permissions-boundary).

On Linux, `exec` runs Terraform as a separate OS user (`--run-as`), so a
provider can't read the Atlantis server's environment or credential files.
Create a dedicated user with no login shell and no sudo (for example with
`scripts/run-as-setup.sh tfrun`), allow the Atlantis user to run commands as
it with `sudo -n -u tfrun` (with `SETENV`), and make the repositories Atlantis
checks out readable and writable by it. The script also creates the lock file
`/run/asplanned/tfrun.lock`; run it again after a reboot. asplanned checks
that tfrun has no sudo rules with `sudo -n -l -U tfrun` if the Atlantis user
may run it, else by asking as tfrun. Pass `--allow-same-user` instead to
accept the risk; Terraform can then also kill asplanned before it revokes the
credentials.

The plan step stays as it is. Install asplanned on the Atlantis server image
(see [Install](install.md)).

## Status

This setup follows Atlantis's custom workflow documentation; it hasn't yet been
run against a live Atlantis server. If you try it, please open an issue with
what happened.
