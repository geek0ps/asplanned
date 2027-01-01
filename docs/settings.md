# Settings file

Put the settings that don't change between runs in `asplanned.toml`, next to your Terraform code:

```toml title="asplanned.toml"
role   = "arn:aws:iam::111122223333:role/asplanned-apply"
region = "eu-west-1"
state  = "s3://acme-terraform-state/network/prod.tfstate"
```

Then `asplanned policy plan.tfplan` and `asplanned apply plan.tfplan` need no flags on macOS and Windows. On Linux, `apply` also needs [`--run-as`](run-as.md) or `--allow-same-user`.

`policy`, `apply` and `exec` read `asplanned.toml` from the current directory, or the file you name with `--config`. A flag on the command line wins over the file, and the file wins over `AWS_REGION`. asplanned prints which settings it took from the file.

## What you can set

| Setting | The same as |
|---|---|
| `role` | `--role` |
| `region` | `--region` |
| `tag` | `--tag` |
| `boundary` | `--boundary` |
| `duration` | `--duration` |
| `tool` | `--tool` |
| `state`, `state-region`, `state-lock-table`, `state-kms-key` | [The state flags](state.md) |

Each line is `name = "value"`, and `#` starts a comment. Anything else is an error, including a name asplanned doesn't know, so a typing mistake can't be missed.

Flags that accept a risk, such as `--allow-same-user` and `--allow-audit-off`, can't be set here. Neither can `--run-as` or the OIDC flags. They have to be visible where the command runs.

## Who can change it

Review changes to this file as you review the Terraform code: it names the role and can drop the boundary.

With `--run-as`, asplanned refuses a settings file that the run-as user could have changed, because a provider that ran during `terraform plan` could have pointed the apply somewhere else. Keep it in a directory that user can't write to, and pass it with `--config`. The [GitHub Action](github-actions.md) does this for you.
