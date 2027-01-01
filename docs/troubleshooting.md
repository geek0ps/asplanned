# Troubleshooting

## Before the apply

### "can't scope this plan"

asplanned found something it can't limit safely, so nothing was run. Each line names the resource and the reason. The usual ones:

| Message | What to do |
|---|---|
| `resource type … is not supported yet` | Apply that resource with another role, and [open an issue](https://github.com/geek0ps/asplanned/issues) or [add the type](https://github.com/geek0ps/asplanned/blob/main/CONTRIBUTING.md). |
| `it adopts the default … of a VPC` | [How asplanned limits a VPC's defaults](tags.md#a-new-vpcs-default-resources). |
| `its tags aren't known until apply` | With `--tag`, set the tag with a value that's known at plan time, usually through `default_tags`. |
| A name or ARN isn't known | Use a fixed name, or pass [`--tag`](tags.md#when-an-exact-arn-isnt-known). |

### "Terraform keeps its state in S3"

Copy the lines from the message to `asplanned.toml`, after checking they name the right state. [State in S3](state.md) explains each one.

### "could have been changed by", the user Terraform runs as

The settings file is somewhere the run-as user can write. [Keep it somewhere else](settings.md#who-can-change-it) and pass it with `--config`.

### "on Linux, exec needs --run-as USER"

Create a dedicated user and [pass it with `--run-as`](run-as.md), or accept the risk with `--allow-same-user`.

### "refused": the run-as user

The user is root, has a login shell or sudo rights, or its lock file is missing. [`scripts/run-as-setup.sh`](run-as.md#set-it-up) creates one that passes. If it worked before, the machine may have rebooted, which clears the lock file: run the script again.

### AWS refuses the OIDC token

Compare the role's trust policy with the subject your CI sends. For GitHub, see [the newer subject format](github-actions.md#the-apply-role).

## During the apply

### AccessDenied

If the message says **no session policy allows** the action, asplanned's policy is missing something the provider needs:

1. Check the action belongs to a resource in your plan. If it doesn't, asplanned did its job, and you should find out why the provider made that call.
2. If it does belong, that's a gap in asplanned. [Open an issue](https://github.com/geek0ps/asplanned/issues) with the resource type and the action.

If the message names an identity policy, boundary or SCP instead, the apply role itself doesn't have the permission.

### The credentials expire part way

Sessions last 15 minutes by default. Pass a longer `--duration`, such as `--duration 45m`. The most you can use is the role's maximum session length, or 1 hour when one role assumes another.

### A private registry or HTTP backend can't log in

With `--run-as`, registry tokens and HTTP backend logins aren't passed on. [Name them in `--run-as-env`](run-as.md#what-terraform-gets).

## After the apply

### The IAM check failed

Something in IAM differs from the plan. The output shows both versions. Treat it as a possible attack until you know what changed it. For IAM users and groups, KMS and audit logging, asplanned also writes a `restore.sh` with the commands to undo what it can. Read it before you run it.

### A resource is missing from the state

The run was probably interrupted. See [after an interrupted apply](revocation.md#after-an-interrupted-apply).
