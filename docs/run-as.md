# Run Terraform as another user

On Linux, a process can read the environment and files of every other process owned by the same user. asplanned holds broader credentials than Terraform should see, so a provider running as the same user could simply take them. With `--github-oidc`, it could request a token of its own.

`--run-as USER` closes this. `exec` on Linux refuses to start without it, unless you pass `--allow-same-user`.

## Set it up

The [GitHub Action](github-actions.md) does this for you. Elsewhere, run [`scripts/run-as-setup.sh`](https://github.com/geek0ps/asplanned/blob/main/scripts/run-as-setup.sh) from the repository:

```bash
sudo scripts/run-as-setup.sh tfrun
```

It creates a user with no login shell and no sudo, blocks the EC2 and Azure metadata endpoints and Azure's WireServer for it with `iptables`, and creates the lock file `/run/asplanned/tfrun.lock`. `/run` is cleared on reboot, so run it again after one.

Then:

```bash
asplanned exec --run-as tfrun --role ... --plan plan.tfplan -- terraform apply plan.tfplan
```

You can set `ASPLANNED_RUN_AS=tfrun` instead of passing the flag.

You also need to make sure that:

- the user can read the working directory, and write `.terraform` and the state;
- asplanned's own user has passwordless sudo to it, with `SETENV` unless the sudoers rule is `ALL`;
- `terraform init` and `terraform plan` run as that user too, because `plan` also starts providers.

## What Terraform gets

- the scoped credentials;
- `TF_*` variables, except registry tokens (`TF_TOKEN_*`) and the HTTP backend's login (`TF_HTTP_USERNAME`, `TF_HTTP_PASSWORD`);
- proxy and locale settings;
- a fresh, empty `HOME`.

Nothing is passed on the command line, which every user on the machine can read.

If a private registry needs its token, name it:

```bash
asplanned exec --run-as tfrun --run-as-env TF_TOKEN_registry_example_com ...
```

## Which users it accepts

The user must exist only for asplanned, because **asplanned kills all of its processes before and after each run**. It refuses root, users with a login shell, users in groups that lead to root (such as `sudo`, `wheel` and `docker`), and users with any sudo rules.

To list the sudo rules, asplanned runs `sudo -n -l -U USER`, which needs its own user to be root or allowed sudo `ALL`. Otherwise it asks as the user itself, and refuses the user unless sudo says it has no rules.

asplanned finds leftover processes by reading `/proc` itself, not with tools running as the user, which a leftover process could interfere with. The run fails if any process survives.

Two runs can't share the user at the same time; the second one is refused, whoever starts it. The lock is `/run/asplanned/USER.lock`, which must exist and be owned by root. asplanned also refuses to run if `/proc` is mounted with `hidepid`, because it couldn't check for leftover processes.

## Without it

`--allow-same-user` accepts the risk. A provider can then read asplanned's environment and your credential files. It can also stop asplanned before the credentials are revoked, in which case they last until `--duration` ends. That's reasonable for a trial on your own machine, but not for CI.

On macOS and Windows, `exec` runs without `--run-as`, and Terraform runs as your own user.

Without `--run-as`, asplanned runs Terraform in a process group of its own and kills what is left of the group when Terraform exits. A process can leave the group, so this isn't a guarantee: revoking the credentials is. It isn't done when Terraform's input is a terminal, or on Windows.
