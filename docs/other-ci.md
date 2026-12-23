# Other CI systems

asplanned is one binary, so it works anywhere Terraform does. There are two ways to give it credentials.

## With an OIDC token file

Write your CI system's OIDC token to a file and pass its path:

```bash
asplanned exec --web-identity-token-file /path/to/token \
  --role arn:aws:iam::111122223333:role/apply \
  --plan plan.tfplan --region eu-west-1 \
  -- terraform apply plan.tfplan
```

asplanned reads the file again each time it needs it, so systems that refresh the token keep working. The apply role's trust policy must allow your CI's OIDC provider, limited to the repository and branch that may apply.

## With credentials from an earlier step

Leave the token flag out, and asplanned uses the AWS credentials in its environment to assume `--role`. Keep that first identity read-only plus [what asplanned needs](permissions.md). Sessions last at most 1 hour this way.

## Linux runners

Terraform should run as its own OS user. Create it once per machine, and again after a reboot:

```bash
sudo scripts/run-as-setup.sh tfrun
```

Then pass `--run-as tfrun`, or set `ASPLANNED_RUN_AS=tfrun`. [Run Terraform as another user](run-as.md) has the details.
