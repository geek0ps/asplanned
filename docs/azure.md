# Azure (preview)

An Azure token carries all of its identity's permissions, and there is no way to narrow it for one session. So on Azure, asplanned gives an identity with no permissions exactly what the plan needs, runs Terraform as that identity, and takes the permissions away.

## Set up two identities

**The apply identity** is an app registration with **no role assignments**. Terraform runs as this one. asplanned refuses to start if it has any.

**The granter** is you, or your CI's identity. It needs permission to create custom roles and role assignments in the subscription. Limit it with Azure's [constrained delegation](https://learn.microsoft.com/azure/role-based-access-control/delegate-role-assignments-overview), so it can only assign roles to the apply identity.

## Apply

```bash
export ASPLANNED_AZURE_CLIENT_SECRET=...   # the apply identity's secret
asplanned exec --azure-client-id APP_ID --azure-tenant-id TENANT --azure-subscription SUB \
  --plan plan.tfplan -- terraform apply plan.tfplan
```

Add `--dry-run` to see each resource's limits, every scope and action, and the checks made before anything is granted. On Linux, `exec` also needs [`--run-as`](run-as.md) or `--allow-same-user`.

During the run, asplanned:

1. creates a temporary custom role for each scope and assigns it to the apply identity;
2. waits until Azure reports the permissions as active, which took between a few seconds and 3 minutes in testing and can take up to 10;
3. runs Terraform as the apply identity, with the granter's login out of its environment;
4. deletes the roles and assignments, then compares role assignments and storage settings with the plan.

If a crash leaves roles behind, they expire, and the next run removes them.

## In CI

Use `--github-oidc` or `--web-identity-token-file` in place of the secret. Give the granter's federated credential a different audience **and** a different subject from the apply identity's, so Terraform can't exchange its token for the granter's.

## What it supports

asplanned supports about 670 `azurerm` resource types. Others stop the run with a reason, including Key Vault, role definitions and AKS.

- **Changes and deletes** are limited to the exact resource.
- **Creates** are limited to the resource type, on the resource group or an existing parent. Create resource groups in an apply of their own first.
- **Role assignments** are limited to the planned role and principal. Owner, Contributor and other roles that can grant access are refused unless you pass `--allow-privileged-role-assignments`.

[Azure: types and limits](azure-types.md) has the details and known gaps.
