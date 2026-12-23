# Design: asplanned for Azure and Google Cloud

Status: Azure is built (preview, see [the guide](azure.md)); Google Cloud is a proposal.

## Why AWS was the easy case

On AWS, asplanned asks STS for a session of the apply role with a session
policy. AWS gives the session the *intersection* of the role's permissions and
the policy. Nobody grants anything; the launcher identity can't give the apply
more than the apply role already has.

Azure and Google Cloud have no session policies. A token carries all of its
identity's permissions. So limiting an apply means giving an identity exactly
the plan's permissions for the run, then taking them away:

1. An **apply identity** with no standing permissions.
2. A **granter identity** that asplanned uses, inside its own process only, to
   grant the apply identity a custom role with the plan's permissions, scoped
   as narrowly as the cloud allows, and to remove it afterwards.
3. Terraform gets only the apply identity's token.

The granter is the weak point: it can grant permissions. Each cloud has a way
to limit it (below), and it never reaches Terraform's environment, the same as
the unscoped session asplanned already keeps for AWS temporary policies.

## Azure

- **Scopes are predictable.** Resource IDs are built from names known at plan
  time (`/subscriptions/S/resourceGroups/RG/providers/Microsoft.Storage/storageAccounts/NAME`),
  so changes and deletes can be scoped to the exact resource. Creates need the
  resource group as scope, because a role can't be assigned on a resource that
  doesn't exist yet; the custom role's actions still limit what can be created.
- **Mechanism:** one custom role definition per run (`asplanned-<run id>`) with
  the plan's actions, assigned to the apply service principal at each scope;
  both deleted after the run.
- **Limiting the granter:** Azure's constrained delegation lets the granter
  hold "Role Based Access Control Administrator" with a condition: it may only
  assign roles to the apply service principal. Creating custom roles needs
  `Microsoft.Authorization/roleDefinitions/write`, limited to a resource group
  or subscription.
- **Propagation:** Microsoft documents up to 10 minutes for role assignments to
  take effect. asplanned would wait and probe, as it now does for AWS managed
  policies. This is the biggest usability cost.
- **Action data:** pike has about 130 azurerm resource mappings; Azure
  publishes every provider operation (`az provider operation list`) to check
  them against, like the AWS reference check.

## Google Cloud

- **Downscoped tokens** (Credential Access Boundaries) exist but only work for
  Cloud Storage, so they can't be the main mechanism.
- **Mechanism:** one custom role per run with the plan's permissions, bound to
  the apply service account with an IAM condition that expires
  (`request.time < …`), so a crash can't leave access behind. Where IAM
  conditions support `resource.name` for a service, bindings can be limited to
  the planned resources; elsewhere it's project-wide, like the AWS
  actions-only tier.
- **Limiting the granter:** it needs `resourcemanager.projects.setIamPolicy`,
  which is broad. An IAM deny policy or an organisation policy can stop it
  granting roles other than `asplanned-*` to anyone other than the apply
  service account. This needs care and testing.
- **Propagation:** Google documents typically 2 minutes, sometimes 7 or more.
- **Action data:** pike has about 150 google resource mappings.

## Shared problems

- **Concurrent runs** would share the apply identity's grants. asplanned would
  refuse to start while another run's grants exist (a lock), or use one apply
  identity per pipeline.
- **Cleanup after a crash:** grants are named per run and expire (Google) or
  are listed and removed at the next start (Azure).
- **Post-apply check:** as for AWS IAM, compare role assignments and IAM
  policies after the apply with the plan.

## Plan

1. Azure first: exact scoping is possible for most changes, and the granter can
   be limited with built-in constrained delegation.
2. Google Cloud second, starting with the project-wide tier and adding
   `resource.name` conditions service by service.
3. Both tested end to end in real subscriptions and projects, including
   refused unplanned changes, before release.
