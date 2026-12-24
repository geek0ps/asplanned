# How asplanned limits Azure changes

How tightly each change is limited:

- **Changes and deletes:** on the exact resource ID from the plan, for that resource's type only. asplanned checks that the ID really is a resource of the planned type, in the subscription you apply to.
- **Creates:** on the resource the new one goes in, when it already exists (a new subnet is granted `subnets/write` on its virtual network only). Otherwise, on the resource group, limited to the resource's type. A role can't be assigned on something that doesn't exist yet. Create resource groups in their own apply first: asplanned refuses a plan that creates a group and resources in it.
- **What a create grant also covers:** a grant on a group or parent covers the existing resources of that type there too. For most types this is the price of creating something. For two kinds of type it is too much, so before granting, asplanned lists the existing resources of the type at that scope (as the granter) and refuses if any isn't changed by the plan:
  - Types that **run code or carry a managed identity**, and the code their parent runs: virtual machines and scale sets, logic apps, container groups, Batch, Databricks, HDInsight, Spring apps, ML computes, automation runbooks, schedules and webhooks, data factory pipelines and the like. Rewriting an existing one would run code as its identity.
  - **Network security settings:** virtual networks and subnets, network interfaces, security groups and rules, route tables and routes, firewall rules on databases and caches, Azure Firewall and WAF policies, load balancers. Rewriting an existing one could open the network.
  - **Links** to resources created in the same plan (the `join` grant goes on the group for that type).
  For example, adding a rule to a security group that already has rules outside the plan is refused. Apply it with a reviewed change to the other rules, or without asplanned. Something created by someone else while the run is in progress isn't caught. The list is shown in `--dry-run`.
- **Links:** when a change refers to another resource by ID (a network interface's subnet, a subnet's network security group, a rule's application security group), asplanned grants Azure's `join` action on exactly that resource. If the linked resource is created in the same plan, the grant goes on its resource group instead, with the check above. Join actions come only from attributes that hold IDs (`subnet_id`, `*_ids`), never from tags or descriptions. A join granted at a scope can be used by any resource in the run, but only on resources the plan links to. Associations, such as a route table on a subnet, write the subnet, and removing one never grants a delete. The only associations supported are the subnet ones (security group, route table, NAT gateway).
- **Deleting a resource group** deletes everything in it, without Azure checking permissions on each resource. asplanned refuses unless everything in the group is also deleted by the plan. Deleting any other parent (a SQL server, an automation account) deletes its children too: that is what the reviewed delete does.
- **Code the plan hides:** `custom_data`, `user_data` and extension blocks on virtual machines and scale sets show as "(sensitive value)" in a plan. Creating or changing them is refused for now.
- **Creating a resource group** grants `resourceGroups/write` on the subscription, so during that run a provider could also create other groups or change tags on existing ones. Apply resource groups in a small run of their own.
- **Reads** stay broad: `*/read` on each resource group the run touches. Some resources return settings in plain text when read (automation variables that aren't encrypted, container environment variables that aren't secure, literal parameters in logic app definitions). A provider could read those.
- **Never granted:** `Microsoft.Authorization` actions other than conditioned role assignment writes (below), `assign/action` on anything but the identities the plan uses, wildcards, and anything outside the target subscription.

The granter's login: Terraform runs as the same OS user as asplanned. asplanned clears `ARM_*` and `AZURE_*` variables and points the Azure CLI at an empty directory, but a provider can still read the granter's Azure CLI token cache from `~/.azure` by its path. asplanned warns when it finds one. In CI, have a separate job or step do the granting, or run the apply as another OS user or in a container without that directory. With `--github-oidc`, Terraform gets the apply identity's GitHub token, so the granter's federated credential must not accept it: give it a different audience **and** a different subject (for example a GitHub `environment:` the apply job doesn't use).

Supported types: asplanned covers 669 of the 1,141 resource types in `hashicorp/azurerm` v4.81.0. The table comes from `tools/genazure`, which reads the provider's source (documented import IDs, and each resource's Create function for the attributes that build the ID), the provider schema, and `az provider operation list`. A type is supported only if Azure defines `<type>/write` for it. Real applies, updates and destroys were tested with networking, compute placement, identity, gallery and SSH key types. `--dry-run` marks the other types. A type may need Azure actions beyond its own write and delete (starting, publishing, validating), and those fail the apply until asplanned maps them.

These stop the run, with the reason. Support for them is planned, with checks after the apply:

- Role definitions, other access grants (database AD administrators, Kusto principal assignments, users), Key Vault, policy, locks, federated identity credentials, Defender and Sentinel settings, and template deployments.
- VM and scale set extensions and run commands: they run code that can use the machine's identity.
- Types whose ID is another resource's (an API's policy, for example), so a grant would cover the whole resource.
- Types whose provider reads back keys, secrets or connection strings with list-keys style POST actions, for example Cosmos DB, container registries and AKS.
- Data-plane resources (storage containers and blobs, Key Vault secrets).
- Resources that run code (container groups, VMs, scale sets, logic apps, data factories, batch pools and similar) and attach an existing user-assigned managed identity. The run could put its own code on the resource and act as that identity.
- Associations other than the subnet ones, for example storage account network rules and customer-managed keys. These need write on the whole account.
- Extension resources, subscription-level resources, Terraform IDs that join two resources, and types whose ID asplanned can't build from the plan.

`asplanned exec --dry-run` shows each resource's tier (exact, parent resource, resource group, subscription), every scope and action, and the checks the granter runs before anything is granted.

Regenerating the table:

```bash
git clone --depth 1 --branch v4.81.0 --filter=blob:none --sparse https://github.com/hashicorp/terraform-provider-azurerm.git azurerm
(cd azurerm && git sparse-checkout set website/docs/r internal/services)
terraform providers schema -json | gzip > schema.json.gz   # in a stack pinning azurerm 4.81.0
az provider operation list -o json | gzip > ops.json.gz
az provider list --query "[].{ns:namespace, types:resourceTypes[].{t:resourceType, v:apiVersions}}" -o json | gzip > api.json.gz
go run ./tools/genazure -src azurerm -schema schema.json.gz -ops ops.json.gz -api api.json.gz
```

### Access-control and secret-bearing types

These types can give someone access the plan doesn't show, so each is limited more tightly than a normal resource and checked again after the apply. The check runs after asplanned has removed its own roles and Azure has stopped honouring them, so nothing still running as the apply identity can change things behind it. If the check finds anything the plan didn't contain, asplanned says **ACCESS CHANGED OUTSIDE THE PLAN**, lists it, and exits with an error. It doesn't undo the change: review and undo it yourself.

**Role assignments (`azurerm_role_assignment`)**

- The run gets `roleAssignments/write` (and `/delete` for planned removals) at exactly each planned scope, through a role assignment carrying an Azure ABAC condition. The condition allows only the planned pairs of role definition and principal: assigning another role, or the planned role to anyone else, is refused by Azure. Removals are limited the same way, checked against the assignment being removed.
- The scope must already exist and be the subscription, a resource group or a resource in it. Management groups, other subscriptions and cross-tenant delegation are refused. `role_definition_id` or `role_definition_name`, `principal_id`, `scope` and `condition` must be known when you plan: assign a role to an identity created in the same plan in a later apply.
- Refused before anything is granted:
  - Any role assigned to the apply identity itself.
  - Roles that can grant or take over access: Owner, Contributor, User Access Administrator, Role Based Access Control Administrator, Managed Identity Operator and Contributor; any role whose actions include `*`, `*/write`, a `Microsoft.Authorization` write (role assignments or definitions, policy, locks, deny assignments, `elevateAccess`), a managed identity write or `assign/action`, a `list…Keys` action, a Key Vault write, Lighthouse delegation, Cosmos DB role assignments or VM run commands; and any role with data actions (such as Storage Blob Data Reader). Pass `--allow-privileged-role-assignments` if the plan really should assign one. The condition still limits the run to the planned principal.
  - A role assigned to a group (its members get the role, and the plan doesn't show who they are), unless you pass the same flag; and a role assignment that doesn't set `principal_type`. Azure checks the stated type against the principal when Terraform writes it.
  - asplanned's own temporary roles.
- After the apply, asplanned lists the assignments at and below each planned scope and compares them with a list taken just before: every new assignment must match a planned one exactly (scope, role, principal, condition, and name if the plan sets one), and every removed one must be a planned removal. It also checks that the apply identity has no role assignments other than asplanned's own.
- What the condition can't limit: an assignment's own `condition` and `description`, and assigning the planned pair at a scope below the planned one (the grant is inherited). The after-run check catches both, but only after the run: the planned principal could use such an assignment while the run lasts.
- Before granting, asplanned refuses a plan that would give the apply identity access through another principal: a group it is in (directly or through other groups) or owns, or a service principal it owns, or whose application it owns. The apply identity can read its own groups and what it owns without any permission. Only if it owns something does asplanned need to look up the plan's service principals, as the granter, which must then be able to read the directory (for a service principal, the Microsoft Graph application permission `Application.Read.All`). If neither identity can make a check, asplanned warns and carries on.
- What asplanned doesn't check: the other members of a group you allow with the flag, or what a planned service principal's other owners can do (they can add a secret and act as it). Review the principals in the plan.

`azurerm_role_definition` still stops the run: Azure can't limit `roleDefinitions/write` to the planned actions, and changing a role changes every existing assignment of it. Create custom roles outside asplanned.

**User-assigned managed identities**

A resource that refers to a user-assigned identity (`identity_ids`, `user_assigned_identity_id`, …) gets `userAssignedIdentities/assign/action` on exactly that identity, nothing wider. The identity must already exist: a plan that creates an identity and attaches it is refused (apply the identity first). An identity reference that isn't known until apply is refused for the same reason. A resource type that runs code or carries an identity (VMs and scale sets, container groups, logic apps, data factories, SQL servers and the other types whose group-wide create needs a check) can't use one at all: whatever the run put in it could take the identity's tokens and act with all of the identity's access, which the plan doesn't show, for up to 24 hours. Attach identities to those outside asplanned. During the run, any resource the run can write could be given one of the plan's identities.

**Key Vault** (`azurerm_key_vault`, `azurerm_key_vault_access_policy`, keys, secrets, certificates) still stops the run. Azure can't limit `vaults/write` or `vaults/accessPolicies/write` to the planned access policies, so a run that may write a vault could give itself access to the vault's secrets, and keys, secrets and certificates are data plane. Manage Key Vault outside asplanned for now.

**Storage accounts (`azurerm_storage_account`)**

- Management plane only. Set `features { storage { data_plane_available = false } }` in the azurerm provider: with the data plane on (the default), the provider reads every account's keys to call the blob and queue services, and asplanned refuses the plan. `queue_properties` and `static_website` (data plane) are refused.
- Changes and deletes are exact. A new account is granted `storageAccounts/write` on its resource group, after checking the group has no other storage account; a storage account that appears there without being in the plan is reported after the apply. `blobServices/write` and `fileServices/write` are added only when the configuration sets `blob_properties` or `share_properties`.
- `listKeys/action` is granted only when the configuration uses the account's keys or connection strings (`primary_access_key`, `primary_connection_string`, …) and the account already exists, on exactly that account. Without it the provider carries on and leaves the key attributes empty. After the apply, asplanned compares each planned account's access settings with a copy read before, and reports a change the plan doesn't make. It compares public blob access, shared key access, public network access, the network rules (default action, IP rules, subnets, resource instances, bypass), local users, SFTP, NFSv3, HTTPS only, the minimum TLS version, cross-tenant replication, the copy scope, OAuth by default, the default share permission, the SAS and key expiry policies, infrastructure encryption, and the customer-managed key and its identity. If the plan sets one of the block settings to something it doesn't know until the apply, such as a subnet it also creates, asplanned warns before the run and doesn't compare that one. **Risk:** the keys give full access to the account's data until they are rotated, and anything running as the apply identity during that run can read them. A plan that uses a new account's keys is refused: apply the account first.

Tested live in a real subscription with a no-permission apply identity: identities, a storage account (create, identity change, destroy), role assignments by role name at a group and an account (create, delete, replace), identity attach, listKeys, and the refusals. A command run as the apply identity under a plan's grants was refused by Azure when it tried to assign the planned role to another principal, another role to the planned principal, Owner, any role to itself, the planned pair at a wider scope, or attach an identity the plan doesn't use.

Tested live for v0.1.0-alpha.9, with a virtual network and a storage account with network rules and a SAS policy (create, update, destroy):

- After a normal create, update and destroy, the check reported nothing and none of asplanned's roles or assignments were left.
- A command run as the apply identity lowered the account's minimum TLS version and added an IP rule. Both were reported, and the run failed.
- A process left running after Terraform was killed.
- A plan that assigned a role to a group the apply identity was in was refused before anything was granted, even with `--allow-privileged-role-assignments`. The check also found a group the apply identity only owned.
- The network failed while asplanned was removing its roles. It listed the role it couldn't confirm as deleted, and the run failed.

Not tested live: a plan that assigns a role to a service principal the apply identity owns. Unit tests cover it.
