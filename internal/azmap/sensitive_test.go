package azmap

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

const (
	principal = "11111111-2222-3333-4444-555555555555"
	tenant    = "99999999-8888-7777-6666-555555555555"
	reader    = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
)

// features sets the azurerm provider's features block in a plan.
func features(p *tfplan.Plan, feats string) *tfplan.Plan {
	if p.Configuration == nil {
		p.Configuration = &tfplan.Config{}
	}
	p.Configuration.ProviderConfig = map[string]tfplan.ProviderConfig{
		"azurerm": {Name: "azurerm", FullName: "registry.terraform.io/hashicorp/azurerm",
			Expressions: map[string]json.RawMessage{"features": json.RawMessage(feats)}},
	}
	return p
}

const noDataPlane = `[{"storage":[{"data_plane_available":{"constant_value":false}}]}]`

// Nothing sensitive is ever granted through the plain grants: role
// assignment writes go only through conditional grants (azsens).
func noAuthz(t *testing.T, r Result) {
	t.Helper()
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if strings.HasPrefix(strings.ToLower(a), "microsoft.authorization/") || strings.Contains(a, "*") {
				t.Errorf("grants %s at %s", a, g.Scope)
			}
		}
	}
}

func roleAssignment(scope string, extra map[string]any) tfplan.ResourceChange {
	after := map[string]any{"scope": scope, "principal_id": principal,
		"role_definition_id": "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + reader}
	for k, v := range extra {
		after[k] = v
	}
	c := rc("azurerm_role_assignment", "azurerm_role_assignment.a", []string{"create"}, nil, after)
	c.Change.AfterUnknown = map[string]any{"name": true, "principal_type": true, "role_definition_name": true, "id": true}
	return c
}

func TestRoleAssignmentCreateIsConditional(t *testing.T) {
	p := plan(t, roleAssignment(rg, nil))
	p.ResourceChanges[0].Change.AfterUnknown = map[string]any{"name": true, "principal_type": true, "role_definition_name": true}
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	noAuthz(t, r)
	if len(r.RoleAssignments) != 1 {
		t.Fatalf("got %+v", r.RoleAssignments)
	}
	ra := r.RoleAssignments[0]
	if ra.Scope != rg || ra.RoleDefinition != reader || ra.Principal != principal || ra.Op != tfplan.OpCreate || ra.ID != "" {
		t.Errorf("got %+v", ra)
	}
	if len(r.Groups) != 1 || r.Groups[0] != rg {
		t.Errorf("groups %v", r.Groups)
	}
}

func TestRoleAssignmentByNameAndName(t *testing.T) {
	name := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	c := roleAssignment(rg, map[string]any{"role_definition_id": "", "role_definition_name": "Reader", "name": name})
	c.Change.AfterUnknown = map[string]any{"role_definition_id": true}
	r := Map(plan(t, c), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	ra := r.RoleAssignments[0]
	if ra.RoleName != "Reader" || ra.RoleDefinition != "" || ra.ID != rg+"/providers/Microsoft.Authorization/roleAssignments/"+name {
		t.Errorf("got %+v", ra)
	}
}

func TestRoleAssignmentRefusals(t *testing.T) {
	newGroup := rc("azurerm_storage_account", "azurerm_storage_account.s", []string{"create"}, nil, map[string]any{"name": "s", "resource_group_name": "app"})
	for name, c := range map[string]tfplan.ResourceChange{
		"management group":   roleAssignment("/providers/Microsoft.Management/managementGroups/mg", nil),
		"other subscription": roleAssignment("/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/x", nil),
		"tenant root":        roleAssignment("/", nil),
		"path tricks":        roleAssignment(rg+"/../other", nil),
		"principal not guid": roleAssignment(rg, map[string]any{"principal_id": "x"}),
		"other sub role":     roleAssignment(rg, map[string]any{"role_definition_id": "/subscriptions/00000000-0000-0000-0000-000000000002/providers/Microsoft.Authorization/roleDefinitions/" + reader}),
		"role name quote":    roleAssignment(rg, map[string]any{"role_definition_id": "", "role_definition_name": "x' or roleName eq 'Owner"}),
		"delegated":          roleAssignment(rg, map[string]any{"delegated_managed_identity_resource_id": rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/i"}),
		"scope created":      roleAssignment(rg+"/providers/Microsoft.Storage/storageAccounts/s", nil),
	} {
		cs := []tfplan.ResourceChange{c}
		if name == "scope created" {
			cs = append(cs, newGroup)
		}
		p := features(plan(t, cs...), noDataPlane)
		r := Map(p, Target{sub})
		if len(r.Problems) == 0 {
			t.Errorf("%s: no problem", name)
		}
		for _, ra := range r.RoleAssignments {
			t.Errorf("%s: mapped %+v", name, ra)
		}
		noAuthz(t, r)
	}
	unknown := roleAssignment(rg, nil)
	unknown.Change.AfterUnknown = map[string]any{"principal_id": true}
	unknownCond := roleAssignment(rg, nil)
	unknownCond.Change.AfterUnknown = map[string]any{"condition": true}
	update := roleAssignment(rg, nil)
	update.Change.Actions = []string{"update"}
	for name, c := range map[string]tfplan.ResourceChange{"unknown principal": unknown, "unknown condition": unknownCond, "update": update} {
		if r := Map(plan(t, c), Target{sub}); len(r.Problems) == 0 || len(r.RoleAssignments) != 0 {
			t.Errorf("%s: got %v / %v", name, r.Problems, r.RoleAssignments)
		}
	}
}

func TestRoleAssignmentDeleteNeedsItsOwnID(t *testing.T) {
	id := rg + "/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	before := map[string]any{"id": id, "scope": rg, "principal_id": principal,
		"role_definition_id": "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/" + reader}
	r := Map(plan(t, rc("azurerm_role_assignment", "azurerm_role_assignment.a", []string{"delete"}, before, nil)), Target{sub})
	if len(r.Problems) > 0 || len(r.RoleAssignments) != 1 || r.RoleAssignments[0].ID != id || r.RoleAssignments[0].Op != tfplan.OpDelete {
		t.Fatalf("got %v / %+v", r.Problems, r.RoleAssignments)
	}
	before["id"] = rg + "/providers/Microsoft.Network/virtualNetworks/v/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	r = Map(plan(t, rc("azurerm_role_assignment", "azurerm_role_assignment.a", []string{"delete"}, before, nil)), Target{sub})
	if len(r.Problems) == 0 {
		t.Errorf("an ID at another scope was accepted")
	}
}

func TestRoleDefinitionFailsClosed(t *testing.T) {
	r := Map(plan(t, rc("azurerm_role_definition", "azurerm_role_definition.d", []string{"create"}, nil, map[string]any{"name": "d", "scope": rg})), Target{sub})
	if len(r.Problems) != 1 || len(r.Grants) != 0 {
		t.Errorf("got %v / %v", r.Problems, r.Grants)
	}
	for _, s := range Supported() {
		if s == "azurerm_role_definition" {
			t.Error("azurerm_role_definition is listed as supported")
		}
	}
}

func storage(actions []string, before map[string]any) tfplan.ResourceChange {
	after := map[string]any{"name": "s", "resource_group_name": "app", "location": "uksouth"}
	if before != nil {
		after["id"] = before["id"]
	}
	return rc("azurerm_storage_account", "azurerm_storage_account.s", actions, before, after)
}

func TestStorageAccountNeedsDataPlaneOff(t *testing.T) {
	r := Map(plan(t, storage([]string{"create"}, nil)), Target{sub})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "data_plane_available") || len(r.Grants) != 0 {
		t.Errorf("got %v / %v", r.Problems, r.Grants)
	}
	r = Map(features(plan(t, storage([]string{"create"}, nil)), noDataPlane), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if g := grants(r); g != `[{"Scope":"`+rg+`","Actions":["Microsoft.Storage/storageAccounts/write"]}]` {
		t.Errorf("grants %s", g)
	}
	if len(r.Checks) != 1 || r.Checks[0].Type != "Microsoft.Storage/storageAccounts" {
		t.Errorf("checks %+v", r.Checks)
	}
}

// keyRef makes the configuration refer to the account's key.
func keyRef(p *tfplan.Plan) *tfplan.Plan {
	p.Configuration.RootModule.Resources = append(p.Configuration.RootModule.Resources, tfplan.ConfigResource{
		Address: "azurerm_linux_function_app.f",
		Expressions: map[string]json.RawMessage{"storage_account_access_key": json.RawMessage(
			`{"references":["azurerm_storage_account.s.primary_access_key","azurerm_storage_account.s"]}`)},
	})
	return p
}

func TestStorageKeysOnlyWhenUsedAndExact(t *testing.T) {
	id := rg + "/providers/Microsoft.Storage/storageAccounts/s"
	up := storage([]string{"update"}, map[string]any{"id": id, "name": "s", "resource_group_name": "app"})
	if g := grants(Map(features(plan(t, up), noDataPlane), Target{sub})); strings.Contains(g, "listKeys") {
		t.Errorf("listKeys granted though nothing uses the keys: %s", g)
	}
	up = storage([]string{"update"}, map[string]any{"id": id, "name": "s", "resource_group_name": "app"})
	r := Map(keyRef(features(plan(t, up), noDataPlane)), Target{sub})
	if g := grants(r); !strings.Contains(g, `{"Scope":"`+id+`","Actions":["Microsoft.Storage/storageAccounts/listKeys/action"]}`) {
		t.Errorf("grants %s", g)
	}
	r = Map(keyRef(features(plan(t, storage([]string{"create"}, nil)), noDataPlane)), Target{sub})
	if len(r.Problems) == 0 || strings.Contains(grants(r), "listKeys") {
		t.Errorf("new account's keys: got %v / %s", r.Problems, grants(r))
	}
}

func TestStorageDataPlaneBlocksRefused(t *testing.T) {
	c := storage([]string{"create"}, nil)
	c.Change.After["static_website"] = []any{map[string]any{"index_document": "i"}}
	if r := Map(features(plan(t, c), noDataPlane), Target{sub}); len(r.Problems) == 0 {
		t.Error("static_website accepted")
	}
	c = storage([]string{"create"}, nil)
	c.Change.After["blob_properties"] = []any{map[string]any{"versioning_enabled": true}}
	p := features(plan(t, c), noDataPlane)
	if g := grants(Map(p, Target{sub})); strings.Contains(g, "blobServices/write") {
		t.Errorf("blob service write granted though the configuration doesn't set it: %s", g)
	}
	p.Configuration.RootModule.Resources = []tfplan.ConfigResource{{Address: "azurerm_storage_account.s",
		Expressions: map[string]json.RawMessage{"blob_properties": json.RawMessage(`[{"versioning_enabled":{"constant_value":true}}]`)}}}
	if g := grants(Map(p, Target{sub})); !strings.Contains(g, "blobServices/write") || strings.Contains(g, "fileServices") {
		t.Errorf("grants %s", g)
	}
}

// A dynamic identity block hides the reference from the configuration:
// the unknown value alone must refuse it.
func TestUnknownIdentityIsRefused(t *testing.T) {
	c := rc("azurerm_storage_account", "azurerm_storage_account.s", []string{"update"},
		map[string]any{"id": rg + "/providers/Microsoft.Storage/storageAccounts/s", "name": "s", "resource_group_name": "app"},
		map[string]any{"name": "s", "resource_group_name": "app", "identity": []any{map[string]any{"type": "UserAssigned"}}})
	c.Change.AfterUnknown = map[string]any{"identity": []any{map[string]any{"identity_ids": true}}}
	r := Map(features(plan(t, c), noDataPlane), Target{sub})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "identity_ids") {
		t.Errorf("got %v", r.Problems)
	}
	// principal_id of a new identity is not an identity reference.
	c.Change.AfterUnknown = map[string]any{"identity": []any{map[string]any{"principal_id": true}}}
	if r := Map(features(plan(t, c), noDataPlane), Target{sub}); len(r.Problems) != 0 {
		t.Errorf("got %v", r.Problems)
	}
}

func TestNewIdentityUseIsRefused(t *testing.T) {
	uai := rc("azurerm_user_assigned_identity", "azurerm_user_assigned_identity.i", []string{"create"}, nil,
		map[string]any{"name": "i", "resource_group_name": "app"})
	df := rc("azurerm_storage_account", "azurerm_storage_account.r", []string{"create"}, nil,
		map[string]any{"name": "r", "resource_group_name": "app",
			"identity": []any{map[string]any{"type": "UserAssigned", "identity_ids": []any{rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/i"}}}})
	r := Map(features(plan(t, uai, df), noDataPlane), Target{sub})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "apply the identity first") {
		t.Errorf("got %v", r.Problems)
	}
	if strings.Contains(grants(r), "assign") {
		t.Errorf("grants %s", grants(r))
	}
	other := "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/x/providers/Microsoft.ManagedIdentity/userAssignedIdentities/i"
	df.Change.After["identity"] = []any{map[string]any{"type": "UserAssigned", "identity_ids": []any{other}}}
	if r := Map(plan(t, df), Target{sub}); len(r.Problems) != 1 {
		t.Errorf("identity in another subscription: got %v", r.Problems)
	}
}

func TestStorageAccountRecorded(t *testing.T) {
	after := map[string]any{"name": "s", "resource_group_name": "app", "location": "uksouth",
		"shared_access_key_enabled": false, "allow_nested_items_to_be_public": false}
	r := Map(features(plan(t, rc("azurerm_storage_account", "azurerm_storage_account.s", []string{"create"}, nil, after)), noDataPlane), Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	if len(r.Accounts) != 1 || r.Accounts[0].Settings["allowSharedKeyAccess"] != "false" || r.Accounts[0].Settings["allowBlobPublicAccess"] != "false" {
		t.Errorf("accounts %+v", r.Accounts)
	}
}

func TestKeyVaultFailsClosed(t *testing.T) {
	for _, typ := range []string{"azurerm_key_vault", "azurerm_key_vault_access_policy", "azurerm_key_vault_key", "azurerm_key_vault_secret", "azurerm_key_vault_certificate"} {
		for _, op := range []string{"create", "update", "delete"} {
			id := rg + "/providers/Microsoft.KeyVault/vaults/v"
			vals := map[string]any{"id": id, "name": "v", "resource_group_name": "app", "location": "uksouth", "tenant_id": tenant, "key_vault_id": id}
			var before, after map[string]any
			if op != "create" {
				before = vals
			}
			if op != "delete" {
				after = vals
			}
			r := Map(plan(t, rc(typ, typ+".x", []string{op}, before, after)), Target{sub})
			if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "Key Vault isn't supported") || len(r.Grants) != 0 {
				t.Errorf("%s %s: %v / %v", typ, op, r.Problems, r.Grants)
			}
		}
		if Unsupported()[typ] == "" {
			t.Errorf("%s not listed as unsupported", typ)
		}
	}
}

// An account created and another deleted in the same group: the one being
// deleted may not count as already there.
func TestGroupCheckLeavesOutDeletedAccounts(t *testing.T) {
	gone := rg + "/providers/Microsoft.Storage/storageAccounts/old"
	acct := func(name string) map[string]any {
		return map[string]any{"name": name, "resource_group_name": "app", "location": "uksouth", "account_tier": "Standard", "account_replication_type": "LRS"}
	}
	old := acct("old")
	old["id"] = gone
	p := features(plan(t,
		rc("azurerm_storage_account", "azurerm_storage_account.s", []string{"create"}, nil, acct("s")),
		rc("azurerm_storage_account", "azurerm_storage_account.old", []string{"delete"}, old, nil)), noDataPlane)
	r := Map(p, Target{sub})
	if len(r.Problems) > 0 {
		t.Fatal(r.Problems)
	}
	n := 0
	for _, c := range r.Checks {
		n++
		for a := range c.Allowed {
			if strings.EqualFold(a, gone) {
				t.Errorf("deleted account allowed in %+v", c)
			}
		}
	}
	if n == 0 {
		t.Error("no group check")
	}
}

// Attaching an identity to something that runs code would let the run act
// as the identity, with access the plan doesn't show.
func TestIdentityUseOnCodeRefused(t *testing.T) {
	uai := rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/i"
	for _, typ := range []string{"azurerm_data_factory", "azurerm_container_group", "azurerm_linux_virtual_machine", "azurerm_logic_app_workflow", "azurerm_mssql_server"} {
		vals := map[string]any{"name": "r", "resource_group_name": "app",
			"identity": []any{map[string]any{"type": "UserAssigned", "identity_ids": []any{uai}}}}
		r := Map(plan(t, rc(typ, typ+".r", []string{"create"}, nil, vals)), Target{sub})
		found := false
		for _, pr := range r.Problems {
			found = found || strings.Contains(pr.Reason, "runs code or carries an identity")
		}
		if !found || strings.Contains(grants(r), "assign") {
			t.Errorf("%s: %v / %s", typ, r.Problems, grants(r))
		}
	}
}

func TestAzapiIsRefused(t *testing.T) {
	c := rc("azapi_resource", "module.nsg.azapi_resource.nsg", []string{"create"}, nil, map[string]any{"name": "n"})
	p := plan(t, c)
	p.ResourceChanges[0].ProviderName = "registry.opentofu.org/azure/azapi"
	r := Map(p, Target{sub})
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].String(), "azapi provider") {
		t.Errorf("got %v", r.Problems)
	}
	p.ResourceChanges[0].Change.Actions = []string{"no-op"}
	if r := Map(p, Target{sub}); len(r.Problems) != 0 {
		t.Errorf("no change: got %v", r.Problems)
	}
	p.ResourceChanges[0].ProviderName = "registry.terraform.io/hashicorp/random"
	p.ResourceChanges[0].Change.Actions = []string{"create"}
	if r := Map(p, Target{sub}); len(r.Problems) != 0 {
		t.Errorf("another provider: got %v", r.Problems)
	}
}

// The planned network rules, SAS policy and encryption key, told apart from
// ones the plan leaves out or doesn't know yet.
func TestStorageAccountBlocks(t *testing.T) {
	acct := func(after, unknown map[string]any, config string) Account {
		t.Helper()
		after["name"], after["resource_group_name"] = "s", "app"
		c := rc("azurerm_storage_account", "azurerm_storage_account.s", []string{"create"}, nil, after)
		c.Change.AfterUnknown = unknown
		p := features(plan(t, c), noDataPlane)
		expr := map[string]json.RawMessage{}
		if config != "" {
			expr["network_rules"] = json.RawMessage(config)
		}
		p.Configuration.RootModule.Resources = []tfplan.ConfigResource{{Address: "azurerm_storage_account.s", Expressions: expr}}
		r := Map(p, Target{sub})
		if len(r.Problems) > 0 || len(r.Accounts) != 1 {
			t.Fatalf("%v %v", r.Problems, r.Accounts)
		}
		return r.Accounts[0]
	}
	const ips, nets = "networkAcls.ipRules", "networkAcls.virtualNetworkRules"
	a := acct(map[string]any{
		"network_rules": []any{map[string]any{"default_action": "Deny", "ip_rules": []any{"192.0.2.2", "192.0.2.1"}, "bypass": []any{"None"}, "virtual_network_subnet_ids": []any{},
			"private_link_access": []any{map[string]any{"endpoint_resource_id": "/subscriptions/S/x"}}}},
		"sas_policy":           []any{},
		"customer_managed_key": []any{map[string]any{"key_vault_key_id": "https://v.vault.azure.net/keys/k/", "user_assigned_identity_id": "/subscriptions/S/id"}},
	}, map[string]any{"customer_managed_key": []any{map[string]any{"managed_hsm_key_id": true}}}, `[{"default_action":{},"ip_rules":{}}]`)
	for k, want := range map[string]string{ips: "192.0.2.1, 192.0.2.2", nets: "", "networkAcls.bypass": "", "networkAcls.resourceAccessRules": "subscriptions/s/x",
		"sasPolicy.sasExpirationPeriod": "", "encryption.key": "https://v.vault.azure.net/keys/k", "encryption.identity.userAssignedIdentity": "subscriptions/s/id"} {
		if got, ok := a.Settings[k]; !ok || got != want {
			t.Errorf("%s: %q, %v; want %q", k, got, ok, want)
		}
	}
	if len(a.Unknown) != 0 {
		t.Errorf("unknown %v", a.Unknown)
	}

	// Computed because the configuration leaves it out: not planned, and not
	// something the user has to be told about.
	a = acct(map[string]any{}, map[string]any{"network_rules": true}, "")
	if _, ok := a.Settings[ips]; ok || len(a.Unknown) != 0 {
		t.Errorf("no block: %+v", a)
	}
	block := map[string]any{"network_rules": []any{map[string]any{"default_action": "Deny"}}}
	unknown := map[string]any{"network_rules": []any{map[string]any{"ip_rules": true, "virtual_network_subnet_ids": []any{true}}}}
	a = acct(block, unknown, `[{"default_action":{},"virtual_network_subnet_ids":{"references":["azurerm_subnet.s.id"]}}]`)
	if _, ok := a.Settings[ips]; ok || strings.Join(a.Unknown, ",") != nets {
		t.Errorf("subnet from this plan: %+v", a)
	}
	// A dynamic block doesn't show what it sets.
	a = acct(block, unknown, "")
	if strings.Join(a.Unknown, ",") != ips+","+nets {
		t.Errorf("dynamic block: %+v", a)
	}
}
