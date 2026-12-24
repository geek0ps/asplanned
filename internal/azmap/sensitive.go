package azmap

// Sensitive types: role assignments, storage accounts, and the use of
// user-assigned managed identities. The
// generic table refuses them because each can give someone access the plan
// doesn't show. They are mapped by hand here, and each comes with what
// asplanned must check with Azure before the run (Checks, the role
// assignments' role definitions) and after it (RoleAssignments,
// Accounts): see internal/azsens. Role definitions and Key Vault are
// refused (refused). Creates granted on a whole resource group go through
// Map's Checks: the group must hold no other resource of the type.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

const (
	roleAssignmentType = "Microsoft.Authorization/roleAssignments"
	storageType        = "Microsoft.Storage/storageAccounts"
	// AssignIdentity lets a resource use a user-assigned identity. Granted
	// only on exactly the identities the plan's resources refer to.
	AssignIdentity = identityType + "/assign/action"
)

// RoleAssignment is a planned azurerm_role_assignment create or delete.
// asplanned grants Microsoft.Authorization/roleAssignments/write (or delete)
// at Scope with an Azure ABAC condition that allows only this role
// definition for this principal, and checks the assignments at Scope after
// the run.
type RoleAssignment struct {
	Address string
	Op      tfplan.Op // OpCreate or OpDelete
	// ID is the assignment's full ID: the existing one for a delete, and for
	// a create only if the plan names it (otherwise the provider picks one).
	ID    string
	Scope string
	// RoleDefinition is the role definition's GUID. Empty when the plan
	// gives only RoleName: asplanned looks the name up at Scope before the
	// run.
	RoleDefinition string
	RoleName       string
	Principal      string // object ID
	PrincipalType  string
	Condition      string // the assignment's own ABAC condition, if any
	ConditionVer   string
}

// Account is a storage account the plan creates, changes or deletes, with
// the planned values of its access settings (ARM property paths), compared
// after the run.
type Account struct {
	ID      string
	Created bool
	Deleted bool
	//
	// A setting the plan leaves out is missing. "" means the plan sets it to
	// nothing, such as no IP rules.
	Settings map[string]string
	// Unknown: settings the configuration sets to something not known until
	// apply.
	Unknown []string
}

// onOff turns a planned bool into Azure's Enabled/Disabled.
func onOff(v any) string {
	if b, ok := v.(bool); ok {
		if b {
			return "Enabled"
		}
		return "Disabled"
	}
	return ""
}

func boolStr(v any) string {
	if b, ok := v.(bool); ok {
		return fmt.Sprint(b)
	}
	return ""
}

// first returns key from the first element of a block list.
func first(vals map[string]any, block, key string) any {
	l, _ := vals[block].([]any)
	if len(l) == 0 {
		return nil
	}
	m, _ := l[0].(map[string]any)
	return m[key]
}

func str(v any) string { s, _ := v.(string); return s }

// settings keeps the known, non-empty values.
func settings(kv map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range kv {
		if v != "" {
			out[k] = v
		}
	}
	return out
}

func accountSettings(after map[string]any) map[string]string {
	return settings(map[string]string{
		"allowBlobPublicAccess":     boolStr(after["allow_nested_items_to_be_public"]),
		"allowSharedKeyAccess":      boolStr(after["shared_access_key_enabled"]),
		"publicNetworkAccess":       onOff(after["public_network_access_enabled"]),
		"networkAcls.defaultAction": str(first(after, "network_rules", "default_action")),
		"isLocalUserEnabled":        boolStr(after["local_user_enabled"]),
		"isSftpEnabled":             boolStr(after["sftp_enabled"]),
		"azureFilesIdentityBasedAuthentication.defaultSharePermission": str(first(after, "azure_files_authentication", "default_share_level_permission")),
		"minimumTlsVersion":                          str(after["min_tls_version"]),
		"isNfsV3Enabled":                             boolStr(after["nfsv3_enabled"]),
		"allowCrossTenantReplication":                boolStr(after["cross_tenant_replication_enabled"]),
		"supportsHttpsTrafficOnly":                   boolStr(after["https_traffic_only_enabled"]),
		"defaultToOAuthAuthentication":               boolStr(after["default_to_oauth_authentication"]),
		"allowedCopyScope":                           str(after["allowed_copy_scope"]),
		"encryption.requireInfrastructureEncryption": boolStr(after["infrastructure_encryption_enabled"]),
	})
}

// JoinList puts a list setting in one form, whatever order and case Azure or
// the plan has it in.
func JoinList(l []string) string {
	var out []string
	for _, s := range l {
		if s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "/")); s != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return strings.Join(slices.Compact(out), ", ")
}

// strs lists the strings in a planned string or list of strings.
func strs(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			out = append(out, strs(e)...)
		}
		return out
	}
	return nil
}

// accountBlocks adds the settings the account's blocks hold: network rules,
// the SAS policy and the customer-managed key.
func (m *mapper) accountBlocks(rc tfplan.ResourceChange, acc *Account) {
	for _, s := range []struct {
		setting, block string
		args           []string // the first one that is set gives the value
		value          func(any) string
	}{
		{"networkAcls.ipRules", "network_rules", []string{"ip_rules"}, nil},
		{"networkAcls.virtualNetworkRules", "network_rules", []string{"virtual_network_subnet_ids"}, nil},
		{"networkAcls.resourceAccessRules", "network_rules", []string{"private_link_access"}, func(v any) string {
			var ids []string
			l, _ := v.([]any)
			for _, e := range l {
				if r, ok := e.(map[string]any); ok {
					ids = append(ids, str(r["endpoint_resource_id"]))
				}
			}
			return JoinList(ids)
		}},
		{"networkAcls.bypass", "network_rules", []string{"bypass"}, func(v any) string { return strings.TrimPrefix(JoinList(strs(v)), "none") }},
		{"sasPolicy.sasExpirationPeriod", "sas_policy", []string{"expiration_period"}, nil},
		{"sasPolicy.expirationAction", "sas_policy", []string{"expiration_action"}, nil},
		{"encryption.key", "customer_managed_key", []string{"key_vault_key_id", "managed_hsm_key_id"}, nil},
		{"encryption.identity.userAssignedIdentity", "customer_managed_key", []string{"user_assigned_identity_id"}, nil},
	} {
		v, state := m.blockArg(rc, s.block, s.args)
		switch state {
		case argKnown:
			if s.value != nil {
				acc.Settings[s.setting] = s.value(v)
			} else {
				acc.Settings[s.setting] = JoinList(strs(v))
			}
		case argUnknown:
			acc.Unknown = append(acc.Unknown, s.setting)
		}
	}
}

type argState int

const (
	argUnset   argState = iota // left to the provider or Azure
	argKnown                   // nil if the plan sets nothing
	argUnknown                 // set, but not known until apply
)

// blockArg returns the planned value of an argument in a block that can
// occur once: the first of args that has one.
func (m *mapper) blockArg(rc tfplan.ResourceChange, block string, args []string) (any, argState) {
	unknown := rc.Change.AfterUnknown[block]
	if b, _ := unknown.(bool); b {
		if configures(m.p, rc, block) {
			return nil, argUnknown
		}
		return nil, argUnset
	}
	after, ok := rc.Change.After[block]
	if !ok || after == nil {
		return nil, argUnset
	}
	l, _ := after.([]any)
	if len(l) == 0 {
		return nil, argKnown
	}
	vals, _ := l[0].(map[string]any)
	for _, a := range args {
		if len(strs(vals[a])) > 0 {
			if anyUnknown(firstUnknown(unknown, a)) {
				return nil, argUnknown // part of a list
			}
			return vals[a], argKnown
		}
	}
	state := argKnown
	for _, a := range args {
		if !anyUnknown(firstUnknown(unknown, a)) {
			if vals[a] != nil {
				return vals[a], argKnown
			}
			continue
		}
		if m.leavesOut(rc, block, a) {
			if state == argKnown {
				state = argUnset
			}
			continue
		}
		state = argUnknown
	}
	return nil, state
}

func firstUnknown(v any, key string) any {
	l, _ := v.([]any)
	if len(l) == 0 {
		return nil
	}
	b, _ := l[0].(map[string]any)
	return b[key]
}

// leavesOut reports whether the configuration has the block without the
// argument. A block it can't see (a dynamic one) may have it.
func (m *mapper) leavesOut(rc tfplan.ResourceChange, block, arg string) bool {
	raw := configArg(m.p, rc, block)
	var blocks []map[string]json.RawMessage
	if raw == nil || json.Unmarshal(raw, &blocks) != nil || len(blocks) == 0 {
		return false
	}
	for _, b := range blocks {
		if _, ok := b[arg]; ok {
			return false
		}
	}
	return true
}

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// IsGUID reports whether s is a GUID in its usual form.
func IsGUID(s string) bool { return guidRE.MatchString(s) }

// mapper carries Map's state into the sensitive handlers.
type mapper struct {
	p        *tfplan.Plan
	t        Target
	res      *Result
	created  map[string]bool
	groups   map[string]bool
	accounts map[string]*Account
	add      func(addr, scope string, actions ...string) bool
	problem  func(addr, format string, args ...any)
	setTier  func(addr string, tr Tier)
	scopeFor func(a armID) (armID, Tier)
	refs     func(rc tfplan.ResourceChange, a armID)
	check    func(addr string, scope armID, typ, reason string)
}

// sensitive maps the types handled here. Each handler is given every
// managed change of its type.
var sensitive = map[string]func(m *mapper, rc tfplan.ResourceChange){
	"azurerm_role_assignment": (*mapper).roleAssignment,
	"azurerm_storage_account": (*mapper).storageAccount,
}

// SensitiveTypes lists the types mapped by hand, which Supported includes.
func SensitiveTypes() []string {
	var s []string
	for k := range sensitive {
		if refused[k] == "" {
			s = append(s, k)
		}
	}
	sort.Strings(s)
	return s
}

func init() {
	for k := range refused {
		sensitive[k] = (*mapper).refuse
	}
}

// addExact grants actions the generic rules never grant, on a scope the
// handler has already checked. It still refuses anything outside the
// subscription and any wildcard.
func (m *mapper) addExact(addr, scope string, actions ...string) bool {
	for _, a := range actions {
		if strings.Contains(a, "*") {
			m.problem(addr, "asplanned never grants %s", a)
			return false
		}
	}
	if !strings.EqualFold(subscriptionOf(scope), m.t.Subscription) {
		m.problem(addr, "%s is outside subscription %s; asplanned only grants in the subscription it applies to", scope, m.t.Subscription)
		return false
	}
	m.res.Grants = append(m.res.Grants, Grant{Scope: scope, Actions: actions})
	if g, ok := groupOf(scope); ok {
		m.groups[g] = true
	}
	return true
}

// identityUse grants assign/action on exactly a user-assigned identity a
// planned resource refers to. Attaching an identity lets the resource act
// as it, so asplanned never grants this on a resource group: an identity
// created in the same plan has to be applied first. A resource that runs
// code (the table's Sens or Code types) may not use one at all: whatever
// the run puts in it could take the identity's tokens and act with all of
// the identity's access, which isn't in the plan, during and after the run.
func (m *mapper) identityUse(addr, typ string, r armID) {
	if ty := table.Types[typ]; ty.Sens != "" || len(ty.Code) > 0 {
		m.problem(addr, "uses the managed identity %s on a resource that runs code or carries an identity (%s); the run could act as that identity with all of its access, which the plan doesn't show, so asplanned doesn't support it: attach the identity outside asplanned", r, typ)
		return
	}
	if !strings.EqualFold(r.sub, m.t.Subscription) {
		m.problem(addr, "uses the managed identity %s in another subscription; asplanned can only grant %s in subscription %s", r, AssignIdentity, m.t.Subscription)
		return
	}
	if m.created[strings.ToLower(r.String())] {
		m.problem(addr, "uses the managed identity %s, which this plan creates; asplanned grants %s only on an identity that already exists, so apply the identity first", r, AssignIdentity)
		return
	}
	m.addExact(addr, r.String(), AssignIdentity)
}

// value reads a planned string: after for create and update, before for
// delete. A value that is unknown is an error; a missing one is "".
func value(rc tfplan.ResourceChange, op tfplan.Op, key string) (string, error) {
	if op != tfplan.OpDelete {
		if u, _ := rc.Change.AfterUnknown[key].(bool); u {
			return "", fmt.Errorf("%q is not known until apply, so asplanned can't check it; set it to a fixed value, or apply the resources it depends on first", key)
		}
	}
	src := rc.Change.After
	if op == tfplan.OpDelete {
		src = rc.Change.Before
	}
	s, _ := src[key].(string)
	return s, nil
}

// anyUnknown reports whether an attribute, or anything inside it, is unknown
// until apply.
func anyUnknown(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		for _, e := range x {
			if anyUnknown(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if anyUnknown(e) {
				return true
			}
		}
	}
	return false
}

// validScope checks a role assignment scope: the subscription itself, a
// resource group, or a resource in it. Management groups, other
// subscriptions and extension resources are refused.
func (m *mapper) validScope(scope string) (armID, bool, error) {
	if strings.EqualFold(scope, "/subscriptions/"+m.t.Subscription) {
		return armID{sub: m.t.Subscription}, true, nil
	}
	a, ok := parseID(scope)
	if !ok {
		return armID{}, false, fmt.Errorf("scope %q is not a subscription, resource group or resource asplanned can check", scope)
	}
	if !strings.EqualFold(a.sub, m.t.Subscription) {
		return armID{}, false, fmt.Errorf("scope %s is outside subscription %s", scope, m.t.Subscription)
	}
	return a, false, nil
}

const roleDefPrefix = "/providers/microsoft.authorization/roledefinitions/"

// roleGUID takes the GUID from a role definition ID, which azurerm accepts
// in subscription form or tenant form.
func (m *mapper) roleGUID(id string) (string, error) {
	l := strings.ToLower(id)
	rest, ok := strings.CutPrefix(l, "/subscriptions/"+strings.ToLower(m.t.Subscription)+roleDefPrefix)
	if !ok {
		rest, ok = strings.CutPrefix(l, roleDefPrefix)
	}
	if !ok || !IsGUID(rest) {
		return "", fmt.Errorf("role_definition_id %q is not a role definition in subscription %s", id, m.t.Subscription)
	}
	return rest, nil
}

func (m *mapper) roleAssignment(rc tfplan.ResourceChange) {
	addr := rc.Address
	fail := func(err error) { m.problem(addr, "%s", err) }
	for _, op := range rc.Change.Ops() {
		ra := RoleAssignment{Address: addr, Op: op}
		var err error
		// get reads a value that must be known; opt one the provider may
		// fill in at apply (an unknown one is "").
		get := func(k string) string {
			v, e := value(rc, op, k)
			if e != nil && err == nil {
				err = e
			}
			return v
		}
		opt := func(k string) string {
			v, _ := value(rc, op, k)
			return v
		}
		ra.Scope = get("scope")
		ra.Principal = strings.ToLower(get("principal_id"))
		ra.PrincipalType = opt("principal_type")
		ra.Condition = get("condition")
		ra.ConditionVer = opt("condition_version")
		rdID := opt("role_definition_id")
		rdName := opt("role_definition_name")
		name := opt("name")
		delegated := get("delegated_managed_identity_resource_id")
		if op == tfplan.OpUpdate {
			// Every argument forces a new assignment, so an in-place update
			// would be something the provider doesn't do.
			m.problem(addr, "azurerm_role_assignment can't be updated in place; asplanned only grants creates and deletes of role assignments")
			return
		}
		if err != nil {
			fail(err)
			return
		}
		if delegated != "" {
			m.problem(addr, "delegated_managed_identity_resource_id (cross-tenant delegation) is not supported")
			return
		}
		a, isSub, err := m.validScope(ra.Scope)
		if err != nil {
			fail(err)
			return
		}
		if !IsGUID(ra.Principal) {
			m.problem(addr, "principal_id %q is not an object ID", ra.Principal)
			return
		}
		switch {
		case rdID != "":
			if ra.RoleDefinition, err = m.roleGUID(rdID); err != nil {
				fail(err)
				return
			}
		case op == tfplan.OpCreate && rdName != "":
			if strings.ContainsAny(rdName, "'\"\\") || strings.IndexFunc(rdName, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
				m.problem(addr, "role_definition_name %q has characters asplanned won't send in a query", rdName)
				return
			}
			ra.RoleName = rdName
		default:
			m.problem(addr, "the plan has no role definition for this assignment")
			return
		}
		if op == tfplan.OpCreate {
			if m.created[strings.ToLower(ra.Scope)] {
				m.problem(addr, "its scope %s is created in this plan; asplanned can only grant on a scope that exists, so apply it first", ra.Scope)
				return
			}
			if name != "" {
				if !IsGUID(name) {
					m.problem(addr, "name %q is not a GUID", name)
					return
				}
				ra.ID = strings.TrimSuffix(ra.Scope, "/") + "/providers/" + roleAssignmentType + "/" + strings.ToLower(name)
			}
		} else {
			id, _ := rc.Change.Before["id"].(string)
			prefix := strings.ToLower(ra.Scope + "/providers/" + roleAssignmentType + "/")
			if !strings.HasPrefix(strings.ToLower(id), prefix) || !IsGUID(id[len(prefix):]) {
				m.problem(addr, "%q is not a role assignment at its scope %s", id, ra.Scope)
				return
			}
			ra.ID = id
		}
		if !isSub {
			m.groups[a.groupID()] = true
		}
		m.res.RoleAssignments = append(m.res.RoleAssignments, ra)
		m.setTier(addr, TierExact)
	}
}

// refused lists sensitive types asplanned stops the run for, with why.
var refused = map[string]string{
	// A custom role is a set of actions that anyone with roleAssignments/
	// write anywhere in its assignable scopes can hand out, and an update
	// changes every existing assignment of it at once. Azure has no
	// condition that limits roleDefinitions/write to particular actions, so
	// a grant can't be bounded to the planned definition's content.
	"azurerm_role_definition": "Azure can't limit roleDefinitions/write to the planned actions, and a changed role changes every assignment of it; create custom roles outside asplanned",
	// vaults/write and vaults/accessPolicies/write can't be limited to
	// particular object IDs, so a run that may write a vault can give
	// itself access to its secrets; keys, secrets and certificates are data
	// plane. Not yet supported until that is designed and tested live.
	"azurerm_key_vault":                         keyVaultNo,
	"azurerm_key_vault_access_policy":           keyVaultNo,
	"azurerm_key_vault_key":                     keyVaultNo,
	"azurerm_key_vault_secret":                  keyVaultNo,
	"azurerm_key_vault_certificate":             keyVaultNo,
	"azurerm_key_vault_certificate_contacts":    keyVaultNo,
	"azurerm_key_vault_certificate_issuer":      keyVaultNo,
	"azurerm_key_vault_managed_storage_account": keyVaultNo,
}

const keyVaultNo = "Key Vault isn't supported yet: Azure can't limit a vault or access policy write to the planned access policies, so the run could give itself access to the vault's secrets, and keys, secrets and certificates are data plane; manage Key Vault outside asplanned"

func (m *mapper) refuse(rc tfplan.ResourceChange) {
	m.problem(rc.Address, "%s is not supported: %s", rc.Type, refused[rc.Type])
}

// providerFeature reads features.<block>.<attr> from every azurerm provider
// configuration in the plan. It returns the constant values set, and
// whether any configuration leaves it unset or not constant.
func providerFeature(p *tfplan.Plan, block, attr string) (vals []any, unset bool) {
	if p.Configuration == nil {
		return nil, true
	}
	n := 0
	for _, pc := range p.Configuration.ProviderConfig {
		if !IsAzure(pc.FullName) && pc.Name != "azurerm" {
			continue
		}
		n++
		var feats []map[string]json.RawMessage
		if json.Unmarshal(pc.Expressions["features"], &feats) != nil || len(feats) == 0 {
			unset = true
			continue
		}
		var blocks []map[string]struct {
			ConstantValue any `json:"constant_value"`
		}
		if json.Unmarshal(feats[0][block], &blocks) != nil || len(blocks) == 0 {
			unset = true
			continue
		}
		e, ok := blocks[0][attr]
		if !ok || e.ConstantValue == nil {
			unset = true
			continue
		}
		vals = append(vals, e.ConstantValue)
	}
	if n == 0 {
		unset = true
	}
	return vals, unset
}

// featureFalse reports whether every azurerm provider configuration sets
// features.<block>.<attr> = false.
func featureFalse(p *tfplan.Plan, block, attr string) bool {
	vals, unset := providerFeature(p, block, attr)
	if unset {
		return false
	}
	for _, v := range vals {
		if b, ok := v.(bool); !ok || b {
			return false
		}
	}
	return true
}

// handTypes are the sensitive types whose IDs Map works out itself, for
// references to them and for knowing what a plan creates.
var handTypes = map[string]string{
	"azurerm_storage_account": storageType,
}

// idType returns the type to build an azurerm type's ID with: the table's,
// or for a hand-mapped type the standard resource group template.
func idType(typ string) (azType, bool) {
	if arm, ok := handTypes[typ]; ok {
		ty := table.Types[typ]
		ty.ARM, ty.No, ty.Writes = arm, "", false
		if ty.ID == "" {
			ty.ID = "/subscriptions/{subscription}/resourceGroups/{resource_group_name}/providers/" + arm + "/{name}"
		}
		return ty, true
	}
	ty, ok := table.Types[typ]
	return ty, ok && ty.No == ""
}

// createOrExact handles the create, update and delete grants shared by the
// sensitive resource types: creates on the resource group, which must have
// no other resource of the type; updates and deletes exactly.
func (m *mapper) createOrExact(rc tfplan.ResourceChange, op tfplan.Op, arm string, writes []string) (armID, bool) {
	addr := rc.Address
	ty, _ := idType(rc.Type)
	c := ctx{m.p, rc, op, m.t}
	var id string
	var err error
	if op == tfplan.OpCreate {
		id, err = c.build(ty)
	} else if v, ok := rc.Change.Before["id"].(string); ok && v != "" {
		id = v
	} else {
		err = fmt.Errorf("the plan has no ID for this resource")
	}
	if err != nil {
		m.problem(addr, "%s", err)
		return armID{}, false
	}
	a, ok := parseID(id)
	if !ok || !strings.EqualFold(a.Type(), arm) || len(a.keys) != 1 {
		m.problem(addr, "%s is not a %s ID, so asplanned can't scope it", id, arm)
		return armID{}, false
	}
	if !strings.EqualFold(a.sub, m.t.Subscription) {
		m.problem(addr, "%s is outside subscription %s; asplanned only grants in the subscription it applies to", id, m.t.Subscription)
		return armID{}, false
	}
	switch op {
	case tfplan.OpCreate:
		g := a.parent()
		if !m.add(addr, g.String(), writes...) {
			return armID{}, false
		}
		m.check(addr, g, arm, "creating one grants write on every "+arm+" in the group, which can give access to their data")
		m.setTier(addr, TierGroup)
	case tfplan.OpDelete:
		if !m.add(addr, a.String(), arm+"/delete") {
			return armID{}, false
		}
		m.setTier(addr, TierExact)
	default:
		if !m.add(addr, a.String(), writes...) {
			return armID{}, false
		}
		m.setTier(addr, TierExact)
	}
	if op != tfplan.OpDelete {
		m.refs(rc, a)
	}
	return a, true
}

// storageKeyAttrs are the storage account attributes that hold its keys.
var storageKeyAttrs = []string{
	"primary_access_key", "secondary_access_key",
	"primary_connection_string", "secondary_connection_string",
	"primary_blob_connection_string", "secondary_blob_connection_string",
}

func (m *mapper) storageAccount(rc tfplan.ResourceChange) {
	addr := rc.Address
	for _, op := range rc.Change.Ops() {
		writes := []string{storageType + "/write"}
		if op != tfplan.OpDelete {
			// With the data plane on (the provider's default), creating an
			// account calls the blob and queue services with the account's
			// keys, which needs listKeys on every account it creates.
			if !featureFalse(m.p, "storage", "data_plane_available") {
				m.problem(addr, "set features { storage { data_plane_available = false } } in the azurerm provider: with the data plane on, the provider reads every account's keys, which asplanned doesn't grant")
				return
			}
			for _, k := range []string{"queue_properties", "static_website"} {
				if l, _ := rc.Change.After[k].([]any); len(l) > 0 {
					m.problem(addr, "%s uses the storage data plane, which asplanned doesn't grant; use the separate azurerm_storage_account_%s resource outside asplanned", k, k)
					return
				}
			}
			// The provider writes the blob and file service settings only
			// when the configuration sets them (create) or they change
			// (update).
			for attr, action := range map[string]string{"blob_properties": "/blobServices/write", "share_properties": "/fileServices/write"} {
				if !configures(m.p, rc, attr) {
					continue
				}
				if op == tfplan.OpCreate || anyUnknown(rc.Change.AfterUnknown[attr]) || !reflect.DeepEqual(rc.Change.Before[attr], rc.Change.After[attr]) {
					writes = append(writes, storageType+action)
				}
			}
			sort.Strings(writes)
		}
		a, ok := m.createOrExact(rc, op, storageType, writes)
		if !ok {
			continue
		}
		k := strings.ToLower(a.String())
		if m.accounts[k] == nil {
			m.accounts[k] = &Account{ID: a.String()}
		}
		acc := m.accounts[k]
		if op == tfplan.OpDelete {
			acc.Deleted = true
			continue
		}
		acc.Created = acc.Created || op == tfplan.OpCreate
		acc.Settings = accountSettings(rc.Change.After)
		acc.Unknown = nil
		m.accountBlocks(rc, acc)
		// The provider reads the keys after every write, but carries on
		// without them (the key attributes are then empty). Only grant
		// listKeys when the configuration uses them, and only on an
		// account that already exists: the keys give full access to its
		// data.
		if refsAttr(m.p, rc, storageKeyAttrs) {
			if op == tfplan.OpCreate {
				m.problem(addr, "the configuration uses this new account's keys; asplanned grants %s/listKeys/action only on an existing account, so apply the account first", storageType)
				return
			}
			m.addExact(addr, a.String(), storageType+"/listKeys/action")
		}
	}
}

// refsAttr reports whether anything in the configuration refers to one of
// rc's attributes, in rc's module: a resource argument or a module output.
func refsAttr(p *tfplan.Plan, rc tfplan.ResourceChange, attrs []string) bool {
	if p.Configuration == nil {
		return false
	}
	local := rc.Type + "." + rc.Name
	want := map[string]bool{}
	for _, at := range attrs {
		want[local+"."+at] = true
	}
	found := false
	var scan func(v any)
	scan = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if l, ok := x["references"].([]any); ok {
				for _, r := range l {
					if s, ok := r.(string); ok && want[stripIndexes(s)] {
						found = true
					}
				}
			}
			for _, e := range x {
				scan(e)
			}
		case []any:
			for _, e := range x {
				scan(e)
			}
		}
	}
	var walk func(mod tfplan.Module, prefix string)
	walk = func(mod tfplan.Module, prefix string) {
		if prefix == modulePrefix(rc) {
			for _, r := range mod.Resources {
				for _, raw := range r.Expressions {
					var v any
					if json.Unmarshal(raw, &v) == nil {
						scan(v)
					}
				}
			}
			for _, raw := range mod.Outputs {
				var v any
				if json.Unmarshal(raw, &v) == nil {
					scan(v)
				}
			}
			for _, mc := range mod.ModuleCalls {
				for _, raw := range mc.Expressions {
					var v any
					if json.Unmarshal(raw, &v) == nil {
						scan(v)
					}
				}
			}
		}
		for name, mc := range mod.ModuleCalls {
			walk(mc.Module, prefix+"module."+name+".")
		}
	}
	walk(p.Configuration.RootModule, "")
	return found
}

// configures reports whether rc's configuration sets an argument or block.
// Without the configuration in the plan, it assumes it does.
func configures(p *tfplan.Plan, rc tfplan.ResourceChange, arg string) bool {
	return p.Configuration == nil || configArg(p, rc, arg) != nil
}

// configArg returns an argument or block of rc's configuration, or nil.
func configArg(p *tfplan.Plan, rc tfplan.ResourceChange, arg string) json.RawMessage {
	if p.Configuration == nil {
		return nil
	}
	want := configKey(rc)
	var found json.RawMessage
	var walk func(mod tfplan.Module, prefix string)
	walk = func(mod tfplan.Module, prefix string) {
		for _, r := range mod.Resources {
			if prefix+r.Address == want {
				if e, ok := r.Expressions[arg]; ok {
					found = e
				}
			}
		}
		for name, mc := range mod.ModuleCalls {
			walk(mc.Module, prefix+"module."+name+".")
		}
	}
	walk(p.Configuration.RootModule, "")
	return found
}

// The generated table only has list versions for the types it supports.
func init() {
	if table.Versions == nil {
		table.Versions = map[string]string{}
	}
	for t, v := range map[string]string{
		"microsoft.storage/storageaccounts": "2023-05-01",
	} {
		if table.Versions[t] == "" {
			table.Versions[t] = v
		}
	}
}

// unknownIdentity names an identity reference (identity_ids, or an
// attribute ending in identity_id or identity_ids) that is not known until
// apply.
func unknownIdentity(v any, key string) string {
	switch x := v.(type) {
	case bool:
		if x && (key == "identity_ids" || strings.HasSuffix(key, "identity_id") || strings.HasSuffix(key, "identity_ids")) {
			return key
		}
	case []any:
		for _, e := range x {
			if k := unknownIdentity(e, key); k != "" {
				return k
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if r := unknownIdentity(x[k], k); r != "" {
				return r
			}
		}
	}
	return ""
}
