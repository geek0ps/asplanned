package azsens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/azmap"
	"github.com/geek0ps/asplanned/internal/azrun"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

const (
	storageAPI = "2023-05-01"
)

// Snapshot is the access-related state asplanned compares before and after
// a run.
type Snapshot struct {
	// Assignments: every role assignment at, above or below each planned
	// role assignment scope, by lower-case ID.
	Assignments map[string]azrun.Assignment
	// Gone: scopes that no longer exist (their resource was deleted).
	Gone []string
	// Accounts: each planned storage account's access settings, nil if it
	// doesn't exist.
	Accounts map[string]map[string]string
	// InGroups: for each "type group" the plan creates in, the lower-case
	// IDs of the resources of that type there.
	InGroups map[string]map[string]bool
}

// Settings compared after the run, by ARM property path (under
// properties), with what Azure does when the property is missing ("" if
// that isn't documented). azmap records the plan's values for them.
var accountSettings = map[string]string{
	"allowBlobPublicAccess":     "false",
	"allowSharedKeyAccess":      "true",
	"publicNetworkAccess":       "Enabled",
	"networkAcls.defaultAction": "Allow",
	"isLocalUserEnabled":        "",
	"isSftpEnabled":             "false",
	"azureFilesIdentityBasedAuthentication.defaultSharePermission": "None",
	"minimumTlsVersion":                          "",
	"isNfsV3Enabled":                             "false",
	"allowCrossTenantReplication":                "",
	"supportsHttpsTrafficOnly":                   "true",
	"defaultToOAuthAuthentication":               "false",
	"allowedCopyScope":                           "",
	"encryption.requireInfrastructureEncryption": "false",
	"sasPolicy.sasExpirationPeriod":              "",
	"sasPolicy.expirationAction":                 "",
	"keyPolicy.keyExpirationPeriodInDays":        "",
	"encryption.identity.userAssignedIdentity":   "",
}

// emptyByDefault: settings a new account doesn't have unless they were asked
// for, so one the plan leaves out must be empty.
var emptyByDefault = []string{
	"networkAcls.ipRules", "networkAcls.virtualNetworkRules", "networkAcls.resourceAccessRules",
	"encryption.key", "encryption.identity.userAssignedIdentity",
}

// readSettings reads an account's settings as strings. Missing ones get
// their default, if it is known.
func readSettings(raw json.RawMessage) (map[string]string, error) {
	var doc struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	at := func(path string) any {
		var v any = doc.Properties
		for _, k := range strings.Split(path, ".") {
			m, _ := v.(map[string]any)
			v = m[k]
		}
		return v
	}
	text := func(path string) string {
		if v := at(path); v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	out := map[string]string{}
	for p, missing := range accountSettings {
		if out[p] = text(p); out[p] == "" {
			out[p] = missing
		}
	}
	list := func(path, field string) string {
		l, _ := at(path).([]any)
		var vals []string
		for _, e := range l {
			if m, ok := e.(map[string]any); ok {
				vals = append(vals, fmt.Sprint(m[field]))
			}
		}
		return azmap.JoinList(vals)
	}
	out["networkAcls.ipRules"] = list("networkAcls.ipRules", "value")
	out["networkAcls.virtualNetworkRules"] = list("networkAcls.virtualNetworkRules", "id")
	out["networkAcls.resourceAccessRules"] = list("networkAcls.resourceAccessRules", "resourceId")
	out["networkAcls.bypass"] = strings.TrimPrefix(azmap.JoinList(strings.Split(text("networkAcls.bypass"), ",")), "none")
	out["encryption.identity.userAssignedIdentity"] = azmap.JoinList([]string{out["encryption.identity.userAssignedIdentity"]})
	// The customer-managed key as one URL, as the plan has it. Azure adds
	// the version in use when none is set; that one isn't compared.
	out["encryption.key"] = ""
	if strings.EqualFold(text("encryption.keySource"), "Microsoft.Keyvault") {
		const kv = "encryption.keyvaultproperties."
		out["encryption.key"] = azmap.JoinList([]string{strings.TrimSuffix(text(kv+"keyvaulturi"), "/") + "/keys/" + text(kv+"keyname") + "/" + text(kv+"keyversion")})
	}
	return out, nil
}

// Take reads the state the checked plan can change, as the granter.
func Take(ctx context.Context, api API, chk *Checked) (*Snapshot, error) {
	s := &Snapshot{Assignments: map[string]azrun.Assignment{},
		Accounts: map[string]map[string]string{}, InGroups: map[string]map[string]bool{}}
	seen := map[string]bool{}
	for _, ra := range chk.RoleAssignments {
		k := strings.ToLower(ra.Scope)
		if seen[k] {
			continue
		}
		seen[k] = true
		list, err := api.Assignments(ctx, ra.Scope)
		if err != nil {
			if errors.Is(err, azrun.ErrNotFound) {
				s.Gone = append(s.Gone, ra.Scope)
				continue
			}
			return nil, fmt.Errorf("listing role assignments at %s: %w", ra.Scope, err)
		}
		for _, a := range list {
			s.Assignments[strings.ToLower(a.ID)] = a
		}
	}
	for _, a := range chk.Accounts {
		var raw json.RawMessage
		code, err := api.Get(ctx, a.ID+"?api-version="+storageAPI, &raw)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", a.ID, err)
		}
		if code == http.StatusNotFound {
			s.Accounts[strings.ToLower(a.ID)] = nil
			continue
		}
		set, err := readSettings(raw)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", a.ID, err)
		}
		s.Accounts[strings.ToLower(a.ID)] = set
	}
	for typ, groups := range chk.Groups {
		v := storageAPI
		if typ != storageType {
			return nil, fmt.Errorf("no list version for %s", typ)
		}
		ns, rest, _ := strings.Cut(typ, "/")
		for _, g := range groups {
			var list struct {
				Value []struct {
					ID string `json:"id"`
				} `json:"value"`
				NextLink string `json:"nextLink"`
			}
			code, err := api.Get(ctx, g+"/providers/"+ns+"/"+rest+"?api-version="+v, &list)
			if err != nil || code == http.StatusNotFound {
				return nil, fmt.Errorf("listing %s in %s: %v (status %d)", typ, g, err, code)
			}
			if list.NextLink != "" {
				return nil, fmt.Errorf("listing %s in %s: more than one page", typ, g)
			}
			ids := map[string]bool{}
			for _, r := range list.Value {
				ids[strings.ToLower(r.ID)] = true
			}
			s.InGroups[typ+" "+strings.ToLower(g)] = ids
		}
	}
	return s, nil
}

// compareSettings reports settings that changed to something the plan
// doesn't set. before is nil for a resource the run created. unknown are
// settings whose planned value isn't known.
func compareSettings(id string, before, after, planned map[string]string, unknown []string) []string {
	var out []string
	var keys []string
	for k := range after {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := after[k]
		if slices.Contains(unknown, k) || (before != nil && strings.EqualFold(before[k], a)) {
			continue
		}
		p, ok := planned[k]
		if before == nil && !ok && (a == "" || !slices.Contains(emptyByDefault, k)) {
			continue // a default the plan leaves alone
		}
		if !ok || !strings.EqualFold(p, a) {
			if a == "" {
				a = "empty"
			}
			out = append(out, fmt.Sprintf("%s: %s is %s, which the plan doesn't set", id, k, a))
		}
	}
	return out
}

func guidOf(id string) string { return strings.ToLower(id[strings.LastIndex(id, "/")+1:]) }

func sameAssignment(a, b azrun.Assignment) bool {
	return strings.EqualFold(a.Scope, b.Scope) && guidOf(a.RoleDefinitionID) == guidOf(b.RoleDefinitionID) &&
		strings.EqualFold(a.PrincipalID, b.PrincipalID) && strings.TrimSpace(a.Condition) == strings.TrimSpace(b.Condition) &&
		(a.Condition == "" || b.ConditionVersion == "" || a.ConditionVersion == b.ConditionVersion)
}

func describe(a azrun.Assignment) string {
	s := fmt.Sprintf("%s (role %s, principal %s, scope %s", a.ID, guidOf(a.RoleDefinitionID), a.PrincipalID, a.Scope)
	if a.Condition != "" {
		s += ", with a condition"
	}
	return s + ")"
}

// Verify compares the state before and after a run with what the plan
// allows. ours are asplanned's own temporary assignment IDs. Each finding
// is a change the plan didn't contain.
func Verify(before, after *Snapshot, chk *Checked, ours []string, o Options) []string {
	var out []string
	skip := map[string]bool{}
	for _, id := range ours {
		skip[strings.ToLower(id)] = true
	}
	creates := map[int]bool{}
	gone := func(id string) bool {
		for _, g := range after.Gone {
			if strings.HasPrefix(strings.ToLower(id), strings.ToLower(g)+"/") {
				return true
			}
		}
		return false
	}

	// The run can only write role assignments where it holds the
	// conditioned grant: at a planned scope or below it. Changes above
	// (another run's grant on the subscription, say) are someone else's;
	// the apply identity's own assignments are checked separately.
	covered := func(a azrun.Assignment) bool {
		s := strings.ToLower(a.Scope)
		for _, ra := range chk.RoleAssignments {
			p := strings.ToLower(strings.TrimSuffix(ra.Scope, "/"))
			if s == p || strings.HasPrefix(s, p+"/") {
				return true
			}
		}
		return false
	}
	var ids []string
	for id := range after.Assignments {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := after.Assignments[id]
		if skip[id] || !covered(a) {
			continue
		}
		if b, ok := before.Assignments[id]; ok {
			if !sameAssignment(a, b) {
				out = append(out, "role assignment changed: "+describe(b)+" is now "+describe(a))
			}
			continue
		}
		matched := false
		for i, ra := range chk.RoleAssignments {
			if creates[i] || ra.Op != tfplan.OpCreate {
				continue
			}
			want := azrun.Assignment{Scope: ra.Scope, RoleDefinitionID: ra.RoleDefinition, PrincipalID: ra.Principal, Condition: ra.Condition}
			if sameAssignment(a, want) && (ra.ID == "" || strings.EqualFold(ra.ID, a.ID)) {
				creates[i] = true
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, "role assignment not in the plan: "+describe(a))
		}
		if strings.EqualFold(a.PrincipalID, o.ApplyPrincipal) {
			out = append(out, "role assignment to the apply identity itself: "+describe(a))
		}
	}
	ids = ids[:0]
	for id := range before.Assignments {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, ok := after.Assignments[id]; ok || skip[id] || gone(id) || !covered(before.Assignments[id]) {
			continue
		}
		planned := false
		for _, ra := range chk.RoleAssignments {
			if ra.Op == tfplan.OpDelete && strings.EqualFold(ra.ID, id) {
				planned = true
			}
		}
		if !planned {
			out = append(out, "role assignment removed but not in the plan: "+describe(before.Assignments[id]))
		}
	}

	for _, acc := range chk.Accounts {
		k := strings.ToLower(acc.ID)
		if a := after.Accounts[k]; a != nil {
			out = append(out, compareSettings(acc.ID, before.Accounts[k], a, acc.Settings, acc.Unknown)...)
		}
	}
	planned := map[string]bool{}
	for _, a := range chk.Accounts {
		planned[strings.ToLower(a.ID)] = true
	}
	var gk []string
	for k := range after.InGroups {
		gk = append(gk, k)
	}
	sort.Strings(gk)
	for _, k := range gk {
		var ids []string
		for id := range after.InGroups[k] {
			if !before.InGroups[k][id] && !planned[id] {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		for _, id := range ids {
			out = append(out, "a new resource not in the plan: "+id)
		}
	}
	return out
}
