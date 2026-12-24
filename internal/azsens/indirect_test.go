package azsens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/azmap"
	"github.com/geek0ps/asplanned/internal/azrun"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

// dir is a fake directory: the groups the apply identity is in, what it
// owns, and each service principal's application.
type dir struct {
	in, owned []string
	apps      map[string]string
	err       error
}

func (d *dir) MemberOf(_ context.Context, _ string, groups []string) ([]string, error) {
	var out []string
	for _, g := range groups {
		for _, i := range d.in {
			if strings.EqualFold(g, i) {
				out = append(out, i)
			}
		}
	}
	return out, d.err
}
func (d *dir) Owned(context.Context, string) ([]string, error)    { return d.owned, d.err }
func (d *dir) AppID(_ context.Context, sp string) (string, error) { return d.apps[sp], d.err }

func TestIndirectSelfGrants(t *testing.T) {
	const app = "dddddddd-0000-0000-0000-000000000004"
	for name, c := range map[string]struct {
		typ  string
		dir  *dir
		op   tfplan.Op
		want string // part of the refusal, "" for none
	}{
		"in the group":         {"Group", &dir{in: []string{strings.ToUpper(target)}}, tfplan.OpCreate, "is in"},
		"owns the group":       {"Group", &dir{owned: []string{target}}, tfplan.OpCreate, "could join"},
		"another group":        {"Group", &dir{in: []string{app}, owned: []string{app}}, tfplan.OpCreate, ""},
		"owns the principal":   {"ServicePrincipal", &dir{owned: []string{target}}, tfplan.OpCreate, "could sign in as"},
		"owns the application": {"ServicePrincipal", &dir{owned: []string{"other", app}, apps: map[string]string{target: app}}, tfplan.OpCreate, "could sign in as"},
		"another principal":    {"ServicePrincipal", &dir{owned: []string{"other"}, apps: map[string]string{target: app}}, tfplan.OpCreate, ""},
		"removing access":      {"Group", &dir{in: []string{target}}, tfplan.OpDelete, ""},
	} {
		o := opts()
		o.AllowPrivileged = true // no flag allows a self-grant
		o.Directory = c.dir
		res := azmap.Result{RoleAssignments: []azmap.RoleAssignment{{Address: "a", Op: c.op, Scope: rg, RoleDefinition: reader, Principal: target, PrincipalType: c.typ}}}
		_, problems, err := Vet(context.Background(), defs(), res, o)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if (c.want == "") != (len(problems) == 0) || !strings.Contains(strings.Join(problems, ""), c.want) {
			t.Errorf("%s: problems %v", name, problems)
		}
	}
}

// Not being allowed to read the directory is a warning, so granters without
// that permission still work. Any other failure stops the run.
func TestDirectoryFailures(t *testing.T) {
	res := azmap.Result{RoleAssignments: []azmap.RoleAssignment{{Address: "a", Op: tfplan.OpCreate, Scope: rg, RoleDefinition: reader, Principal: target, PrincipalType: "ServicePrincipal"}}}
	o := opts()
	o.Directory = &dir{err: fmt.Errorf("%w: 403", azrun.ErrNoDirectoryAccess)}
	chk, problems, err := Vet(context.Background(), defs(), res, o)
	if err != nil || len(problems) > 0 || len(chk.Warnings) != 1 || len(chk.Conditionals) != 1 {
		t.Errorf("no permission: %+v %v %v", chk, problems, err)
	}
	o.Directory = &dir{err: errors.New("timeout")}
	if _, _, err := Vet(context.Background(), defs(), res, o); err == nil {
		t.Error("a failed check didn't stop the run")
	}
}

// Each access setting that changes during the run is reported, unless the
// plan sets it.
func TestAccountSettingChangesAreFound(t *testing.T) {
	const base = `{"properties":{"minimumTlsVersion":"TLS1_2","allowSharedKeyAccess":false,"allowCrossTenantReplication":false,"supportsHttpsTrafficOnly":true,
		"sasPolicy":{"sasExpirationPeriod":"1.00:00:00","expirationAction":"Log"},"keyPolicy":{"keyExpirationPeriodInDays":30},
		"networkAcls":{"bypass":"Logging, AzureServices","defaultAction":"Deny","ipRules":[{"value":"192.0.2.1","action":"Allow"},{"value":"192.0.2.2","action":"Allow"}],"virtualNetworkRules":[],"resourceAccessRules":[]},
		"encryption":{"keySource":"Microsoft.Keyvault","keyvaultproperties":{"keyvaulturi":"https://v.vault.azure.net/","keyname":"k"},"identity":{"userAssignedIdentity":"/subscriptions/S/id"}}}}`
	read := func(edit func(p map[string]any)) map[string]string {
		var doc map[string]any
		if err := json.Unmarshal([]byte(base), &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc["properties"].(map[string]any))
		b, _ := json.Marshal(doc)
		s, err := readSettings(b)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sub := func(p map[string]any, k string) map[string]any { return p[k].(map[string]any) }
	before := read(func(map[string]any) {})
	for name, c := range map[string]struct {
		setting string
		edit    func(p map[string]any)
	}{
		"ip rule": {"networkAcls.ipRules", func(p map[string]any) { sub(p, "networkAcls")["ipRules"] = []any{map[string]any{"value": "0.0.0.0/1"}} }},
		"network": {"networkAcls.virtualNetworkRules", func(p map[string]any) {
			sub(p, "networkAcls")["virtualNetworkRules"] = []any{map[string]any{"id": "/x"}}
		}},
		"resource access": {"networkAcls.resourceAccessRules", func(p map[string]any) {
			sub(p, "networkAcls")["resourceAccessRules"] = []any{map[string]any{"resourceId": "/x"}}
		}},
		"bypass":             {"networkAcls.bypass", func(p map[string]any) { sub(p, "networkAcls")["bypass"] = "None" }},
		"nfs":                {"isNfsV3Enabled", func(p map[string]any) { p["isNfsV3Enabled"] = true }},
		"tls":                {"minimumTlsVersion", func(p map[string]any) { p["minimumTlsVersion"] = "TLS1_0" }},
		"http":               {"supportsHttpsTrafficOnly", func(p map[string]any) { p["supportsHttpsTrafficOnly"] = false }},
		"replication":        {"allowCrossTenantReplication", func(p map[string]any) { p["allowCrossTenantReplication"] = true }},
		"shared key unset":   {"allowSharedKeyAccess", func(p map[string]any) { delete(p, "allowSharedKeyAccess") }},
		"SAS policy removed": {"sasPolicy.sasExpirationPeriod", func(p map[string]any) { sub(p, "sasPolicy")["sasExpirationPeriod"] = nil }},
		"key policy removed": {"keyPolicy.keyExpirationPeriodInDays", func(p map[string]any) { delete(p, "keyPolicy") }},
		"another key": {"encryption.key", func(p map[string]any) {
			sub(sub(p, "encryption"), "keyvaultproperties")["keyvaulturi"] = "https://evil.vault.azure.net"
		}},
		"key removed":         {"encryption.key", func(p map[string]any) { sub(p, "encryption")["keySource"] = "Microsoft.Storage" }},
		"encryption identity": {"encryption.identity.userAssignedIdentity", func(p map[string]any) { sub(sub(p, "encryption"), "identity")["userAssignedIdentity"] = "/y" }},
	} {
		after := read(c.edit)
		if f := compareSettings("id", before, after, nil, nil); len(f) != 1 || !strings.Contains(f[0], c.setting+" is ") {
			t.Errorf("%s: %v", name, f)
		}
		if f := compareSettings("id", before, after, map[string]string{c.setting: after[c.setting]}, nil); len(f) != 0 {
			t.Errorf("%s, planned: %v", name, f)
		}
		if f := compareSettings("id", before, after, nil, []string{c.setting}); len(f) != 0 {
			t.Errorf("%s, not known: %v", name, f)
		}
	}
	// The same rules in another order, and the key version Azure is using.
	same := read(func(p map[string]any) {
		sub(p, "networkAcls")["ipRules"] = []any{map[string]any{"value": "192.0.2.2"}, map[string]any{"value": "192.0.2.1"}}
		sub(p, "networkAcls")["bypass"] = "AzureServices,Logging"
		sub(sub(p, "encryption"), "keyvaultproperties")["currentVersionedKeyIdentifier"] = "https://v.vault.azure.net/keys/k/2"
	})
	if f := compareSettings("id", before, same, nil, nil); len(f) != 0 {
		t.Errorf("no change: %v", f)
	}
	// A new account: only what was asked for, and Azure's own defaults.
	if f := compareSettings("id", nil, before, map[string]string{"networkAcls.ipRules": "192.0.2.1, 192.0.2.2", "encryption.key": "https://v.vault.azure.net/keys/k"}, nil); len(f) != 1 || !strings.Contains(f[0], "userAssignedIdentity") {
		t.Errorf("new account: %v", f)
	}
}
