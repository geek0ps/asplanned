package awsmap

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// syntheticPlan makes a one-resource plan for typ with plausible values for
// its own name, id and arn and for the ids and names of the resource types
// its actions touch.
func syntheticPlan(t *testing.T, typ, action string) *tfplan.Plan {
	t.Helper()
	sarTable()
	vals := map[string]any{"name": "demo", "id": "ab-0123abcd"}
	e := pikeTable()[typ]
	for _, a := range append(append(append([]string{}, e.Apply...), e.Modify...), e.Destroy...) {
		for _, r := range sar.Actions[strings.ToLower(a)].Resources {
			_, n, _ := strings.Cut(r, ":")
			s := strings.ReplaceAll(n, "-", "_")
			vals[s+"_id"] = "ab-0123abcd"
			vals[s+"_name"] = "demo-" + s
		}
	}
	ch := map[string]any{"actions": []string{action}}
	switch action {
	case "create":
		ch["after"] = vals
		ch["after_unknown"] = map[string]any{"arn": true}
	case "update":
		ch["before"], ch["after"] = vals, vals
	case "delete":
		ch["before"] = vals
	}
	rc := map[string]any{"address": typ + ".x", "mode": "managed", "type": typ, "name": "x",
		"provider_name": "registry.terraform.io/hashicorp/aws", "change": ch}
	raw, _ := json.Marshal(map[string]any{"format_version": "1.2", "resource_changes": []any{rc}})
	p, err := tfplan.Parse(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func condKey(c map[string]map[string][]string) string {
	if c == nil {
		return ""
	}
	j, _ := json.Marshal(c)
	return string(j)
}

// TestGenericNeverWidens checks, for every resource type in pike's data and
// every operation, with and without --tag, that each resource the generic
// mapper puts in a grant is inside a resource the actions-only or tagged
// grant already allowed for the same action and condition.
func TestGenericNeverWidens(t *testing.T) {
	var types []string
	for typ := range pikeTable() {
		if _, exact := mappers[typ]; !exact && strings.HasPrefix(typ, "aws_") && !sensitiveType(typ) {
			types = append(types, typ)
		}
	}
	sort.Strings(types)
	narrowed, exact := 0, 0
	for _, typ := range types {
		for _, action := range []string{"create", "update", "delete"} {
			p := syntheticPlan(t, typ, action)
			for _, tag := range []Tag{{}, {"k", "v"}} {
				tg := Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333", Tag: tag}
				genericNarrowing = false
				before := Map(p, tg)
				genericNarrowing = true
				after := Map(p, tg)
				allowed := map[string][]string{}
				for _, g := range before.Grants {
					for _, a := range g.Actions {
						k := a + "|" + condKey(g.Condition)
						allowed[k] = append(allowed[k], g.Resources...)
					}
				}
				changed := false
				for _, g := range after.Grants {
					for _, a := range g.Actions {
						k := a + "|" + condKey(g.Condition)
						for _, r := range g.Resources {
							ok := false
							for _, o := range allowed[k] {
								if globMatch(o, r) {
									ok = true
									if o != r {
										changed = true
									}
									break
								}
							}
							if !ok {
								t.Errorf("%s %s tag=%v: %s on %s is not inside the grant it replaces (%v)", typ, action, tag.set(), a, r, allowed[k])
							}
						}
					}
				}
				if changed {
					narrowed++
				}
				if after.Tiers[typ+".x"] == TierExact {
					exact++
				}
			}
		}
	}
	genericNarrowing = true
	t.Logf("%d types; %d of %d type/op/tag combinations narrowed, %d fully exact", len(types), narrowed, len(types)*6, exact)
}
