package awsmap

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// TestModules maps the plans of the public modules the coverage tests apply
// (testdata/modules, from tests/coverage/scenarios/aws) and compares each
// resource's tier, refusals and grants with testdata/modules.golden. Run with
// -update after a deliberate change, and read the diff.
func TestModules(t *testing.T) {
	files, _ := filepath.Glob("testdata/modules/*.json")
	if len(files) == 0 {
		t.Fatal("no testdata/modules plans")
	}
	sort.Strings(files)
	var b strings.Builder
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		p, err := tfplan.Parse(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		for _, tag := range []Tag{{}, {"asplanned-coverage-run", "fixt00"}} {
			res := Map(p, Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333", Tag: tag, VPCsListed: true, ExistingVPCs: []string{"vpc-0e1"}})
			mode := "no tag"
			if tag.set() {
				mode = "tag"
			}
			fmt.Fprintf(&b, "== %s (%s)\n", strings.TrimSuffix(filepath.Base(f), ".json"), mode)
			var addrs []string
			for a := range res.Tiers {
				addrs = append(addrs, a)
			}
			sort.Strings(addrs)
			for _, a := range addrs {
				fmt.Fprintf(&b, "  %-13s %s\n", res.Tiers[a], a)
			}
			for _, pr := range res.Problems {
				fmt.Fprintf(&b, "  REFUSED       %s: %s\n", pr.Address, pr.Reason)
			}
			gs := append([]Grant(nil), res.Grants...)
			for _, g := range gs {
				sort.Strings(g.Actions)
				sort.Strings(g.Resources)
			}
			var lines []string
			for _, g := range gs {
				c := ""
				if g.Condition != nil {
					j, _ := json.Marshal(g.Condition)
					c = " if " + string(j)
				}
				lines = append(lines, fmt.Sprintf("  allow %s on %s%s", strings.Join(g.Actions, ","), strings.Join(g.Resources, ","), c))
			}
			sort.Strings(lines)
			b.WriteString(strings.Join(lines, "\n") + "\n")
		}
	}
	const path = "testdata/modules.golden"
	if *updateGolden {
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -run TestModules -update)", err)
	}
	if string(want) != b.String() {
		t.Errorf("mapping of the module plans changed; run go test ./internal/awsmap -run TestModules -update and check the diff")
	}
}
