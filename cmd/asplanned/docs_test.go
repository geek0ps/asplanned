package main

import (
	"flag"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/awsmap"
	"github.com/geek0ps/asplanned/internal/azmap"
)

var updateDocs = flag.Bool("update-docs", false, "rewrite the lists in docs/supported-types.md")

// TestDocsTypes keeps docs/supported-types.md the same as `asplanned types`.
func TestDocsTypes(t *testing.T) {
	const path = "../../docs/supported-types.md"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	want := got
	for name, types := range map[string][]string{"aws": awsmap.Supported(), "azure": azmap.Supported()} {
		open, end := "<!-- "+name+" -->", "<!-- /"+name+" -->"
		before, rest, ok := strings.Cut(want, open)
		_, after, ok2 := strings.Cut(rest, end)
		if !ok || !ok2 {
			t.Fatalf("%s has no %s ... %s", path, open, end)
		}
		list := "\n<div class=\"types\" markdown>\n\n- `" + strings.Join(types, "`\n- `") + "`\n\n</div>\n"
		want = before + open + list + end + after
	}
	if got == want {
		return
	}
	if !*updateDocs {
		t.Fatalf("%s is out of date; run: go test ./cmd/asplanned -run TestDocsTypes -update-docs", path)
	}
	if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestDocsFlags checks that docs/cli.md documents every flag.
func TestDocsFlags(t *testing.T) {
	cli, err := os.ReadFile("../../docs/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	def := regexp.MustCompile(`fs\.\w+\((?:&[\w.]+, )?"([a-z-]+)"`)
	n := 0
	for _, src := range []string{"main.go", "azure.go", "setup.go"} {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range def.FindAllStringSubmatch(string(b), -1) {
			n++
			if !regexp.MustCompile("\\| `--" + m[1] + "[` ]").Match(cli) {
				t.Errorf("docs/cli.md doesn't document --%s (%s)", m[1], src)
			}
		}
	}
	if n < 25 {
		t.Errorf("found only %d flags; does the pattern still match how they're defined?", n)
	}
}
