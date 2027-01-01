package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseConfig(t *testing.T) {
	got, err := parseConfig("f", "# x\n\n role = \"arn:aws:iam::1:role/a\" # why\nregion=\"eu-west-1\"\r\ntag = \"a=b # c\"\n")
	if err != nil || got["role"] != "arn:aws:iam::1:role/a" || got["region"] != "eu-west-1" || got["tag"] != "a=b # c" || len(got) != 3 {
		t.Fatalf("%v, %v", got, err)
	}
	for _, bad := range []string{
		"role", "role = arn", "role = 'arn'", "role = \"a", "role = \"a\" b", "role = \"\"",
		"role = \"a\"\nrole = \"b\"", "[aws]", "rol = \"a\"", "role = `a`",
		// Accepting a risk, credentials and the OS user aren't settings.
		"allow-same-user = \"true\"", "allow-audit-off = \"x\"", "allow-unchecked = \"true\"",
		"run-as = \"x\"", "run-as-env = \"x\"", "github-oidc = \"true\"", "web-identity-token-file = \"x\"", "config = \"x\"",
	} {
		if v, err := parseConfig("f", bad); err == nil {
			t.Errorf("accepted %q as %v", bad, v)
		}
	}
}

func inDir(t *testing.T, config string) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("AWS_REGION", "us-west-2")
	t.Setenv("ASPLANNED_RUN_AS", "")
	if config != "" {
		if err := os.WriteFile(configName, []byte(config), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConfigFillsFlags(t *testing.T) {
	inDir(t, "role = \"arn:aws:iam::111122223333:role/file\"\nregion = \"eu-west-1\"\nduration = \"45m\"\nstate = \"s3://my-state/a\"\n")
	o, pos, err := parseApplyFlags([]string{"plan.tfplan", "--role", "arn:aws:iam::111122223333:role/flag", "--dry-run"})
	if err != nil {
		t.Fatal(err)
	}
	if o.role != "arn:aws:iam::111122223333:role/flag" || o.region != "eu-west-1" || o.duration.String() != "45m0s" || o.state.url != "s3://my-state/a" || !o.dryRun || !slices.Equal(pos, []string{"plan.tfplan"}) {
		t.Errorf("%+v %v", o, pos)
	}
	// exec reads it too, and its command is left alone.
	o, err = parseExecFlags([]string{"--plan", "p", "--", "terraform", "apply", "--role", "x"})
	if err != nil || o.role != "arn:aws:iam::111122223333:role/file" || !slices.Equal(o.cmdArgs, []string{"terraform", "apply", "--role", "x"}) {
		t.Errorf("%+v %v", o, err)
	}
}

func TestConfigMissingOrBad(t *testing.T) {
	inDir(t, "")
	if _, _, err := parseApplyFlags([]string{"p"}); err != nil {
		t.Errorf("no file: %v", err)
	}
	if _, _, err := parseApplyFlags([]string{"--config", "nope.toml", "p"}); err == nil {
		t.Error("a named file that doesn't exist was accepted")
	}
	inDir(t, "duration = \"soon\"\n")
	if _, _, err := parseApplyFlags([]string{"p"}); err == nil || !strings.Contains(err.Error(), "duration") {
		t.Errorf("bad duration: %v", err)
	}
}

func TestParseAnywhere(t *testing.T) {
	for _, c := range []struct {
		in, pos string
		a       bool
	}{
		{"p -a", "p", true}, {"-a p", "p", true}, {"p", "p", false}, {"- -a", "-", true},
		{"p -- -a", "p -a", false}, {"-a -- p -b", "p -b", true}, {"p q -a", "p q", true}, {"", "", false},
	} {
		fs := flag.NewFlagSet("x", flag.ContinueOnError)
		a := fs.Bool("a", false, "")
		pos, err := parseAnywhere(fs, strings.Fields(c.in))
		if err != nil || strings.Join(pos, " ") != c.pos || *a != c.a {
			t.Errorf("%q: %q a=%v %v", c.in, pos, *a, err)
		}
	}
}

func TestTFBinary(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tofu"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for _, c := range []struct{ cmd, tool, want string }{
		{"terraform", "tofu", "terraform"}, {"/opt/terraform1.9.0", "", "/opt/terraform1.9.0"},
		{"./deploy.sh", "", "terraform"}, {"./deploy.sh", "tofu", "tofu"},
	} {
		if got, err := tfBinary([]string{c.cmd}, c.tool); err != nil || got != c.want {
			t.Errorf("%+v: %q, %v", c, got, err)
		}
	}
	if got, err := tfBinary([]string{"./deploy.sh"}, "/tmp/evil"); err == nil {
		t.Errorf("accepted a path as the tool: %q", got)
	}
}
