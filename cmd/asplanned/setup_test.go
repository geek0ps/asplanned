package main

import (
	"errors"
	"strings"
	"testing"
)

func TestSetupRefuses(t *testing.T) {
	ok := setupOpts{github: "o/r", name: "asplanned", region: "eu-west-1", state: &stateFlags{}}
	if err := writeSetup(&strings.Builder{}, ok); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*setupOpts){
		"nothing":            func(o *setupOpts) { o.github = "" },
		"both":               func(o *setupOpts) { o.principal = "arn:aws:iam::111122223333:role/x" },
		"repo wildcard":      func(o *setupOpts) { o.github = "o/*" },
		"repo quote":         func(o *setupOpts) { o.github = `o/r"` },
		"branch wildcard":    func(o *setupOpts) { o.branch = "release/*" },
		"branch template":    func(o *setupOpts) { o.branch = "${x}" },
		"environment":        func(o *setupOpts) { o.environment = "p\nq" },
		"subject wildcard":   func(o *setupOpts) { o.subject = "repo:o/r:*" },
		"two subjects":       func(o *setupOpts) { o.branch, o.environment = "main", "prod" },
		"principal wildcard": func(o *setupOpts) { o.github, o.principal = "", "*" },
		"principal root":     func(o *setupOpts) { o.github, o.principal = "", "arn:aws:iam::111122223333:root" },
		"principal and env":  func(o *setupOpts) { o.github, o.principal, o.environment = "", "arn:aws:iam::111122223333:role/x", "e" },
		"region":             func(o *setupOpts) { o.region = `eu"` },
		"name":               func(o *setupOpts) { o.name = "A b" },
		"state":              func(o *setupOpts) { o.state = &stateFlags{url: "s3://my-state/*"} },
	} {
		o := ok
		change(&o)
		var b strings.Builder
		if err := writeSetup(&b, o); err == nil || b.Len() > 0 {
			t.Errorf("%s: accepted, or wrote output before refusing (%v)", name, err)
		}
	}
}

func setup(t *testing.T, o setupOpts) string {
	t.Helper()
	o.name, o.region = "asplanned", "eu-west-1"
	if o.state == nil {
		o.state = &stateFlags{}
	}
	var b strings.Builder
	if err := writeSetup(&b, o); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// block is the text from a line to the next line that is just "}".
func block(t *testing.T, s, start string) string {
	t.Helper()
	_, rest, ok := strings.Cut(s, start)
	if !ok {
		t.Fatalf("no %s", start)
	}
	b, _, _ := strings.Cut(rest, "\n}\n")
	return b
}

func TestSetupTrust(t *testing.T) {
	out := setup(t, setupOpts{github: "o/r", planOnPR: true})
	apply := block(t, out, `data "aws_iam_policy_document" "apply_trust" {`)
	if !strings.Contains(apply, `values   = ["repo:o/r:ref:refs/heads/main"]`) || strings.Contains(apply, "pull_request") {
		t.Errorf("apply trust:\n%s", apply)
	}
	plan := block(t, out, `data "aws_iam_policy_document" "plan_trust" {`)
	if !strings.Contains(plan, `["repo:o/r:ref:refs/heads/main", "repo:o/r:pull_request"]`) {
		t.Errorf("plan trust:\n%s", plan)
	}
	if strings.Contains(out, "StringLike") {
		t.Error("trust should be exact")
	}
	if strings.Contains(block(t, out, `variable "apply_policy_arns" {`), "default") {
		t.Error("the apply role's permissions should be the user's own choice")
	}
}

func TestSetupState(t *testing.T) {
	out := setup(t, setupOpts{github: "o/r", state: &stateFlags{url: "s3://my-state/a.tfstate"}})
	plan := block(t, out, `data "aws_iam_policy_document" "plan" {`)
	if strings.Contains(plan, `"s3:PutObject"]`) || !strings.Contains(plan, "a.tfstate.tflock") {
		t.Errorf("the plan role should only write the lock:\n%s", plan)
	}
	if !strings.Contains(out, `state  = "s3://my-state/a.tfstate"`) {
		t.Error("no state in asplanned_toml")
	}
	// What it prints is a valid settings file once Terraform fills the ARN.
	toml := block(t, out, "value       = <<-EOT\n")
	toml, _, _ = strings.Cut(toml, "  EOT")
	if _, err := parseConfig("x", strings.ReplaceAll(toml, "${aws_iam_role.apply.arn}", "arn")); err != nil {
		t.Error(err)
	}
}

func TestGithubPrefix(t *testing.T) {
	for _, c := range []struct {
		name, reply string
		err         error
		want        string // empty: refused
	}{
		{"IDs", `{"use_default":true,"sub_claim_prefix":"repo:O@12/r@34"}`, nil, "O@12/r@34"},
		{"names", `{"use_default":true,"sub_claim_prefix":"repo:o/r"}`, nil, "o/r"},
		{"older reply", `{"use_default":true}`, nil, "o/r"},
		{"no gh", "", errors.New("not found"), "o/r"},
		{"custom", `{"use_default":false,"include_claim_keys":["job_workflow_ref"]}`, nil, ""},
		{"renamed", `{"use_default":true,"sub_claim_prefix":"repo:o@1/other@2"}`, nil, ""},
		{"wildcard", `{"use_default":true,"sub_claim_prefix":"repo:o/*"}`, nil, ""},
		{"not JSON", `<html>`, nil, ""},
	} {
		got, err := githubPrefix("o/r", func(string) ([]byte, error) { return []byte(c.reply), c.err })
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s: %q, %v", c.name, got, err)
		}
	}
	out := setup(t, setupOpts{github: "o@12/r@34", planOnPR: true})
	if !strings.Contains(out, `["repo:o@12/r@34:ref:refs/heads/main", "repo:o@12/r@34:pull_request"]`) {
		t.Error("the trust policies don't use the IDs")
	}
}
