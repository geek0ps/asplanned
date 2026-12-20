package main

import (
	"strings"
	"testing"
	"time"

	"github.com/geek0ps/asplanned/internal/policy"
	"github.com/geek0ps/asplanned/internal/runner"
)

func TestDefaultDurationIs15m(t *testing.T) {
	o, err := parseExecFlags([]string{"--role", "arn:aws:iam::111122223333:role/apply", "--plan", "p", "--region", "eu-west-1", "--", "terraform", "apply", "p"})
	if err != nil {
		t.Fatal(err)
	}
	if o.duration != 15*time.Minute {
		t.Errorf("default --duration = %s, want 15m", o.duration)
	}
}

func TestSessionDocsAlwaysManagedWithProbe(t *testing.T) {
	doc := policy.Document{Version: "2012-10-17", Statement: []policy.Statement{
		{Sid: "Reads", Effect: "Allow", Action: "sts:GetCallerIdentity", Resource: "*"},
		{Effect: "Allow", Action: "sqs:CreateQueue", Resource: "arn:aws:sqs:eu-west-1:111122223333:q"},
	}}
	docs, err := sessionDocs(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 {
		t.Fatalf("a small plan should still get one managed policy, got %d", len(docs))
	}
	reads := docs[0].Statement[0]
	if acts, _ := reads.Action.([]string); !strings.Contains(strings.Join(acts, ","), runner.ProbeAction) {
		t.Errorf("reads statement has no revocation probe: %#v", reads.Action)
	}
	if doc.Statement[0].Action != "sts:GetCallerIdentity" {
		t.Error("sessionDocs changed its input")
	}
}

func TestGitHubOIDCOnLinuxNeedsRunAs(t *testing.T) {
	cases := []struct {
		goos      string
		oidc      bool
		runAs     string
		allowSame bool
		ok        bool
	}{
		{"linux", true, "", false, false},
		{"linux", true, "tfrun", false, true},
		{"linux", true, "", true, true},
		{"linux", false, "", false, true},
		{"darwin", true, "", false, true},
	}
	for _, c := range cases {
		err := checkSameUser(c.goos, c.oidc, c.runAs, c.allowSame)
		if (err == nil) != c.ok {
			t.Errorf("%+v: got %v", c, err)
		}
		if err != nil && !strings.Contains(err.Error(), "--run-as") {
			t.Errorf("error should name --run-as: %v", err)
		}
	}
}

func TestRunAsFromEnvironment(t *testing.T) {
	t.Setenv("ASPLANNED_RUN_AS", "tfrun")
	o, err := parseExecFlags([]string{"--role", "arn:aws:iam::111122223333:role/apply", "--plan", "p", "--region", "eu-west-1", "--", "terraform"})
	if err != nil {
		t.Fatal(err)
	}
	if o.runAs != "tfrun" {
		t.Errorf("runAs = %q", o.runAs)
	}
}
