package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geek0ps/asplanned/internal/awsmap"
	"github.com/geek0ps/asplanned/internal/tfplan"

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
	docs, err := sessionDocs(doc, "aws", "eu-west-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 {
		t.Fatalf("a small plan should still get one managed policy, got %d", len(docs))
	}
	if p := docs[0].Statement[0]; p.Action != runner.ProbeAction || p.Resource != "*" {
		t.Errorf("first statement isn't the probe: %#v", p)
	}
	if doc.Statement[0].Action != "sts:GetCallerIdentity" || doc.Statement[1].Condition != nil {
		t.Error("sessionDocs changed its input")
	}
}

// The probe is in the first policy even when the plan needs several, so it
// can be deleted last.
func TestSessionDocsProbeInFirstPart(t *testing.T) {
	doc := policy.Document{Version: "2012-10-17"}
	for i := 0; i < 60; i++ {
		doc.Statement = append(doc.Statement, policy.Statement{Effect: "Allow", Action: "sqs:CreateQueue",
			Resource: []string{fmt.Sprintf("arn:aws:sqs:eu-west-1:111122223333:queue-with-a-long-name-%03d-a", i), fmt.Sprintf("arn:aws:sqs:eu-west-1:111122223333:queue-with-a-long-name-%03d-b", i)}})
	}
	docs, err := sessionDocs(doc, "aws", "eu-west-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) < 2 {
		t.Fatalf("want several parts, got %d", len(docs))
	}
	if docs[0].Statement[0].Action != runner.ProbeAction {
		t.Errorf("probe not first: %#v", docs[0].Statement[0])
	}
	for _, d := range docs[1:] {
		for _, s := range d.Statement {
			if s.Action == runner.ProbeAction {
				t.Error("probe in a later part")
			}
		}
	}
}

// Writes are limited to the plan's region and us-east-1 (where global
// services such as IAM are called), so writes elsewhere, which the events
// check doesn't read, are refused.
func TestSessionDocsLimitWritesToRegions(t *testing.T) {
	doc := policy.Document{Version: "2012-10-17", Statement: []policy.Statement{
		{Sid: "Reads", Effect: "Allow", Action: []string{"sqs:Get*"}, Resource: "*"},
		{Effect: "Allow", Action: "sqs:CreateQueue", Resource: "arn:aws:sqs:eu-west-1:111122223333:q"},
		{Effect: "Allow", Action: "iam:TagUser", Resource: "arn:aws:iam::111122223333:user/u",
			Condition: map[string]map[string][]string{"StringEquals": {"aws:RequestTag/a": {"b"}}}},
	}}
	docs, err := sessionDocs(doc, "aws", "eu-west-1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"eu-west-1", "us-east-1"}
	for _, s := range docs[0].Statement {
		got := s.Condition["StringEquals"]["aws:RequestedRegion"]
		if s.Sid == "Reads" || s.Sid == "Probe" {
			if got != nil {
				t.Errorf("%s shouldn't be limited by region", s.Sid)
			}
			continue
		}
		if !slices.Equal(got, want) {
			t.Errorf("%v: regions %v", s.Action, got)
		}
	}
	if docs[0].Statement[3].Condition["StringEquals"]["aws:RequestTag/a"] == nil {
		t.Error("existing condition lost")
	}
	if docs2, _ := sessionDocs(doc, "aws", "us-east-1"); !slices.Equal(docs2[0].Statement[2].Condition["StringEquals"]["aws:RequestedRegion"], []string{"us-east-1"}) {
		t.Errorf("us-east-1 plan: %v", docs2[0].Statement[2].Condition)
	}
}

// On Linux, Terraform as asplanned's own user could read asplanned's
// environment (OIDC request variables, base credentials) and its files
// (~/.aws, ~/.azure), with or without --github-oidc.
func TestLinuxNeedsRunAs(t *testing.T) {
	cases := []struct {
		goos      string
		runAs     string
		allowSame bool
		ok        bool
	}{
		{"linux", "", false, false},
		{"linux", "tfrun", false, true},
		{"linux", "", true, true},
		{"darwin", "", false, true},
	}
	for _, c := range cases {
		err := checkSameUser(c.goos, c.runAs, c.allowSame)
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
	if o.runAs.user != "tfrun" {
		t.Errorf("runAs = %q", o.runAs.user)
	}
}

// The region limit makes every write statement longer: the module plans in
// awsmap's testdata (the coverage scenarios' modules) must still fit.
func TestSessionDocsFitModulePlans(t *testing.T) {
	files, _ := filepath.Glob("../../internal/awsmap/testdata/modules/*.json")
	if len(files) == 0 {
		t.Fatal("no module plans found")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		p, err := tfplan.Parse(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		res := awsmap.Map(p, awsmap.Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333"})
		if len(res.Problems) > 0 {
			t.Logf("%s: skipped, %d mapping problems", filepath.Base(f), len(res.Problems))
			continue
		}
		before, err := policy.Split(policy.Build(res.Grants, res.Reads))
		if err != nil {
			t.Fatal(err)
		}
		docs, err := sessionDocs(policy.Build(res.Grants, res.Reads), "aws", "eu-west-1")
		if err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
			continue
		}
		t.Logf("%s: %d managed policies (%d without the region limit)", filepath.Base(f), len(docs), len(before))
	}
}

// Global services are called in the partition's own main region.
func TestSessionDocsPartitionGlobalRegion(t *testing.T) {
	doc := policy.Document{Version: "2012-10-17", Statement: []policy.Statement{
		{Effect: "Allow", Action: "sqs:CreateQueue", Resource: "arn:aws-cn:sqs:cn-northwest-1:111122223333:q"},
	}}
	for _, c := range []struct{ partition, region, global string }{
		{"aws", "eu-west-1", "us-east-1"},
		{"aws-cn", "cn-northwest-1", "cn-north-1"},
		{"aws-us-gov", "us-gov-east-1", "us-gov-west-1"},
	} {
		docs, err := sessionDocs(doc, c.partition, c.region)
		if err != nil {
			t.Fatal(err)
		}
		got := docs[0].Statement[1].Condition["StringEquals"]["aws:RequestedRegion"]
		if !slices.Equal(got, []string{c.region, c.global}) {
			t.Errorf("%s: %v", c.partition, got)
		}
		if globalRegion(c.partition) != c.global {
			t.Errorf("globalRegion(%s) = %s", c.partition, globalRegion(c.partition))
		}
	}
}
