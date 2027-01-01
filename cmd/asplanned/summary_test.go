package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/policy"
)

func TestSummary(t *testing.T) {
	var b strings.Builder
	printSummary(&b, policy.Document{Statement: []policy.Statement{
		{Sid: "Reads", Effect: "Allow", Action: []string{"sqs:Get*", "sqs:List*"}, Resource: "*"},
		{Effect: "Allow", Action: "sqs:CreateQueue", Resource: "arn:aws:sqs:eu-west-1:1:q"},
		{Effect: "Allow", Action: []string{"ec2:CreateVpc"}, Resource: "*", Condition: map[string]map[string][]string{
			"StringEquals": {"aws:RequestTag/a": {"b", "c"}}, "StringLike": {"k": {"v*"}}}},
	}})
	want := `The apply may make these changes:

  arn:aws:sqs:eu-west-1:1:q
      sqs:CreateQueue

  * (any resource)
      ec2:CreateVpc
      only if aws:RequestTag/a is b or c
      only if k StringLike v*

It may read, on any resource:

      sqs:Get*, sqs:List*

Everything else is denied. For the IAM policy, add --json.
`
	if b.String() != want {
		t.Errorf("got:\n%s", b.String())
	}
}

func TestReadPlanJSON(t *testing.T) {
	f := filepath.Join(t.TempDir(), "p")
	for text, ok := range map[string]bool{`{"format_version":"1.2"}`: true, "{": false, "": false, "x": false} {
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPlan(f, "", ""); (err == nil) != ok {
			t.Errorf("%q: %v", text, err)
		}
	}
}
