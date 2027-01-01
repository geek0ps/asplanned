package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/policy"
)

func TestParseStateRefuses(t *testing.T) {
	for _, f := range []stateFlags{
		{url: "my-state/a.tfstate"},
		{url: "https://my-state/a"},
		{url: "s3://my-state"},
		{url: "s3://my-state/"},
		{url: "s3://my-state//a"},
		{url: "s3://my-state/*"},
		{url: "s3://my-state/env/?.tfstate"},
		{url: "s3://my-state/${aws:username}"},
		{url: "s3://*/a.tfstate"},
		{url: "s3://My_State/a.tfstate"},
		{url: "s3://my-state/a", lockTable: "*"},
		{url: "s3://my-state/a", lockTable: "t/../x"},
		{url: "s3://my-state/a", region: "*"},
		{url: "s3://my-state/a", kmsKey: "alias/state"},
		{url: "s3://my-state/a", kmsKey: "arn:aws:kms:eu-west-1:111122223333:key/*"},
		{lockTable: "locks"},
		{url: "none", kmsKey: "arn:aws:kms:eu-west-1:111122223333:key/abc"},
	} {
		if s, err := parseState(f, "eu-west-1"); err == nil {
			t.Errorf("accepted %+v as %+v", f, s)
		}
	}
	for _, u := range []string{"", "none"} {
		s, err := parseState(stateFlags{url: u}, "eu-west-1")
		if err != nil || s != nil || s.statements("aws", "1") != nil {
			t.Errorf("state %q: %+v, %v", u, s, err)
		}
	}
}

// The state statements reach one object, its lock and its two lock items,
// in the bucket's region, which may not be the plan's.
func TestStateStatements(t *testing.T) {
	s, err := parseState(stateFlags{url: "s3://my-state/net/prod.tfstate", region: "us-east-2", lockTable: "locks",
		kmsKey: "arn:aws:kms:us-east-2:111122223333:key/abc"}, "eu-west-1")
	if err != nil {
		t.Fatal(err)
	}
	docs, err := sessionDocs(policy.Document{Version: "2012-10-17", Statement: append([]policy.Statement{
		{Sid: "Reads", Effect: "Allow", Action: "sqs:Get*", Resource: "*"},
		{Effect: "Allow", Action: "sqs:CreateQueue", Resource: "arn:aws:sqs:eu-west-1:111122223333:q"},
	}, s.statements("aws", "111122223333")...)}, "aws", "eu-west-1")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, d := range docs {
		for _, st := range d.Statement {
			if !strings.HasPrefix(st.Sid, stateSid) {
				continue
			}
			for _, r := range strs(st.Resource) {
				if strings.ContainsAny(r, "*?") {
					t.Errorf("wildcard in %s", r)
				}
				got[r] = append(got[r], strs(st.Action)...)
			}
			if c := st.Condition["StringEquals"]["aws:RequestedRegion"]; !slices.Equal(c, []string{"us-east-2"}) {
				t.Errorf("%s: region %v", st.Sid, c)
			}
			switch st.Sid {
			case "StateLockTable":
				id := "my-state/net/prod.tfstate"
				if k := st.Condition["ForAllValues:StringEquals"]["dynamodb:LeadingKeys"]; !slices.Equal(k, []string{id, id + "-md5"}) {
					t.Errorf("leading keys %v", k)
				}
				// ForAllValues is true when the key is missing.
				if k := st.Condition["Null"]["dynamodb:LeadingKeys"]; !slices.Equal(k, []string{"false"}) {
					t.Errorf("a request without leading keys would be allowed: %v", st.Condition)
				}
			case "StateKey":
				if k := st.Condition["StringEquals"]["kms:ViaService"]; !slices.Equal(k, []string{"s3.us-east-2.amazonaws.com"}) {
					t.Errorf("via service %v", k)
				}
				o := "arn:aws:s3:::my-state"
				if k := st.Condition["StringEquals"]["kms:EncryptionContext:aws:s3:arn"]; !slices.Equal(k, []string{o, o + "/net/prod.tfstate", o + "/net/prod.tfstate.tflock"}) {
					t.Errorf("encryption context %v", k)
				}
			}
		}
	}
	want := map[string][]string{
		"arn:aws:s3:::my-state":                               {"s3:ListBucket"},
		"arn:aws:s3:::my-state/net/prod.tfstate":              {"s3:GetObject", "s3:PutObject"},
		"arn:aws:s3:::my-state/net/prod.tfstate.tflock":       {"s3:DeleteObject", "s3:GetObject", "s3:PutObject"},
		"arn:aws:dynamodb:us-east-2:111122223333:table/locks": {"dynamodb:DeleteItem", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DescribeTable"},
		"arn:aws:kms:us-east-2:111122223333:key/abc":          {"kms:Decrypt", "kms:GenerateDataKey"},
	}
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if string(g) != string(w) {
		t.Errorf("got  %s\nwant %s", g, w)
	}
}

func writeBackend(t *testing.T, typ, config, workspace string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".terraform"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".terraform", "terraform.tfstate"),
		[]byte(`{"version":3,"backend":{"type":"`+typ+`","config":`+config+`}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if workspace != "" {
		if err := os.WriteFile(filepath.Join(dir, ".terraform", "environment"), []byte(workspace), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCheckBackend(t *testing.T) {
	t.Setenv("TF_WORKSPACE", "")
	t.Setenv("TF_DATA_DIR", "")
	const s3 = `{"bucket":"my-state","key":"a.tfstate","region":"us-east-2","dynamodb_table":"locks","kms_key_id":null}`
	full := stateFlags{url: "s3://my-state/a.tfstate", region: "us-east-2", lockTable: "locks"}
	cases := []struct {
		name, typ, config, ws string
		f                     stateFlags
		want                  string // part of the error, or empty
	}{
		{"local", "local", `{"path":"x"}`, "", stateFlags{}, ""},
		{"not named", "s3", s3, "", stateFlags{}, "state = \"s3://my-state/a.tfstate\"\n  state-region = \"us-east-2\"\n  state-lock-table = \"locks\""},
		{"named", "s3", s3, "", full, ""},
		{"none", "s3", s3, "", stateFlags{url: "none"}, ""},
		{"another key", "s3", s3, "", stateFlags{url: "s3://my-state/b.tfstate", region: "us-east-2", lockTable: "locks"}, "isn't what --state"},
		{"no region", "s3", s3, "", stateFlags{url: full.url, lockTable: "locks"}, "state-region"},
		{"no table", "s3", s3, "", stateFlags{url: full.url, region: full.region}, "state-lock-table"},
		{"workspace", "s3", s3, "prod", full, "s3://my-state/env:/prod/a.tfstate"},
		{"default workspace", "s3", s3, "default", full, ""},
		{"own keys", "s3", `{"bucket":"b","key":"k","access_key":"AKIA"}`, "", stateFlags{}, ""},
		{"own role", "s3", `{"bucket":"b","key":"k","assume_role":{"role_arn":"x"}}`, "", stateFlags{}, "assumes a role of its own"},
		{"key alias", "s3", `{"bucket":"my-state","key":"a.tfstate","kms_key_id":"alias/s"}`, "", stateFlags{url: full.url}, "full key ARN"},
	}
	for _, c := range cases {
		b, err := readBackend(writeBackend(t, c.typ, c.config, c.ws))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		loc, err := parseState(c.f, "eu-west-1")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		err = checkBackend(b, c.f, loc, "eu-west-1")
		if (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	if b, err := readBackend(t.TempDir()); b != nil || err != nil {
		t.Errorf("no .terraform: %v, %v", b, err)
	}
}
