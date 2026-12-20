package verify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/geek0ps/asplanned/internal/policy"
)

type fakeLookup struct {
	pages [][]cttypes.Event // returned on successive polls
	polls int
	key   string
}

func (f *fakeLookup) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	if len(in.LookupAttributes) != 1 || in.LookupAttributes[0].AttributeKey != cttypes.LookupAttributeKeyAccessKeyId {
		panic("lookup must be by access key ID")
	}
	f.key = aws.ToString(in.LookupAttributes[0].AttributeValue)
	i := f.polls
	if in.NextToken == nil {
		f.polls++
	}
	if i >= len(f.pages) {
		i = len(f.pages) - 1
	}
	return &cloudtrail.LookupEventsOutput{Events: f.pages[i]}, nil
}

var evT0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func evt(at time.Duration, source, name string, readOnly bool, errCode string, res ...string) cttypes.Event {
	e := cttypes.Event{
		EventSource: aws.String(source), EventName: aws.String(name), EventTime: aws.Time(evT0.Add(at)),
		ReadOnly: aws.String(map[bool]string{true: "true", false: "false"}[readOnly]),
	}
	ct := `{}`
	if errCode != "" {
		ct = `{"errorCode":"` + errCode + `"}`
	}
	e.CloudTrailEvent = aws.String(ct)
	for _, r := range res {
		e.Resources = append(e.Resources, cttypes.Resource{ResourceName: aws.String(r)})
	}
	return e
}

var planDoc = policy.Document{Version: "2012-10-17", Statement: []policy.Statement{
	{Sid: "Reads", Effect: "Allow", Action: []string{"iam:Get*", "iam:List*", "sts:GetCallerIdentity"}, Resource: "*"},
	{Effect: "Allow", Action: []string{"iam:CreateGroup", "iam:AddUserToGroup"}, Resource: "arn:aws:iam::111122223333:group/app"},
	{Effect: "Allow", Action: "lambda:CreateFunction", Resource: "arn:aws:lambda:eu-west-1:111122223333:function:fn-*"},
}}

func marker(at time.Duration) cttypes.Event {
	return evt(at, "sts.amazonaws.com", "GetCallerIdentity", true, "")
}

func TestEventsFlagsWritesOutsideThePolicy(t *testing.T) {
	regional := &fakeLookup{pages: [][]cttypes.Event{
		{}, // nothing delivered yet
		{
			evt(time.Second, "lambda.amazonaws.com", "CreateFunction20150331", false, "", "arn:aws:lambda:eu-west-1:111122223333:function:fn-1"),
			evt(2*time.Second, "sqs.amazonaws.com", "CreateQueue", false, "", "https://sqs.eu-west-1.amazonaws.com/111122223333/evil"),
			marker(time.Minute),
		},
	}}
	global := &fakeLookup{pages: [][]cttypes.Event{{
		evt(time.Second, "iam.amazonaws.com", "CreateGroup", false, "", "app"),
		evt(2*time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "app", "alice"),
		evt(3*time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "app", "bob"),
		evt(4*time.Second, "iam.amazonaws.com", "RemoveUserFromGroup", false, "", "app", "bob"),
		evt(5*time.Second, "iam.amazonaws.com", "CreateUser", false, "AccessDenied", "mallory"),
		evt(6*time.Second, "iam.amazonaws.com", "GetGroup", true, "", "app"),
		evt(time.Minute, "iam.amazonaws.com", "ListAccountAliases", true, "AccessDenied"),
	}}}
	q := EventsQuery{
		AccessKeyID: "ASIATEST", Start: evT0, Marker: evT0.Add(time.Minute),
		Wait: time.Second, Every: time.Millisecond,
		Regional: regional, Global: global,
		Known: map[string]bool{"alice": true},
	}
	r, err := Events(context.Background(), q, planDoc)
	if err != nil {
		t.Fatal(err)
	}
	if regional.key != "ASIATEST" || global.key != "ASIATEST" {
		t.Errorf("looked up %q and %q", regional.key, global.key)
	}
	got := strings.Join(r.Findings, "\n")
	for _, want := range []string{"sqs:CreateQueue", "iam:AddUserToGroup on bob", "iam:RemoveUserFromGroup"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing finding %q in:\n%s", want, got)
		}
	}
	for _, notWant := range []string{"CreateFunction", "alice", "CreateGroup", "GetGroup", "mallory"} {
		if strings.Contains(got, notWant) {
			t.Errorf("unexpected finding %q in:\n%s", notWant, got)
		}
	}
	if len(r.Denied) != 1 || !strings.Contains(r.Denied[0], "iam:CreateUser") {
		t.Errorf("denied: %v", r.Denied)
	}
	if r.Checked != 7 {
		t.Errorf("checked %d writes, want 7", r.Checked)
	}
}

func TestEventsTimesOutWithoutMarker(t *testing.T) {
	tr := &fakeLookup{pages: [][]cttypes.Event{{evt(time.Second, "sqs.amazonaws.com", "CreateQueue", false, "", "x")}}}
	q := EventsQuery{AccessKeyID: "ASIATEST", Start: evT0, Marker: evT0.Add(time.Minute), Wait: 20 * time.Millisecond, Every: time.Millisecond, Regional: tr, Global: tr}
	r, err := Events(context.Background(), q, planDoc)
	if err == nil || !strings.Contains(err.Error(), "CloudTrail") {
		t.Fatalf("want a delivery timeout error, got %v", err)
	}
	// What was delivered is still compared.
	if len(r.Findings) != 1 {
		t.Errorf("findings: %v", r.Findings)
	}
}

func TestEventAction(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"lambda.amazonaws.com", "UpdateFunctionCode20150331v2"}:     "lambda:UpdateFunctionCode",
		{"monitoring.amazonaws.com", "PutMetricAlarm"}:               "cloudwatch:PutMetricAlarm",
		{"cloudfront.amazonaws.com", "CreateDistribution2020_05_31"}: "cloudfront:CreateDistribution",
		{"iam.amazonaws.com", "CreateRole"}:                          "iam:CreateRole",
	} {
		if got := eventAction(in[0], in[1]); got != want {
			t.Errorf("%v: got %q, want %q", in, got, want)
		}
	}
}

func TestEventsIgnoresIDsTheCallCreated(t *testing.T) {
	create := evt(time.Second, "iam.amazonaws.com", "CreateGroup", false, "", "app", "AGPAEXAMPLEID")
	create.CloudTrailEvent = aws.String(`{"requestParameters":{"groupName":"app"},"responseElements":{"group":{"groupName":"app","groupId":"AGPAEXAMPLEID"}}}`)
	// The same ID given in the request is something the call acts on, so
	// it is checked.
	add := evt(2*time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "app", "AIDAOTHER")
	add.CloudTrailEvent = aws.String(`{"requestParameters":{"groupName":"app","userName":"AIDAOTHER"},"responseElements":{"userName":"AIDAOTHER"}}`)
	tr := &fakeLookup{pages: [][]cttypes.Event{{create, add, marker(time.Minute), evt(time.Minute, "iam.amazonaws.com", "ListAccountAliases", true, "AccessDenied")}}}
	q := EventsQuery{AccessKeyID: "ASIATEST", Start: evT0, Marker: evT0.Add(time.Minute), Wait: time.Second, Every: time.Millisecond, Regional: tr, Global: tr}
	r, err := Events(context.Background(), q, planDoc)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0], "AIDAOTHER") {
		t.Errorf("findings: %v", r.Findings)
	}
}
