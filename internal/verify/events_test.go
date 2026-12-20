package verify

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/smithy-go"

	"github.com/geek0ps/asplanned/internal/policy"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

// fakeLookup serves events like CloudTrail's LookupEvents: by one
// attribute, newest first, in pages. Events in late become visible only
// lateAfter after the first call; the first hidden calls return nothing.
type fakeLookup struct {
	mu        sync.Mutex
	events    []cttypes.Event
	late      []cttypes.Event
	lateAfter time.Duration
	hidden    int
	throttle  int
	pageSize  int
	calls     int
	first     time.Time
	keys      map[string]bool
}

func (f *fakeLookup) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(in.LookupAttributes) != 1 {
		panic("one lookup attribute")
	}
	f.calls++
	if f.first.IsZero() {
		f.first = time.Now()
	}
	if f.calls <= f.throttle {
		return nil, &smithy.GenericAPIError{Code: "ThrottlingException", Message: "Rate exceeded"}
	}
	a := in.LookupAttributes[0]
	if a.AttributeKey == cttypes.LookupAttributeKeyAccessKeyId {
		if f.keys == nil {
			f.keys = map[string]bool{}
		}
		f.keys[aws.ToString(a.AttributeValue)] = true
	}
	var all []cttypes.Event
	if f.calls > f.hidden {
		all = append(all, f.events...)
		if time.Since(f.first) >= f.lateAfter {
			all = append(all, f.late...)
		}
	}
	var match []cttypes.Event
	for _, e := range all {
		var v string
		switch a.AttributeKey {
		case cttypes.LookupAttributeKeyAccessKeyId:
			v = aws.ToString(e.AccessKeyId)
		case cttypes.LookupAttributeKeyEventName:
			v = aws.ToString(e.EventName)
		default:
			panic("unexpected attribute " + string(a.AttributeKey))
		}
		if v == aws.ToString(a.AttributeValue) && (in.StartTime == nil || !aws.ToTime(e.EventTime).Before(*in.StartTime)) {
			match = append(match, e)
		}
	}
	size := f.pageSize
	if size == 0 {
		size = 50
	}
	start := 0
	if in.NextToken != nil {
		start, _ = strconv.Atoi(*in.NextToken)
	}
	end := min(start+size, len(match))
	out := &cloudtrail.LookupEventsOutput{Events: match[start:end]}
	if end < len(match) {
		out.NextToken = aws.String(strconv.Itoa(end))
	}
	return out, nil
}

var evT0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func evt(at time.Duration, source, name string, readOnly bool, errCode string, res ...string) cttypes.Event {
	e := cttypes.Event{
		AccessKeyId: aws.String("ASIATEST"),
		EventSource: aws.String(source), EventName: aws.String(name), EventTime: aws.Time(evT0.Add(at)),
		ReadOnly: aws.String(map[bool]string{true: "true", false: "false"}[readOnly]),
	}
	ct := `{}`
	if errCode != "" {
		ct = `{"errorCode":"` + errCode + `"}`
	}
	e.CloudTrailEvent = aws.String(ct)
	for _, r := range res {
		rt, name, ok := strings.Cut(r, "|")
		if !ok {
			rt, name = "", r
		}
		rs := cttypes.Resource{ResourceName: aws.String(name)}
		if rt != "" {
			rs.ResourceType = aws.String(rt)
		}
		e.Resources = append(e.Resources, rs)
	}
	return e
}

var planDoc = policy.Document{Version: "2012-10-17", Statement: []policy.Statement{
	{Sid: "Reads", Effect: "Allow", Action: []string{"iam:Get*", "iam:List*", "sts:GetCallerIdentity"}, Resource: "*"},
	{Effect: "Allow", Action: []string{"iam:CreateGroup", "iam:AddUserToGroup"}, Resource: "arn:aws:iam::111122223333:group/app"},
	{Effect: "Allow", Action: "lambda:CreateFunction", Resource: "arn:aws:lambda:eu-west-1:111122223333:function:fn-*"},
}}

func markers(at time.Duration) []cttypes.Event {
	return []cttypes.Event{
		evt(at, "sts.amazonaws.com", "GetCallerIdentity", true, ""),
		evt(at, "iam.amazonaws.com", "ListAccountAliases", true, "AccessDenied"),
	}
}

func query(regional, global EventsAPI) EventsQuery {
	return EventsQuery{
		AccessKeyID: "ASIATEST", Start: evT0, Marker: evT0.Add(time.Minute),
		Wait: time.Second, Every: time.Millisecond,
		Regional: regional, Global: global,
	}
}

func TestEventsFlagsWritesOutsideThePolicy(t *testing.T) {
	regional := &fakeLookup{hidden: 2, events: append([]cttypes.Event{
		evt(time.Second, "lambda.amazonaws.com", "CreateFunction20150331", false, "", "arn:aws:lambda:eu-west-1:111122223333:function:fn-1"),
		evt(2*time.Second, "sqs.amazonaws.com", "CreateQueue", false, "", "https://sqs.eu-west-1.amazonaws.com/111122223333/evil"),
	}, markers(time.Minute)[0])}
	global := &fakeLookup{events: append([]cttypes.Event{
		evt(time.Second, "iam.amazonaws.com", "CreateGroup", false, "", "app"),
		evt(2*time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "AWS::IAM::Group|app", "AWS::IAM::User|alice"),
		evt(3*time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "AWS::IAM::Group|app", "AWS::IAM::User|bob"),
		evt(4*time.Second, "iam.amazonaws.com", "RemoveUserFromGroup", false, "", "AWS::IAM::Group|app", "AWS::IAM::User|bob"),
		evt(5*time.Second, "iam.amazonaws.com", "CreateUser", false, "AccessDenied", "mallory"),
		evt(6*time.Second, "iam.amazonaws.com", "GetGroup", true, "", "app"),
	}, markers(time.Minute)[1])}
	q := query(regional, global)
	q.Known = map[string]bool{"iam/user/alice": true}
	r, err := Events(context.Background(), q, planDoc)
	if err != nil {
		t.Fatal(err)
	}
	if !regional.keys["ASIATEST"] || !global.keys["ASIATEST"] || len(regional.keys)+len(global.keys) != 2 {
		t.Errorf("looked up %v and %v", regional.keys, global.keys)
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
	tr := &fakeLookup{events: []cttypes.Event{evt(time.Second, "sqs.amazonaws.com", "CreateQueue", false, "", "x")}}
	q := query(tr, tr)
	q.Wait = 20 * time.Millisecond
	r, err := Events(context.Background(), q, planDoc)
	if err == nil || !strings.Contains(err.Error(), "CloudTrail") {
		t.Fatalf("want a delivery timeout error, got %v", err)
	}
	// What was delivered is still compared.
	if len(r.Findings) != 1 {
		t.Errorf("findings: %v", r.Findings)
	}
}

// A write hidden behind many reads is still found: nothing is truncated.
func TestEventsReadsEverything(t *testing.T) {
	evs := []cttypes.Event{evt(time.Second, "iam.amazonaws.com", "CreateUser", false, "", "victim")}
	for i := 0; i < 10050; i++ {
		evs = append(evs, evt(2*time.Second, "sts.amazonaws.com", "GetCallerIdentity", true, ""))
	}
	// Newest first, as CloudTrail returns them: the write is on the last page.
	for i, j := 0, len(evs)-1; i < j; i, j = i+1, j-1 {
		evs[i], evs[j] = evs[j], evs[i]
	}
	tr := &fakeLookup{events: append(markers(time.Minute), evs...)}
	r, err := Events(context.Background(), query(tr, tr), planDoc)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0], "iam:CreateUser") {
		t.Errorf("findings: %v", r.Findings)
	}
}

func TestEventsFailsClosedOverTheLimit(t *testing.T) {
	var evs []cttypes.Event
	for i := 0; i < 120; i++ {
		evs = append(evs, evt(2*time.Second, "sts.amazonaws.com", "GetCallerIdentity", true, ""))
	}
	tr := &fakeLookup{events: append(markers(time.Minute), evs...)}
	q := query(tr, tr)
	q.MaxEvents = 100
	if _, err := Events(context.Background(), q, planDoc); err == nil || !strings.Contains(err.Error(), "more than 100") {
		t.Fatalf("want an error over the limit, got %v", err)
	}
}

func TestEventsBacksOffWhenThrottled(t *testing.T) {
	defer func(d time.Duration) { throttleBase = d }(throttleBase)
	throttleBase = time.Millisecond
	tr := &fakeLookup{throttle: 3, events: append(markers(time.Minute), evt(time.Second, "sqs.amazonaws.com", "CreateQueue", false, "", "x"))}
	r, err := Events(context.Background(), query(tr, tr), planDoc)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 {
		t.Errorf("findings: %v", r.Findings)
	}
}

// The markers arriving doesn't prove earlier events have: the check waits
// a margin after them before reading.
func TestEventsWaitsAMarginAfterTheMarkers(t *testing.T) {
	tr := &fakeLookup{
		events:    markers(time.Minute),
		late:      []cttypes.Event{evt(time.Second, "sqs.amazonaws.com", "CreateQueue", false, "", "x")},
		lateAfter: 30 * time.Millisecond,
	}
	q := query(tr, tr)
	q.Margin = 60 * time.Millisecond
	r, err := Events(context.Background(), q, planDoc)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 {
		t.Errorf("the late event wasn't read: %v", r.Findings)
	}
}

func TestEventsIgnoresIDsTheCallCreated(t *testing.T) {
	create := evt(time.Second, "iam.amazonaws.com", "CreateGroup", false, "", "app", "AGPAEXAMPLEID")
	create.CloudTrailEvent = aws.String(`{"requestParameters":{"groupName":"app"},"responseElements":{"group":{"groupName":"app","groupId":"AGPAEXAMPLEID"}}}`)
	// The same ID given in the request is something the call acts on, so
	// it is checked.
	add := evt(2*time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "app", "AIDAOTHER")
	add.CloudTrailEvent = aws.String(`{"requestParameters":{"groupName":"app","userName":"AIDAOTHER"},"responseElements":{"userName":"AIDAOTHER"}}`)
	tr := &fakeLookup{events: append(markers(time.Minute), create, add)}
	r, err := Events(context.Background(), query(tr, tr), planDoc)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || !strings.Contains(r.Findings[0], "AIDAOTHER") {
		t.Errorf("findings: %v", r.Findings)
	}
}

// Only identifiers of the planned resources count as known, not any string
// in the plan (such as a tag value naming someone else's user), and each
// only for its own service and kind of resource.
func TestPlanIdentifiers(t *testing.T) {
	p := &tfplan.Plan{ResourceChanges: []tfplan.ResourceChange{
		{Type: "aws_iam_group_membership", Change: tfplan.Change{Actions: []string{"create"}, After: map[string]any{
			"name": "m", "group": "app", "users": []any{"alice"},
			"tags": map[string]any{"owner": "victim"},
		}}},
		{Type: "aws_iam_user", Change: tfplan.Change{Actions: []string{"create"}, After: map[string]any{
			"name": "carol", "arn": "arn:aws:iam::111122223333:user/team/carol", "description": "victim2",
			"tags_all": map[string]any{"x": "victim3"},
		}}},
		{Type: "aws_iam_policy", Change: tfplan.Change{Actions: []string{"create"}, After: map[string]any{
			"name": "pol", "policy": `{"Statement":[{"Resource":"arn:aws:iam::111122223333:user/victim4"}]}`,
		}}},
		{Type: "aws_sns_topic", Change: tfplan.Change{Actions: []string{"create"}, After: map[string]any{"name": "prod-admins"}}},
		{Type: "aws_cloudwatch_log_group", Change: tfplan.Change{Actions: []string{"create"}, After: map[string]any{"name": "/app/logs"}}},
		{Type: "aws_lambda_function", Change: tfplan.Change{Actions: []string{"create"}, After: map[string]any{
			"function_name": "fn", "role": "arn:aws:iam::111122223333:role/fn-role"}}},
	}}
	k := PlanIdentifiers(p)
	for _, want := range []string{"iam/user/alice", "iam/group/app", "iam/user/carol", "iam/user/arn:aws:iam::111122223333:user/team/carol", "iam/policy/pol", "sns/topic/prod-admins", "logs/loggroup//app/logs", "lambda/function/fn", "iam/role/fn-role"} {
		if !k[want] {
			t.Errorf("%s should be known; have %v", want, k)
		}
	}
	for key := range k {
		for _, bad := range []string{"victim", "victim2", "victim3", "victim4"} {
			if strings.HasSuffix(key, "/"+bad) {
				t.Errorf("%s should not be known", key)
			}
		}
	}
}

// A planned SNS topic named like an IAM group doesn't make that group known.
func TestKnownIsPerKind(t *testing.T) {
	p := &tfplan.Plan{ResourceChanges: []tfplan.ResourceChange{
		{Type: "aws_sns_topic", Change: tfplan.Change{Actions: []string{"create"}, After: map[string]any{"name": "prod-admins"}}},
		{Type: "aws_iam_group_membership", Change: tfplan.Change{Actions: []string{"create"}, After: map[string]any{"group": "app", "users": []any{"alice"}}}},
	}}
	doc := policy.Document{Version: "2012-10-17", Statement: []policy.Statement{
		{Effect: "Allow", Action: "iam:AddUserToGroup", Resource: "arn:aws:iam::111122223333:group/app"},
	}}
	tr := &fakeLookup{events: append(markers(time.Minute),
		evt(time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "AWS::IAM::Group|app", "AWS::IAM::User|alice"),
		evt(2*time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "AWS::IAM::Group|prod-admins", "AWS::IAM::User|alice"),
		evt(3*time.Second, "iam.amazonaws.com", "AddUserToGroup", false, "", "AWS::IAM::Group|app", "AWS::IAM::User|app"),
	)}
	q := query(tr, tr)
	q.Known = PlanIdentifiers(p)
	r, err := Events(context.Background(), q, doc)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(r.Findings, "\n")
	if len(r.Findings) != 2 || !strings.Contains(got, "prod-admins") || !strings.Contains(got, "on app:") {
		t.Errorf("want findings for group prod-admins and user app, got:\n%s", got)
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
