package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/geek0ps/asplanned/internal/policy"
	"github.com/geek0ps/asplanned/internal/tfplan"
)

// EventsAPI is the CloudTrail call the events check makes.
type EventsAPI interface {
	LookupEvents(context.Context, *cloudtrail.LookupEventsInput, ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error)
}

// EventsQuery says which events to compare and how long to wait for them.
type EventsQuery struct {
	// AccessKeyID is the scoped session's key. Only its events are read.
	AccessKeyID string
	// Start is when the session was created.
	Start time.Time
	// Marker is when asplanned made its last calls with the session after
	// Terraform exited: sts:GetCallerIdentity (logged in the region) and
	// the revocation probe iam:ListAccountAliases (logged in us-east-1,
	// like every IAM event). Delivery is taken to be complete once both
	// show up.
	Marker time.Time
	// Wait is how long to wait for delivery (CloudTrail says it usually
	// takes 5 minutes; asplanned waits up to 15). Every is the poll interval.
	Wait, Every time.Duration
	// Regional reads the plan's region; Global reads us-east-1, where IAM
	// and other global services log. They may be the same client.
	Regional, Global EventsAPI
	// Known are names and ARNs the plan mentions. A resource CloudTrail
	// names that the policy doesn't name for the action is still expected
	// if the plan mentions it (for example a user a group membership adds).
	Known map[string]bool
}

// EventsReport is the result of the events check.
type EventsReport struct {
	// Findings are writes that succeeded with an action or resource outside
	// the plan's session policy (and, for resources, not in the plan).
	Findings []string
	// Denied are write attempts that IAM refused. They changed nothing, but
	// a provider shouldn't make them.
	Denied []string
	// Checked is how many write events were compared.
	Checked int
}

// Events reads the session's CloudTrail management events and compares the
// writes with the policy. It returns an error, with the report of what was
// delivered so far, if the marker events don't arrive in time. CloudTrail's
// event history has management events only, so S3 object writes and other
// data events aren't seen, and policy conditions (such as tag limits) are
// not evaluated.
func Events(ctx context.Context, q EventsQuery, doc policy.Document) (EventsReport, error) {
	deadline := time.Now().Add(q.Wait)
	clients := []EventsAPI{q.Regional}
	if q.Global != q.Regional {
		clients = append(clients, q.Global)
	}
	for {
		var all []cttypes.Event
		for _, c := range clients {
			evs, err := lookup(ctx, c, q.AccessKeyID, q.Start)
			if err != nil {
				return EventsReport{}, fmt.Errorf("reading CloudTrail events (needs cloudtrail:LookupEvents): %w", err)
			}
			all = append(all, evs...)
		}
		done := hasMarker(all, "sts.amazonaws.com", "GetCallerIdentity", q.Marker) &&
			hasMarker(all, "iam.amazonaws.com", "ListAccountAliases", q.Marker)
		if done || time.Now().After(deadline) {
			r := compareEvents(all, doc, q.Known)
			if !done {
				return r, fmt.Errorf("CloudTrail hadn't delivered all of the session's events after %s, so the comparison may be incomplete", q.Wait)
			}
			return r, nil
		}
		select {
		case <-ctx.Done():
			return EventsReport{}, ctx.Err()
		case <-time.After(q.Every):
		}
	}
}

func lookup(ctx context.Context, c EventsAPI, key string, start time.Time) ([]cttypes.Event, error) {
	in := &cloudtrail.LookupEventsInput{
		LookupAttributes: []cttypes.LookupAttribute{{AttributeKey: cttypes.LookupAttributeKeyAccessKeyId, AttributeValue: aws.String(key)}},
		StartTime:        aws.Time(start.Add(-time.Minute)),
		MaxResults:       aws.Int32(50),
	}
	var out []cttypes.Event
	for {
		page, err := c.LookupEvents(ctx, in)
		if err != nil {
			return nil, err
		}
		out = append(out, page.Events...)
		if page.NextToken == nil || len(out) > 10000 {
			return out, nil
		}
		in.NextToken = page.NextToken
	}
}

func hasMarker(evs []cttypes.Event, source, name string, at time.Time) bool {
	for _, e := range evs {
		if aws.ToString(e.EventSource) == source && aws.ToString(e.EventName) == name && !aws.ToTime(e.EventTime).Before(at.Truncate(time.Second)) {
			return true
		}
	}
	return false
}

func compareEvents(evs []cttypes.Event, doc policy.Document, known map[string]bool) EventsReport {
	var r EventsReport
	sort.SliceStable(evs, func(i, j int) bool { return aws.ToTime(evs[i].EventTime).Before(aws.ToTime(evs[j].EventTime)) })
	seen := map[string]bool{}
	for _, e := range evs {
		if id := aws.ToString(e.EventId); id != "" {
			if seen[id] {
				continue
			}
			seen[id] = true
		}
		if aws.ToString(e.ReadOnly) == "true" {
			continue
		}
		r.Checked++
		action := eventAction(aws.ToString(e.EventSource), aws.ToString(e.EventName))
		var names []string
		for _, res := range e.Resources {
			if n := aws.ToString(res.ResourceName); n != "" {
				names = append(names, n)
			}
		}
		when := aws.ToTime(e.EventTime).UTC().Format(time.RFC3339)
		what := action
		if len(names) > 0 {
			what += " on " + strings.Join(names, ", ")
		}
		if code := eventError(e); code != "" {
			if strings.Contains(code, "AccessDenied") || strings.Contains(code, "Unauthorized") {
				r.Denied = append(r.Denied, fmt.Sprintf("%s %s (%s)", when, what, code))
			}
			continue // failed writes changed nothing
		}
		stmts := allowing(doc, action)
		if len(stmts) == 0 {
			r.Findings = append(r.Findings, fmt.Sprintf("%s %s: the plan's session policy doesn't allow this action", when, what))
			continue
		}
		var outside []string
		d := detail(e)
		for _, n := range names {
			if !resourceExpected(n, stmts, known) && !createdByCall(d, n) {
				outside = append(outside, n)
			}
		}
		if len(outside) > 0 {
			r.Findings = append(r.Findings, fmt.Sprintf("%s %s on %s: neither the session policy (for this action) nor the plan names it", when, action, strings.Join(outside, ", ")))
		}
	}
	return r
}

// eventDetail is the part of the CloudTrail record the check reads.
type eventDetail struct {
	ErrorCode         string `json:"errorCode"`
	RequestParameters any    `json:"requestParameters"`
	ResponseElements  any    `json:"responseElements"`
}

func detail(e cttypes.Event) eventDetail {
	var v eventDetail
	_ = json.Unmarshal([]byte(aws.ToString(e.CloudTrailEvent)), &v)
	return v
}

func eventError(e cttypes.Event) string { return detail(e).ErrorCode }

// createdByCall reports whether name is only in the call's response, not its
// request: an ID the call itself generated (such as a new group's AGPA...
// ID), which can't be in the plan.
func createdByCall(d eventDetail, name string) bool {
	return !mentions(d.RequestParameters, name) && mentions(d.ResponseElements, name)
}

func mentions(v any, name string) bool {
	switch x := v.(type) {
	case string:
		return x == name || (strings.HasPrefix(x, "arn:") && tail(x) == name)
	case []any:
		for _, e := range x {
			if mentions(e, name) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if mentions(e, name) {
				return true
			}
		}
	}
	return false
}

// eventPrefixes are event sources whose IAM action prefix differs from the
// host name.
var eventPrefixes = map[string]string{
	"monitoring": "cloudwatch",
	"email":      "ses",
	"tagging":    "tag",
}

// apiVersionSuffix is the API version some services add to event names,
// such as Lambda's CreateFunction20150331 or CloudFront's
// CreateDistribution2020_05_31.
var apiVersionSuffix = regexp.MustCompile(`(\d{8}|\d{4}_\d{2}_\d{2})(v\d+)?$`)

// eventAction is the IAM action for a CloudTrail event.
func eventAction(source, name string) string {
	prefix := strings.TrimSuffix(source, ".amazonaws.com")
	if p, ok := eventPrefixes[prefix]; ok {
		prefix = p
	}
	return prefix + ":" + apiVersionSuffix.ReplaceAllString(name, "")
}

// allowing returns the Allow statements whose actions match action.
func allowing(doc policy.Document, action string) []policy.Statement {
	var out []policy.Statement
	for _, s := range doc.Statement {
		if s.Effect != "Allow" {
			continue
		}
		for _, a := range strs(s.Action) {
			if glob(strings.ToLower(a), strings.ToLower(action)) {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

// resourceExpected reports whether a resource CloudTrail names is one the
// statements allow, or one the plan mentions. CloudTrail gives some
// resources as ARNs and some as names (IAM users and groups, for example);
// a name is compared with the last part of each ARN.
func resourceExpected(name string, stmts []policy.Statement, known map[string]bool) bool {
	if known[name] || known[tail(name)] {
		return true
	}
	for _, s := range stmts {
		for _, pat := range strs(s.Resource) {
			if pat == "*" || glob(pat, name) {
				return true
			}
			if !strings.HasPrefix(name, "arn:") && glob(tail(pat), name) {
				return true
			}
		}
	}
	return false
}

// tail is what follows the last / or : of an ARN.
func tail(s string) string {
	if i := strings.LastIndexAny(s, "/:"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// glob matches IAM wildcards: * is any run of characters, ? any one.
func glob(pat, s string) bool {
	// path.Match treats / specially, so match against a /-free form.
	ok, err := path.Match(strings.ReplaceAll(pat, "/", "\x00"), strings.ReplaceAll(s, "/", "\x00"))
	return err == nil && ok
}

func strs(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// PlanStrings returns every string value in the plan's resource changes,
// before and after, and the last part of each ARN among them.
func PlanStrings(p *tfplan.Plan) map[string]bool {
	out := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if x != "" {
				out[x] = true
				if strings.HasPrefix(x, "arn:") {
					out[tail(x)] = true
				}
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	for _, rc := range p.ResourceChanges {
		walk(rc.Change.Before)
		walk(rc.Change.After)
	}
	return out
}
