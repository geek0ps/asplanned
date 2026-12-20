package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/smithy-go"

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
	// like every IAM event).
	Marker time.Time
	// Wait is how long to wait for the markers to be delivered (CloudTrail
	// says it usually takes 5 minutes; asplanned waits up to 15). Every is
	// the poll interval.
	Wait, Every time.Duration
	// Margin is how long to wait after both markers show up before reading
	// the session's events. CloudTrail doesn't deliver in order, so the
	// markers arriving doesn't prove earlier events have.
	Margin time.Duration
	// MaxEvents is the most events read per region (default 200,000). More
	// than that is an error, never a silent cut-off.
	MaxEvents int
	// Regional reads the plan's region; Global reads us-east-1, where IAM
	// and other global services log. They may be the same client.
	Regional, Global EventsAPI
	// Known are identifiers of the planned resources (see PlanIdentifiers).
	// A resource CloudTrail names that the policy doesn't name for the
	// action is still expected if it is one of these (for example a user a
	// group membership adds).
	Known map[string]bool
}

// EventsReport is the result of the events check.
type EventsReport struct {
	// Findings are writes that succeeded with an action or resource outside
	// the plan's session policy (and, for resources, not in the plan).
	Findings []string
	// Denied are write attempts that IAM refused. They changed nothing, but
	// a provider shouldn't make them. Events with any other error code are
	// skipped: they changed nothing either.
	Denied []string
	// Checked is how many write events were compared.
	Checked int
}

const defaultMaxEvents = 200000

// Events reads the session's CloudTrail management events and compares the
// writes with the policy. It returns an error, with the report of what could
// be read, if the marker events don't arrive in time or there are too many
// events to read. CloudTrail's event history has management events only, so
// S3 object writes and other data events aren't seen, and policy conditions
// (such as tag limits) are not evaluated.
func Events(ctx context.Context, q EventsQuery, doc policy.Document) (EventsReport, error) {
	if q.MaxEvents == 0 {
		q.MaxEvents = defaultMaxEvents
	}
	deadline := time.Now().Add(q.Wait)
	// Wait for the markers with cheap lookups by event name; the session's
	// events are read once, at the end.
	var waitErr error
	for {
		r, err := hasMarker(ctx, q, q.Regional, "sts.amazonaws.com", "GetCallerIdentity")
		if err != nil {
			return EventsReport{}, err
		}
		g := false
		if r {
			if g, err = hasMarker(ctx, q, q.Global, "iam.amazonaws.com", "ListAccountAliases"); err != nil {
				return EventsReport{}, err
			}
		}
		if r && g {
			if err := sleep(ctx, q.Margin); err != nil {
				return EventsReport{}, err
			}
			break
		}
		if time.Now().After(deadline) {
			waitErr = fmt.Errorf("CloudTrail hadn't delivered all of the session's events after %s, so the comparison may be incomplete", q.Wait)
			break
		}
		if err := sleep(ctx, q.Every); err != nil {
			return EventsReport{}, err
		}
	}
	clients := []EventsAPI{q.Regional}
	if q.Global != q.Regional {
		clients = append(clients, q.Global)
	}
	var all []cttypes.Event
	for _, c := range clients {
		evs, err := lookup(ctx, c, cttypes.LookupAttributeKeyAccessKeyId, q.AccessKeyID, q.Start.Add(-time.Minute), q.MaxEvents)
		all = append(all, evs...)
		if err != nil {
			return compareEvents(all, doc, q.Known), errors.Join(waitErr, fmt.Errorf("reading the session's CloudTrail events (needs cloudtrail:LookupEvents): %w", err))
		}
	}
	return compareEvents(all, doc, q.Known), waitErr
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// throttleBase is the first wait after CloudTrail throttles a lookup
// (LookupEvents allows 2 calls a second per account and region).
var throttleBase = time.Second

// lookup reads every event with the attribute since start, paging with
// back-off when throttled. More than max events is an error.
func lookup(ctx context.Context, c EventsAPI, key cttypes.LookupAttributeKey, value string, start time.Time, max int) ([]cttypes.Event, error) {
	in := &cloudtrail.LookupEventsInput{
		LookupAttributes: []cttypes.LookupAttribute{{AttributeKey: key, AttributeValue: aws.String(value)}},
		StartTime:        aws.Time(start),
		MaxResults:       aws.Int32(50),
	}
	var out []cttypes.Event
	for {
		var page *cloudtrail.LookupEventsOutput
		wait := throttleBase
		for try := 0; ; try++ {
			var err error
			page, err = c.LookupEvents(ctx, in)
			if err == nil {
				break
			}
			if !throttled(err) || try >= 10 {
				return out, err
			}
			if err := sleep(ctx, wait); err != nil {
				return out, err
			}
			wait = min(2*wait, 30*time.Second)
		}
		out = append(out, page.Events...)
		if len(out) > max {
			return out, fmt.Errorf("more than %d events, so they couldn't all be read", max)
		}
		if page.NextToken == nil {
			return out, nil
		}
		in.NextToken = page.NextToken
	}
}

func throttled(err error) bool {
	var ae smithy.APIError
	return errors.As(err, &ae) && (strings.Contains(ae.ErrorCode(), "Throttl") || ae.ErrorCode() == "TooManyRequestsException")
}

// hasMarker reports whether the session's marker call has been delivered.
func hasMarker(ctx context.Context, q EventsQuery, c EventsAPI, source, name string) (bool, error) {
	evs, err := lookup(ctx, c, cttypes.LookupAttributeKeyEventName, name, q.Marker.Add(-time.Minute), q.MaxEvents)
	if err != nil {
		return false, fmt.Errorf("reading CloudTrail events (needs cloudtrail:LookupEvents): %w", err)
	}
	for _, e := range evs {
		if aws.ToString(e.AccessKeyId) == q.AccessKeyID && aws.ToString(e.EventSource) == source && !aws.ToTime(e.EventTime).Before(q.Marker.Truncate(time.Second)) {
			return true, nil
		}
	}
	return false, nil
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
		for _, res := range e.Resources {
			n := aws.ToString(res.ResourceName)
			if n == "" {
				continue
			}
			svc, kind := eventKind(aws.ToString(res.ResourceType), aws.ToString(e.EventSource))
			if !resourceExpected(n, svc, kind, stmts) && !knownID(known, svc, kind, n) && !createdByCall(d, n) {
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
// statements allow. A name (not an ARN) is compared with the last part of
// each ARN of the same service and kind. CloudTrail gives some
// resources as ARNs and some as names (IAM users and groups, for example);
// a name is compared with the last part of each ARN.
func resourceExpected(name, svc, kind string, stmts []policy.Statement) bool {
	for _, s := range stmts {
		for _, pat := range strs(s.Resource) {
			if pat == "*" || glob(pat, name) {
				return true
			}
			if strings.HasPrefix(name, "arn:") {
				continue
			}
			// A name matches an ARN of the same service and kind only.
			ps, pk := arnKind(pat)
			if ps != "" && ps != svc {
				continue
			}
			if pk != "" && kind != "" && pk != kind {
				continue
			}
			if glob(tail(pat), name) {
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

// PlanIdentifiers returns the identifiers of the plan's resources, before
// and after the change, as "service/kind/value" keys, so an identifier only
// vouches for a resource of the same service and kind (a planned SNS topic
// named like an IAM group says nothing about the group). Identifiers are the
// values of id, arn and name attributes, of attributes ending in _id, _arn
// or _name (or their plurals), and of users, groups and roles lists, with
// the last part of each ARN. An ARN's service and kind come from the ARN; a
// name's from its attribute (users: an IAM user; role_name: a role) or, for
// id and name, from the resource type. Tags, descriptions, policy documents
// and other free text are left out, so a plan can't make a resource "known"
// by mentioning it in a tag.
func PlanIdentifiers(p *tfplan.Plan) map[string]bool {
	out := map[string]bool{}
	for _, rc := range p.ResourceChanges {
		svc, kind := tfKind(rc.Type)
		var walk func(m map[string]any)
		walk = func(m map[string]any) {
			for k, v := range m {
				if attr, ok := identifierKind(k); ok {
					if attr == "" {
						attr = kind
					}
					addIDs(out, svc, attr, v)
					continue
				}
				// Nested blocks (lists of objects), but not tags.
				if k == "tags" || k == "tags_all" {
					continue
				}
				switch x := v.(type) {
				case map[string]any:
					walk(x)
				case []any:
					for _, e := range x {
						if o, ok := e.(map[string]any); ok {
							walk(o)
						}
					}
				}
			}
		}
		walk(rc.Change.Before)
		walk(rc.Change.After)
	}
	return out
}

func addIDs(out map[string]bool, svc, kind string, v any) {
	switch x := v.(type) {
	case string:
		if x == "" || strings.ContainsAny(x, "{} \n") {
			return
		}
		if strings.HasPrefix(x, "arn:") {
			as, ak := arnKind(x)
			out[as+"/"+ak+"/"+x] = true
			out[as+"/"+ak+"/"+tail(x)] = true
			return
		}
		out[svc+"/"+kind+"/"+x] = true
	case []any:
		for _, e := range x {
			addIDs(out, svc, kind, e)
		}
	}
}

// normKind lowercases a kind and drops separators: log_group, LogGroup and
// loggroup are the same.
func normKind(k string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "", ":", "").Replace(k))
}

// tfKind is the service and kind of a Terraform AWS resource type, named as
// CloudTrail's resource types are: aws_iam_group is iam/group,
// aws_cloudwatch_log_group logs/loggroup (AWS::Logs::LogGroup).
func tfKind(t string) (string, string) {
	parts := strings.SplitN(strings.TrimPrefix(t, "aws_"), "_", 2)
	if len(parts) < 2 {
		return parts[0], ""
	}
	svc, rest := parts[0], parts[1]
	if svc == "cloudwatch" {
		switch {
		case strings.HasPrefix(rest, "log_"):
			svc = "logs"
		case strings.HasPrefix(rest, "event_"):
			svc, rest = "events", strings.TrimPrefix(rest, "event_")
		}
	}
	return svc, normKind(rest)
}

// identifierKind reports whether an attribute holds identifiers, and the
// kind of resource they name ("" for the resource's own kind).
func identifierKind(k string) (string, bool) {
	switch k {
	case "id", "arn", "name":
		return "", true
	case "users", "user":
		return "user", true
	case "groups", "group":
		return "group", true
	case "roles", "role":
		return "role", true
	}
	for _, suf := range []string{"_ids", "_id", "_arns", "_arn", "_names", "_name"} {
		if p, ok := strings.CutSuffix(k, suf); ok {
			return normKind(p), true
		}
	}
	return "", false
}

// arnKind is an ARN's service and kind: arn:aws:iam::1:user/x is iam/user.
// A kind isn't always in the ARN (SQS queues), so it may be empty.
func arnKind(a string) (string, string) {
	f := strings.SplitN(a, ":", 6)
	if len(f) < 6 {
		return "", ""
	}
	res := f[5]
	if i := strings.IndexAny(res, "/:"); i >= 0 {
		return f[2], normKind(res[:i])
	}
	return f[2], ""
}

// eventKind is the service and kind of a resource in a CloudTrail event:
// from its type (AWS::IAM::User is iam/user), or only the service, from the
// event source, if it has none.
func eventKind(resourceType, source string) (string, string) {
	if f := strings.Split(resourceType, "::"); len(f) == 3 {
		return strings.ToLower(f[1]), normKind(f[2])
	}
	return strings.TrimSuffix(source, ".amazonaws.com"), ""
}

// knownID reports whether the plan names this resource as one of its own
// identifiers, for the same service and kind. An empty kind on either side
// matches any kind of the service.
func knownID(known map[string]bool, svc, kind, name string) bool {
	for _, n := range []string{name, tail(name)} {
		if known[svc+"/"+kind+"/"+n] || known[svc+"//"+n] {
			return true
		}
		if kind == "" {
			for k := range known {
				if strings.HasPrefix(k, svc+"/") && strings.HasSuffix(k, "/"+n) && strings.Count(k[len(svc)+1:len(k)-len(n)-1], "/") == 0 {
					return true
				}
			}
		}
	}
	return false
}
