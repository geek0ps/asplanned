// Package awsmap maps planned changes to the AWS API actions and resource ARNs
// that applying them needs.
package awsmap

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// Target is where the plan applies.
type Target struct {
	Partition string // usually "aws"
	Region    string
	Account   string
	// Boundary, if set, is a permissions boundary policy ARN every role the
	// plan creates or gives permissions to must have.
	Boundary string
	// Tag, if set, limits actions-only resources to ones carrying this tag.
	Tag Tag
	// ExistingVPCs are the IDs of the VPCs in the region before the run, and
	// VPCsListed says they were looked up. See NeedsExistingVPCs.
	ExistingVPCs []string
	VPCsListed   bool
}

// Grant is a set of actions allowed on a set of resources, optionally with an
// IAM condition block.
type Grant struct {
	Actions   []string
	Resources []string
	Condition map[string]map[string][]string
}

// Tier says how tightly a resource's permissions are limited.
type Tier string

const (
	// TierExact: actions limited to the resource ARNs in the plan.
	TierExact Tier = "exact"
	// TierActions: actions limited to the ones the resource type needs, on
	// any resource. Action data comes from pike.
	TierActions Tier = "actions-only"
	// TierTagged: like actions-only, but writes are limited to resources in
	// this account and region that carry the --tag tag, where AWS supports it.
	TierTagged Tier = "tagged"
)

// Result is the outcome of mapping one plan.
type Result struct {
	Grants   []Grant
	Reads    []string        // extra read actions needed by actions-only resources
	Tiers    map[string]Tier // resource address -> tier
	Notes    []Problem       // actions left out of actions-only resources
	Problems []Problem
	IAM      IAMExpect // what IAM should look like after the apply
}

// IAMExpect is what the plan says IAM roles and policies will contain, so
// asplanned can compare it with AWS after the apply. IAM can't limit what a
// trust policy or policy document says, so this is checked afterwards.
type IAMExpect struct {
	Roles    []RoleExpect
	Inline   []InlineExpect
	Policies []PolicyExpect
	// For roles created by this plan: the only inline policy names and
	// managed policy ARNs they should end up with.
	InlineNames  map[string][]string // role name -> policy names
	AttachedARNs map[string][]string // role name -> policy ARNs
}

// RoleExpect is one role the plan creates or updates. A document or boundary
// that isn't known at plan time is empty and Known says so.
type RoleExpect struct {
	Address, Name, Trust, Boundary string
	TrustKnown, BoundaryKnown      bool
	Created                        bool
}

// InlineExpect is one inline role policy.
type InlineExpect struct {
	Address, Role, Name, Document string
	Known                         bool
}

// PolicyExpect is one customer managed policy.
type PolicyExpect struct {
	Address, ARN, Document string
	Known                  bool
}

// Problem is a change asplanned can't scope. Any problem stops the run.
type Problem struct {
	Address string
	Reason  string
}

func (p Problem) String() string { return p.Address + ": " + p.Reason }

// mapper describes one resource type.
type mapper struct {
	create, update, delete []string
	// arns returns the resource ARNs for an operation, or an error if the
	// name isn't known at plan time. Returning no ARNs means all grants come
	// from extra.
	arns func(c ctx) ([]string, error)
	// extra returns grants on other resources or with conditions, such as
	// iam:PassRole on the role a Lambda function uses. Optional.
	extra func(c ctx) ([]Grant, error)
}

// ctx is what an ARN builder needs to know about one change.
type ctx struct {
	p  *tfplan.Plan
	rc tfplan.ResourceChange
	op tfplan.Op
	t  Target
}

// IsAWS reports whether a provider address is the AWS provider.
func IsAWS(providerName string) bool {
	return strings.HasSuffix(providerName, "/hashicorp/aws")
}

// Supported lists the resource types asplanned knows.
func Supported() []string {
	var s []string
	for k := range mappers {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}

// Map works out the grants for a plan. Changes to non-AWS providers need no
// AWS permissions and are skipped. Resource types asplanned maps itself are
// limited to exact ARNs; other types in pike's data get their actions on any
// resource; anything else, and names that aren't known until apply, are
// problems.
func Map(p *tfplan.Plan, t Target) Result {
	res := Result{Tiers: map[string]Tier{}}
	reads := map[string]bool{}
	for _, rc := range p.ResourceChanges {
		if !rc.IsManaged() || !IsAWS(rc.ProviderName) {
			continue
		}
		ops := rc.Change.Ops()
		if len(ops) == 0 {
			continue
		}
		m, exact := mappers[rc.Type]
		if !exact && sensitiveType(rc.Type) {
			res.Problems = append(res.Problems, Problem{rc.Address, fmt.Sprintf("resource type %s can change who has access or turn off logging, so it must be mapped to exact ARNs, and it isn't yet", rc.Type)})
			continue
		}
		generic := func(op tfplan.Op) bool {
			if gs, rd, tier, handled, err := (ctx{p, rc, op, t}).adoptedDefault(); handled {
				if err != nil {
					res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
					return false
				}
				res.Grants = append(res.Grants, gs...)
				for _, a := range rd {
					reads[a] = true
				}
				if prev, seen := res.Tiers[rc.Address]; !seen || prev == TierExact {
					res.Tiers[rc.Address] = tier
				}
				if op == tfplan.OpDelete {
					res.Notes = append(res.Notes, Problem{rc.Address, "destroying it only removes it from Terraform state, so it needs no AWS permissions"})
				} else if tier == TierTagged {
					res.Notes = append(res.Notes, Problem{rc.Address, "limited to VPCs created after the run starts, because AWS creates it without the tag"})
				}
				return true
			}
			acts, ok := pikeActions(rc, op)
			acts = withTagging(rc, op, acts)
			if !ok {
				res.Problems = append(res.Problems, Problem{rc.Address, fmt.Sprintf("resource type %s is not supported yet", rc.Type)})
				return false
			}
			var writes []string
			passRole := false
			for _, a := range acts {
				switch {
				case IsRead(a):
					reads[a] = true
				case a == "iam:PassRole":
					passRole = true
				case guarded(a):
					if k := customerKey(rc, op); k != "" && strings.HasPrefix(a, "kms:") && !strings.HasPrefix(a, "kms:Describe") && !strings.HasPrefix(a, "kms:List") {
						g, err := (ctx{p, rc, op, t}).customerKeyGrant(k, a, acts)
						if err != nil {
							res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
							break
						}
						res.Grants = append(res.Grants, g)
						break
					}
					res.Notes = append(res.Notes, Problem{rc.Address, "left out " + a + " (never allowed on any resource)"})
				default:
					writes = append(writes, a)
				}
			}
			var wg []Grant
			if len(writes) > 0 && t.Tag.set() {
				if err := checkTag(rc, op, t.Tag); err != nil {
					res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
					return false
				}
				gs, notes := tagGrants(writes, t)
				wg = gs
				for _, n := range notes {
					res.Notes = append(res.Notes, Problem{rc.Address, n})
				}
			} else if len(writes) > 0 {
				wg = []Grant{{Actions: writes, Resources: []string{"*"}}}
			}
			allExact := false
			if genericNarrowing {
				wg, allExact = ctx{p, rc, op, t}.narrow(wg, writes)
			}
			res.Grants = append(res.Grants, wg...)
			if passRole && op != tfplan.OpDelete {
				roles := ctx{p, rc, op, t}.roleARNs()
				if len(roles) == 0 {
					res.Notes = append(res.Notes, Problem{rc.Address, "left out iam:PassRole (no role ARN found in the plan for this resource)"})
				} else {
					res.Grants = append(res.Grants, Grant{Actions: []string{"iam:PassRole"}, Resources: roles})
				}
			}
			if g, note, ok := (ctx{p, rc, op, t}).vendedLogGrant(); ok {
				res.Grants = append(res.Grants, g)
			} else if note != "" {
				res.Notes = append(res.Notes, Problem{rc.Address, note})
			}
			if rc.Type == "aws_eip" && op == tfplan.OpDelete {
				res.Grants = append(res.Grants, detachedEIPGrant(t))
			}
			if (rc.Type == "aws_route_table" || rc.Type == "aws_route_table_association") && op == tfplan.OpDelete {
				res.Grants = append(res.Grants, goneAssociationGrant(t))
			}
			tier := TierActions
			if t.Tag.set() {
				tier = TierTagged
			}
			if allExact {
				tier = TierExact
			}
			// A replacement is exact only if both of its operations are.
			if prev, seen := res.Tiers[rc.Address]; !seen || prev == TierExact {
				res.Tiers[rc.Address] = tier
			}
			return true
		}
		for _, op := range ops {
			if !exact {
				if !generic(op) {
					break
				}
				continue
			}
			c := ctx{p, rc, op, t}
			arns, err := m.arns(c)
			if err != nil {
				var u *unknownError
				// Only with --tag: then the fallback's writes are limited to
				// resources carrying the tag, never any resource of the type.
				if errors.As(err, &u) && !noFallback(rc.Type) && !t.Tag.set() {
					if _, ok := pikeTable()[rc.Type]; ok {
						err = fmt.Errorf("%w, or pass --tag to limit it by tag instead", err)
					}
				}
				if errors.As(err, &u) && !noFallback(rc.Type) && t.Tag.set() {
					if _, ok := pikeTable()[rc.Type]; ok {
						note := fmt.Sprintf("%q is not known until apply", u.key)
						if refs := p.Unresolved(rc, u.key); len(refs) > 0 {
							note += " (it comes from " + strings.Join(refs, ", ") + ")"
						}
						res.Notes = append(res.Notes, Problem{rc.Address, note + ", so it is limited by the AWS reference instead of exact ARNs"})
						if !generic(op) {
							break
						}
						continue
					}
				}
				res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
				continue
			}
			var actions []string
			switch op {
			case tfplan.OpCreate:
				actions = m.create
			case tfplan.OpUpdate:
				actions = m.update
			case tfplan.OpDelete:
				actions = m.delete
			}
			var gs []Grant
			if len(arns) > 0 {
				gs = append(gs, Grant{Actions: actions, Resources: arns})
			}
			if m.extra != nil {
				more, err := m.extra(c)
				if err != nil {
					res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
					continue
				}
				gs = append(gs, more...)
			}
			if t.Boundary != "" {
				if err := c.checkBoundary(arns); err != nil {
					res.Problems = append(res.Problems, Problem{rc.Address, err.Error()})
					continue
				}
				gs = withBoundary(gs, t.Boundary)
			}
			res.Grants = append(res.Grants, gs...)
			if _, seen := res.Tiers[rc.Address]; !seen {
				res.Tiers[rc.Address] = TierExact
			}
			if op != tfplan.OpDelete {
				c.expect(&res.IAM, arns)
			}
		}
	}
	for a := range reads {
		res.Reads = append(res.Reads, a)
	}
	sort.Strings(res.Reads)
	return res
}

// guardedServices are services whose writes are never allowed on any
// resource. Allowing them could let a provider give itself access (for
// example creating an IAM user and access key, or adding a role to any
// instance profile) or turn off audit logging. Resource types of these
// services must be mapped exactly; other services' resources that list these
// actions get them left out.
var guardedServices = map[string]string{
	"kms":           "aws_kms_",
	"iam":           "aws_iam_",
	"sts":           "aws_sts_",
	"organizations": "aws_organizations_",
	"cloudtrail":    "aws_cloudtrail",
	"guardduty":     "aws_guardduty_",
	"config":        "aws_config_",
}

// customerKey returns the attribute holding a customer managed KMS key, if
// the resource sets one. KMS actions are granted only on that key, and only
// through the resource's service (customerKeyGrant).
func customerKey(rc tfplan.ResourceChange, op tfplan.Op) string {
	for _, k := range []string{"kms_key_id", "kms_key_arn", "kms_master_key_id", "encryption_key", "kms_key"} {
		if v, ok := rc.Value(op, k); ok && v != "" {
			return k
		}
		if rc.Change.AfterUnknown[k] == true {
			return k
		}
	}
	return ""
}

// guarded reports whether an action may not be granted on any resource.
func guarded(action string) bool {
	if action == "iam:CreateServiceLinkedRole" {
		return false
	}
	svc, _, _ := strings.Cut(action, ":")
	_, ok := guardedServices[svc]
	return ok
}

// sensitiveType reports whether a resource type belongs to a guarded service.
func sensitiveType(t string) bool {
	for _, prefix := range guardedServices {
		if strings.HasPrefix(t, prefix) {
			return true
		}
	}
	return false
}

// roleARNs finds the IAM role ARNs an actions-only resource names, such as
// role_arn or node_role_arn, following references to roles in the same plan.
func (c ctx) roleARNs() []string {
	seen := map[string]bool{}
	keys := map[string]bool{}
	for k := range c.rc.Change.After {
		keys[k] = true
	}
	for k := range c.rc.Change.AfterUnknown {
		keys[k] = true
	}
	for k := range keys {
		if !strings.Contains(k, "role") {
			continue
		}
		if v, ok := c.resolve(k); ok && strings.HasPrefix(v, "arn:") && strings.Contains(v, ":role/") && policySafe(k, v) == nil {
			seen[v] = true
		}
	}
	var out []string
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// SupportedActionsOnly lists the resource types covered by the actions-only
// tier (pike's data), excluding types asplanned maps exactly.
func SupportedActionsOnly() []string {
	var s []string
	for k := range pikeTable() {
		if _, ok := mappers[k]; !ok {
			s = append(s, k)
		}
	}
	sort.Strings(s)
	return s
}

// need returns a known value for key, following references to other
// resources created in the same plan.
func (c ctx) need(key string) (string, error) {
	v, err := c.needRaw(key)
	if err != nil {
		return "", err
	}
	return v, policySafe(key, v)
}

// needRaw is need without the wildcard check, for values that are escaped
// before they go into a policy (S3 object keys).
func (c ctx) needRaw(key string) (string, error) {
	v, ok := c.resolve(key)
	if !ok {
		return "", &unknownError{key: key}
	}
	return v, nil
}

// policySafe refuses values IAM would read as a wildcard or a policy
// variable. Planned values go into resource ARNs, so bucket = "*" would
// otherwise grant on every bucket.
func policySafe(key, v string) error {
	if strings.ContainsAny(v, "*?") || strings.Contains(v, "${") {
		return fmt.Errorf("%q is %q, which contains a wildcard or policy variable, so asplanned won't put it in a policy", key, v)
	}
	return nil
}

// escapeIAM escapes characters IAM reads as wildcards or variables, for
// values such as S3 object keys that may legitimately contain them.
var escapeIAM = strings.NewReplacer("$", "${$}", "*", "${*}", "?", "${?}")

// optional returns key's value for this change, or def if it isn't set.
func (c ctx) optional(key, def string) string {
	if v, ok := c.rc.Value(c.op, key); ok {
		return v
	}
	return def
}

// optionalSafe is optional for values that go into a policy: a value with a
// wildcard or policy variable in it is refused.
func (c ctx) optionalSafe(key, def string) (string, error) {
	v := c.optional(key, def)
	return v, policySafe(key, v)
}

// unknownError is a mapper's error for a value it needs that isn't known
// until apply.
type unknownError struct{ key string }

func (e *unknownError) Error() string {
	return fmt.Sprintf("%q is not known until apply, so asplanned can't scope it; set it to a fixed value, or apply the resources it depends on first", e.key)
}

// fallbackTypes may fall back from exact to the generic mapper with --tag
// when a value isn't known until apply. Only types that can't change who has
// access, send data elsewhere, or turn off encryption or logging are listed;
// everything else stays refused.
var fallbackTypes = map[string]bool{
	"aws_s3_bucket_versioning":                        true,
	"aws_s3_bucket_lifecycle_configuration":           true,
	"aws_s3_bucket_accelerate_configuration":          true,
	"aws_s3_bucket_request_payment_configuration":     true,
	"aws_s3_bucket_intelligent_tiering_configuration": true,
	"aws_cloudwatch_log_stream":                       true,
	"aws_cloudwatch_log_metric_filter":                true,
	"aws_cloudwatch_metric_alarm":                     true,
	"aws_cloudwatch_dashboard":                        true,
	"aws_dynamodb_table_item":                         true,
}

func noFallback(typ string) bool { return !fallbackTypes[typ] }

// idAttrs says which attribute holds the id of types whose id is their name.
var idAttrs = map[string]string{
	"aws_s3_bucket":               "bucket",
	"aws_iam_role":                "name",
	"aws_cloudwatch_log_group":    "name",
	"aws_dynamodb_table":          "name",
	"aws_lambda_function":         "function_name",
	"aws_ecr_repository":          "name",
	"aws_ssm_parameter":           "name",
	"aws_cloudwatch_metric_alarm": "alarm_name",
	"aws_iam_instance_profile":    "name",
}

// derive works out attributes of a resource created in the same plan, so
// references like aws_s3_bucket.b.id or aws_iam_role.r.arn can be followed.
func (c ctx) derive(m tfplan.ResourceChange, attr string) (string, bool) {
	// Only a new resource's own identity: never another attribute (a decoy
	// such as an SSM parameter's value could name anything), and never an
	// adopted default, which is an existing resource.
	if strings.HasPrefix(m.Type, "aws_default_") {
		return "", false
	}
	switch attr {
	case "id", "url":
		if m.Type == "aws_sqs_queue" { // an SQS queue's id is its URL
			if n, ok := m.Value(tfplan.OpCreate, "name"); ok {
				return fmt.Sprintf("https://sqs.%s.amazonaws.com/%s/%s", c.t.Region, c.t.Account, n), true
			}
		}
		if a, ok := idAttrs[m.Type]; ok && attr == "id" {
			return m.Value(tfplan.OpCreate, a)
		}
	case "arn":
		if b, ok := arnBuilders[m.Type]; ok {
			return b(m, c.t)
		}
		return genericARN(m, c.t)
	default:
		if idAttrs[m.Type] == attr || (attr == "name" && arnBuilders[m.Type] != nil) {
			return m.Value(tfplan.OpCreate, attr)
		}
	}
	return "", false
}

// resolve is Resolve for key, with references checked by kind.
func (c ctx) resolve(key string) (string, bool) {
	return c.p.Resolve(c.rc, c.op, key, kindChecked(key, c.derive))
}

// kindChecked lets d follow a reference for key only to a resource of the
// kind key names: role to an aws_iam_role, route_table_id to an
// aws_route_table. An ARN names its own kind, so it may come from any type;
// a name or id from another kind could equal an existing resource's name.
func kindChecked(key string, d tfplan.Deriver) tfplan.Deriver {
	return func(m tfplan.ResourceChange, attr string) (string, bool) {
		if attr != "arn" && !kindMatches(key, m.Type) {
			return "", false
		}
		return d(m, attr)
	}
}

func kindMatches(key, typ string) bool {
	noun := key
	for _, suf := range []string{"_ids", "_id", "_name", "_arn", "_url", "_identifier"} {
		noun = strings.TrimSuffix(noun, suf)
	}
	if noun == "" || noun == "name" || noun == "id" {
		return false
	}
	return typ == "aws_"+noun || strings.HasSuffix(typ, "_"+noun)
}

// arnBuilders build a planned resource's ARN from its known name, for
// following references to .arn.
var arnBuilders = map[string]func(m tfplan.ResourceChange, t Target) (string, bool){
	"aws_iam_role":             func(m tfplan.ResourceChange, t Target) (string, bool) { return iamARN(m, t, "role") },
	"aws_iam_policy":           func(m tfplan.ResourceChange, t Target) (string, bool) { return iamARN(m, t, "policy") },
	"aws_sqs_queue":            named("name", "arn:%s:sqs:%s:%s:%s"),
	"aws_sns_topic":            named("name", "arn:%s:sns:%s:%s:%s"),
	"aws_dynamodb_table":       named("name", "arn:%s:dynamodb:%s:%s:table/%s"),
	"aws_lambda_function":      named("function_name", "arn:%s:lambda:%s:%s:function:%s"),
	"aws_ecr_repository":       named("name", "arn:%s:ecr:%s:%s:repository/%s"),
	"aws_cloudwatch_log_group": named("name", "arn:%s:logs:%s:%s:log-group:%s"),
	"aws_sfn_state_machine":    named("name", "arn:%s:states:%s:%s:stateMachine:%s"),
	"aws_ecs_cluster":          named("name", "arn:%s:ecs:%s:%s:cluster/%s"),
	"aws_iam_instance_profile": func(m tfplan.ResourceChange, t Target) (string, bool) { return iamARN(m, t, "instance-profile") },
	"aws_cloudwatch_event_rule": func(m tfplan.ResourceChange, t Target) (string, bool) {
		n, ok := m.Value(tfplan.OpCreate, "name")
		return eventRuleARN(t, m.Change.After["event_bus_name"], n), ok
	},
	"aws_s3_bucket": func(m tfplan.ResourceChange, t Target) (string, bool) {
		b, ok := m.Value(tfplan.OpCreate, "bucket")
		return fmt.Sprintf("arn:%s:s3:::%s", t.Partition, b), ok
	},
}

func eventRuleARN(t Target, bus any, name string) string {
	b, _ := bus.(string)
	// event_bus_name may also be the bus's ARN.
	if strings.HasPrefix(b, "arn:") {
		if _, n, ok := strings.Cut(b, ":event-bus/"); ok {
			b = n
		}
	}
	if b == "" || b == "default" {
		return fmt.Sprintf("arn:%s:events:%s:%s:rule/%s", t.Partition, t.Region, t.Account, name)
	}
	return fmt.Sprintf("arn:%s:events:%s:%s:rule/%s/%s", t.Partition, t.Region, t.Account, b, name)
}

func named(key, format string) func(tfplan.ResourceChange, Target) (string, bool) {
	return func(m tfplan.ResourceChange, t Target) (string, bool) {
		n, ok := m.Value(tfplan.OpCreate, key)
		return fmt.Sprintf(format, t.Partition, t.Region, t.Account, n), ok
	}
}

func iamARN(m tfplan.ResourceChange, t Target, kind string) (string, bool) {
	n, ok := m.Value(tfplan.OpCreate, "name")
	if !ok {
		return "", false
	}
	path := "/"
	if p, ok := m.Value(tfplan.OpCreate, "path"); ok {
		path = p
	}
	return fmt.Sprintf("arn:%s:iam::%s:%s%s%s", t.Partition, t.Account, kind, path, n), true
}

// regional builds arn:PARTITION:SERVICE:REGION:ACCOUNT:<resourcePart><value of key>.
func regional(service, resourcePart, key string) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		name, err := c.need(key)
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("arn:%s:%s:%s:%s:%s%s", c.t.Partition, service, c.t.Region, c.t.Account, resourcePart, name)}, nil
	}
}

func bucketARNs(objects bool) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		b, err := c.need("bucket")
		if err != nil {
			return nil, err
		}
		arns := []string{fmt.Sprintf("arn:%s:s3:::%s", c.t.Partition, b)}
		if objects {
			arns = append(arns, arns[0]+"/*")
		}
		return arns, nil
	}
}

func (c ctx) roleARN(nameKey string) (string, error) {
	name, err := c.need(nameKey)
	if err != nil {
		return "", err
	}
	path, err := c.optionalSafe("path", "/")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("arn:%s:iam::%s:role%s%s", c.t.Partition, c.t.Account, path, name), nil
}

// passRoleIfSet allows passing the role in key to service, if key is set.
func passRoleIfSet(key, service string) func(ctx) ([]Grant, error) {
	return func(c ctx) ([]Grant, error) {
		if c.op == tfplan.OpDelete {
			return nil, nil
		}
		if v, set := c.rc.Change.After[key]; (!set || v == nil || v == "") && c.rc.Change.AfterUnknown[key] != true {
			return nil, nil // not set (an unset optional role shows as "")
		}
		role, err := c.need(key)
		if err != nil {
			return nil, err
		}
		return []Grant{{
			Actions:   []string{"iam:PassRole"},
			Resources: []string{role},
			Condition: map[string]map[string][]string{"StringEquals": {"iam:PassedToService": {service}}},
		}}, nil
	}
}

// bucketSetting is a resource that changes one setting on an existing bucket.
func bucketSetting(put, del string) mapper {
	return mapper{create: []string{put}, update: []string{put}, delete: []string{del}, arns: bucketARNs(false)}
}

// mappers is the action table. Actions come from CloudTrail and provider debug
// logs of real applies; reads are covered separately by a broad read statement.
var mappers = map[string]mapper{
	"aws_s3_bucket": {
		create: []string{"s3:CreateBucket", "s3:PutBucketTagging", "s3:PutBucketOwnershipControls"},
		update: []string{"s3:PutBucketTagging"},
		// force_destroy empties the bucket first, so delete needs object deletes.
		delete: []string{"s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion"},
		arns:   bucketARNs(true),
	},
	// Destroying a versioning resource suspends versioning, and deleting most
	// other bucket settings uses the same permission as setting them.
	"aws_s3_bucket_versioning":                           bucketSetting("s3:PutBucketVersioning", "s3:PutBucketVersioning"),
	"aws_s3_bucket_policy":                               bucketSetting("s3:PutBucketPolicy", "s3:DeleteBucketPolicy"),
	"aws_s3_bucket_public_access_block":                  bucketSetting("s3:PutBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock"),
	"aws_s3_bucket_server_side_encryption_configuration": bucketSetting("s3:PutEncryptionConfiguration", "s3:PutEncryptionConfiguration"),
	"aws_s3_bucket_lifecycle_configuration":              bucketSetting("s3:PutLifecycleConfiguration", "s3:PutLifecycleConfiguration"),
	"aws_s3_bucket_ownership_controls":                   bucketSetting("s3:PutBucketOwnershipControls", "s3:PutBucketOwnershipControls"),

	"aws_sqs_queue": {
		create: []string{"sqs:CreateQueue", "sqs:SetQueueAttributes", "sqs:TagQueue"},
		update: []string{"sqs:SetQueueAttributes", "sqs:TagQueue", "sqs:UntagQueue"},
		delete: []string{"sqs:DeleteQueue"},
		arns:   regional("sqs", "", "name"),
	},
	"aws_sqs_queue_policy": {
		create: []string{"sqs:SetQueueAttributes"},
		update: []string{"sqs:SetQueueAttributes"},
		delete: []string{"sqs:SetQueueAttributes"},
		arns: func(c ctx) ([]string, error) {
			u, err := c.need("queue_url")
			if err != nil {
				return nil, err
			}
			name := u[strings.LastIndex(u, "/")+1:]
			return []string{fmt.Sprintf("arn:%s:sqs:%s:%s:%s", c.t.Partition, c.t.Region, c.t.Account, name)}, nil
		},
	},
	"aws_sns_topic": {
		create: []string{"sns:CreateTopic", "sns:SetTopicAttributes", "sns:TagResource"},
		update: []string{"sns:SetTopicAttributes", "sns:TagResource", "sns:UntagResource"},
		delete: []string{"sns:DeleteTopic"},
		arns:   regional("sns", "", "name"),
	},
	"aws_cloudwatch_log_group": {
		create: []string{"logs:CreateLogGroup", "logs:PutRetentionPolicy", "logs:TagResource", "logs:TagLogGroup"},
		update: []string{"logs:PutRetentionPolicy", "logs:DeleteRetentionPolicy", "logs:TagResource", "logs:UntagResource", "logs:TagLogGroup", "logs:UntagLogGroup"},
		delete: []string{"logs:DeleteLogGroup"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			base := fmt.Sprintf("arn:%s:logs:%s:%s:log-group:%s", c.t.Partition, c.t.Region, c.t.Account, name)
			return []string{base, base + ":*"}, nil
		},
	},
	"aws_cloudwatch_metric_alarm": {
		create: []string{"cloudwatch:PutMetricAlarm", "cloudwatch:TagResource"},
		update: []string{"cloudwatch:PutMetricAlarm", "cloudwatch:TagResource", "cloudwatch:UntagResource"},
		delete: []string{"cloudwatch:DeleteAlarms"},
		arns:   regional("cloudwatch", "alarm:", "alarm_name"),
	},
	"aws_dynamodb_table": {
		create: []string{"dynamodb:CreateTable", "dynamodb:TagResource", "dynamodb:UpdateTimeToLive", "dynamodb:UpdateContinuousBackups"},
		update: []string{"dynamodb:UpdateTable", "dynamodb:TagResource", "dynamodb:UntagResource", "dynamodb:UpdateTimeToLive", "dynamodb:UpdateContinuousBackups"},
		delete: []string{"dynamodb:DeleteTable"},
		arns:   regional("dynamodb", "table/", "name"),
	},
	"aws_lambda_function": {
		create: []string{"lambda:CreateFunction", "lambda:TagResource", "lambda:PublishVersion", "lambda:PutFunctionConcurrency"},
		update: []string{"lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration", "lambda:TagResource", "lambda:UntagResource", "lambda:PublishVersion", "lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency"},
		delete: []string{"lambda:DeleteFunction"},
		arns:   regional("lambda", "function:", "function_name"),
		// Creating or updating a function passes its execution role to Lambda.
		// Allow passing only that role, and only to Lambda.
		extra: func(c ctx) ([]Grant, error) {
			if c.op == tfplan.OpDelete {
				return nil, nil
			}
			role, err := c.need("role")
			if err != nil {
				return nil, err
			}
			return []Grant{{
				Actions:   []string{"iam:PassRole"},
				Resources: []string{role},
				Condition: map[string]map[string][]string{"StringEquals": {"iam:PassedToService": {"lambda.amazonaws.com"}}},
			}}, nil
		},
	},
	"aws_ecr_repository": {
		create: []string{"ecr:CreateRepository", "ecr:TagResource", "ecr:PutImageScanningConfiguration", "ecr:PutImageTagMutability"},
		update: []string{"ecr:PutImageScanningConfiguration", "ecr:PutImageTagMutability", "ecr:TagResource", "ecr:UntagResource"},
		delete: []string{"ecr:DeleteRepository"},
		arns:   regional("ecr", "repository/", "name"),
	},
	"aws_ecr_lifecycle_policy": {
		create: []string{"ecr:PutLifecyclePolicy"},
		update: []string{"ecr:PutLifecyclePolicy"},
		delete: []string{"ecr:DeleteLifecyclePolicy"},
		arns:   regional("ecr", "repository/", "repository"),
	},
	"aws_ssm_parameter": {
		create: []string{"ssm:PutParameter", "ssm:AddTagsToResource"},
		update: []string{"ssm:PutParameter", "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource"},
		delete: []string{"ssm:DeleteParameter"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			// Parameter ARNs have one slash before the name, whether or not
			// the name starts with one.
			return []string{fmt.Sprintf("arn:%s:ssm:%s:%s:parameter/%s", c.t.Partition, c.t.Region, c.t.Account, strings.TrimPrefix(name, "/"))}, nil
		},
	},
	"aws_secretsmanager_secret": {
		create: []string{"secretsmanager:CreateSecret", "secretsmanager:TagResource"},
		update: []string{"secretsmanager:UpdateSecret", "secretsmanager:TagResource", "secretsmanager:UntagResource"},
		delete: []string{"secretsmanager:DeleteSecret"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			// Secrets Manager adds a random 6-character suffix to the ARN.
			return []string{fmt.Sprintf("arn:%s:secretsmanager:%s:%s:secret:%s-??????", c.t.Partition, c.t.Region, c.t.Account, name)}, nil
		},
	},
	"aws_iam_role": {
		create: []string{"iam:CreateRole", "iam:TagRole"},
		update: []string{"iam:UpdateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePermissionsBoundary", "iam:TagRole", "iam:UntagRole"},
		delete: []string{"iam:DeleteRole"},
		arns: func(c ctx) ([]string, error) {
			a, err := c.roleARN("name")
			return []string{a}, err
		},
	},
	"aws_iam_role_policy": {
		create: []string{"iam:PutRolePolicy"},
		update: []string{"iam:PutRolePolicy"},
		delete: []string{"iam:DeleteRolePolicy"},
		arns: func(c ctx) ([]string, error) {
			// The "role" attribute is the role's name; iamEntityARNs finds its
			// path from the plan (or the role's current path).
			_, arns, err := c.iamEntityARNs("role", "role")
			return arns, err
		},
	},
	"aws_iam_policy": {
		create: []string{"iam:CreatePolicy", "iam:TagPolicy"},
		update: []string{"iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:TagPolicy", "iam:UntagPolicy"},
		delete: []string{"iam:DeletePolicy", "iam:DeletePolicyVersion"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			path, err := c.optionalSafe("path", "/")
			if err != nil {
				return nil, err
			}
			return []string{fmt.Sprintf("arn:%s:iam::%s:policy%s%s", c.t.Partition, c.t.Account, path, name)}, nil
		},
	},
	"aws_s3_bucket_cors_configuration":            bucketSetting("s3:PutBucketCORS", "s3:PutBucketCORS"),
	"aws_s3_bucket_website_configuration":         bucketSetting("s3:PutBucketWebsite", "s3:DeleteBucketWebsite"),
	"aws_s3_bucket_logging":                       bucketSetting("s3:PutBucketLogging", "s3:PutBucketLogging"),
	"aws_s3_bucket_notification":                  bucketSetting("s3:PutBucketNotification", "s3:PutBucketNotification"),
	"aws_s3_bucket_acl":                           bucketSetting("s3:PutBucketAcl", "s3:PutBucketAcl"),
	"aws_s3_bucket_request_payment_configuration": bucketSetting("s3:PutBucketRequestPayment", "s3:PutBucketRequestPayment"),
	"aws_s3_object": {
		create: []string{"s3:PutObject", "s3:PutObjectTagging", "s3:PutObjectAcl"},
		update: []string{"s3:PutObject", "s3:PutObjectTagging", "s3:DeleteObjectTagging", "s3:PutObjectAcl"},
		delete: []string{"s3:DeleteObject", "s3:DeleteObjectVersion"},
		arns: func(c ctx) ([]string, error) {
			b, err := c.need("bucket")
			if err != nil {
				return nil, err
			}
			k, err := c.needRaw("key")
			if err != nil {
				return nil, err
			}
			return []string{fmt.Sprintf("arn:%s:s3:::%s/%s", c.t.Partition, b, escapeIAM.Replace(strings.TrimPrefix(k, "/")))}, nil
		},
	},
	"aws_sns_topic_policy": {
		create: []string{"sns:SetTopicAttributes"},
		update: []string{"sns:SetTopicAttributes"},
		delete: []string{"sns:SetTopicAttributes"},
		arns:   func(c ctx) ([]string, error) { a, err := c.need("arn"); return []string{a}, err },
	},
	"aws_ecr_repository_policy": {
		create: []string{"ecr:SetRepositoryPolicy"},
		update: []string{"ecr:SetRepositoryPolicy"},
		delete: []string{"ecr:DeleteRepositoryPolicy"},
		arns:   regional("ecr", "repository/", "repository"),
	},
	"aws_cloudwatch_log_metric_filter": {
		create: []string{"logs:PutMetricFilter"},
		update: []string{"logs:PutMetricFilter"},
		delete: []string{"logs:DeleteMetricFilter"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("log_group_name")
			if err != nil {
				return nil, err
			}
			base := fmt.Sprintf("arn:%s:logs:%s:%s:log-group:%s", c.t.Partition, c.t.Region, c.t.Account, name)
			return []string{base, base + ":*"}, nil
		},
	},
	"aws_lambda_permission": {
		create: []string{"lambda:AddPermission"},
		update: []string{"lambda:AddPermission", "lambda:RemovePermission"},
		delete: []string{"lambda:RemovePermission"},
		arns: func(c ctx) ([]string, error) {
			fn, err := c.need("function_name")
			if err != nil {
				return nil, err
			}
			if !strings.HasPrefix(fn, "arn:") {
				fn = fmt.Sprintf("arn:%s:lambda:%s:%s:function:%s", c.t.Partition, c.t.Region, c.t.Account, fn)
			}
			// A permission on an alias or version applies to function:NAME:QUALIFIER.
			q, err := c.optionalSafe("qualifier", "")
			if err != nil {
				return nil, err
			}
			if q != "" {
				fn += ":" + q
			}
			return []string{fn}, nil
		},
	},
	"aws_cloudwatch_event_rule": {
		create: []string{"events:PutRule", "events:TagResource"},
		update: []string{"events:PutRule", "events:TagResource", "events:UntagResource", "events:EnableRule", "events:DisableRule"},
		delete: []string{"events:DeleteRule"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			bus, err := c.optionalSafe("event_bus_name", "")
			if err != nil {
				return nil, err
			}
			return []string{eventRuleARN(c.t, bus, name)}, nil
		},
	},
	"aws_cloudwatch_event_target": {
		create: []string{"events:PutTargets"},
		update: []string{"events:PutTargets", "events:RemoveTargets"},
		delete: []string{"events:RemoveTargets"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("rule")
			if err != nil {
				return nil, err
			}
			bus, err := c.optionalSafe("event_bus_name", "")
			if err != nil {
				return nil, err
			}
			return []string{eventRuleARN(c.t, bus, name)}, nil
		},
		extra: passRoleIfSet("role_arn", "events.amazonaws.com"),
	},
	"aws_sfn_state_machine": {
		create: []string{"states:CreateStateMachine", "states:TagResource"},
		update: []string{"states:UpdateStateMachine", "states:TagResource", "states:UntagResource"},
		delete: []string{"states:DeleteStateMachine"},
		arns:   regional("states", "stateMachine:", "name"),
		extra:  passRoleIfSet("role_arn", "states.amazonaws.com"),
	},
	"aws_ecs_cluster": {
		create: []string{"ecs:CreateCluster", "ecs:TagResource", "ecs:PutClusterCapacityProviders"},
		update: []string{"ecs:UpdateCluster", "ecs:UpdateClusterSettings", "ecs:TagResource", "ecs:UntagResource", "ecs:PutClusterCapacityProviders"},
		delete: []string{"ecs:DeleteCluster"},
		arns:   regional("ecs", "cluster/", "name"),
	},
	// An instance profile lets EC2 instances use a role, so adding a role is
	// limited to the profile in the plan and passing only the role it names.
	"aws_iam_instance_profile": {
		create: []string{"iam:CreateInstanceProfile", "iam:TagInstanceProfile", "iam:AddRoleToInstanceProfile"},
		update: []string{"iam:AddRoleToInstanceProfile", "iam:RemoveRoleFromInstanceProfile", "iam:TagInstanceProfile", "iam:UntagInstanceProfile"},
		delete: []string{"iam:RemoveRoleFromInstanceProfile", "iam:DeleteInstanceProfile"},
		arns: func(c ctx) ([]string, error) {
			name, err := c.need("name")
			if err != nil {
				return nil, err
			}
			path, err := c.optionalSafe("path", "/")
			if err != nil {
				return nil, err
			}
			return []string{fmt.Sprintf("arn:%s:iam::%s:instance-profile%s%s", c.t.Partition, c.t.Account, path, name)}, nil
		},
		extra: func(c ctx) ([]Grant, error) {
			if c.op == tfplan.OpDelete {
				return nil, nil
			}
			if _, set := c.rc.Change.After["role"]; !set && c.rc.Change.AfterUnknown["role"] != true {
				return nil, nil
			}
			role, err := c.roleARN("role")
			if err != nil {
				return nil, err
			}
			return []Grant{{Actions: []string{"iam:PassRole"}, Resources: []string{role}}}, nil
		},
	},

	// Attaching a policy is limited to the role and the exact policy in the
	// plan, so a provider can't attach AdministratorAccess instead.
	"aws_iam_role_policy_attachment": {
		arns: func(c ctx) ([]string, error) { return nil, nil }, // all grants come from extra
		extra: func(c ctx) ([]Grant, error) {
			_, roles, err := c.iamEntityARNs("role", "role")
			if err != nil {
				return nil, err
			}
			policyARN, err := c.need("policy_arn")
			if err != nil {
				return nil, err
			}
			act := "iam:AttachRolePolicy"
			if c.op == tfplan.OpDelete {
				act = "iam:DetachRolePolicy"
			}
			return []Grant{{
				Actions:   []string{act},
				Resources: roles,
				Condition: map[string]map[string][]string{"ArnEquals": {"iam:PolicyARN": {policyARN}}},
			}}, nil
		},
	},
}

// boundaryActions add permissions to a role. With a boundary set, they are
// only allowed on roles that have it (the iam:PermissionsBoundary condition).
var boundaryActions = map[string]bool{
	"iam:CreateRole":                 true,
	"iam:PutRolePolicy":              true,
	"iam:AttachRolePolicy":           true,
	"iam:PutRolePermissionsBoundary": true,
}

// withBoundary moves boundary actions into grants that require the boundary.
func withBoundary(gs []Grant, boundary string) []Grant {
	var out []Grant
	for _, g := range gs {
		var plain, bound []string
		for _, a := range g.Actions {
			if boundaryActions[a] {
				bound = append(bound, a)
			} else {
				plain = append(plain, a)
			}
		}
		if len(plain) > 0 {
			p := g
			p.Actions = plain
			out = append(out, p)
		}
		if len(bound) > 0 {
			cond := map[string]map[string][]string{}
			for k, v := range g.Condition {
				cond[k] = v
			}
			se := map[string][]string{}
			for k, v := range cond["StringEquals"] {
				se[k] = v
			}
			se["iam:PermissionsBoundary"] = []string{boundary}
			cond["StringEquals"] = se
			out = append(out, Grant{Actions: bound, Resources: g.Resources, Condition: cond})
		}
	}
	return out
}

// checkBoundary stops plans that would fail or get around the boundary: a
// role without it, or a change to the boundary policy itself.
func (c ctx) checkBoundary(arns []string) error {
	if c.op == tfplan.OpDelete {
		return nil
	}
	switch c.rc.Type {
	case "aws_iam_role":
		b, ok := c.rc.Value(c.op, "permissions_boundary")
		if !ok || b != c.t.Boundary {
			return fmt.Errorf("--boundary is set, so this role must set permissions_boundary = %q", c.t.Boundary)
		}
	case "aws_iam_policy":
		for _, a := range arns {
			if a == c.t.Boundary {
				return errors.New("this plan changes the permissions boundary policy itself, which --boundary can't allow")
			}
		}
	}
	return nil
}

// expect records what an IAM resource should contain after the apply.
func (c ctx) expect(e *IAMExpect, arns []string) {
	if e.InlineNames == nil {
		e.InlineNames, e.AttachedARNs = map[string][]string{}, map[string][]string{}
	}
	switch c.rc.Type {
	case "aws_iam_role":
		name, _ := c.need("name")
		trust, tk := c.rc.Value(c.op, "assume_role_policy")
		b, bk := c.rc.Value(c.op, "permissions_boundary")
		if !bk && c.rc.Change.AfterUnknown["permissions_boundary"] != true {
			bk = true // not set at all: no boundary expected
		}
		created := c.op == tfplan.OpCreate
		e.Roles = append(e.Roles, RoleExpect{Address: c.rc.Address, Name: name, Trust: trust, TrustKnown: tk, Boundary: b, BoundaryKnown: bk, Created: created})
		if created {
			if _, ok := e.InlineNames[name]; !ok {
				e.InlineNames[name] = []string{}
			}
			if _, ok := e.AttachedARNs[name]; !ok {
				e.AttachedARNs[name] = []string{}
			}
		}
	case "aws_iam_role_policy":
		role, _ := c.need("role")
		name, _ := c.need("name")
		doc, ok := c.rc.Value(c.op, "policy")
		e.Inline = append(e.Inline, InlineExpect{Address: c.rc.Address, Role: role, Name: name, Document: doc, Known: ok})
		e.InlineNames[role] = append(e.InlineNames[role], name)
	case "aws_iam_policy":
		doc, ok := c.rc.Value(c.op, "policy")
		if len(arns) == 1 {
			e.Policies = append(e.Policies, PolicyExpect{Address: c.rc.Address, ARN: arns[0], Document: doc, Known: ok})
		}
	case "aws_iam_role_policy_attachment":
		role, _ := c.need("role")
		pa, _ := c.need("policy_arn")
		e.AttachedARNs[role] = append(e.AttachedARNs[role], pa)
	}
}
