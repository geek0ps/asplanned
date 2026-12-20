package awsmap

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// This file holds helpers shared by the exact_*.go mappers, which add
// resource types to the exact tier without changing awsmap.go.

// register adds mappers, and panics if a type is already mapped, so two files
// can't silently map the same type differently.
func register(ms map[string]mapper) {
	for k, m := range ms {
		if _, dup := mappers[k]; dup {
			panic("asplanned: resource type mapped twice: " + k)
		}
		mappers[k] = m
	}
}

// registerIDs records which attribute holds the id of types whose id is
// their name, so references to .id can be followed.
func registerIDs(ids map[string]string) {
	for k, v := range ids {
		if _, dup := idAttrs[k]; dup {
			panic("asplanned: id attribute registered twice: " + k)
		}
		idAttrs[k] = v
	}
}

// registerARNs adds ARN builders for following references to .arn.
func registerARNs(bs map[string]func(tfplan.ResourceChange, Target) (string, bool)) {
	for k, b := range bs {
		if _, dup := arnBuilders[k]; dup {
			panic("asplanned: ARN builder registered twice: " + k)
		}
		arnBuilders[k] = b
	}
}

// uniqueSuffixLen is the length of the suffix Terraform adds to a name_prefix
// (terraform-plugin-sdk helper/id.UniqueIDSuffixLength).
const uniqueSuffixLen = 26

// nameOrPrefix returns the resource's name. When it's created with a name
// prefix, the name isn't known until apply, so it returns the prefix followed
// by one ? for each character Terraform adds: only names Terraform could
// generate from that prefix match.
func (c ctx) nameOrPrefix(nameKey, prefixKey string) (string, error) {
	if v, ok := c.p.Resolve(c.rc, c.op, nameKey, c.derive); ok {
		return v, policySafe(nameKey, v)
	}
	if c.op == tfplan.OpCreate && prefixKey != "" && c.rc.Change.AfterUnknown[prefixKey] != true {
		if p, ok := c.rc.Value(c.op, prefixKey); ok {
			if err := policySafe(prefixKey, p); err != nil {
				return "", err
			}
			return p + strings.Repeat("?", uniqueSuffixLen), nil
		}
	}
	_, err := c.need(nameKey)
	return "", err
}

// regionalName builds arn:PARTITION:SERVICE:REGION:ACCOUNT:<part><name>, where the
// name may come from a name prefix.
func regionalName(service, part, nameKey, prefixKey string) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		n, err := c.nameOrPrefix(nameKey, prefixKey)
		if err != nil {
			return nil, err
		}
		return []string{fmt.Sprintf("arn:%s:%s:%s:%s:%s%s", c.t.Partition, service, c.t.Region, c.t.Account, part, n)}, nil
	}
}

// arnOf resolves key to an ARN of the given service in the run's partition,
// rejecting anything else, such as a name or another service's ARN.
func (c ctx) arnOf(key, service string) (string, error) {
	v, err := c.need(key)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(v, "arn:"+c.t.Partition+":"+service+":") {
		return "", fmt.Errorf("%q is %q, which isn't a %s ARN", key, v, service)
	}
	return v, nil
}

// readsGrant allows, on any resource, the read actions pike lists for this
// type, as the actions-only tier does. Reads stay broad by design (see
// internal/policy); the policy's read statement only covers services
// asplanned already knew, so new services' reads come from here. Only
// Describe, List and Get actions are allowed, and Gets that return data
// rather than configuration (secret values, objects, items, log events,
// code) are left out; mappers that need one grant it on the exact resource.
func readsGrant(c ctx) []Grant {
	acts, ok := pikeActions(c.rc, c.op)
	if !ok {
		return nil
	}
	seen := map[string]bool{}
	var reads []string
	for _, a := range acts {
		l := strings.ToLower(a)
		if !configRead(l) || seen[l] {
			continue
		}
		seen[l] = true
		reads = append(reads, a)
	}
	if len(reads) == 0 {
		return nil
	}
	sort.Strings(reads)
	return []Grant{{Actions: reads, Resources: []string{"*"}}}
}

// dataReads are lower-case prefixes of Get actions that return data.
var dataReads = []string{"getsecretvalue", "getobject", "getparameter", "getitem", "getrecords", "getshard", "getlogevents",
	"getqueryresults", "getdownloadurl", "getauthorizationtoken", "getfunction", "getlayerversion", "getcredentials",
	"getsessiontoken", "getpassword", "getkey", "getsecret", "getdatakey", "getblob", "getfile", "getcontent",
	"getclustercredentials", "getfederationtoken", "getlogrecord"}

// notBroadReads return data across the account through a configuration-like
// name, so they're never allowed on any resource either. Mappers that need
// one grant it on the exact resource (scheduler:GetSchedule returns targets'
// input payloads; the others return user data or environment variables).
var notBroadReads = map[string]bool{
	"scheduler:getschedule":           true,
	"ec2:describeinstanceattribute":   true,
	"lambda:listfunctions":            true,
	"lambda:getfunctionconfiguration": true,
}

// configRead reports whether a lower-case action only reads configuration.
func configRead(l string) bool {
	_, verb, ok := strings.Cut(l, ":")
	if !ok || notBroadReads[l] {
		return false
	}
	switch {
	case strings.HasPrefix(verb, "describe"), strings.HasPrefix(verb, "list"):
		return true
	case strings.HasPrefix(verb, "get"):
		for _, d := range dataReads {
			if strings.HasPrefix(verb, d) {
				return false
			}
		}
		return true
	}
	return false
}

// extras combines extra-grant functions.
func extras(fs ...func(ctx) ([]Grant, error)) func(ctx) ([]Grant, error) {
	return func(c ctx) ([]Grant, error) {
		var out []Grant
		for _, f := range fs {
			gs, err := f(c)
			if err != nil {
				return nil, err
			}
			out = append(out, gs...)
		}
		return out, nil
	}
}

func reads(c ctx) ([]Grant, error) { return readsGrant(c), nil }

// nested returns a known string inside the first block of a nested block
// list, such as target[0].role_arn, following a reference to another
// resource created in the same plan.
func (c ctx) nested(block, key string) (string, bool) {
	src := c.rc.Change.After
	if c.op == tfplan.OpDelete {
		src = c.rc.Change.Before
	}
	if v, ok := firstBlock(src[block])[key].(string); ok && v != "" {
		return v, true
	}
	if c.op == tfplan.OpDelete {
		return "", false
	}
	// Only a bare reference to one resource is followed: with two (a
	// conditional, say) asplanned can't tell which one is passed.
	refs := c.nestedRefs(block, key)
	if len(distinctRefs(refs)) != 1 {
		return "", false
	}
	for _, ref := range refs {
		i := strings.LastIndex(ref, ".")
		if i < 0 {
			continue
		}
		target, attr := ref[:i], ref[i+1:]
		if c.rc.ModuleAddress != "" {
			target = stripIdx(c.rc.ModuleAddress) + "." + target
		}
		var matches []tfplan.ResourceChange
		for _, o := range c.p.ResourceChanges {
			if o.IsManaged() && configKeyOf(o) == target {
				matches = append(matches, o)
			}
		}
		if len(matches) != 1 {
			continue
		}
		if v, ok := c.derive(matches[0], attr); ok {
			return v, true
		}
	}
	return "", false
}

// distinctRefs drops references that are a prefix of another one, as
// Terraform lists both aws_iam_role.r.arn and aws_iam_role.r.
func distinctRefs(refs []string) []string {
	var out []string
	for _, r := range refs {
		covered := false
		for _, o := range refs {
			if o != r && strings.HasPrefix(o, r+".") {
				covered = true
			}
		}
		if !covered {
			out = append(out, r)
		}
	}
	return out
}

// nestedSet reports whether block[0].key is set or will be set at apply.
func (c ctx) nestedSet(block, key string) bool {
	src := c.rc.Change.After
	if c.op == tfplan.OpDelete {
		src = c.rc.Change.Before
	}
	if v, ok := firstBlock(src[block])[key]; ok && v != nil && v != "" {
		return true
	}
	if c.op != tfplan.OpDelete {
		if u, ok := firstBlock(c.rc.Change.AfterUnknown[block])[key].(bool); ok && u {
			return true
		}
		if u, ok := c.rc.Change.AfterUnknown[block].(bool); ok && u {
			return true
		}
	}
	return false
}

func firstBlock(v any) map[string]any {
	l, _ := v.([]any)
	if len(l) == 0 {
		return nil
	}
	m, _ := l[0].(map[string]any)
	return m
}

// nestedRefs finds the references in block[0].key of this resource's
// configuration.
func (c ctx) nestedRefs(block, key string) []string {
	if c.p.Configuration == nil {
		return nil
	}
	want := configKeyOf(c.rc)
	var refs []string
	var walk func(m tfplan.Module, prefix string)
	walk = func(m tfplan.Module, prefix string) {
		for _, r := range m.Resources {
			if prefix+r.Address != want {
				continue
			}
			var blocks []map[string]json.RawMessage
			if raw, ok := r.Expressions[block]; ok && json.Unmarshal(raw, &blocks) == nil && len(blocks) > 0 {
				var e struct {
					References []string `json:"references"`
				}
				if raw, ok := blocks[0][key]; ok && json.Unmarshal(raw, &e) == nil {
					refs = e.References
				}
			}
		}
		for name, mc := range m.ModuleCalls {
			walk(mc.Module, prefix+"module."+name+".")
		}
	}
	walk(c.p.Configuration.RootModule, "")
	return refs
}

// configured reports whether key is set in this resource's configuration.
func (c ctx) configured(key string) bool {
	if c.p.Configuration == nil {
		return true // can't tell, so don't assume a default
	}
	want := configKeyOf(c.rc)
	found := false
	var walk func(m tfplan.Module, prefix string)
	walk = func(m tfplan.Module, prefix string) {
		for _, r := range m.Resources {
			if prefix+r.Address == want {
				_, found = r.Expressions[key]
			}
		}
		for name, mc := range m.ModuleCalls {
			walk(mc.Module, prefix+"module."+name+".")
		}
	}
	walk(c.p.Configuration.RootModule, "")
	return found
}

func configKeyOf(rc tfplan.ResourceChange) string {
	k := rc.Type + "." + rc.Name
	if rc.ModuleAddress != "" {
		k = stripIdx(rc.ModuleAddress) + "." + k
	}
	return k
}

func stripIdx(addr string) string {
	var b []byte
	depth := 0
	for i := 0; i < len(addr); i++ {
		switch ch := addr[i]; {
		case ch == '[':
			depth++
		case ch == ']':
			depth--
		case depth == 0:
			b = append(b, ch)
		}
	}
	return string(b)
}

// passRoleNestedIfSet is passRoleIfSet for a role inside a nested block.
func passRoleNestedIfSet(block, key, service string) func(ctx) ([]Grant, error) {
	return func(c ctx) ([]Grant, error) {
		if c.op == tfplan.OpDelete || !c.nestedSet(block, key) {
			return nil, nil
		}
		role, ok := c.nested(block, key)
		if !ok {
			return nil, fmt.Errorf("%s.%s is not known until apply, so asplanned can't scope it; set it to a fixed value, or apply the resources it depends on first", block, key)
		}
		if err := policySafe(block+"."+key, role); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(role, "arn:"+c.t.Partition+":iam::") || !strings.Contains(role, ":role/") {
			return nil, fmt.Errorf("%s.%s is %q, which isn't an IAM role ARN", block, key, role)
		}
		return []Grant{{
			Actions:   []string{"iam:PassRole"},
			Resources: []string{role},
			Condition: map[string]map[string][]string{"StringEquals": {"iam:PassedToService": {service}}},
		}}, nil
	}
}

// passRoleSafe is passRoleIfSet that also needs an IAM role ARN, and skips a
// role the configuration doesn't set.
func passRoleSafe(key, service string) func(ctx) ([]Grant, error) {
	inner := passRoleIfSet(key, service)
	return func(c ctx) ([]Grant, error) {
		// Optional roles are often computed, so unknown when not set at
		// all; only an unknown role the configuration sets needs passing.
		// After an apply, an unset role is "" in the state.
		v, set := c.rc.Change.After[key]
		if c.op == tfplan.OpDelete || (set && v == "") || ((!set || v == nil) && !c.configured(key)) {
			return nil, nil
		}
		gs, err := inner(c)
		if err != nil {
			return nil, err
		}
		for _, g := range gs {
			for _, r := range g.Resources {
				if !strings.HasPrefix(r, "arn:"+c.t.Partition+":iam::") || !strings.Contains(r, ":role/") {
					return nil, fmt.Errorf("%q is %q, which isn't an IAM role ARN", key, r)
				}
			}
		}
		return gs, nil
	}
}

// kmsIfSet allows the service to use the KMS key in key, if it's set, on the
// caller's behalf: encrypting and decrypting only through that service
// (kms:ViaService), so the session can't decrypt other data under a shared
// key. The key must be a key ARN: grants on an alias don't cover its key.
func kmsIfSet(key, service string) func(ctx) ([]Grant, error) {
	return func(c ctx) ([]Grant, error) {
		if c.op == tfplan.OpDelete {
			return nil, nil
		}
		if v, set := c.rc.Change.After[key]; (!set || v == nil || v == "") && c.rc.Change.AfterUnknown[key] != true {
			return nil, nil
		}
		k, err := c.need(key)
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(k, "arn:"+c.t.Partition+":kms:") || !strings.Contains(k, ":key/") {
			return nil, fmt.Errorf("%q is %q; asplanned needs the KMS key's ARN (not an alias or key id) to scope it", key, k)
		}
		return []Grant{{
			Actions:   []string{"kms:GenerateDataKey", "kms:Decrypt"},
			Resources: []string{k},
			Condition: map[string]map[string][]string{"StringEquals": {"kms:ViaService": {service + "." + c.t.Region + ".amazonaws.com"}}},
		}, {Actions: []string{"kms:DescribeKey"}, Resources: []string{k}}}, nil
	}
}

var keyID = regexp.MustCompile(`^(mrk-)?[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$|^mrk-[0-9a-f]{32}$`)

// customerKeyGrant allows KMS action a on the existing customer managed key
// in attribute k, only when the resource's service calls KMS for this
// session (kms:ViaService), so the session can't use the key directly to
// decrypt other data. Grants can only be made for AWS resources. A key that
// isn't known at plan time (one created in the same plan), or an alias, is
// refused: asplanned can't tell which key it is.
func (c ctx) customerKeyGrant(k, a string, acts []string) (Grant, error) {
	v, ok := c.p.Resolve(c.rc, c.op, k, c.derive)
	if !ok {
		return Grant{}, fmt.Errorf("uses a customer KMS key in %q that isn't known until apply (a key created in the same plan, for example), so asplanned can't limit %s to it; create the key in an earlier apply and use its ARN", k, a)
	}
	if err := policySafe(k, v); err != nil {
		return Grant{}, err
	}
	var arn string
	switch {
	case strings.HasPrefix(v, "arn:"+c.t.Partition+":kms:") && strings.Contains(v, ":key/"):
		// Only this account's keys in this region: a key elsewhere could be
		// one the plan's author controls, and data encrypted under it theirs.
		if !strings.HasPrefix(v, "arn:"+c.t.Partition+":kms:"+c.t.Region+":"+c.t.Account+":key/") {
			return Grant{}, fmt.Errorf("%q is %q, a key in another account or region; asplanned only allows customer keys in %s %s", k, v, c.t.Account, c.t.Region)
		}
		arn = v
	case keyID.MatchString(v):
		arn = fmt.Sprintf("arn:%s:kms:%s:%s:key/%s", c.t.Partition, c.t.Region, c.t.Account, v)
	default:
		return Grant{}, fmt.Errorf("%q is %q; asplanned limits KMS access to a key by its ARN or ID, not an alias, so use the key's ARN", k, v)
	}
	svc := keyService(c.rc.Type, acts)
	if svc == "" {
		return Grant{}, fmt.Errorf("uses the customer KMS key in %q, and asplanned can't tell which service uses it, so it doesn't grant %s", k, a)
	}
	// The session reads these services broadly, and their reads return data
	// decrypted with the key (Lambda environment variables, for example), so
	// decrypting through them would expose data outside the plan.
	if lower := strings.ToLower(a); (lower == "kms:decrypt" || strings.HasPrefix(lower, "kms:reencrypt")) && decryptingReads[svc] {
		return Grant{}, fmt.Errorf("needs %s through %s with the customer KMS key in %q; asplanned doesn't allow that, because %s reads would return data decrypted with the key for resources outside the plan", a, svc, k, svc)
	}
	cond := map[string]map[string][]string{"StringEquals": {"kms:ViaService": {svc + "." + c.t.Region + ".amazonaws.com"}}}
	if strings.EqualFold(a, "kms:CreateGrant") {
		cond["Bool"] = map[string][]string{"kms:GrantIsForAWSResource": {"true"}}
	}
	return Grant{Actions: []string{a}, Resources: []string{arn}, Condition: cond}, nil
}

// keyService is the service that calls KMS for a resource type: the service
// of its own resource type in the AWS reference, or of its write actions.
func keyService(typ string, acts []string) string {
	sarTable()
	touched := map[string]bool{}
	svcs := map[string]bool{}
	for _, a := range acts {
		if IsRead(a) || guarded(a) {
			continue
		}
		s, _, _ := strings.Cut(a, ":")
		svcs[strings.ToLower(s)] = true
		if info, ok := sar.Actions[strings.ToLower(a)]; ok {
			for _, r := range info.Resources {
				touched[r] = true
			}
		}
	}
	if own := ownType(typ, touched); own != "" {
		s, _, _ := strings.Cut(own, ":")
		return s
	}
	if len(svcs) == 1 {
		for s := range svcs {
			return s
		}
	}
	return ""
}

// decryptingReads are services whose read actions return data they decrypt
// with the caller's KMS permissions.
var decryptingReads = map[string]bool{
	"lambda": true, "ssm": true, "s3": true, "sqs": true, "sns": true,
	"secretsmanager": true, "kinesis": true, "dynamodb": true, "logs": true,
	"states": true, "scheduler": true, "events": true, "appconfig": true,
}
