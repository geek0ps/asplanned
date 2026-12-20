package tfplan

import (
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) *Plan {
	t.Helper()
	p, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func byAddr(t *testing.T, p *Plan, addr string) ResourceChange {
	t.Helper()
	for _, rc := range p.ResourceChanges {
		if rc.Address == addr {
			return rc
		}
	}
	t.Fatalf("no resource %s", addr)
	return ResourceChange{}
}

// The s3-bucket module: bucket = aws_s3_bucket.this[0].id, with a directory
// bucket alternative that isn't in the plan (count = 0).
func TestResolveIndexedReference(t *testing.T) {
	p := mustParse(t, `{"format_version":"1.2",
 "resource_changes":[
  {"address":"module.s3.aws_s3_bucket.this[0]","module_address":"module.s3","mode":"managed","type":"aws_s3_bucket","name":"this","index":0,
   "change":{"actions":["create"],"after":{"bucket":"my-bucket"},"after_unknown":{"id":true}}},
  {"address":"module.s3.aws_s3_bucket_policy.this[0]","module_address":"module.s3","mode":"managed","type":"aws_s3_bucket_policy","name":"this","index":0,
   "change":{"actions":["create"],"after":{},"after_unknown":{"bucket":true}}}
 ],
 "configuration":{"root_module":{"module_calls":{"s3":{"module":{"resources":[
  {"address":"aws_s3_bucket_policy.this","expressions":{"bucket":{"references":["var.is_directory_bucket","aws_s3_directory_bucket.this[0].bucket","aws_s3_directory_bucket.this[0]","aws_s3_directory_bucket.this","aws_s3_bucket.this[0].id","aws_s3_bucket.this[0]","aws_s3_bucket.this"]}}}]}}}}}}`)
	v, ok := p.Resolve(byAddr(t, p, "module.s3.aws_s3_bucket_policy.this[0]"), OpCreate, "bucket", ids)
	if !ok || v != "my-bucket" {
		t.Errorf("got %q %v, want my-bucket", v, ok)
	}
}

// An index picks one instance of a counted resource; the wrong index or no
// index must not.
func TestResolveIndexPicksInstance(t *testing.T) {
	p := mustParse(t, `{"format_version":"1.2",
 "resource_changes":[
  {"address":"aws_sqs_queue.q[0]","mode":"managed","type":"aws_sqs_queue","name":"q","index":0,"change":{"actions":["create"],"after":{"name":"a"}}},
  {"address":"aws_sqs_queue.q[1]","mode":"managed","type":"aws_sqs_queue","name":"q","index":1,"change":{"actions":["create"],"after":{"name":"b"}}},
  {"address":"aws_sns_topic.one","mode":"managed","type":"aws_sns_topic","name":"one","change":{"actions":["create"],"after":{},"after_unknown":{"name":true}}},
  {"address":"aws_sns_topic.missing","mode":"managed","type":"aws_sns_topic","name":"missing","change":{"actions":["create"],"after":{},"after_unknown":{"name":true}}},
  {"address":"aws_sns_topic.key[\"x\"]","mode":"managed","type":"aws_sns_topic","name":"key","index":"x","change":{"actions":["create"],"after":{},"after_unknown":{"name":true}}},
  {"address":"aws_sqs_queue.m[\"x\"]","mode":"managed","type":"aws_sqs_queue","name":"m","index":"x","change":{"actions":["create"],"after":{"name":"mx"}}}
 ],
 "configuration":{"root_module":{"resources":[
  {"address":"aws_sns_topic.one","expressions":{"name":{"references":["aws_sqs_queue.q[1].name","aws_sqs_queue.q[1]","aws_sqs_queue.q"]}}},
  {"address":"aws_sns_topic.missing","expressions":{"name":{"references":["aws_sqs_queue.q[5].name","aws_sqs_queue.q[5]","aws_sqs_queue.q"]}}},
  {"address":"aws_sns_topic.key","expressions":{"name":{"references":["aws_sqs_queue.m[\"x\"].name","aws_sqs_queue.m[\"x\"]","aws_sqs_queue.m"]}}}]}}}`)
	if v, ok := p.Resolve(byAddr(t, p, "aws_sns_topic.one"), OpCreate, "name", ids); !ok || v != "b" {
		t.Errorf("q[1]: got %q %v, want b", v, ok)
	}
	if v, ok := p.Resolve(byAddr(t, p, "aws_sns_topic.missing"), OpCreate, "name", ids); ok {
		t.Errorf("q[5] isn't in the plan, got %q", v)
	}
	if v, ok := p.Resolve(byAddr(t, p, `aws_sns_topic.key["x"]`), OpCreate, "name", ids); !ok || v != "mx" {
		t.Errorf(`m["x"]: got %q %v, want mx`, v, ok)
	}
}

// count.index and each.key refer to the referring resource's own instance.
func TestResolveSameIndexAsSelf(t *testing.T) {
	p := mustParse(t, `{"format_version":"1.2",
 "resource_changes":[
  {"address":"aws_sqs_queue.q[0]","mode":"managed","type":"aws_sqs_queue","name":"q","index":0,"change":{"actions":["create"],"after":{"name":"a"}}},
  {"address":"aws_sqs_queue.q[1]","mode":"managed","type":"aws_sqs_queue","name":"q","index":1,"change":{"actions":["create"],"after":{"name":"b"}}},
  {"address":"aws_sqs_queue_policy.p[1]","mode":"managed","type":"aws_sqs_queue_policy","name":"p","index":1,"change":{"actions":["create"],"after":{},"after_unknown":{"queue_url":true}}}
 ],
 "configuration":{"root_module":{"resources":[
  {"address":"aws_sqs_queue_policy.p","expressions":{"queue_url":{"references":["aws_sqs_queue.q","count.index"]}},"count_expression":{"constant_value":2}}]}}}`)
	if v, ok := p.Resolve(byAddr(t, p, "aws_sqs_queue_policy.p[1]"), OpCreate, "queue_url", func(m ResourceChange, attr string) (string, bool) {
		if attr == "" {
			attr = "name"
		}
		return m.Value(OpCreate, attr)
	}); ok {
		t.Errorf("a reference with no attribute must not resolve, got %q", v)
	}
}

// The iam module: policy_arn = each.value, for_each = var.policies, and the
// root passes policies = { coverage = module.policy.arn }, an output of
// another module.
const eachPlan = `{"format_version":"1.2",
 "resource_changes":[
  {"address":"module.policy.aws_iam_policy.policy[0]","module_address":"module.policy","mode":"managed","type":"aws_iam_policy","name":"policy","index":0,
   "change":{"actions":["create"],"after":{"name":"p1","path":"/"},"after_unknown":{"arn":true}}},
  {"address":"module.role.aws_iam_role_policy_attachment.this[\"coverage\"]","module_address":"module.role","mode":"managed","type":"aws_iam_role_policy_attachment","name":"this","index":"coverage",
   "change":{"actions":["create"],"after":{"role":"r1"},"after_unknown":{"policy_arn":true}}}
 ],
 "configuration":{"root_module":{"module_calls":{
  "policy":{"expressions":{"name":{"references":["var.prefix"]}},"module":{
    "outputs":{"arn":{"expression":{"references":["aws_iam_policy.policy[0].arn","aws_iam_policy.policy[0]","aws_iam_policy.policy"]}}},
    "resources":[{"address":"aws_iam_policy.policy","expressions":{}}]}},
  "role":{"expressions":{"policies":{"references":["module.policy.arn","module.policy"]}},"module":{
    "resources":[{"address":"aws_iam_role_policy_attachment.this","expressions":{"policy_arn":{"references":["each.value"]}},"for_each_expression":{"references":["var.policies"]}}]}}}}}}`

func TestResolveEachValueThroughModules(t *testing.T) {
	p := mustParse(t, eachPlan)
	arn := func(m ResourceChange, attr string) (string, bool) {
		if m.Type == "aws_iam_policy" && attr == "arn" {
			n, _ := m.Value(OpCreate, "name")
			return "arn:aws:iam::111122223333:policy/" + n, true
		}
		return "", false
	}
	v, ok := p.Resolve(byAddr(t, p, `module.role.aws_iam_role_policy_attachment.this["coverage"]`), OpCreate, "policy_arn", arn)
	if !ok || v != "arn:aws:iam::111122223333:policy/p1" {
		t.Errorf("got %q %v", v, ok)
	}
}

// The reviewer's exploit: role = trimsuffix("${var.role}${random_pet.p.id}",
// random_pet.p.id), with the parent passing role = "admin-role". The plan shows
// role as unknown; Resolve must not return the constant, since the expression
// can turn into it at apply.
func TestResolveNeverReturnsConstants(t *testing.T) {
	p := mustParse(t, `{"format_version":"1.2",
 "resource_changes":[
  {"address":"module.m.aws_iam_role_policy.p","module_address":"module.m","mode":"managed","type":"aws_iam_role_policy","name":"p",
   "change":{"actions":["create"],"after":{},"after_unknown":{"role":true}}},
  {"address":"module.m.random_pet.p","module_address":"module.m","mode":"managed","type":"random_pet","name":"p","change":{"actions":["create"],"after":{},"after_unknown":{"id":true}}}
 ],
 "configuration":{"root_module":{"module_calls":{"m":{"expressions":{"role":{"constant_value":"admin-role"}},"module":{
  "resources":[{"address":"aws_iam_role_policy.p","expressions":{"role":{"references":["var.role","random_pet.p.id","random_pet.p"]}}}]}}}}}}`)
	if v, ok := p.Resolve(byAddr(t, p, "module.m.aws_iam_role_policy.p"), OpCreate, "role", ids); ok {
		t.Errorf("resolved to %q", v)
	}
}

// Nor a value of a resource that already exists (a no-op in the plan).
func TestResolveIgnoresExistingResources(t *testing.T) {
	p := mustParse(t, `{"format_version":"1.2",
 "resource_changes":[
  {"address":"aws_iam_role.admin","mode":"managed","type":"aws_iam_role","name":"admin","change":{"actions":["no-op"],"before":{"name":"admin-role"},"after":{"name":"admin-role"}}},
  {"address":"aws_iam_role_policy.p","mode":"managed","type":"aws_iam_role_policy","name":"p","change":{"actions":["create"],"after":{},"after_unknown":{"role":true}}}
 ],
 "configuration":{"root_module":{"resources":[
  {"address":"aws_iam_role_policy.p","expressions":{"role":{"references":["aws_iam_role.admin.name","aws_iam_role.admin","random_pet.p.id","random_pet.p"]}}}]}}}`)
	if v, ok := p.Resolve(byAddr(t, p, "aws_iam_role_policy.p"), OpCreate, "role", func(m ResourceChange, a string) (string, bool) { return m.Value(OpCreate, a) }); ok {
		t.Errorf("resolved to %q", v)
	}
}

// A value the plan knows, even "", isn't replaced by following references.
func TestResolveKeepsKnownEmpty(t *testing.T) {
	p := parse(t)
	rc := p.ResourceChanges[1]
	rc.Change.After = map[string]any{"bucket": ""}
	rc.Change.AfterUnknown = map[string]any{}
	if v, ok := p.Resolve(rc, OpCreate, "bucket", ids); ok {
		t.Errorf("resolved known \"\" to %q", v)
	}
}

// Two module instances (count on the module) make a reference from the root
// ambiguous.
func TestResolveRefusesAmbiguousModuleInstances(t *testing.T) {
	p := mustParse(t, `{"format_version":"1.2",
 "resource_changes":[
  {"address":"module.q[0].aws_sqs_queue.this","module_address":"module.q[0]","mode":"managed","type":"aws_sqs_queue","name":"this","change":{"actions":["create"],"after":{"name":"a"}}},
  {"address":"module.q[1].aws_sqs_queue.this","module_address":"module.q[1]","mode":"managed","type":"aws_sqs_queue","name":"this","change":{"actions":["create"],"after":{"name":"b"}}},
  {"address":"aws_sns_topic.t","mode":"managed","type":"aws_sns_topic","name":"t","change":{"actions":["create"],"after":{},"after_unknown":{"name":true}}}
 ],
 "configuration":{"root_module":{
  "resources":[{"address":"aws_sns_topic.t","expressions":{"name":{"references":["module.q.name","module.q"]}}}],
  "module_calls":{"q":{"count_expression":{"constant_value":2},"module":{
    "outputs":{"name":{"expression":{"references":["aws_sqs_queue.this.name","aws_sqs_queue.this"]}}},
    "resources":[{"address":"aws_sqs_queue.this","expressions":{}}]}}}}}}`)
	if v, ok := p.Resolve(byAddr(t, p, "aws_sns_topic.t"), OpCreate, "name", ids); ok {
		t.Errorf("module.q has two instances, got %q", v)
	}
}

func TestParseRef(t *testing.T) {
	for _, tc := range []struct {
		in              string
		addr, idx, attr string
		hasIdx, ok      bool
	}{
		{"aws_s3_bucket.this[0].id", "aws_s3_bucket.this", "0", "id", true, true},
		{`aws_sqs_queue.m["a.b"].url`, "aws_sqs_queue.m", "a.b", "url", true, true},
		{"aws_iam_role.r.arn", "aws_iam_role.r", "", "arn", false, true},
		{"aws_iam_role.r", "aws_iam_role.r", "", "", false, true},
		{"aws_iam_role.r[0]", "aws_iam_role.r", "0", "", true, true},
		{"data.aws_iam_policy_document.d.json", "", "", "", false, false},
		{"var.x", "", "", "", false, false},
	} {
		r, ok := parseResourceRef(tc.in)
		if ok != tc.ok || (ok && (r.addr != tc.addr || r.index != tc.idx || r.hasIndex != tc.hasIdx || r.attr != tc.attr)) {
			t.Errorf("%s: got %+v %v", tc.in, r, ok)
		}
	}
}
