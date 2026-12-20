package awsmap

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

var target = Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333"}

func load(t *testing.T, path string) *tfplan.Plan {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := tfplan.Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func parse(t *testing.T, js string) *tfplan.Plan {
	t.Helper()
	p, err := tfplan.Parse(strings.NewReader(js))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func allResources(gs []Grant) []string {
	var r []string
	for _, g := range gs {
		r = append(r, g.Resources...)
	}
	return r
}

func TestRealCreatePlan(t *testing.T) {
	r := Map(load(t, "../../testdata/plan-create.json"), target)
	grants, problems := r.Grants, r.Problems
	if len(problems) > 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
	got := allResources(grants)
	for _, want := range []string{
		"arn:aws:s3:::asplanned-fixture-bucket",
		"arn:aws:s3:::asplanned-fixture-bucket/*",
		"arn:aws:sqs:eu-west-1:111122223333:asplanned-fixture-queue",
		"arn:aws:sns:eu-west-1:111122223333:asplanned-fixture-topic",
		"arn:aws:logs:eu-west-1:111122223333:log-group:/asplanned/fixture",
		"arn:aws:iam::111122223333:role/asplanned-fixture-role",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing resource %s in %v", want, got)
		}
	}
	for _, g := range grants {
		for _, a := range g.Actions {
			if a == "iam:CreateUser" || strings.HasSuffix(a, ":*") {
				t.Errorf("unexpected action %s", a)
			}
		}
	}
}

func TestDeleteUsesBeforeValues(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_sqs_queue.q","mode":"managed","type":"aws_sqs_queue",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["delete"],"before":{"name":"old-queue"},"after":null}}]}`)
	r := Map(p, target)
	grants, problems := r.Grants, r.Problems
	if len(problems) > 0 || len(grants) != 1 {
		t.Fatalf("grants=%v problems=%v", grants, problems)
	}
	if grants[0].Actions[0] != "sqs:DeleteQueue" || grants[0].Resources[0] != "arn:aws:sqs:eu-west-1:111122223333:old-queue" {
		t.Errorf("got %+v", grants[0])
	}
}

func TestReplaceNeedsBothDeleteAndCreate(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_sns_topic.t","mode":"managed","type":"aws_sns_topic",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["delete","create"],"before":{"name":"old"},"after":{"name":"new"},"after_unknown":{}}}]}`)
	r := Map(p, target)
	grants, _ := r.Grants, r.Problems
	if len(grants) != 2 {
		t.Fatalf("want 2 grants, got %v", grants)
	}
}

func TestFailsClosed(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[
		{"address":"aws_made_up_thing.k","mode":"managed","type":"aws_made_up_thing","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{}}},
		{"address":"aws_sqs_queue.q","mode":"managed","type":"aws_sqs_queue","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{},"after_unknown":{"name":true}}}]}`)
	r := Map(p, target)
	grants, problems := r.Grants, r.Problems
	if len(grants) != 0 || len(problems) != 2 {
		t.Fatalf("grants=%v problems=%v", grants, problems)
	}
	if !strings.Contains(problems[0].Reason, "not supported") || !strings.Contains(problems[1].Reason, "not known until apply") {
		t.Errorf("problems: %v", problems)
	}
}

func TestSkipsNoOpsDataSourcesAndOtherProviders(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[
		{"address":"random_id.x","mode":"managed","type":"random_id","provider_name":"registry.terraform.io/hashicorp/random","change":{"actions":["create"],"after":{}}},
		{"address":"data.aws_caller_identity.c","mode":"data","type":"aws_caller_identity","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["read"]}},
		{"address":"aws_sqs_queue.q","mode":"managed","type":"aws_sqs_queue","provider_name":"registry.opentofu.org/hashicorp/aws","change":{"actions":["no-op"],"before":{"name":"q"},"after":{"name":"q"}}}]}`)
	r := Map(p, target)
	grants, problems := r.Grants, r.Problems
	if len(grants) != 0 || len(problems) != 0 {
		t.Fatalf("grants=%v problems=%v", grants, problems)
	}
}

func TestActionsOnlyTier(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_eks_cluster.c","mode":"managed","type":"aws_eks_cluster","name":"c",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"name":"demo","tags":{"a":"b"}},"after_unknown":{}}}]}`)
	r := Map(p, target)
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	// pike's actions for an EKS cluster all act on the cluster, whose ARN the
	// generic mapper builds from its name, so the cluster is exact.
	if r.Tiers["aws_eks_cluster.c"] != TierExact {
		t.Errorf("tier: %v", r.Tiers)
	}
	var writes []string
	for _, g := range r.Grants {
		// The generic mapper narrows what it can to the cluster's ARN; the
		// rest stays on any resource.
		for _, r := range g.Resources {
			if r != "*" && r != "arn:aws:eks:eu-west-1:111122223333:cluster/demo" {
				t.Errorf("grant should be on * or the cluster: %+v", g)
			}
		}
		writes = append(writes, g.Actions...)
	}
	if !slices.Contains(writes, "eks:CreateCluster") || !slices.Contains(writes, "eks:TagResource") {
		t.Errorf("missing eks actions in %v", writes)
	}
	for _, a := range writes {
		if IsRead(a) || strings.HasPrefix(a, "s3:") {
			t.Errorf("unexpected write %s", a)
		}
	}
	if !slices.Contains(r.Reads, "eks:DescribeCluster") {
		t.Errorf("reads: %v", r.Reads)
	}
}

func TestExactWinsOverActionsOnly(t *testing.T) {
	r := Map(load(t, "../../testdata/plan-create.json"), target)
	for addr, tier := range r.Tiers {
		if tier != TierExact {
			t.Errorf("%s: want exact, got %s", addr, tier)
		}
	}
}

func TestEmbeddedDataLoads(t *testing.T) {
	if n := len(SupportedActionsOnly()); n < 1000 {
		t.Errorf("only %d actions-only types", n)
	}
	if !IsRead("ec2:DescribeVpcs") || IsRead("ec2:CreateVpc") || IsRead("iam:CreateUser") {
		t.Error("IsRead is wrong")
	}
}

func TestActionsOnlyGuardsPrivilegeEscalation(t *testing.T) {
	r := Map(load(t, "../../testdata/plan-eks.json"), target)
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if a == "iam:PassRole" {
				for _, res := range g.Resources {
					if res == "*" || !strings.Contains(res, ":role/asplanned-eks-") {
						t.Errorf("iam:PassRole on %s", res)
					}
				}
			}
			if slices.Contains(g.Resources, "*") && strings.HasPrefix(a, "iam:") && a != "iam:CreateServiceLinkedRole" {
				t.Errorf("IAM write %s on *", a)
			}
		}
	}
	var passed []string
	for _, g := range r.Grants {
		if slices.Contains(g.Actions, "iam:PassRole") {
			passed = append(passed, g.Resources...)
		}
	}
	for _, want := range []string{"arn:aws:iam::111122223333:role/asplanned-eks-cluster", "arn:aws:iam::111122223333:role/asplanned-eks-nodes"} {
		if !slices.Contains(passed, want) {
			t.Errorf("PassRole missing %s (got %v)", want, passed)
		}
	}
}

func TestGuarded(t *testing.T) {
	for a, want := range map[string]bool{
		"iam:AddRoleToInstanceProfile": true,
		"iam:CreateUser":               true,
		"iam:CreateServiceLinkedRole":  false,
		"cloudtrail:StopLogging":       true,
		"sts:AssumeRole":               true,
		"ec2:RunInstances":             false,
	} {
		if guarded(a) != want {
			t.Errorf("guarded(%s) != %v", a, want)
		}
	}
}

func TestSensitiveTypesFailClosed(t *testing.T) {
	for _, typ := range []string{"aws_iam_access_key", "aws_iam_user_login_profile", "aws_iam_user_policy", "aws_iam_saml_provider", "aws_organizations_account", "aws_config_config_rule"} {
		p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"`+typ+`.x","mode":"managed","type":"`+typ+`","name":"x",
			"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"name":"n"},"after_unknown":{}}}]}`)
		r := Map(p, target)
		if len(r.Problems) != 1 || len(r.Grants) != 0 {
			t.Errorf("%s: want one problem and no grants, got %v / %v", typ, r.Problems, r.Grants)
		}
	}
}

func TestBoundary(t *testing.T) {
	const b = "arn:aws:iam::111122223333:policy/asplanned-boundary"
	role := func(boundary string) string {
		return `{"format_version":"1.2","resource_changes":[{"address":"aws_iam_role.r","mode":"managed","type":"aws_iam_role","name":"r",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"name":"app","path":"/","assume_role_policy":"{}"` + boundary + `},"after_unknown":{}}},
		{"address":"aws_iam_role_policy.p","mode":"managed","type":"aws_iam_role_policy","name":"p",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"name":"logs","role":"app","policy":"{}"},"after_unknown":{}}}]}`
	}
	tg := target
	tg.Boundary = b
	r := Map(parse(t, role("")), tg)
	if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "permissions_boundary") {
		t.Fatalf("want a missing-boundary problem, got %v", r.Problems)
	}
	r = Map(parse(t, role(`,"permissions_boundary":"`+b+`"`)), tg)
	if len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	}
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if a == "iam:CreateRole" || a == "iam:PutRolePolicy" {
				if g.Condition["StringEquals"]["iam:PermissionsBoundary"][0] != b {
					t.Errorf("%s has no boundary condition: %+v", a, g)
				}
			}
			if a == "iam:TagRole" && g.Condition != nil {
				t.Errorf("TagRole shouldn't need the boundary")
			}
		}
	}
	if len(r.IAM.Roles) != 1 || r.IAM.Roles[0].Boundary != b || !r.IAM.Roles[0].Created {
		t.Errorf("expect: %+v", r.IAM.Roles)
	}
	if got := r.IAM.InlineNames["app"]; len(got) != 1 || got[0] != "logs" {
		t.Errorf("inline names: %v", got)
	}
}

func TestActionsOnlyDeleteKeepsReads(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_eks_cluster.c","mode":"managed","type":"aws_eks_cluster","name":"c",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["delete"],"before":{"name":"demo"},"after":null}}]}`)
	r := Map(p, target)
	if !slices.Contains(r.Reads, "eks:DescribeCluster") {
		t.Errorf("delete needs DescribeCluster to wait: %v", r.Reads)
	}
}

func TestRouteTableInlineRoutes(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_route_table.r","mode":"managed","type":"aws_route_table","name":"r",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"route":[{"cidr_block":"0.0.0.0/0"}]},"after_unknown":{}}}]}`)
	var acts []string
	for _, g := range Map(p, target).Grants {
		acts = append(acts, g.Actions...)
	}
	if !slices.Contains(acts, "ec2:CreateRoute") {
		t.Errorf("missing ec2:CreateRoute: %v", acts)
	}
}

func TestActionsOnlyDeleteUsesApplyRemovals(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_internet_gateway.g","mode":"managed","type":"aws_internet_gateway","name":"g",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["delete"],"before":{"vpc_id":"vpc-1"},"after":null}}]}`)
	var acts []string
	for _, g := range Map(p, target).Grants {
		acts = append(acts, g.Actions...)
	}
	for _, want := range []string{"ec2:DeleteInternetGateway", "ec2:DetachInternetGateway"} {
		if !slices.Contains(acts, want) {
			t.Errorf("missing %s in %v", want, acts)
		}
	}
	if slices.Contains(acts, "ec2:CreateInternetGateway") {
		t.Error("delete shouldn't get create")
	}
}

func TestRefusesWildcardsInPlannedValues(t *testing.T) {
	for _, tc := range []struct{ typ, after string }{
		{"aws_s3_bucket_policy", `{"bucket":"*","policy":"{}"}`},
		{"aws_s3_bucket_logging", `{"bucket":"prod-?"}`},
		{"aws_sns_topic", `{"name":"${aws:username}"}`},
		{"aws_iam_policy", `{"name":"p","path":"/*/"}`},
		{"aws_cloudwatch_event_rule", `{"name":"r","event_bus_name":"*"}`},
	} {
		p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"`+tc.typ+`.x","mode":"managed","type":"`+tc.typ+`","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":`+tc.after+`}}]}`)
		r := Map(p, target)
		if len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "wildcard") {
			t.Errorf("%s %s: want a wildcard refusal, got grants=%v problems=%v", tc.typ, tc.after, r.Grants, r.Problems)
		}
	}
}

func TestS3ObjectKeyIsEscaped(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_s3_object.o","mode":"managed","type":"aws_s3_object","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"bucket":"b","key":"a*/?${x}"}}}]}`)
	r := Map(p, target)
	want := "arn:aws:s3:::b/a${*}/${?}${$}{x}"
	if len(r.Problems) != 0 || !slices.Contains(allResources(r.Grants), want) {
		t.Errorf("want %s, got grants=%v problems=%v", want, r.Grants, r.Problems)
	}
}

func TestEmptyOptionalRoleIsNotPassed(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_cloudwatch_event_target.t","mode":"managed","type":"aws_cloudwatch_event_target","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["update"],"before":{"rule":"r","target_id":"t","arn":"arn:aws:sns:eu-west-1:111122223333:x","role_arn":""},"after":{"rule":"r","target_id":"t","arn":"arn:aws:sns:eu-west-1:111122223333:x","role_arn":""}}}]}`)
	r := Map(p, target)
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	for _, g := range r.Grants {
		if slices.Contains(g.Actions, "iam:PassRole") {
			t.Errorf("unexpected PassRole: %v", g)
		}
	}
}

func TestCustomerKMSKeyFailsClosed(t *testing.T) {
	p := parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_ebs_volume.v","mode":"managed","type":"aws_ebs_volume","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"availability_zone":"eu-west-1a","size":1,"encrypted":true,"kms_key_id":"arn:aws:kms:eu-west-1:111122223333:key/abc"}}}]}`)
	r := Map(p, target)
	found := false
	for _, pr := range r.Problems {
		found = found || strings.Contains(pr.Reason, "customer KMS key")
	}
	if !found {
		t.Errorf("want a customer KMS key refusal, got problems=%v notes=%v", r.Problems, r.Notes)
	}
}
