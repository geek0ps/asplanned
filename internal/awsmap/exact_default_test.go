package awsmap

import (
	"slices"
	"strings"
	"testing"
)

func TestAdoptedDefaults(t *testing.T) {
	tagged := target
	tagged.Tag = Tag{"team", "a"}
	tags := `"tags_all":{"team":"a","Name":"x"}`

	// An existing VPC's default route table: exact, without a tag condition,
	// even with --tag (it doesn't have the tag until Terraform adds it).
	r := Map(parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_default_route_table.d","mode":"managed","type":"aws_default_route_table","name":"d",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"default_route_table_id":"rtb-0123abcd",`+tags+`},"after_unknown":{"id":true}}}]}`), tagged)
	if len(r.Problems) != 0 || r.Tiers["aws_default_route_table.d"] != TierExact {
		t.Fatalf("problems %v tiers %v", r.Problems, r.Tiers)
	}
	sawTags := false
	for _, g := range r.Grants {
		if g.Condition != nil || g.Resources[0] != "arn:aws:ec2:eu-west-1:111122223333:route-table/rtb-0123abcd" {
			t.Errorf("grant %+v", g)
		}
		sawTags = sawTags || g.Actions[0] == "ec2:CreateTags"
	}
	if !sawTags {
		t.Error("no ec2:CreateTags")
	}

	// The default security group of a VPC whose ID isn't known and that the
	// plan doesn't create: refused with --tag, any group in the account without.
	sg := `{"format_version":"1.2","resource_changes":[{"address":"aws_default_security_group.d","mode":"managed","type":"aws_default_security_group","name":"d",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{` + tags + `},"after_unknown":{"id":true,"vpc_id":true}}}]}`
	if r := Map(parse(t, sg), tagged); len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "doesn't create that VPC") {
		t.Errorf("tagged: %v", r.Problems)
	}
	r = Map(parse(t, sg), target)
	if len(r.Problems) != 0 || r.Tiers["aws_default_security_group.d"] != TierActions {
		t.Fatalf("problems %v tiers %v", r.Problems, r.Tiers)
	}
	if !strings.Contains(strings.Join(r.Reads, ","), "ec2:DescribeSecurityGroupRules") {
		t.Errorf("reads %v", r.Reads)
	}

	// Destroy only removes it from state.
	r = Map(parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_default_network_acl.d","mode":"managed","type":"aws_default_network_acl","name":"d",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["delete"],"before":{"id":"acl-0123abcd","tags_all":{}}}}]}`), tagged)
	if len(r.Problems) != 0 || len(r.Grants) != 0 {
		t.Errorf("destroy: problems %v grants %v", r.Problems, r.Grants)
	}
}

// pike lists no tagging actions for a log delivery source; the generic
// mapper adds the service's, on the source's ARN (#9).
func TestTaggingAddedFromReference(t *testing.T) {
	r := Map(parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_cloudwatch_log_delivery_source.s","mode":"managed","type":"aws_cloudwatch_log_delivery_source","name":"s",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"name":"src","log_type":"APPLICATION_LOGS","tags_all":{"team":"a"}},"after_unknown":{"arn":true}}}]}`), target)
	found := false
	for _, g := range r.Grants {
		for _, a := range g.Actions {
			if a == "logs:TagResource" {
				found = true
				if !slices.Contains(g.Resources, "arn:aws:logs:eu-west-1:111122223333:delivery-source:src") {
					t.Errorf("logs:TagResource on %v", g.Resources)
				}
			}
		}
	}
	if !found {
		t.Errorf("no logs:TagResource in %+v", r.Grants)
	}
}

func TestEventRuleOnCustomBus(t *testing.T) {
	for _, bus := range []string{"orders", "arn:aws:events:eu-west-1:111122223333:event-bus/orders"} {
		r := Map(parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_cloudwatch_event_rule.r","mode":"managed","type":"aws_cloudwatch_event_rule","name":"r",
			"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["delete"],"before":{"name":"rule1","event_bus_name":"`+bus+`"}}}]}`), target)
		if len(r.Grants) != 1 || r.Grants[0].Resources[0] != "arn:aws:events:eu-west-1:111122223333:rule/orders/rule1" {
			t.Errorf("%s: %+v %v", bus, r.Grants, r.Problems)
		}
	}
}

func TestSecurityGroupRulesExclusive(t *testing.T) {
	plan := func(actions, sg string) string {
		return `{"format_version":"1.2","resource_changes":[{"address":"aws_vpc_security_group_rules_exclusive.x","mode":"managed","type":"aws_vpc_security_group_rules_exclusive","name":"x",
			"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":` + actions + `,"before":{"security_group_id":"sg-0123abcd"},"after":{` + sg + `"ingress_rule_ids":["sgr-1"],"egress_rule_ids":[]}}}]}`
	}
	r := Map(parse(t, plan(`["create"]`, `"security_group_id":"sg-0123abcd",`)), target)
	if len(r.Problems) != 0 {
		t.Fatal(r.Problems)
	}
	revoke := false
	for _, g := range r.Grants {
		if g.Actions[0] == "ec2:RevokeSecurityGroupIngress" {
			revoke = true
			if !slices.Contains(g.Resources, "arn:aws:ec2:eu-west-1:111122223333:security-group/sg-0123abcd") || slices.Contains(g.Resources, "*") {
				t.Errorf("revoke on %v", g.Resources)
			}
		}
	}
	if !revoke {
		t.Errorf("grants %+v", r.Grants)
	}
	r = Map(parse(t, plan(`["delete"]`, "")), target)
	if len(r.Problems) != 0 || len(r.Grants) != 0 {
		t.Errorf("destroy only removes it from state: %+v %v", r.Grants, r.Problems)
	}
}

func TestAdoptedDefaultsNoUnconditionedRuleTagging(t *testing.T) {
	r := Map(parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_default_security_group.d","mode":"managed","type":"aws_default_security_group","name":"d",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["update"],"before":{"id":"sg-0123abcd","tags_all":{}},"after":{"id":"sg-0123abcd","tags_all":{}}}}]}`), target)
	for _, g := range r.Grants {
		for _, res := range g.Resources {
			if strings.Contains(res, "security-group-rule/") && g.Actions[0] == "ec2:CreateTags" && g.Condition == nil {
				t.Errorf("CreateTags on rules without a condition: %+v", g)
			}
		}
	}
	r = Map(parse(t, `{"format_version":"1.2","resource_changes":[{"address":"aws_default_network_acl.d","mode":"managed","type":"aws_default_network_acl","name":"d",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["update"],"before":{"id":"acl-0123abcd"},"after":{"default_network_acl_id":"acl-0123abcd","subnet_ids":["subnet-0aaa1111"]}}}]}`), target)
	for _, g := range r.Grants {
		if g.Actions[0] == "ec2:ReplaceNetworkAclAssociation" && !slices.Equal(g.Resources, []string{"arn:aws:ec2:eu-west-1:111122223333:network-acl/acl-0123abcd", "arn:aws:ec2:eu-west-1:111122223333:subnet/subnet-0aaa1111"}) {
			t.Errorf("association on %v", g.Resources)
		}
	}
}

// newVPCPlan creates a VPC and adopts its defaults, whose IDs aren't known.
func newVPCPlan(vpcAction string) string {
	rc := func(typ, action, after string) string {
		return `{"address":"` + typ + `.d","mode":"managed","type":"` + typ + `","name":"d","provider_name":"registry.terraform.io/hashicorp/aws",
			"change":{"actions":["` + action + `"],"before":{"id":"vpc-0aaa"},"after":{"tags_all":{"team":"a"}` + after + `},"after_unknown":{"id":true,"vpc_id":true,"default_route_table_id":true,"default_network_acl_id":true}}}`
	}
	return `{"format_version":"1.2","resource_changes":[` + strings.Join([]string{
		rc("aws_vpc", vpcAction, `,"cidr_block":"10.0.0.0/16"`), rc("aws_default_security_group", "create", ""),
		rc("aws_default_route_table", "create", ""), rc("aws_default_network_acl", "create", `,"subnet_ids":["subnet-0aaa1111"]`)}, ",") + `]}`
}

// With --tag, the defaults of a VPC the plan creates are limited to VPCs that
// didn't exist before the run (#8).
func TestNewVPCDefaults(t *testing.T) {
	tagged := target
	tagged.Tag = Tag{"team", "a"}
	p := parse(t, newVPCPlan("create"))
	if !NeedsExistingVPCs(p, tagged) || NeedsExistingVPCs(p, target) || NeedsExistingVPCs(parse(t, newVPCPlan("no-op")), tagged) {
		t.Error("NeedsExistingVPCs")
	}
	// Without the list, an existing VPC could be reached, so it's refused.
	if r := Map(p, tagged); len(r.Problems) != 3 || !strings.Contains(r.Problems[0].Reason, "--existing-vpcs") {
		t.Errorf("not listed: %v", r.Problems)
	}
	tagged.VPCsListed = true
	for _, existing := range [][]string{nil, {"vpc-0bbb", "vpc-0aaa"}} {
		tagged.ExistingVPCs = existing
		r := Map(p, tagged)
		if len(r.Problems) != 0 {
			t.Fatal(r.Problems)
		}
		seen := 0
		for _, g := range r.Grants {
			for _, res := range g.Resources {
				if !strings.HasSuffix(res, ":security-group/*") && !strings.HasSuffix(res, ":route-table/*") && !strings.HasSuffix(res, ":network-acl/*") {
					continue
				}
				seen++
				if !slices.Equal(g.Condition["Null"]["ec2:Vpc"], []string{"false"}) {
					t.Errorf("no ec2:Vpc needed: %+v", g)
				}
				want := []string(nil)
				if existing != nil {
					want = []string{"*/vpc-0aaa", "*/vpc-0bbb"}
				}
				if !slices.Equal(g.Condition["StringNotLike"]["ec2:Vpc"], want) {
					t.Errorf("existing VPCs not excluded: %+v", g)
				}
			}
		}
		if seen < 15 {
			t.Errorf("only %d grants on default resources", seen)
		}
		for _, typ := range []string{"aws_default_security_group", "aws_default_route_table", "aws_default_network_acl"} {
			if r.Tiers[typ+".d"] != TierTagged {
				t.Errorf("%s: tier %s", typ, r.Tiers[typ+".d"])
			}
		}
	}
	tagged.ExistingVPCs = []string{"vpc-*"}
	if r := Map(p, tagged); len(r.Problems) != 3 {
		t.Errorf("bad ID: %v", r.Problems)
	}
	tagged.ExistingVPCs = slices.Repeat([]string{"vpc-0123456789abcdef0"}, maxExistingVPCs+1)
	if r := Map(p, tagged); len(r.Problems) != 3 {
		t.Errorf("too many: %v", r.Problems)
	}
}

// Removing an association that is already gone must reach AWS's "not found",
// without allowing the removal of one that exists.
func TestGoneRouteTableAssociation(t *testing.T) {
	for _, typ := range []string{"aws_route_table", "aws_route_table_association"} {
		for _, tag := range []Tag{{}, {"team", "a"}} {
			tg := target
			tg.Tag = tag
			r := Map(parse(t, `{"format_version":"1.2","resource_changes":[{"address":"x.d","mode":"managed","type":"`+typ+`","name":"d","provider_name":"registry.terraform.io/hashicorp/aws",
				"change":{"actions":["delete"],"before":{"id":"rtb-0123abcd","route_table_id":"rtb-0123abcd","tags_all":{"team":"a"}}}}]}`), tg)
			found := false
			for _, g := range r.Grants {
				if slices.Contains(g.Resources, "arn:aws:ec2:eu-west-1:111122223333:*/*") {
					found = slices.Equal(g.Actions, []string{"ec2:DisassociateRouteTable"}) && slices.Equal(g.Condition["Null"]["ec2:RouteTableID"], []string{"true"})
				}
			}
			if !found {
				t.Errorf("%s tag %v: %+v %v", typ, tag, r.Grants, r.Problems)
			}
		}
	}
}
