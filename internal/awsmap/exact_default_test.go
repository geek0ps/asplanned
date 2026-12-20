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

	// The default security group of a VPC created in the same plan: refused
	// with --tag, any security group in the account without.
	sg := `{"format_version":"1.2","resource_changes":[{"address":"aws_default_security_group.d","mode":"managed","type":"aws_default_security_group","name":"d",
		"provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{` + tags + `},"after_unknown":{"id":true,"vpc_id":true}}}]}`
	if r := Map(parse(t, sg), tagged); len(r.Problems) != 1 || !strings.Contains(r.Problems[0].Reason, "-target") {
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
