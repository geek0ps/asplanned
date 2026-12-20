package awsmap

import (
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
