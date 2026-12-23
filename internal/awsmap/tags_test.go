package awsmap

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

var tagTarget = Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333", Tag: Tag{"run", "r1"}}

// find returns the conditions of grants that allow action on a resource
// pattern containing res.
func find(gs []Grant, action, res string) []string {
	var out []string
	for _, g := range gs {
		for _, a := range g.Actions {
			if !strings.EqualFold(a, action) {
				continue
			}
			for _, r := range g.Resources {
				if strings.Contains(r, res) {
					b, _ := json.Marshal(g.Condition)
					out = append(out, string(b))
				}
			}
		}
	}
	return out
}

func TestTagGrants(t *testing.T) {
	gs, _ := tagGrants([]string{"ec2:CreateVpc", "ec2:DeleteVpc", "ec2:CreateSubnet", "ec2:CreateTags", "ec2:AuthorizeSecurityGroupIngress"}, tagTarget)
	cases := []struct{ action, res, want string }{
		// A VPC being created must be created with the tag.
		{"ec2:CreateVpc", ":vpc/", `{"StringEquals":{"aws:RequestTag/run":["r1"]}}`},
		// An existing VPC must have it.
		{"ec2:DeleteVpc", ":vpc/", `{"StringEquals":{"aws:ResourceTag/run":["r1"]}}`},
		// A subnet is created with the tag, inside a VPC that has it.
		{"ec2:CreateSubnet", ":subnet/", `{"StringEquals":{"aws:RequestTag/run":["r1"]}}`},
		{"ec2:CreateSubnet", ":vpc/", `{"StringEquals":{"aws:ResourceTag/run":["r1"]}}`},
		// A rule needs no tag of its own; its security group must have it.
		{"ec2:AuthorizeSecurityGroupIngress", ":security-group-rule/", `null`},
		{"ec2:AuthorizeSecurityGroupIngress", ":security-group/", `{"StringEquals":{"aws:ResourceTag/run":["r1"]}}`},
	}
	for _, c := range cases {
		got := find(gs, c.action, c.res)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s on %s: got %v, want [%s]", c.action, c.res, got, c.want)
		}
	}
	// Tagging an untagged resource is only allowed while creating it.
	for _, c := range find(gs, "ec2:CreateTags", ":vpc/") {
		if strings.Contains(c, "RequestTag") && !strings.Contains(c, `"ec2:CreateAction"`) {
			t.Errorf("CreateTags with only the request tag lets anything be tagged: %s", c)
		}
	}
	// All patterns are in the run's account and region (or global).
	for _, g := range gs {
		for _, r := range g.Resources {
			if r != "*" && !strings.Contains(r, ":111122223333:") {
				t.Errorf("pattern outside the account: %s", r)
			}
		}
	}
}

func TestCheckTag(t *testing.T) {
	rc := func(before, after map[string]any) tfplan.ResourceChange {
		return tfplan.ResourceChange{Type: "aws_vpc", Change: tfplan.Change{Before: before, After: after, AfterUnknown: map[string]any{}}}
	}
	tagged := map[string]any{"tags_all": map[string]any{"run": "r1"}}
	other := map[string]any{"tags_all": map[string]any{"run": "x"}}
	if err := checkTag(rc(nil, tagged), tfplan.OpCreate, tagTarget.Tag); err != nil {
		t.Errorf("tagged create: %v", err)
	}
	if err := checkTag(rc(nil, other), tfplan.OpCreate, tagTarget.Tag); err == nil {
		t.Error("create without the tag should fail")
	}
	if err := checkTag(rc(other, tagged), tfplan.OpUpdate, tagTarget.Tag); err == nil {
		t.Error("adding the tag to an untagged resource should fail")
	}
	if err := checkTag(rc(other, nil), tfplan.OpDelete, tagTarget.Tag); err == nil {
		t.Error("deleting an untagged resource should fail")
	}
	if err := checkTag(rc(nil, map[string]any{"name": "x"}), tfplan.OpCreate, tagTarget.Tag); err != nil {
		t.Errorf("a type without tags isn't checked: %v", err)
	}
}

func TestDefaultTagsAddEC2Tagging(t *testing.T) {
	rc := tfplan.ResourceChange{Type: "aws_vpc", Change: tfplan.Change{
		After:        map[string]any{"cidr_block": "10.0.0.0/16", "tags": nil, "tags_all": map[string]any{"run": "r1"}},
		AfterUnknown: map[string]any{},
	}}
	acts, ok := pikeActions(rc, tfplan.OpCreate)
	if !ok {
		t.Fatal("aws_vpc not in pike data")
	}
	if !strings.Contains(strings.Join(acts, ","), "ec2:CreateTags") {
		t.Errorf("tags from default_tags need ec2:CreateTags: %v", acts)
	}
}

// Every action asplanned grants for exact types must exist in AWS's
// reference, so a typo can't silently grant nothing.
func TestExactActionsExist(t *testing.T) {
	sarTable()
	for typ, m := range mappers {
		for _, list := range [][]string{m.create, m.update, m.delete} {
			for _, a := range list {
				if _, ok := sar.Actions[strings.ToLower(a)]; !ok {
					t.Errorf("%s: %s is not an AWS action", typ, a)
				}
			}
		}
	}
}

// These actions create a resource type that their name doesn't match, so the
// new resource must be checked by its request tag: it has no tag yet.
func TestTagGrantsCreatedUnderAnotherName(t *testing.T) {
	target := Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333", Tag: Tag{Key: "stack", Value: "demo"}}
	for action, typ := range map[string]string{
		"ec2:AllocateAddress":                       "elastic-ip",
		"ec2:AllocateHosts":                         "dedicated-host",
		"ec2:CreateFlowLogs":                        "vpc-flow-log",
		"ec2:CreateInstanceExportTask":              "export-instance-task",
		"ec2:CreateManagedPrefixList":               "prefix-list",
		"ec2:CreatePublicIpv4Pool":                  "ipv4pool-ec2",
		"ec2:CreateTransitGatewayConnect":           "transit-gateway-attachment",
		"ec2:CreateTransitGatewayPeeringAttachment": "transit-gateway-attachment",
		"ec2:CreateTransitGatewayVpcAttachment":     "transit-gateway-attachment",
		"ec2:CreateVpcEndpointServiceConfiguration": "vpc-endpoint-service",
		"ec2:RequestSpotFleet":                      "spot-fleet-request",
		"ec2:RequestSpotInstances":                  "spot-instances-request",
	} {
		gs, _ := tagGrants([]string{action}, target)
		found := false
		for _, g := range gs {
			for _, r := range g.Resources {
				if !strings.Contains(r, ":"+typ+"/") {
					// Anything else the action uses must already have the tag.
					if g.Condition["StringEquals"]["aws:RequestTag/stack"] != nil {
						t.Errorf("%s: %s is treated as created", action, r)
					}
					continue
				}
				found = true
				if g.Condition["StringEquals"]["aws:RequestTag/stack"] == nil || g.Condition["StringEquals"]["aws:ResourceTag/stack"] != nil {
					t.Errorf("%s on %s: condition %v, want only aws:RequestTag", action, r, g.Condition)
				}
			}
		}
		if !found {
			t.Errorf("%s: no grant for %s", action, typ)
		}
	}
}

func TestPikeReadsAreAdded(t *testing.T) {
	for typ, reads := range pikeReads {
		for _, r := range reads {
			if !IsRead(r) {
				t.Errorf("%s: %s is not a read", typ, r)
			}
			acts, ok := pikeActions(tfplan.ResourceChange{Type: typ}, tfplan.OpCreate)
			if !ok || !slices.Contains(acts, r) {
				t.Errorf("%s: %s is not allowed on create", typ, r)
			}
		}
	}
}

// Every rule that allows detaching an address must be limited to the planned
// one, or apply only when AWS finds no address at all.
func TestDestroyEIPDetachesOnlyThePlannedAddress(t *testing.T) {
	const eip = "arn:aws:ec2:eu-west-1:111122223333:elastic-ip/eipalloc-1"
	before := map[string]any{
		"allocation_id": "eipalloc-1", "id": "eipalloc-1", "association_id": "eipassoc-1", "arn": eip,
		"tags_all": map[string]any{"stack": "demo"},
	}
	p := &tfplan.Plan{ResourceChanges: []tfplan.ResourceChange{{
		Address: "aws_eip.nat", Mode: "managed", Type: "aws_eip", Name: "nat",
		ProviderName: "registry.terraform.io/hashicorp/aws",
		Change:       tfplan.Change{Actions: []string{"delete"}, Before: before},
	}}}
	for name, tag := range map[string]Tag{"NoTag": {}, "Tag": {Key: "stack", Value: "demo"}} {
		t.Run(name, func(t *testing.T) {
			res := Map(p, Target{Partition: "aws", Region: "eu-west-1", Account: "111122223333", Tag: tag})
			if len(res.Problems) > 0 {
				t.Fatalf("problems: %v", res.Problems)
			}
			detached := false
			for _, g := range res.Grants {
				if !slices.Contains(g.Actions, "ec2:DisassociateAddress") {
					continue
				}
				if slices.Contains(g.Condition["Null"]["ec2:AllocationId"], "true") {
					detached = true
					continue
				}
				for _, r := range g.Resources {
					if r != eip && !strings.Contains(r, ":network-interface/") {
						t.Errorf("DisassociateAddress is allowed on %s", r)
					}
				}
			}
			if !detached {
				t.Error("an address that is already detached can't be destroyed")
			}
		})
	}
}
