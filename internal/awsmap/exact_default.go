package awsmap

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// Terraform adopts a VPC's default security group, route table and network
// ACL rather than creating them: it changes their rules and tags, and on
// destroy only removes them from state. pike's data for them is thin, so
// their actions are listed here.
type adopted struct {
	typ     string // reference resource type
	idKeys  []string
	writes  []string
	reads   []string
	related map[string][]string // action -> other resource types it acts on
}

var adoptedDefaults = map[string]adopted{
	"aws_default_security_group": {
		typ:    "ec2:security-group",
		idKeys: []string{"id"},
		writes: []string{"ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress",
			"ec2:UpdateSecurityGroupRuleDescriptionsIngress", "ec2:UpdateSecurityGroupRuleDescriptionsEgress", "ec2:CreateTags", "ec2:DeleteTags"},
		reads: []string{"ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules"},
		// Rules are children of the group; every call on a rule also acts
		// on the group, which is limited to its exact ARN.
		related: map[string][]string{
			"ec2:AuthorizeSecurityGroupIngress": {"ec2:security-group-rule"},
			"ec2:AuthorizeSecurityGroupEgress":  {"ec2:security-group-rule"},
		},
	},
	"aws_default_route_table": {
		typ:    "ec2:route-table",
		idKeys: []string{"default_route_table_id", "id"},
		writes: []string{"ec2:CreateRoute", "ec2:ReplaceRoute", "ec2:DeleteRoute", "ec2:EnableVgwRoutePropagation", "ec2:DisableVgwRoutePropagation", "ec2:CreateTags", "ec2:DeleteTags"},
		reads:  []string{"ec2:DescribeRouteTables"},
		related: map[string][]string{
			"ec2:EnableVgwRoutePropagation":  {"ec2:vpn-gateway"},
			"ec2:DisableVgwRoutePropagation": {"ec2:vpn-gateway"},
		},
	},
	"aws_default_network_acl": {
		typ:    "ec2:network-acl",
		idKeys: []string{"default_network_acl_id", "id"},
		writes: []string{"ec2:CreateNetworkAclEntry", "ec2:ReplaceNetworkAclEntry", "ec2:DeleteNetworkAclEntry", "ec2:ReplaceNetworkAclAssociation", "ec2:CreateTags", "ec2:DeleteTags"},
		reads:  []string{"ec2:DescribeNetworkAcls", "ec2:DescribeSubnets"},
	},
}

// adoptedDefault maps an operation on an adopted default resource. handled
// is false for types it doesn't cover.
func (c ctx) adoptedDefault() (gs []Grant, reads []string, tier Tier, handled bool, err error) {
	if !strings.HasPrefix(c.rc.Type, "aws_default_") {
		return nil, nil, "", false, nil
	}
	if c.op == tfplan.OpDelete {
		// Destroying an adopted default only forgets it, unless the type
		// can really delete it (aws_default_vpc and aws_default_subnet with
		// force_destroy).
		if fd, _ := c.rc.Change.Before["force_destroy"].(bool); !fd {
			return nil, nil, TierExact, true, nil
		}
		return nil, nil, "", false, nil
	}
	a, ok := adoptedDefaults[c.rc.Type]
	if !ok {
		return nil, nil, "", false, nil
	}
	sarTable()
	res := sar.Resources[a.typ]
	var own string
	for _, k := range a.idKeys {
		if id, found := c.lookup(k); found && idValue.MatchString(id) {
			for _, f := range res.ARNs {
				own = strings.Replace(pattern(f, c.t), "*", id, 1)
			}
			break
		}
	}
	if own == "" && c.t.Tag.set() {
		return nil, nil, "", true, fmt.Errorf("it adopts the default %s of a VPC that doesn't exist yet, so asplanned can't limit it by tag before it has one; "+
			"apply the VPC first (terraform apply -target=<the VPC>), or stop managing the default %[1]s in Terraform", strings.TrimPrefix(a.typ, "ec2:"))
	}
	tier = TierExact
	ownRes := own
	if own == "" {
		ownRes = pattern(res.ARNs[0], c.t)
		tier = TierActions
	}
	for _, w := range a.writes {
		if w == "ec2:ReplaceNetworkAclAssociation" {
			// Only the subnets the plan lists, by exact ARN.
			g, ok, err := c.subnetAssociation(ownRes)
			if err != nil {
				return nil, nil, "", true, err
			}
			if ok {
				gs = append(gs, g)
			}
			continue
		}
		rs := []string{ownRes}
		for _, typ := range a.related[w] {
			if r, ok := sar.Resources[typ]; ok && len(r.ARNs) > 0 {
				rs = append(rs, pattern(r.ARNs[0], c.t))
			}
		}
		gs = append(gs, Grant{Actions: []string{w}, Resources: rs})
	}
	if c.rc.Type == "aws_default_security_group" {
		// New rules are tagged as they are authorized; CreateTags on a rule
		// by itself doesn't check its group, so it is only allowed then.
		if r, ok := sar.Resources["ec2:security-group-rule"]; ok && len(r.ARNs) > 0 {
			gs = append(gs, Grant{Actions: []string{"ec2:CreateTags"}, Resources: []string{pattern(r.ARNs[0], c.t)},
				Condition: map[string]map[string][]string{"StringEquals": {"ec2:CreateAction": {"AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress"}}}})
		}
	}
	return gs, a.reads, tier, true, nil
}

// subnetAssociation allows moving the subnets in subnet_ids to the default
// network ACL, and no others.
func (c ctx) subnetAssociation(acl string) (Grant, bool, error) {
	if c.rc.Change.AfterUnknown["subnet_ids"] == true {
		return Grant{}, false, fmt.Errorf("%q is not known until apply, so asplanned can't tell which subnets it moves to the default network ACL", "subnet_ids")
	}
	ids, _ := c.rc.Change.After["subnet_ids"].([]any)
	if len(ids) == 0 {
		return Grant{}, false, nil
	}
	rs := []string{acl}
	for _, x := range ids {
		id, _ := x.(string)
		if !idValue.MatchString(id) {
			return Grant{}, false, fmt.Errorf("subnet_ids has %q, which isn't a subnet ID", id)
		}
		rs = append(rs, fmt.Sprintf("arn:%s:ec2:%s:%s:subnet/%s", c.t.Partition, c.t.Region, c.t.Account, id))
	}
	return Grant{Actions: []string{"ec2:ReplaceNetworkAclAssociation"}, Resources: rs}, true, nil
}
