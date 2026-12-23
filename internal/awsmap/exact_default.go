package awsmap

import (
	"fmt"
	"regexp"
	"slices"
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

// maxExistingVPCs keeps the list of existing VPCs small enough for each
// statement to fit in a managed policy.
const maxExistingVPCs = 150

// NeedsExistingVPCs reports whether the plan adopts the defaults of a VPC it
// also creates, with a tag set. AWS creates those defaults without the tag, so
// they are limited to VPCs that didn't exist before the run instead, and
// Target.ExistingVPCs must be filled in.
func NeedsExistingVPCs(p *tfplan.Plan, t Target) bool {
	if !t.Tag.set() || !createsVPC(p) {
		return false
	}
	for _, rc := range p.ResourceChanges {
		a, ok := adoptedDefaults[rc.Type]
		if !ok || !rc.IsManaged() || !IsAWS(rc.ProviderName) {
			continue
		}
		for _, op := range rc.Change.Ops() {
			if op != tfplan.OpDelete && (ctx{p, rc, op, t}).adoptedARN(a) == "" {
				return true
			}
		}
	}
	return false
}

func createsVPC(p *tfplan.Plan) bool {
	for _, rc := range p.ResourceChanges {
		if rc.Type == "aws_vpc" && rc.IsManaged() && IsAWS(rc.ProviderName) && slices.Contains(rc.Change.Ops(), tfplan.OpCreate) {
			return true
		}
	}
	return false
}

// adoptedARN is the ARN of the adopted resource, or "" if its ID isn't known.
func (c ctx) adoptedARN(a adopted) string {
	sarTable()
	for _, k := range a.idKeys {
		if id, found := c.lookup(k); found && idValue.MatchString(id) {
			own := ""
			for _, f := range sar.Resources[a.typ].ARNs {
				own = strings.Replace(pattern(f, c.t), "*", id, 1)
			}
			return own
		}
	}
	return ""
}

// newVPCOnly is the condition that a resource is in a VPC that didn't exist
// before the run. A negated condition also matches when the key is missing,
// so the key must be there.
func (t Target) newVPCOnly() (map[string]map[string][]string, error) {
	if len(t.ExistingVPCs) > maxExistingVPCs {
		return nil, fmt.Errorf("the region has %d VPCs, more than the %d asplanned can exclude in a policy; apply the VPC first (terraform apply -target=<the VPC>)", len(t.ExistingVPCs), maxExistingVPCs)
	}
	cond := map[string]map[string][]string{"Null": {"ec2:Vpc": {"false"}}}
	var not []string
	for _, id := range t.ExistingVPCs {
		if !vpcID.MatchString(id) {
			return nil, fmt.Errorf("%q isn't a VPC ID", id)
		}
		not = append(not, "*/"+id)
	}
	if len(not) > 0 {
		slices.Sort(not)
		cond["StringNotLike"] = map[string][]string{"ec2:Vpc": not}
	}
	return cond, nil
}

var vpcID = regexp.MustCompile(`^vpc-[0-9a-f]+$`)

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
	own := c.adoptedARN(a)
	var cond map[string]map[string][]string
	if own == "" && c.t.Tag.set() {
		kind := strings.TrimPrefix(a.typ, "ec2:")
		if !createsVPC(c.p) {
			return nil, nil, "", true, fmt.Errorf("it adopts the default %s of a VPC whose ID isn't known, and the plan doesn't create that VPC; "+
				"use the VPC's ID, or stop managing the default %[1]s in Terraform", kind)
		}
		if !c.t.VPCsListed {
			return nil, nil, "", true, fmt.Errorf("it adopts the default %s of a VPC this plan creates, so asplanned needs the VPCs that already exist to keep it away from them; "+
				"asplanned exec looks them up, and asplanned policy takes them in --existing-vpcs", kind)
		}
		if cond, err = c.t.newVPCOnly(); err != nil {
			return nil, nil, "", true, err
		}
	}
	tier = TierExact
	ownRes := own
	if own == "" {
		ownRes = pattern(res.ARNs[0], c.t)
		tier = TierActions
		if cond != nil {
			tier = TierTagged
		}
	}
	for _, w := range a.writes {
		if w == "ec2:ReplaceNetworkAclAssociation" {
			// Only the subnets the plan lists, by exact ARN.
			g, ok, err := c.subnetAssociation(ownRes)
			if err != nil {
				return nil, nil, "", true, err
			}
			if ok && cond != nil {
				// The subnets have no part in the VPC condition: they are
				// exact, and AWS checks the network ACL as well.
				gs = append(gs, Grant{Actions: g.Actions, Resources: g.Resources[:1], Condition: cond},
					Grant{Actions: g.Actions, Resources: g.Resources[1:]})
			} else if ok {
				gs = append(gs, g)
			}
			continue
		}
		if cond != nil {
			// Rules don't have ec2:Vpc, so they get their own grant. AWS
			// checks the group as well for every call on a rule.
			gs = append(gs, Grant{Actions: []string{w}, Resources: []string{ownRes}, Condition: cond})
			for _, typ := range a.related[w] {
				if r, ok := sar.Resources[typ]; ok && len(r.ARNs) > 0 {
					gs = append(gs, Grant{Actions: []string{w}, Resources: []string{pattern(r.ARNs[0], c.t)}})
				}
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
