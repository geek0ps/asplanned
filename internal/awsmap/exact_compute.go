package awsmap

import (
	"fmt"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// ECS services and cluster capacity providers, EC2 key pairs and placement
// groups.
func init() {
	register(map[string]mapper{
		// A service's ARN has its cluster's name and its own. Starting
		// tasks needs no iam:PassRole for their roles, so Create and
		// UpdateService are also limited to the planned task definition
		// (and execute-command setting): otherwise the session could run
		// the service with any task definition, and its role, in the
		// account. Deleting a service first scales it to zero.
		"aws_ecs_service": {
			create: []string{"ecs:CreateService", "ecs:TagResource"},
			update: []string{"ecs:UpdateService", "ecs:TagResource", "ecs:UntagResource"},
			delete: []string{"ecs:UpdateService", "ecs:DeleteService"},
			arns:   func(c ctx) ([]string, error) { return nil, nil }, // all grants come from extra
			extra: extras(ecsServiceGrants, func(c ctx) ([]Grant, error) {
				// iam_role is only for classic load balancers, and modules
				// often set it to a value that's null (and so unknown in
				// the plan). Only a known role is passed: an unknown one is
				// left out, so CreateService fails rather than the plan
				// being refused.
				if _, ok := c.resolve("iam_role"); !ok {
					return nil, nil
				}
				return passRoleSafe("iam_role", "ecs.amazonaws.com")(c)
			}, reads),
		},
		// Deleting it sets the cluster's capacity providers to none.
		"aws_ecs_cluster_capacity_providers": {
			create: []string{"ecs:PutClusterCapacityProviders"},
			update: []string{"ecs:PutClusterCapacityProviders"},
			delete: []string{"ecs:PutClusterCapacityProviders"},
			arns: func(c ctx) ([]string, error) {
				n, err := ecsCluster(c, "cluster_name")
				if err != nil {
					return nil, err
				}
				return []string{fmt.Sprintf("arn:%s:ecs:%s:%s:cluster/%s", c.t.Partition, c.t.Region, c.t.Account, n)}, nil
			},
			extra: reads,
		},

		// EC2 tags these on creation with ec2:CreateTags on the same ARN.
		"aws_key_pair": {
			create: []string{"ec2:ImportKeyPair", "ec2:CreateTags"},
			update: []string{"ec2:CreateTags", "ec2:DeleteTags"},
			delete: []string{"ec2:DeleteKeyPair"},
			arns:   regionalName("ec2", "key-pair/", "key_name", "key_name_prefix"),
			extra:  reads,
		},
		"aws_placement_group": {
			create: []string{"ec2:CreatePlacementGroup", "ec2:CreateTags"},
			update: []string{"ec2:CreateTags", "ec2:DeleteTags"},
			delete: []string{"ec2:DeletePlacementGroup"},
			arns:   regionalName("ec2", "placement-group/", "name", ""),
			extra:  reads,
		},
	})
	registerIDs(map[string]string{
		"aws_key_pair":        "key_name",
		"aws_placement_group": "name",
	})
}

// ecsCluster returns the cluster name from key, which may be a cluster's
// name or ARN, following a reference to a cluster in the same plan (whose id
// is its ARN).
func ecsCluster(c ctx, key string) (string, error) {
	derive := func(m tfplan.ResourceChange, attr string) (string, bool) {
		if m.Type == "aws_ecs_cluster" && (attr == "id" || attr == "arn" || attr == "name") {
			return m.Value(tfplan.OpCreate, "name")
		}
		return c.derive(m, attr)
	}
	v, ok := c.p.Resolve(c.rc, c.op, key, kindChecked(key, derive))
	if !ok {
		_, err := c.need(key)
		return "", err
	}
	if err := policySafe(key, v); err != nil {
		return "", err
	}
	if strings.HasPrefix(v, "arn:") {
		prefix := fmt.Sprintf("arn:%s:ecs:%s:%s:cluster/", c.t.Partition, c.t.Region, c.t.Account)
		if !strings.HasPrefix(v, prefix) {
			return "", fmt.Errorf("%q is %q, which isn't an ECS cluster in this account and region", key, v)
		}
		v = strings.TrimPrefix(v, prefix)
	}
	if v == "" || strings.ContainsAny(v, "/:") {
		return "", fmt.Errorf("%q isn't an ECS cluster name", key)
	}
	return v, nil
}

func ecsServiceARN(c ctx) (string, error) {
	cluster := "default"
	if _, ok := c.rc.Value(c.op, "cluster"); ok || c.configured("cluster") {
		v, err := ecsCluster(c, "cluster")
		if err != nil {
			return "", err
		}
		cluster = v
	}
	n, err := c.need("name")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("arn:%s:ecs:%s:%s:service/%s/%s", c.t.Partition, c.t.Region, c.t.Account, cluster, n), nil
}

func ecsServiceGrants(c ctx) ([]Grant, error) {
	svc, err := ecsServiceARN(c)
	if err != nil {
		return nil, err
	}
	td, err := ecsTaskDefinition(c)
	if err != nil {
		return nil, err
	}
	// IfExists: scaling to zero before a delete, or changing only the
	// count, sends no task definition.
	cond := map[string]map[string][]string{"ArnLikeIfExists": {"ecs:task-definition": {td}}}
	if c.op != tfplan.OpDelete {
		exec := "false"
		if v, _ := c.rc.Change.After["enable_execute_command"].(bool); v {
			exec = "true"
		}
		cond["StringEqualsIfExists"] = map[string][]string{"ecs:enable-execute-command": {exec}}
	}
	var gs []Grant
	switch c.op {
	case tfplan.OpCreate:
		gs = []Grant{
			{Actions: []string{"ecs:CreateService"}, Resources: []string{svc}, Condition: cond},
			{Actions: []string{"ecs:TagResource"}, Resources: []string{svc}},
		}
	case tfplan.OpUpdate:
		gs = []Grant{
			{Actions: []string{"ecs:UpdateService"}, Resources: []string{svc}, Condition: cond},
			{Actions: []string{"ecs:TagResource", "ecs:UntagResource"}, Resources: []string{svc}},
		}
	case tfplan.OpDelete:
		gs = []Grant{
			{Actions: []string{"ecs:UpdateService"}, Resources: []string{svc}, Condition: cond},
			{Actions: []string{"ecs:DeleteService"}, Resources: []string{svc}},
		}
	}
	return gs, nil
}

// ecsTaskDefinition returns the task definition ARN a service runs, or
// FAMILY:* when it's registered in the same plan (its revision is chosen
// by AWS) or given without a revision (the latest).
func ecsTaskDefinition(c ctx) (string, error) {
	family := ""
	derive := func(m tfplan.ResourceChange, attr string) (string, bool) {
		if m.Type == "aws_ecs_task_definition" {
			switch attr {
			case "arn", "id", "arn_without_revision", "family":
				if f, ok := m.Value(tfplan.OpCreate, "family"); ok {
					family = f
					return f, true
				}
				return "", false
			}
		}
		return c.derive(m, attr)
	}
	v, ok := c.p.Resolve(c.rc, c.op, "task_definition", kindChecked("task_definition", derive))
	if !ok {
		_, err := c.need("task_definition")
		return "", err
	}
	if err := policySafe("task_definition", v); err != nil {
		return "", err
	}
	base := fmt.Sprintf("arn:%s:ecs:%s:%s:task-definition/", c.t.Partition, c.t.Region, c.t.Account)
	if family != "" {
		return base + family + ":*", nil
	}
	if strings.HasPrefix(v, "arn:") {
		if !strings.HasPrefix(v, base) {
			return "", fmt.Errorf("task_definition %q isn't a task definition in this account and region", v)
		}
		v = strings.TrimPrefix(v, base)
	}
	if v == "" || strings.Contains(v, "/") {
		return "", fmt.Errorf("task_definition %q isn't a task definition", v)
	}
	if !strings.Contains(v, ":") {
		v += ":*" // the latest revision
	}
	return base + v, nil
}
