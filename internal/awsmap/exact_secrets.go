package awsmap

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/geek0ps/asplanned/internal/tfplan"
)

// Secrets Manager secret values, policies and rotation, limited to the secret
// the plan names. A secret's ARN ends in six random characters, so a secret
// created in the same plan is matched by name-??????, as aws_secretsmanager_secret is.
func init() {
	register(map[string]mapper{
		"aws_secretsmanager_secret_version": {
			create: []string{"secretsmanager:PutSecretValue"},
			update: []string{"secretsmanager:UpdateSecretVersionStage", "secretsmanager:PutSecretValue"},
			delete: []string{"secretsmanager:UpdateSecretVersionStage"},
			arns:   secretARN("secret_id"),
			extra:  extras(secretValueRead, reads),
		},
		"aws_secretsmanager_secret_policy": {
			create: []string{"secretsmanager:PutResourcePolicy"},
			update: []string{"secretsmanager:PutResourcePolicy"},
			delete: []string{"secretsmanager:DeleteResourcePolicy"},
			arns:   secretARN("secret_arn"),
			extra:  reads,
		},
		"aws_secretsmanager_secret_rotation": {
			create: []string{"secretsmanager:RotateSecret"},
			update: []string{"secretsmanager:RotateSecret"},
			delete: []string{"secretsmanager:CancelRotateSecret"},
			arns:   secretARN("secret_id"),
			extra:  extras(rotationLambda, reads),
		},
	})
}

// secretARN resolves key, which is a secret's ARN or name, following a
// reference to a secret created in the same plan (whose id is its ARN).
func secretARN(key string) func(ctx) ([]string, error) {
	return func(c ctx) ([]string, error) {
		arns, _, err := secretRef(c, key)
		return arns, err
	}
}

// secretRef is secretARN, also saying whether the secret is created in this
// plan.
func secretRef(c ctx, key string) (arns []string, created bool, err error) {
	derive := func(m tfplan.ResourceChange, attr string) (string, bool) {
		if m.Type == "aws_secretsmanager_secret" && (attr == "id" || attr == "arn") {
			created = slices.Contains(m.Change.Actions, "create")
			if v, ok := m.Value(tfplan.OpCreate, "arn"); ok {
				return v, true
			}
			return m.Value(tfplan.OpCreate, "name") // made into an ARN pattern below
		}
		return c.derive(m, attr)
	}
	v, ok := c.p.Resolve(c.rc, c.op, key, kindChecked(key, derive))
	if !ok {
		_, err := c.need(key)
		return nil, false, err
	}
	if err := policySafe(key, v); err != nil {
		return nil, false, err
	}
	if strings.HasPrefix(v, "arn:") {
		if !strings.HasPrefix(v, "arn:"+c.t.Partition+":secretsmanager:") || !strings.Contains(v, ":secret:") {
			return nil, false, fmt.Errorf("%s %q isn't a Secrets Manager secret ARN", key, v)
		}
		// The API also takes a partial ARN, without the random suffix.
		if !fullSecretARN.MatchString(v) {
			return []string{v, v + "-??????"}, created, nil
		}
		return []string{v}, created, nil
	}
	return []string{fmt.Sprintf("arn:%s:secretsmanager:%s:%s:secret:%s-??????", c.t.Partition, c.t.Region, c.t.Account, v)}, created, nil
}

var fullSecretARN = regexp.MustCompile(`:secret:.+-[A-Za-z0-9]{6}$`)

// secretValueRead allows reading back the version this change writes or
// removes, as the provider does after writing it and while waiting for a
// deleted version to go. Secret values are never readable on any resource.
// For an existing version, only that version (secretsmanager:VersionId).
// A new version's id is chosen at apply, so reading it back is only allowed
// on a secret created in the same plan, which has no older values: on an
// existing secret it would also expose the current value.
func secretValueRead(c ctx) ([]Grant, error) {
	arns, created, err := secretRef(c, "secret_id")
	if err != nil {
		return nil, err
	}
	g := Grant{Actions: []string{"secretsmanager:GetSecretValue"}, Resources: arns}
	if c.op == tfplan.OpCreate {
		if !created {
			return nil, nil
		}
		return []Grant{g}, nil
	}
	id, ok := c.rc.Value(tfplan.OpDelete, "version_id")
	if !ok {
		return nil, nil
	}
	if err := policySafe("version_id", id); err != nil {
		return nil, err
	}
	g.Condition = map[string]map[string][]string{"StringEquals": {"secretsmanager:VersionId": {id}}}
	return []Grant{g}, nil
}

// rotationLambda allows invoking the rotation function, which RotateSecret
// checks the caller can do.
func rotationLambda(c ctx) ([]Grant, error) {
	if c.op == tfplan.OpDelete {
		return nil, nil
	}
	if v, set := c.rc.Change.After["rotation_lambda_arn"]; (!set || v == nil || v == "") && c.rc.Change.AfterUnknown["rotation_lambda_arn"] != true {
		return nil, nil
	}
	fn, err := lambdaFn("rotation_lambda_arn", "")(c)
	if err != nil {
		return nil, err
	}
	return []Grant{{Actions: []string{"lambda:InvokeFunction"}, Resources: fn}}, nil
}
