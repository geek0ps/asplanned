package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// ManagedPath is the IAM path asplanned's temporary policies use. Every exec
// run uses them: deleting them when Terraform exits revokes the scoped
// session. The identity running asplanned needs iam:CreatePolicy,
// iam:TagPolicy and iam:DeletePolicy on arn:aws:iam::ACCOUNT:policy/asplanned/*.
const ManagedPath = "/asplanned/"

// TempPolicies are managed policies created for one run.
type TempPolicies struct {
	base func(context.Context) (aws.Config, error)
	ARNs []string
}

// CreateTempPolicies creates one managed policy per document, named after the
// run, using base for credentials. Call Delete when the run ends.
func CreateTempPolicies(ctx context.Context, base func(context.Context) (aws.Config, error), runID string, docs []any) (*TempPolicies, error) {
	tp := &TempPolicies{base: base}
	cfg, err := base(ctx)
	if err != nil {
		return tp, err
	}
	client := iam.NewFromConfig(cfg)
	for i, d := range docs {
		b, err := json.Marshal(d)
		if err != nil {
			return tp, err
		}
		out, err := client.CreatePolicy(ctx, &iam.CreatePolicyInput{
			PolicyName:     aws.String(fmt.Sprintf("asplanned-%s-%d", runID, i+1)),
			Path:           aws.String(ManagedPath),
			PolicyDocument: aws.String(string(b)),
			Description:    aws.String("Temporary asplanned session policy for one apply; safe to delete"),
			Tags:           []iamtypes.Tag{{Key: aws.String("asplanned-run"), Value: aws.String(runID)}},
		})
		if err != nil {
			return tp, fmt.Errorf("creating temporary policy %d of %d (asplanned needs iam:CreatePolicy on policy%s*): %w", i+1, len(docs), ManagedPath, err)
		}
		tp.ARNs = append(tp.ARNs, aws.ToString(out.Policy.Arn))
	}
	return tp, nil
}

// Delete removes the temporary policies with fresh base credentials (the run
// may have outlasted the ones used to create them). It keeps going after
// errors and returns the first one. Leftover policies grant nothing on their
// own, since nothing is attached to them.
func (tp *TempPolicies) Delete(ctx context.Context) error {
	if tp == nil || len(tp.ARNs) == 0 {
		return nil
	}
	cfg, err := tp.base(ctx)
	if err != nil {
		return fmt.Errorf("deleting temporary policies %v: %w", tp.ARNs, err)
	}
	client := iam.NewFromConfig(cfg)
	var first error
	for _, a := range tp.ARNs {
		if _, err := client.DeletePolicy(ctx, &iam.DeletePolicyInput{PolicyArn: aws.String(a)}); err != nil && first == nil {
			first = fmt.Errorf("deleting temporary policy %s: %w", a, err)
		}
	}
	return first
}

// Recheck deletes the policies again at the end of the run. A process left
// running with the scoped credentials, or anyone allowed to, could re-create
// a policy with the same name, which would give the session its access back.
// It returns an error naming any policy it found and deleted again.
func (tp *TempPolicies) Recheck(ctx context.Context) error {
	if tp == nil || len(tp.ARNs) == 0 {
		return nil
	}
	cfg, err := tp.base(ctx)
	if err != nil {
		return fmt.Errorf("checking the temporary policies are still deleted: %w", err)
	}
	client := iam.NewFromConfig(cfg)
	var errs []error
	for _, a := range tp.ARNs {
		_, err := client.DeletePolicy(ctx, &iam.DeletePolicyInput{PolicyArn: aws.String(a)})
		var nse *iamtypes.NoSuchEntityException
		switch {
		case errors.As(err, &nse):
		case err == nil:
			errs = append(errs, fmt.Errorf("temporary policy %s existed again after it was deleted, which gives the scoped session access again; it is deleted now. Check CloudTrail for who created it", a))
		default:
			errs = append(errs, fmt.Errorf("checking temporary policy %s is still deleted: %w", a, err))
		}
	}
	return errors.Join(errs...)
}

// IAMClient returns an IAM client that uses the scoped credentials. The
// post-apply check uses it, so it runs with the same limited access.
func IAMClient(ctx context.Context, region string, c *Creds) (*iam.Client, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	if err != nil {
		return nil, err
	}
	return iam.NewFromConfig(cfg), nil
}

// WaitUsable waits until credentials whose session uses new managed policies
// can make calls. STS hands out the session as soon as the policies exist,
// but IAM can take some seconds more to apply them, and until then every call
// is denied. The session policy always allows sts:GetCallerIdentity, so that
// is the probe.
func WaitUsable(ctx context.Context, region string, c *Creds) error {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	if err != nil {
		return err
	}
	client := sts.NewFromConfig(cfg)
	deadline := time.Now().Add(time.Minute)
	for {
		_, err := client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the scoped credentials still can't be used after a minute: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
