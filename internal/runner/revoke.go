package runner

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// ProbeAction is added to every session's reads so asplanned can tell when
// the session has been revoked: once the temporary managed policies are
// deleted, IAM denies it. It reads only the account alias.
const ProbeAction = "iam:ListAccountAliases"

type aliasLister interface {
	ListAccountAliases(context.Context, *iam.ListAccountAliasesInput, ...func(*iam.Options)) (*iam.ListAccountAliasesOutput, error)
}

// WaitRevoked waits until IAM denies the scoped credentials, after their
// managed session policies were deleted, and returns how long that took. In
// testing (eu-west-1) it took 6 to 13 seconds.
func WaitRevoked(ctx context.Context, region string, c *Creds) (time.Duration, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	if err != nil {
		return 0, err
	}
	return waitRevoked(ctx, iam.NewFromConfig(cfg), 2*time.Second, 2*time.Minute)
}

func waitRevoked(ctx context.Context, c aliasLister, every, max time.Duration) (time.Duration, error) {
	start := time.Now()
	for {
		_, err := c.ListAccountAliases(ctx, &iam.ListAccountAliasesInput{})
		if err != nil && revokedError(err) {
			return time.Since(start), nil
		}
		if time.Since(start) > max {
			return 0, fmt.Errorf("the scoped credentials still work %s after their policies were deleted (last result: %v); they expire with the session", max, err)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(every):
		}
	}
}

// revokedError reports whether err means the credentials can no longer be
// used for the probe.
func revokedError(err error) bool {
	var ae smithy.APIError
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.ErrorCode() {
	case "AccessDenied", "AccessDeniedException", "ExpiredToken", "InvalidClientTokenId":
		return true
	}
	return false
}

// Marker makes two calls with the scoped credentials after Terraform exits:
// sts:GetCallerIdentity, which CloudTrail logs in the region, and the probe,
// which it logs in us-east-1 with the other IAM events. The events check
// waits for both, so it knows the run's events have been delivered.
func Marker(ctx context.Context, region string, c *Creds) error {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	if err != nil {
		return err
	}
	_, err = sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	_, err2 := iam.NewFromConfig(cfg).ListAccountAliases(ctx, &iam.ListAccountAliasesInput{})
	return errors.Join(err, err2)
}
