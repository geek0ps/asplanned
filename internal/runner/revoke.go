package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// ProbeAction is allowed in its own statement at the start of the first
// session policy, so asplanned can tell when the session is usable (it must
// succeed) and when it has been revoked (IAM refuses it once the policies
// are deleted; the policy holding it is deleted last). It reads only the
// account alias.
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

// WaitUsable waits until the probe succeeds with credentials whose session
// uses new managed policies. STS hands out the session as soon as the
// policies exist, but IAM can take some seconds more to apply them. The
// probe must work before the run, or WaitRevoked couldn't tell a revoked
// session from a role that never allowed it.
func WaitUsable(ctx context.Context, region string, c *Creds) error {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyID, c.SecretAccessKey, c.SessionToken)))
	if err != nil {
		return err
	}
	return waitUsable(ctx, iam.NewFromConfig(cfg), 2*time.Second, time.Minute)
}

func waitUsable(ctx context.Context, c aliasLister, every, max time.Duration) error {
	start := time.Now()
	for {
		_, err := c.ListAccountAliases(ctx, &iam.ListAccountAliasesInput{})
		if err == nil {
			return nil
		}
		if time.Since(start) > max {
			return fmt.Errorf("the scoped credentials can't call %s after %s; the apply role must allow it (asplanned uses it to check the session is revoked): %w", ProbeAction, max, err)
		}
		if err := sleep(ctx, every); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// Revoker revokes the session once, from the end of the run or from a
// signal, whichever comes first.
type Revoker struct {
	once sync.Once
	err  error
	del  func(context.Context) error
}

// NewRevoker returns a Revoker that calls del (deleting the policies).
func NewRevoker(del func(context.Context) error) *Revoker { return &Revoker{del: del} }

// Revoke runs del the first time and returns its result every time.
func (r *Revoker) Revoke() error {
	r.once.Do(func() { r.err = r.del(context.Background()) })
	return r.err
}

// OnSignals revokes when asked to stop, without waiting for the command:
// the runner may kill asplanned before a command that ignores signals has
// exited. After the first signal it gives the command grace to stop on its
// own; a second signal revokes at once. stop ends the watch.
func (r *Revoker) OnSignals(sig <-chan os.Signal, grace time.Duration, say func(string)) (stop func()) {
	done := make(chan struct{})
	go func() {
		var timer <-chan time.Time
		for {
			select {
			case <-done:
				return
			case s := <-sig:
				if timer == nil {
					say(fmt.Sprintf("%v: revoking the scoped credentials in %s, whether or not Terraform has stopped (again to revoke now)", s, grace))
					timer = time.After(grace)
					continue
				}
				say(fmt.Sprintf("%v again: revoking the scoped credentials now", s))
			case <-timer:
			}
			if err := r.Revoke(); err != nil {
				say(err.Error())
			} else {
				say("scoped credentials revoked")
			}
			return
		}
	}()
	return sync.OnceFunc(func() { close(done) })
}
