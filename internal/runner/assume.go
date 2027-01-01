package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

// Assumer gets credentials for the apply role.
type Assumer interface {
	// Scoped returns credentials limited by an inline session policy and/or
	// managed policy ARNs.
	Scoped(ctx context.Context, policy string, policyARNs []string, d time.Duration) (*Creds, error)
	// Base returns a config for asplanned's own calls (creating and deleting
	// temporary policies). These credentials are never given to Terraform.
	Base(ctx context.Context) (aws.Config, error)
}

// FromRole assumes the role using the caller's current credentials
// (environment, profile, or credentials an OIDC step already set up).
type FromRole struct {
	Role, Region, RunID string
}

func (a FromRole) Base(ctx context.Context) (aws.Config, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(a.Region))
	if err != nil {
		return cfg, fmt.Errorf("loading AWS credentials: %w", err)
	}
	return cfg, nil
}

func (a FromRole) Scoped(ctx context.Context, policy string, policyARNs []string, d time.Duration) (*Creds, error) {
	cfg, err := a.Base(ctx)
	if err != nil {
		return nil, err
	}
	client := sts.NewFromConfig(cfg)
	return retryPropagation(ctx, len(policyARNs) > 0, func() (*ststypes.Credentials, error) {
		out, err := client.AssumeRole(ctx, &sts.AssumeRoleInput{
			RoleArn:         aws.String(a.Role),
			RoleSessionName: aws.String("asplanned-" + a.RunID),
			Policy:          optional(policy),
			PolicyArns:      descriptors(policyARNs),
			DurationSeconds: aws.Int32(int32(d.Seconds())),
		})
		if err != nil {
			return nil, fmt.Errorf("assuming %s with the plan's session policy: %w", a.Role, err)
		}
		return out.Credentials, nil
	})
}

// TokenSource returns an OIDC token for AWS STS.
type TokenSource func(ctx context.Context) (string, error)

// FromWebIdentity assumes the role directly with an OIDC token, so no other
// AWS credentials are needed.
type FromWebIdentity struct {
	Role, Region, RunID string
	Token               TokenSource
	Endpoint            string // tests only: STS endpoint override
}

func (a FromWebIdentity) assume(ctx context.Context, policy string, policyARNs []string, d time.Duration) (*ststypes.Credentials, error) {
	tok, err := a.Token(ctx)
	if err != nil {
		return nil, err
	}
	// AssumeRoleWithWebIdentity needs no AWS credentials.
	opts := sts.Options{Region: a.Region, Credentials: aws.AnonymousCredentials{}}
	if a.Endpoint != "" {
		opts.BaseEndpoint = aws.String(a.Endpoint)
	}
	client := sts.New(opts)
	out, err := client.AssumeRoleWithWebIdentity(ctx, &sts.AssumeRoleWithWebIdentityInput{
		RoleArn:          aws.String(a.Role),
		RoleSessionName:  aws.String("asplanned-" + a.RunID),
		WebIdentityToken: aws.String(tok),
		Policy:           optional(policy),
		PolicyArns:       descriptors(policyARNs),
		DurationSeconds:  aws.Int32(int32(d.Seconds())),
	})
	if err != nil {
		return nil, fmt.Errorf("assuming %s with the OIDC token: %w", a.Role, err)
	}
	return out.Credentials, nil
}

func (a FromWebIdentity) Base(ctx context.Context) (aws.Config, error) {
	c, err := a.assume(ctx, "", nil, 15*time.Minute)
	if err != nil {
		return aws.Config{}, err
	}
	return aws.Config{Region: a.Region, Credentials: credentials.NewStaticCredentialsProvider(
		aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey), aws.ToString(c.SessionToken))}, nil
}

func (a FromWebIdentity) Scoped(ctx context.Context, policy string, policyARNs []string, d time.Duration) (*Creds, error) {
	return retryPropagation(ctx, len(policyARNs) > 0, func() (*ststypes.Credentials, error) {
		return a.assume(ctx, policy, policyARNs, d)
	})
}

// FileToken reads the token from a file each time, so a platform that
// refreshes the file (such as EKS or GitLab) keeps working.
func FileToken(path string) TokenSource {
	return func(context.Context) (string, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("reading OIDC token: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
}

// GitHubToken asks GitHub Actions for an OIDC token with audience
// sts.amazonaws.com. The job needs `permissions: id-token: write`.
func GitHubToken() TokenSource { return GitHubTokenFor("sts.amazonaws.com") }

// GitHubTokenFor asks GitHub Actions for an OIDC token with this audience.
func GitHubTokenFor(audience string) TokenSource {
	return func(ctx context.Context) (string, error) {
		reqURL, reqTok := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
		if reqURL == "" || reqTok == "" {
			return "", errors.New("--github-oidc: no GitHub OIDC token available; run in GitHub Actions with `permissions: id-token: write`")
		}
		u, err := url.Parse(reqURL)
		if err != nil {
			return "", err
		}
		q := u.Query()
		q.Set("audience", audience)
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+reqTok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", fmt.Errorf("requesting GitHub OIDC token: %w", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("requesting GitHub OIDC token: HTTP %d", resp.StatusCode)
		}
		var v struct {
			Value string `json:"value"`
		}
		if err := json.Unmarshal(body, &v); err != nil || v.Value == "" {
			return "", errors.New("requesting GitHub OIDC token: no token in the response")
		}
		return v.Value, nil
	}
}

// retryPropagation retries for up to a minute while STS says a new managed
// policy doesn't exist yet (IAM takes a few seconds to make it usable).
func retryPropagation(ctx context.Context, managed bool, call func() (*ststypes.Credentials, error)) (*Creds, error) {
	deadline := time.Now().Add(time.Minute)
	for {
		c, err := call()
		if err == nil {
			return &Creds{aws.ToString(c.AccessKeyId), aws.ToString(c.SecretAccessKey), aws.ToString(c.SessionToken)}, nil
		}
		if !managed || !strings.Contains(err.Error(), "does not match an existing") || time.Now().After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(err, ctx.Err())
		case <-time.After(3 * time.Second):
		}
	}
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return aws.String(s)
}

func descriptors(arns []string) []ststypes.PolicyDescriptorType {
	var out []ststypes.PolicyDescriptorType
	for _, a := range arns {
		out = append(out, ststypes.PolicyDescriptorType{Arn: aws.String(a)})
	}
	return out
}

// CallerAccount returns the partition and account of the current AWS
// credentials, from sts:GetCallerIdentity, which needs no permissions.
func CallerAccount(ctx context.Context, region string) (partition, account string, err error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return "", "", fmt.Errorf("loading AWS credentials: %w", err)
	}
	out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", "", err
	}
	parts := strings.SplitN(aws.ToString(out.Arn), ":", 3)
	if len(parts) != 3 || aws.ToString(out.Account) == "" {
		return "", "", errors.New("AWS returned no account")
	}
	return parts[1], aws.ToString(out.Account), nil
}
