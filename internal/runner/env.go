// Package runner starts Terraform with an environment that holds no
// credentials except the ones asplanned chose.
package runner

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Creds are short-lived AWS credentials.
type Creds struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// dropPrefixes are removed from the child's environment, so a provider can't
// find broader credentials: AWS keys, profiles, credential and config files,
// web identity token files, and the variables GitHub Actions uses to hand out
// OIDC tokens.
var dropPrefixes = []string{
	"AWS_",
	"ACTIONS_ID_TOKEN_REQUEST_",
	"ARM_",   // azurerm provider settings and credentials
	"AZURE_", // Azure SDK and CLI credentials and config
	"ASPLANNED_",
}

// emptyDir is an empty directory used as the Azure CLI config directory, so
// a provider can't use the caller's az login.
var emptyDir = func() string {
	d, err := os.MkdirTemp("", "asplanned-empty-")
	if err != nil {
		return "/nonexistent-asplanned"
	}
	return d
}()

// CleanEnv returns base without any credential variables, with region set,
// shared config and credential files disabled, and the given credentials (if
// any) added.
func CleanEnv(base []string, region string, c *Creds) []string {
	var out []string
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		drop := false
		for _, p := range dropPrefixes {
			if strings.HasPrefix(k, p) {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, kv)
		}
	}
	out = append(out,
		"AWS_CONFIG_FILE=/dev/null",
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null",
		"AWS_EC2_METADATA_DISABLED=true",
		"AZURE_CONFIG_DIR="+emptyDir,
		"ARM_USE_CLI=false",
		"ARM_USE_MSI=false",
	)
	if region != "" {
		out = append(out, "AWS_REGION="+region, "AWS_DEFAULT_REGION="+region)
	}
	if c != nil {
		out = append(out,
			"AWS_ACCESS_KEY_ID="+c.AccessKeyID,
			"AWS_SECRET_ACCESS_KEY="+c.SecretAccessKey,
			"AWS_SESSION_TOKEN="+c.SessionToken,
		)
	}
	return out
}

// MetadataReachable reports whether Terraform could reach the EC2 instance
// metadata service. With a user, it can be blocked for that user only, as
// scripts/run-as-setup.sh does, so asplanned's own view isn't enough.
func (s Sandbox) MetadataReachable() bool {
	return MetadataReachable() && (s.User == "" || !metadataBlocked(s.connect))
}

// metadataBlocked reports whether neither metadata address can be connected
// to. Any doubt counts as not blocked.
func metadataBlocked(connect func(url string) error) bool {
	for _, url := range []string{metadataBase + "/", "http://[fd00:ec2::254]/"} {
		var ee *exec.ExitError
		if !errors.As(connect(url), &ee) {
			return false // it answered, or curl or sudo isn't there
		}
		// curl: 7 couldn't connect, 28 timed out.
		if c := ee.ExitCode(); c != 7 && c != 28 {
			return false
		}
	}
	return true
}

// connect asks for the URL as the user. Any answer, even an HTTP error, is
// a success. -q ignores a .curlrc that the user may have been given.
func (s Sandbox) connect(url string) error {
	curl, err := exec.LookPath("curl")
	if err != nil {
		return err
	}
	return exec.Command("sudo", "-n", "-u", s.User, "--", curl, "-q", "-s", "-g", "-o", "/dev/null", "--noproxy", "*", "--max-time", "2", url).Run()
}

// MetadataReachable reports whether the EC2 instance metadata service answers.
// AWS_EC2_METADATA_DISABLED only stops SDKs that honour it; a malicious
// provider can ignore it, so metadata must be blocked at the network or host.
func MetadataReachable() bool { return metadataReachable(metadataBase) }

const metadataBase = "http://169.254.169.254"

// metadataReachable reports whether an AWS instance metadata service answers
// at base. Other clouds use the same address (GitHub's hosted runners run on
// Azure), so it checks for an AWS answer, not just an open port.
func metadataReachable(base string) bool {
	c := &http.Client{Timeout: 500 * time.Millisecond}
	// IMDSv2: a token request.
	req, _ := http.NewRequest(http.MethodPut, base+"/latest/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return true
		}
	}
	// IMDSv1: the credentials path, readable without a token.
	if resp, err := c.Get(base + "/latest/meta-data/iam/security-credentials/"); err == nil {
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	return false
}
