package runner

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
)

// Sandbox says how asplanned starts Terraform: as its own OS user (User
// empty), or as another one through `sudo -n -u User`.
//
// On Linux a process can read the environment of every other process of the
// same user through /proc/PID/environ, so a provider running as asplanned's
// user could read the variables asplanned itself was started with (in GitHub
// Actions, the OIDC token request variables). Running Terraform as another
// user closes that: it gets only the environment asplanned chooses.
type Sandbox struct {
	User string
}

// forUserExact and forUserPrefixes are the variables Terraform gets when it
// runs as another user: the scoped credentials asplanned sets, Terraform's
// own settings, and proxy and locale settings. Everything else, including
// PATH and HOME, is left out.
var forUserExact = map[string]bool{
	"AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true, "AWS_SESSION_TOKEN": true,
	"AWS_REGION": true, "AWS_DEFAULT_REGION": true,
	"AWS_CONFIG_FILE": true, "AWS_SHARED_CREDENTIALS_FILE": true, "AWS_EC2_METADATA_DISABLED": true,
	"AZURE_CONFIG_DIR": true,
	"HTTP_PROXY":       true, "HTTPS_PROXY": true, "NO_PROXY": true,
	"http_proxy": true, "https_proxy": true, "no_proxy": true,
	"SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	"LANG": true, "LC_ALL": true, "TZ": true,
}

// ARM_ variables in the clean environment are only the ones asplanned sets
// for Azure: CleanEnv removes the caller's.
var forUserPrefixes = []string{"TF_", "ARM_"}

func forUser(env []string) []string {
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		keep := forUserExact[k]
		for _, p := range forUserPrefixes {
			keep = keep || strings.HasPrefix(k, p)
		}
		if keep {
			out = append(out, kv)
		}
	}
	return out
}

// command builds the command. With a user, the values travel in sudo's
// environment and are named in --preserve-env, never on the command line,
// which every user can read.
func (s Sandbox) command(args, env []string, home string) (*exec.Cmd, error) {
	if s.User == "" {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = env
		return cmd, nil
	}
	// sudo replaces PATH, so find the binary here.
	bin, err := exec.LookPath(args[0])
	if err != nil {
		return nil, err
	}
	if bin, err = filepath.Abs(bin); err != nil {
		return nil, err
	}
	env = forUser(env)
	names := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		names = append(names, k)
	}
	sort.Strings(names)
	argv := []string{"-n", "-u", s.User}
	if len(names) > 0 {
		argv = append(argv, "--preserve-env="+strings.Join(names, ","))
	}
	argv = append(argv, "--", "/usr/bin/env", "HOME="+home, bin)
	argv = append(argv, args[1:]...)
	cmd := exec.Command("sudo", argv...)
	cmd.Env = env
	return cmd, nil
}

// Check makes sure asplanned can switch to the user without a password, and
// that the user isn't asplanned's own.
func (s Sandbox) Check() error {
	if s.User == "" {
		return nil
	}
	u, err := user.Lookup(s.User)
	if err != nil {
		return fmt.Errorf("--run-as %s: %w", s.User, err)
	}
	if u.Uid == fmt.Sprint(os.Getuid()) {
		return fmt.Errorf("--run-as %s is asplanned's own user; use a separate user that can't read asplanned's processes", s.User)
	}
	if out, err := exec.Command("sudo", "-n", "-u", s.User, "true").CombinedOutput(); err != nil {
		return fmt.Errorf("--run-as %s: can't switch to the user with `sudo -n -u %s` (it needs passwordless sudo to that user, with SETENV unless the rule is ALL): %v: %s", s.User, s.User, err, bytes.TrimSpace(out))
	}
	return nil
}

// home makes a fresh, empty home directory owned by the user, so nothing one
// run leaves in it (such as a CLI config file) affects the next.
func (s Sandbox) home() (string, error) {
	out, err := exec.Command("sudo", "-n", "-u", s.User, "mktemp", "-d", "/tmp/asplanned-home.XXXXXX").Output()
	if err != nil {
		return "", fmt.Errorf("making a home directory for %s: %w", s.User, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// cleanup stops every process the user still has (a provider may have left
// one running with the credentials) and removes the home directory. The user
// must be dedicated to asplanned for this reason.
func (s Sandbox) cleanup(home string) {
	_ = exec.Command("sudo", "-n", "-u", s.User, "pkill", "-KILL", "-u", s.User).Run()
	if home != "" {
		_ = exec.Command("sudo", "-n", "-u", s.User, "rm", "-rf", home).Run()
	}
}

// start runs the command, with output to out and errb if given, else to
// asplanned's own streams.
func (s Sandbox) start(args, env []string, out, errb *bytes.Buffer) error {
	home := ""
	if s.User != "" {
		var err error
		if home, err = s.home(); err != nil {
			return err
		}
		defer s.cleanup(home)
	}
	cmd, err := s.command(args, env, home)
	if err != nil {
		return err
	}
	if out != nil {
		cmd.Stdout, cmd.Stderr = out, errb
	} else {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	}
	return cmd.Run()
}

// ShowJSON runs `<tf> show -json <planFile>` with no credentials at all.
// show loads provider schemas, which starts provider code, so it must not see
// the caller's credentials either, and runs as the sandbox user too.
func (s Sandbox) ShowJSON(tf, planFile, region string) ([]byte, error) {
	var out, errb bytes.Buffer
	if err := s.start([]string{tf, "show", "-json", planFile}, CleanEnv(os.Environ(), region, nil), &out, &errb); err != nil {
		return nil, fmt.Errorf("%s show -json %s: %v: %s", tf, planFile, err, errb.String())
	}
	return out.Bytes(), nil
}

// Run starts the command with a clean environment holding only creds and
// the extra variables (for Azure, the apply identity's settings). With a
// user, every process the user has left is stopped when it returns.
func (s Sandbox) Run(args []string, region string, c *Creds, extra ...string) error {
	return s.start(args, append(CleanEnv(os.Environ(), region, c), extra...), nil, nil)
}
