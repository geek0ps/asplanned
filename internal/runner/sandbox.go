package runner

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

// Sandbox says how asplanned starts Terraform: as its own OS user (User
// empty), or as another one through `sudo -n -u User`.
//
// On Linux a process can read the environment of every other process of the
// same user through /proc/PID/environ, and the user's files, so a provider
// running as asplanned's user could read the variables asplanned was started
// with (in GitHub Actions, the OIDC token request variables) and its
// credential files. Running Terraform as another user closes that: it gets
// only the environment asplanned chooses.
type Sandbox struct {
	User string
	// Pass names more variables to pass on, such as a TF_TOKEN_* that a
	// private registry needs. Credential-like TF_ variables aren't passed
	// on otherwise.
	Pass []string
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

// tfSecret reports whether a TF_ variable holds credentials: registry and
// Terraform Cloud tokens, and the HTTP backend's login.
func tfSecret(k string) bool {
	return strings.HasPrefix(k, "TF_TOKEN_") || k == "TF_HTTP_PASSWORD" || k == "TF_HTTP_USERNAME"
}

func (s Sandbox) forUser(env []string) []string {
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		keep := forUserExact[k] || slices.Contains(s.Pass, k)
		for _, p := range forUserPrefixes {
			keep = keep || (strings.HasPrefix(k, p) && !tfSecret(k))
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
	env = s.forUser(env)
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

// privilegedGroups are groups that give root or a way to it.
var privilegedGroups = []string{"root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "libvirt", "disk"}

// noLogin are the shells a dedicated user may have.
var noLogin = []string{"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"}

// vetUser refuses users that aren't dedicated and unprivileged: root, users
// in groups that lead to root, and users with a login shell (a real
// person's account, whose files and processes Terraform would get).
func vetUser(name, uid, shell string, groups []string) error {
	if uid == "0" {
		return fmt.Errorf("--run-as %s is root", name)
	}
	for _, g := range groups {
		if slices.Contains(privilegedGroups, g) {
			return fmt.Errorf("--run-as %s is in the %s group, which leads to root; use a dedicated user with no privileges", name, g)
		}
	}
	if !slices.Contains(noLogin, shell) {
		return fmt.Errorf("--run-as %s has the login shell %q; use a dedicated user with no login shell (/usr/sbin/nologin), such as one scripts/run-as-setup.sh creates", name, shell)
	}
	return nil
}

// loginShell reads the user's shell from the passwd database.
func loginShell(name string) (string, error) {
	out, err := exec.Command("getent", "passwd", name).Output()
	if err != nil {
		b, rerr := os.ReadFile("/etc/passwd")
		if rerr != nil {
			return "", fmt.Errorf("reading %s's login shell: %w", name, err)
		}
		out = nil
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, name+":") {
				out = []byte(l)
			}
		}
	}
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(f) < 7 {
		return "", fmt.Errorf("reading %s's login shell: not in the passwd database", name)
	}
	return f[6], nil
}

// Check makes sure the user is a dedicated, unprivileged one other than
// asplanned's own, and that asplanned can switch to it without a password
// while it can't use sudo itself. Linux only.
func (s Sandbox) Check() error {
	if s.User == "" {
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("--run-as works on Linux only")
	}
	u, err := user.Lookup(s.User)
	if err != nil {
		return fmt.Errorf("--run-as %s: %w", s.User, err)
	}
	if u.Uid == fmt.Sprint(os.Getuid()) {
		return fmt.Errorf("--run-as %s is asplanned's own user; use a separate user that can't read asplanned's processes", s.User)
	}
	ids, err := u.GroupIds()
	if err != nil {
		return fmt.Errorf("--run-as %s: reading its groups: %w", s.User, err)
	}
	var groups []string
	for _, id := range ids {
		if g, err := user.LookupGroupId(id); err == nil {
			groups = append(groups, g.Name)
		}
	}
	shell, err := loginShell(s.User)
	if err != nil {
		return err
	}
	if err := vetUser(s.User, u.Uid, shell, groups); err != nil {
		return err
	}
	if out, err := exec.Command("sudo", "-n", "-u", s.User, "true").CombinedOutput(); err != nil {
		return fmt.Errorf("--run-as %s: can't switch to the user with `sudo -n -u %s` (it needs passwordless sudo to that user, with SETENV unless the rule is ALL): %v: %s", s.User, s.User, err, bytes.TrimSpace(out))
	}
	if exec.Command("sudo", "-n", "-u", s.User, "sudo", "-n", "true").Run() == nil {
		return fmt.Errorf("--run-as %s can use sudo; use a user with no sudo rights", s.User)
	}
	return nil
}

// Lock takes the run-as user for this run, so two runs can't share it at
// once (each would stop the other's processes, or see its credentials).
func (s Sandbox) Lock() (unlock func(), err error) {
	if s.User == "" {
		return func() {}, nil
	}
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("asplanned-%d", os.Getuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 || !ownedByMe(fi) {
		return nil, fmt.Errorf("%s isn't a directory only asplanned's user can use", dir)
	}
	return lockUser(dir, s.User)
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

// sudoAs runs a command as the user and returns its exit code.
func (s Sandbox) sudoAs(args ...string) (int, error) {
	err := exec.Command("sudo", append([]string{"-n", "-u", s.User}, args...)...).Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// stopAll kills the user's processes until none are left (a process may be
// forking), or fails. run runs a command as the user and returns its exit
// code.
func stopAll(user string, run func(args ...string) (int, error), tries int, pause time.Duration) error {
	for i := 0; i < tries; i++ {
		if code, err := run("pkill", "-KILL", "-u", user); err != nil || code > 1 {
			return fmt.Errorf("stopping %s's processes: pkill exit %d: %v", user, code, err)
		}
		code, err := run("pgrep", "-u", user)
		if err != nil || code > 1 {
			return fmt.Errorf("listing %s's processes: pgrep exit %d: %v", user, code, err)
		}
		if code == 1 {
			return nil // none left
		}
		time.Sleep(pause)
	}
	return fmt.Errorf("processes of %s survived %d rounds of kill -KILL; something may still hold the credentials", user, tries)
}

// stop kills every process the user has. The user must be dedicated to
// asplanned for this reason.
func (s Sandbox) stop() error {
	return stopAll(s.User, s.sudoAs, 50, 100*time.Millisecond)
}

// start runs the command, with output to out and errb if given, else to
// asplanned's own streams. With a user, the user must have no processes
// before it starts and has none left when it returns.
func (s Sandbox) start(args, env []string, out, errb *bytes.Buffer) (err error) {
	home := ""
	if s.User != "" {
		if err := s.stop(); err != nil {
			return err
		}
		if home, err = s.home(); err != nil {
			return err
		}
		defer func() {
			err = errors.Join(err, s.stop())
			_ = exec.Command("sudo", "-n", "-u", s.User, "rm", "-rf", home).Run()
		}()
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
// user, every process the user has left is stopped when it returns, and the
// run fails if any survive.
func (s Sandbox) Run(args []string, region string, c *Creds, extra ...string) error {
	return s.start(args, append(CleanEnv(os.Environ(), region, c), extra...), nil, nil)
}
