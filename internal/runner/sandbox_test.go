package runner

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSandboxCommandRunAs(t *testing.T) {
	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/home/runner",
		"GITHUB_TOKEN=ghs_secret",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN=req",
		"ACTIONS_ID_TOKEN_REQUEST_URL=https://example/token",
		"TF_VAR_name=x",
		"TF_IN_AUTOMATION=1",
		"HTTPS_PROXY=http://proxy:3128",
	}
	env = append(CleanEnv(env, "eu-west-1", &Creds{"AKID", "SECRETVALUE", "TOKENVALUE"}), "ARM_CLIENT_ID=abc")
	cmd, err := Sandbox{User: "tfrun"}.command([]string{"/bin/sh", "-c", "true"}, env, "/tmp/h")
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(cmd.Args, " ")
	for _, secret := range []string{"SECRETVALUE", "TOKENVALUE", "AKID"} {
		if strings.Contains(argv, secret) {
			t.Errorf("%s is on the command line, which every user can read: %s", secret, argv)
		}
	}
	if !strings.HasPrefix(argv, "sudo -n -u tfrun --preserve-env=") || !strings.HasSuffix(argv, " -- /usr/bin/env -u XDG_CONFIG_HOME -u XDG_CACHE_HOME -u XDG_DATA_HOME -u XDG_STATE_HOME -u XDG_RUNTIME_DIR HOME=/tmp/h /bin/sh -c true") {
		t.Errorf("argv: %s", argv)
	}
	var names []string
	for _, kv := range cmd.Env {
		k, _, _ := strings.Cut(kv, "=")
		names = append(names, k)
	}
	for _, want := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION", "AWS_CONFIG_FILE", "AWS_EC2_METADATA_DISABLED", "TF_VAR_name", "TF_IN_AUTOMATION", "HTTPS_PROXY", "ARM_CLIENT_ID", "ARM_USE_CLI"} {
		if !slices.Contains(names, want) {
			t.Errorf("%s not passed to Terraform", want)
		}
		if !strings.Contains(argv, want) {
			t.Errorf("%s not in --preserve-env", want)
		}
	}
	for _, bad := range []string{"GITHUB_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "PATH", "HOME"} {
		if slices.Contains(names, bad) {
			t.Errorf("%s passed to the other user", bad)
		}
	}
}

func TestSandboxCommandSameUser(t *testing.T) {
	env := []string{"PATH=/usr/bin", "GITHUB_TOKEN=x"}
	cmd, err := Sandbox{}.command([]string{"/bin/sh", "-c", "true"}, env, "")
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Path != "/bin/sh" || !slices.Equal(cmd.Env, env) {
		t.Errorf("same user should run the command directly with env as given: %v %v", cmd.Args, cmd.Env)
	}
}

func TestSandboxResolvesBinary(t *testing.T) {
	t.Setenv("PATH", "/bin:/usr/bin")
	cmd, err := Sandbox{User: "tfrun"}.command([]string{"sh", "-c", "true"}, nil, "/tmp/h")
	if err != nil {
		t.Fatal(err)
	}
	// sudo resets PATH, so the binary must be an absolute path.
	if i := slices.Index(cmd.Args, "HOME=/tmp/h"); i < 0 || !strings.HasPrefix(cmd.Args[i+1], "/") {
		t.Errorf("binary not absolute: %v", cmd.Args)
	}
}

func TestForUserDropsCredentialLikeTFVars(t *testing.T) {
	env := []string{"TF_TOKEN_app_terraform_io=secret", "TF_HTTP_PASSWORD=pw", "TF_HTTP_USERNAME=u", "TF_VAR_x=1", "TF_IN_AUTOMATION=1", "TF_TOKEN_example_com=tok2"}
	got := strings.Join(Sandbox{User: "tfrun"}.forUser(env), " ")
	for _, bad := range []string{"TF_TOKEN_app_terraform_io", "TF_HTTP_PASSWORD", "TF_HTTP_USERNAME"} {
		if strings.Contains(got, bad) {
			t.Errorf("%s passed on: %s", bad, got)
		}
	}
	if !strings.Contains(got, "TF_VAR_x=1") || !strings.Contains(got, "TF_IN_AUTOMATION=1") {
		t.Errorf("Terraform settings dropped: %s", got)
	}
	// Passed on when asked for by name.
	got = strings.Join(Sandbox{User: "tfrun", Pass: []string{"TF_TOKEN_example_com"}}.forUser(env), " ")
	if !strings.Contains(got, "TF_TOKEN_example_com=tok2") || strings.Contains(got, "TF_TOKEN_app_terraform_io") {
		t.Errorf("Pass: %s", got)
	}
}

func TestVetUser(t *testing.T) {
	cases := []struct {
		uid, shell string
		groups     []string
		ok         bool
	}{
		{"998", "/usr/sbin/nologin", []string{"tfrun"}, true},
		{"998", "/bin/false", nil, true},
		{"0", "/usr/sbin/nologin", nil, false},
		{"1000", "/bin/bash", []string{"runner"}, false},
		{"998", "/usr/sbin/nologin", []string{"tfrun", "sudo"}, false},
		{"998", "/usr/sbin/nologin", []string{"wheel"}, false},
		{"998", "/usr/sbin/nologin", []string{"admin"}, false},
		{"998", "/usr/sbin/nologin", []string{"docker"}, false},
	}
	for _, c := range cases {
		if err := vetUser("u", c.uid, c.shell, c.groups); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestStopAllLoopsUntilNoneLeft(t *testing.T) {
	lists, kills := 0, 0
	list := func() ([]int, error) {
		lists++
		if lists <= 3 {
			return []int{42}, nil
		}
		return nil, nil
	}
	kill := func([]int) error { kills++; return nil }
	if err := stopAll("tfrun", list, kill, 10, 0); err != nil {
		t.Fatal(err)
	}
	if kills != 3 {
		t.Errorf("kills = %d, want 3", kills)
	}
	forever := func() ([]int, error) { return []int{42}, nil }
	if err := stopAll("tfrun", forever, kill, 5, 0); err == nil || !strings.Contains(err.Error(), "tfrun") {
		t.Errorf("want an error when processes survive, got %v", err)
	}
}

// Two holders of the lock exclude each other. (That the file must be owned
// by root is tested in TestLockNeedsRootOwnedFile and the container check.)
func TestLockExcludes(t *testing.T) {
	defer func(f func(os.FileInfo) bool) { rootOwned = f }(rootOwned)
	rootOwned = func(os.FileInfo) bool { return true }
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "tfrun.lock"), nil, 0o644)
	unlock, err := lockUser(dir, "tfrun")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockUser(dir, "tfrun"); err == nil || !strings.Contains(err.Error(), "another") {
		t.Errorf("second lock: %v", err)
	}
	unlock()
	u2, err := lockUser(dir, "tfrun")
	if err != nil {
		t.Fatalf("after unlock: %v", err)
	}
	u2()
}

func TestNoSudoRights(t *testing.T) {
	for out, want := range map[string]bool{
		"User tfrun is not allowed to run sudo on runnervm.\n":                                    true,
		"Sorry, user tfrun may not run sudo on runnervm.\n":                                       true,
		"User tfrun may run the following commands on host:\n    (root) NOPASSWD: /usr/bin/tee\n": false,
		"sudo: a password is required\n":                                                          false,
		"Sorry, user runner may not run sudo on runnervm.\n":                                      false,
		"": false,
	} {
		if got := noSudoRights(out, "tfrun"); got != want {
			t.Errorf("%q: got %v", out, got)
		}
	}
}

func TestProcsOf(t *testing.T) {
	root := t.TempDir()
	write := func(pid, status string) {
		os.MkdirAll(filepath.Join(root, pid), 0o755)
		os.WriteFile(filepath.Join(root, pid, "status"), []byte(status), 0o644)
	}
	write("10", "Name:\tsh\nState:\tS (sleeping)\nUid:\t999\t999\t999\t999\n")
	write("11", "Name:\tbash\nState:\tR (running)\nUid:\t1000\t1000\t1000\t1000\n")
	write("12", "Name:\tz\nState:\tZ (zombie)\nUid:\t999\t999\t999\t999\n")
	write("13", "Name:\tsetuid\nState:\tS (sleeping)\nUid:\t1000\t999\t1000\t1000\n")
	os.MkdirAll(filepath.Join(root, "self"), 0o755)
	got, err := procsOf(999, root)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []int{10, 13}) {
		t.Errorf("got %v, want [10 13] (no zombies, any uid field)", got)
	}
}

func TestLockNeedsRootOwnedFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := lockUser(dir, "tfrun"); err == nil || !strings.Contains(err.Error(), "run-as-setup.sh") {
		t.Errorf("missing lock file: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "tfrun.lock"), nil, 0o644)
	// Owned by the test's user, not root.
	if _, err := lockUser(dir, "tfrun"); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("lock file not owned by root: %v", err)
	}
}
