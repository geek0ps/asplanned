package runner

import (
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
	if !strings.HasPrefix(argv, "sudo -n -u tfrun --preserve-env=") || !strings.HasSuffix(argv, " -- /usr/bin/env HOME=/tmp/h /bin/sh -c true") {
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
