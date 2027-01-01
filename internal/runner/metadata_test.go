package runner

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"testing"
)

func TestMetadataBlocked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	exit := func(n int) error { return exec.Command("sh", "-c", fmt.Sprint("exit ", n)).Run() }
	for _, c := range []struct {
		name   string
		v4, v6 error
		want   bool
	}{
		{"both refused", exit(7), exit(7), true},
		{"both time out", exit(28), exit(28), true},
		{"IPv4 answers", nil, exit(7), false},
		{"IPv6 answers", exit(7), nil, false},
		{"sudo fails", exit(1), exit(1), false},
		{"another curl error", exit(7), exit(3), false},
		{"no curl", errors.New("not found"), errors.New("not found"), false},
	} {
		got := metadataBlocked(func(url string) error {
			if strings.Contains(url, "169.254.169.254") {
				return c.v4
			}
			return c.v6
		})
		if got != c.want {
			t.Errorf("%s: blocked = %v", c.name, got)
		}
	}
}

// TestMetadataLive runs in CI on a GitHub runner, after
// scripts/run-as-setup.sh blocked the metadata service for one user only.
func TestMetadataLive(t *testing.T) {
	name := os.Getenv("ASPLANNED_TEST_RUN_AS")
	if name == "" {
		t.Skip("set ASPLANNED_TEST_RUN_AS to the user scripts/run-as-setup.sh created")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if metadataBlocked(Sandbox{User: me.Username}.connect) {
		t.Fatal("the metadata service is blocked for this user too, so this test shows nothing")
	}
	s := Sandbox{User: name}
	if !metadataBlocked(s.connect) || s.MetadataReachable() {
		t.Errorf("the metadata service should be blocked for %s", name)
	}
	t.Logf("reachable for %s: %v, for %s: %v", me.Username, MetadataReachable(), name, s.MetadataReachable())
}
