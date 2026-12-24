//go:build !windows

package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// waitFile returns what the command wrote to path.
func waitFile(t *testing.T, path string) string {
	t.Helper()
	for i := 0; i < 200; i++ {
		if b, err := os.ReadFile(path); err == nil && strings.HasSuffix(string(b), "\n") {
			return strings.TrimSpace(string(b))
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("nothing in %s", path)
	return ""
}

// A provider can leave a process behind that acts after Terraform exits.
func TestRunKillsWhatTheCommandLeaves(t *testing.T) {
	f := filepath.Join(t.TempDir(), "pid")
	if err := runGroup(exec.Command("sh", "-c", "sleep 60 & echo $! > "+f)); err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(waitFile(t, f))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if syscall.Kill(pid, 0) != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	syscall.Kill(pid, syscall.SIGKILL)
	t.Error("the background process is still running")
}

// The command is in its own process group, so asplanned passes signals on,
// as SIGINT, and the command can stop cleanly.
func TestRunPassesSignalsOn(t *testing.T) {
	for _, s := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		f := filepath.Join(t.TempDir(), "ready")
		done := make(chan error, 1)
		go func() {
			done <- runGroup(exec.Command("sh", "-c", "trap 'exit 7' INT; echo up > "+f+"; while :; do sleep 0.05; done"))
		}()
		waitFile(t, f)
		syscall.Kill(syscall.Getpid(), s)
		select {
		case err := <-done:
			if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 7 {
				t.Errorf("%v: got %v, want exit 7", s, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%v didn't reach the command", s)
		}
	}
}

func TestDevNullIsNotATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Error("/dev/null taken for a terminal")
	}
}
