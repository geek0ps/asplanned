//go:build !windows

package runner

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

// isTerminal reports whether f is a terminal. /dev/null is a character
// device too.
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(fi, null)
}

// runGroup runs the command in a process group of its own and, when it
// exits, kills whatever it left running there. A process can leave the
// group, so this only tidies up: revoking the credentials is what stops one
// that did.
//
// If the command reads from a terminal it stays in asplanned's group, since
// the terminal stops background groups that read from it, and nothing is
// killed: asplanned and the shell's other commands are in that group too.
func runGroup(cmd *exec.Cmd) error {
	if f, ok := cmd.Stdin.(*os.File); ok && isTerminal(f) {
		return cmd.Run()
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Signals sent to asplanned's group no longer reach the command. Pass
	// them on as SIGINT, which Terraform treats like SIGTERM and which its
	// providers ignore, so it can save the state and stop.
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	if !signal.Ignored(syscall.SIGHUP) { // as under nohup
		signal.Notify(sig, syscall.SIGHUP)
	}
	defer signal.Stop(sig)
	if err := cmd.Start(); err != nil {
		return err
	}
	group := -cmd.Process.Pid
	exited := make(chan struct{})
	passed := make(chan struct{})
	go func() {
		defer close(passed)
		for {
			select {
			case <-exited:
				return
			case <-sig:
				_ = syscall.Kill(group, syscall.SIGINT)
			}
		}
	}()
	err := cmd.Wait()
	close(exited)
	<-passed
	for i := 0; i < 50 && syscall.Kill(group, syscall.SIGKILL) == nil; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	return err
}
