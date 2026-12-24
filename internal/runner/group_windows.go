//go:build windows

package runner

import "os/exec"

// runGroup runs the command. Windows has no process groups to kill.
func runGroup(cmd *exec.Cmd) error { return cmd.Run() }
