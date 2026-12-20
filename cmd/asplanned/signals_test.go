//go:build !windows

package main

import (
	"context"
	"syscall"
	"testing"
	"time"
)

// Both exec paths (AWS and Azure) revoke on SIGTERM as well as Ctrl-C,
// without waiting for the command: two signals revoke at once.
func TestRevokeOnSIGTERM(t *testing.T) {
	called := make(chan struct{}, 1)
	rv, stop := revokeOnSignals(func(context.Context) error { called <- struct{}{}; return nil })
	defer stop()
	syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
	time.Sleep(50 * time.Millisecond)
	syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("not revoked on SIGTERM")
	}
	if rv.Revoke() != nil {
		t.Error("revoke error")
	}
}
