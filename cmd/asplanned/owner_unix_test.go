//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func statT(t *testing.T, p string) *syscall.Stat_t {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t)
}

func uidOf(t *testing.T, p string) string { return fmt.Sprint(statT(t, p).Uid) }
func gidOf(t *testing.T, p string) string { return fmt.Sprint(statT(t, p).Gid) }

func TestCanChange(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stat := func(p string, m os.FileMode) os.FileInfo {
		if err := os.Chmod(p, m); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	const other = "4294967"
	if !canChange(stat(f, 0o400), uidOf(t, f), nil) {
		t.Error("the owner can always change it")
	}
	if canChange(stat(f, 0o644), other, nil) {
		t.Error("0644 isn't writable by others")
	}
	if !canChange(stat(f, 0o666), other, nil) {
		t.Error("0666 is writable by others")
	}
	if !canChange(stat(f, 0o664), other, []string{gidOf(t, f)}) || canChange(stat(f, 0o664), other, []string{other}) {
		t.Error("0664 is writable by its group only")
	}
	if !canChange(stat(dir, 0o777), other, nil) || canChange(stat(dir, 0o777|os.ModeSticky), other, nil) {
		t.Error("a world-writable directory counts unless it's sticky")
	}
}
