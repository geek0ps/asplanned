//go:build !windows

package main

import (
	"fmt"
	"os"
	"slices"
	"syscall"
)

// canChange reports whether a user could change the file, or replace what is
// in the directory. In a sticky directory such as /tmp, only a file's owner
// can replace it, and the file itself is checked too.
func canChange(fi os.FileInfo, uid string, gids []string) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || fmt.Sprint(st.Uid) == uid {
		return true
	}
	if fi.IsDir() && fi.Mode()&os.ModeSticky != 0 {
		return false
	}
	perm := fi.Mode().Perm()
	return perm&0o002 != 0 || (perm&0o020 != 0 && slices.Contains(gids, fmt.Sprint(st.Gid)))
}
