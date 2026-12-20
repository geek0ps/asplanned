//go:build !windows

package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockUser takes an exclusive lock on dir/runas-USER.lock for as long as the
// process holds it.
func lockUser(dir, user string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "runas-"+user+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another asplanned run is using --run-as %s; runs can't share the user at the same time", user)
	}
	return func() { f.Close() }, nil
}

func ownedByMe(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}
