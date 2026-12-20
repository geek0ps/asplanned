//go:build !windows

package runner

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// rootOwned reports whether a file is owned by root and writable by no one
// else.
var rootOwned = func(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

// lockUser takes an exclusive lock on dir/USER.lock for as long as the
// process holds it. The file and dir must exist and be owned by root, so
// every asplanned run, whichever OS user starts it, uses the same lock and
// none can replace it.
func lockUser(dir, user string) (func(), error) {
	path := filepath.Join(dir, user+".lock")
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("--run-as %s: %s doesn't exist; create it with scripts/run-as-setup.sh %s (it is in /run, so again after a reboot)", user, path, user)
	}
	if err != nil {
		return nil, err
	}
	di, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !rootOwned(fi) || !rootOwned(di) {
		return nil, fmt.Errorf("--run-as %s: %s and its directory must be owned by root and writable only by root", user, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another asplanned run is using --run-as %s; runs can't share the user at the same time", user)
	}
	return func() { f.Close() }, nil
}
