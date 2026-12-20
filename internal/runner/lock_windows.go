//go:build windows

package runner

import (
	"errors"
	"os"
)

var rootOwned = func(os.FileInfo) bool { return false }

func lockUser(string, string) (func(), error) {
	return nil, errors.New("--run-as works on Linux only")
}
