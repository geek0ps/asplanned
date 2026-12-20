//go:build windows

package runner

import (
	"errors"
	"os"
)

func lockUser(string, string) (func(), error) {
	return nil, errors.New("--run-as works on Linux only")
}

func ownedByMe(os.FileInfo) bool { return false }
