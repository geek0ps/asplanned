//go:build windows

package main

import "os"

// canChange is only used with --run-as, which is Linux only.
func canChange(os.FileInfo, string, []string) bool { return true }
