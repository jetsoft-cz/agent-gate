//go:build linux

package main

import "golang.org/x/sys/unix"

// lockMemory keeps all current and future pages in RAM, so unlocked secrets
// are never written to swap.
func lockMemory() error {
	return unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE)
}
