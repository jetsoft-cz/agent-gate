//go:build unix

package main

import (
	"fmt"
	"os"
	"syscall"
)

// ownerOf returns a prepare step for gate.WritePermit that gives the open
// permit to the owner of dir (the gate's service account owns state_dir):
// allow-passkey runs as root, and a root-owned 0600 permit could not be read –
// nor consumed – by the gate. It changes the open file (fchown) before the
// permit is moved into place, never a path: state_dir is writable by the
// service account, and a path there could be swapped for a symlink.
func ownerOf(dir string) func(*os.File) error {
	return func(f *os.File) error {
		if os.Geteuid() != 0 {
			return nil // not root: the file is the caller's, who owns the directory or could not write to it
		}
		fi, err := os.Stat(dir)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("cannot tell the owner of %s", dir)
		}
		return f.Chown(int(st.Uid), int(st.Gid))
	}
}
