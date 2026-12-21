//go:build !unix

package main

import "os"

// ownerOf does nothing outside Unix: on Windows the permit inherits the ACL
// of state_dir, which the gate's service account can read.
func ownerOf(string) func(*os.File) error { return nil }
