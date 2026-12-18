//go:build !windows

package main

// maybeRunAsWindowsService does nothing off Windows.
func maybeRunAsWindowsService() {}
