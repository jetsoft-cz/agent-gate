//go:build !linux && !windows

package main

import "errors"

func serviceDo(*serviceOpts) error {
	return errors.New("services are supported on Linux (systemd) and Windows only; run `agent-gate serve` / `agent-gate runner` under your platform's service manager")
}
