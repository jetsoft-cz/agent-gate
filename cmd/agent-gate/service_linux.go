//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// serviceDo is `agent-gate service <action>` on Linux: systemd.
// (Written without a systemd to run it on: the unit text is tested, the
// commands are not.)
func serviceDo(o *serviceOpts) error {
	switch o.Action {
	case "install":
		return installSystemd(o)
	case "uninstall":
		return uninstallSystemd(o)
	case "start", "stop":
		needRoot()
		return systemctl(o.Action, o.Name+".service")
	case "status":
		return statusSystemd(o)
	}
	return fmt.Errorf("%q is not a command of this platform", o.Action)
}

func needRoot() {
	if os.Geteuid() != 0 {
		fail(1, "this needs root: run it with sudo")
	}
}

func systemctl(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func installSystemd(o *serviceOpts) error {
	if os.Geteuid() != 0 {
		return errors.New("installing a service needs root: run it with sudo")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	plan, err := planLinux(o, exe)
	if err != nil {
		return err
	}
	if _, err := os.Stat(plan.UnitPath); err == nil {
		return fmt.Errorf("%s exists: run `agent-gate service uninstall --mode %s --name %s` first", plan.UnitPath, o.Mode, o.Name)
	}
	if plan.EnvFilePath != "" {
		if _, err := os.Stat(plan.EnvFilePath); err == nil {
			return fmt.Errorf("%s exists: edit it there instead of --env, or remove it", plan.EnvFilePath)
		}
	}
	if o.Mode == modeRunner {
		if _, err := os.Stat(o.Config); err != nil {
			return fmt.Errorf("the runner's configuration: %w", err)
		}
	}
	if _, err := user.Lookup(plan.User); err != nil {
		out, err := exec.Command("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", plan.User).CombinedOutput()
		if err != nil {
			return fmt.Errorf("creating the user %s: %v: %s", plan.User, err, strings.TrimSpace(string(out)))
		}
		fmt.Printf("created the system user %s\n", plan.User)
	}
	u, err := user.Lookup(plan.User)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := os.MkdirAll(plan.Data, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(plan.Data, 0o700); err != nil {
		return err
	}
	if err := os.Chown(plan.Data, uid, gid); err != nil {
		return err
	}
	if plan.CopyConfig {
		if err := copyFile(o.Config, plan.ConfigDest, 0o600, uid, gid); err != nil {
			return err
		}
		fmt.Printf("copied %s to %s: the runner's key and status are kept beside it\n", o.Config, plan.ConfigDest)
	}
	if plan.EnvFilePath != "" {
		if err := os.MkdirAll(filepath.Dir(plan.EnvFilePath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(plan.EnvFilePath, []byte(plan.EnvFile), 0o600); err != nil {
			return err
		}
	}
	if err := os.WriteFile(plan.UnitPath, []byte(plan.Unit), 0o644); err != nil {
		return err
	}
	for _, w := range plan.Warnings {
		fmt.Println("warning:", w)
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	if o.NoStart {
		err = systemctl("enable", o.Name+".service")
	} else {
		err = systemctl("enable", "--now", o.Name+".service")
	}
	if err != nil {
		return err
	}
	fmt.Printf("installed %s (user %s, data %s)\n", plan.UnitPath, plan.User, plan.Data)
	return nil
}

func copyFile(src, dst string, mode os.FileMode, uid, gid int) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chown(dst, uid, gid)
}

func uninstallSystemd(o *serviceOpts) error {
	needRoot()
	unit := linuxUnitDir + "/" + o.Name + ".service"
	if _, err := os.Stat(unit); err != nil {
		return fmt.Errorf("%s: %w", unit, err)
	}
	_ = systemctl("disable", "--now", o.Name+".service")
	if err := os.Remove(unit); err != nil {
		return err
	}
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	fmt.Printf("removed %s; the data directory %s, the user and any /etc/agent-gate/%s.env are left (they hold the state)\n", unit, o.Data, o.Name)
	return nil
}

func statusSystemd(o *serviceOpts) error {
	cmd := exec.Command("systemctl", "status", "--no-pager", o.Name+".service")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	_ = cmd.Run() // a stopped service exits non-zero
	if o.Mode == modeRunner {
		return printRunnerStatus(o.Config)
	}
	return nil
}
