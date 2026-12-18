//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// Windows service: the binary speaks the service control protocol itself
// (no wrapper). `service install` registers `agent-gate.exe service run …`;
// the SCM starts that, and serviceRun hands the gate or the runner to a
// handler that maps Stop / Shutdown to the context both already end on.
//
// Written and unit-tested here; install / start / stop need an elevated
// prompt and were exercised only where the report says so.

const (
	eventSource = "agent-gate"
	logMaxSize  = 8 << 20
	logKeep     = 3
	svcStopWait = 30 * time.Second
)

// SIDs: Administrators, SYSTEM.
const (
	sidAdministrators = "S-1-5-32-544"
	sidSystem         = "S-1-5-18"
)

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func needElevation() error {
	if !isElevated() {
		return errors.New("this needs an elevated prompt: run it from \"Run as administrator\" (PowerShell or cmd)")
	}
	return nil
}

func serviceDo(o *serviceOpts) error {
	switch o.Action {
	case "install":
		return installWindows(o)
	case "uninstall":
		return uninstallWindows(o)
	case "start":
		return startWindows(o)
	case "stop":
		return stopWindows(o)
	case "status":
		return statusWindows(o)
	case "run":
		serviceRun(o)
		return nil
	}
	return fmt.Errorf("unknown command %q", o.Action)
}

// virtualAccount is the default service account. Why not LocalService: that
// identity is shared by every service that uses it, so the data directory
// could not be closed to the others; a virtual account NT SERVICE\<name> is
// this service's own identity, needs no password, is created with the
// service and can be named in an ACL. LocalSystem is never the default.
func virtualAccount(name string) string { return `NT SERVICE\` + name }

// serviceCommandLine is what the SCM runs (exe is quoted by the SCM API).
func serviceCommandLine(o *serviceOpts) []string {
	args := []string{"service", "run", "--mode", o.Mode, "--data", o.Data}
	if o.Config != "" {
		args = append(args, "--config", o.Config)
	}
	return args
}

// runnerConfigPlan says which file a runner service reads. A configuration
// outside the data directory is copied into it as runner.toml and the service
// is registered with the copy, so that the key and status files the runner
// creates beside its file are in the closed directory (as on Linux). copyFrom
// is empty when nothing is to be copied.
func runnerConfigPlan(o *serviceOpts) (copyFrom, serviceConfig string) {
	if o.Mode != modeRunner || pathInside("windows", o.Data, o.Config) {
		return "", o.Config
	}
	return o.Config, filepath.Join(o.Data, "runner.toml")
}

func installWindows(o *serviceOpts) error {
	if err := needElevation(); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	account := o.Account
	if account == "" {
		account = virtualAccount(o.Name)
	}
	if strings.EqualFold(account, "LocalSystem") || strings.EqualFold(account, `NT AUTHORITY\SYSTEM`) {
		return errors.New("refusing to run the service as LocalSystem: use the default virtual account or a low-privilege account")
	}
	env := withGateDefaults("windows", o)
	if o.Mode == modeRunner {
		if _, err := os.Stat(o.Config); err != nil {
			return fmt.Errorf("the runner's configuration: %w", err)
		}
	}

	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(o.Name); err == nil {
		s.Close()
		return fmt.Errorf("the service %q exists: run `agent-gate service uninstall --mode %s --name %s` first", o.Name, o.Mode, o.Name)
	}

	// The data directory is closed to everybody but the administrators, SYSTEM
	// and the service account before anything is put into it.
	_, statErr := os.Stat(o.Data)
	createdDir := errors.Is(statErr, os.ErrNotExist)
	if err := os.MkdirAll(o.Data, 0o700); err != nil {
		return err
	}
	cfg := mgr.Config{
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ErrorControl:     mgr.ErrorNormal,
		DisplayName:      map[string]string{modeGate: "agent-gate", modeRunner: "agent-gate runner"}[o.Mode],
		Description:      map[string]string{modeGate: "agent-gate: gateway between AI agents and infrastructure (MCP + admin UI)", modeRunner: "agent-gate runner: opens connections into a private network when the gate asks"}[o.Mode],
		ServiceStartName: account,
	}
	copyFrom, serviceConfig := runnerConfigPlan(o)
	so := *o
	so.Config = serviceConfig
	s, err := m.CreateService(o.Name, exe, cfg, serviceCommandLine(&so)...)
	if err != nil {
		if createdDir {
			os.Remove(o.Data)
		}
		return err
	}
	defer s.Close()
	fail := func(err error) error { // undo what the install did
		s.Delete()
		if createdDir {
			os.RemoveAll(o.Data)
		}
		return err
	}
	if err := s.SetRecoveryActions(recoveryActions(), 24*3600); err != nil {
		return fail(fmt.Errorf("recovery actions: %w", err))
	}
	// a non-zero exit code of the service is a failure too (the handler reports 1)
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fail(fmt.Errorf("recovery actions: %w", err))
	}
	if o.Mode == modeGate && len(env) > 0 {
		if err := setServiceEnvironment(o.Name, env); err != nil {
			return fail(err)
		}
	}
	if err := lockDownDirectory(o.Data, account); err != nil {
		return fail(err)
	}
	if copyFrom != "" {
		if err := copyConfigFile(copyFrom, serviceConfig); err != nil {
			return fail(err)
		}
		fmt.Printf("copied %s to %s: the service reads the copy, the runner's key and status are kept beside it\n", copyFrom, serviceConfig)
	}
	// the event log source, so that start errors are readable in the Event Viewer
	if err := eventlog.InstallAsEventCreate(eventSource, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil && !strings.Contains(err.Error(), "registry key already exists") {
		fmt.Printf("warning: the Event Log source %q could not be registered (%v): errors will be in the log file only\n", eventSource, err)
	}
	if o.Mode == modeGate {
		warnGateBootstrap(env, o.Config)
	}
	fmt.Printf("installed the service %q (%s, account %s, data %s, log %s)\n", o.Name, o.Mode, account, o.Data, filepath.Join(o.Data, "logs"))
	if o.NoStart {
		return nil
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("installed, but it did not start: %w", err)
	}
	return waitState(s, svc.Running, 20*time.Second)
}

func warnGateBootstrap(env []string, cfgFile string) {
	getenv := func(k string) string { v, _ := envLookup(env, k); return v }
	if _, err := loadBootstrapFile(cfgFile, getenv); err != nil {
		fmt.Printf("warning: the bootstrap as the service will see it does not load yet: %v\n", err)
	}
}

func copyConfigFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

func recoveryActions() []mgr.RecoveryAction {
	return []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
	}
}

// setServiceEnvironment writes the service's Environment value: REG_MULTI_SZ
// under its key; the SCM puts it into the environment of the process it starts.
// The key is readable by authenticated users like the rest of the service
// configuration: only bootstrap values (no secrets) belong in it.
func setServiceEnvironment(name string, env []string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\`+name, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringsValue("Environment", env)
}

// ── permissions ─────────────────────────────────────────────────────────────

// lockDownDirectory leaves dir readable and writable by Administrators, SYSTEM
// and account only (inherited by what is created in it), then checks what it
// set. icacls does the setting: /inheritance:r removes the inherited entries
// (Users, Authenticated Users), /grant:r replaces explicit ones.
func lockDownDirectory(dir, account string) error {
	out, err := exec.Command("icacls", dir, "/inheritance:r",
		"/grant:r", "*"+sidAdministrators+":(OI)(CI)F",
		"/grant:r", "*"+sidSystem+":(OI)(CI)F",
		"/grant:r", account+":(OI)(CI)M").CombinedOutput()
	if err != nil {
		return fmt.Errorf("setting the permissions of %s: %v: %s", dir, err, strings.TrimSpace(string(out)))
	}
	return verifyDirectoryACL(dir, account)
}

// verifyDirectoryACL reads the directory's DACL back: it must be protected
// (no inherited entries) and name only Administrators, SYSTEM and the account,
// all as "allowed" entries.
func verifyDirectoryACL(dir, account string) error {
	want := map[string]bool{}
	for _, s := range []string{sidAdministrators, sidSystem} {
		want[s] = false
	}
	asid, _, _, err := windows.LookupSID("", account)
	if err != nil {
		return fmt.Errorf("account %s: %w", account, err)
	}
	want[asid.String()] = false
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("the permissions of %s still inherit from its parent", dir)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("the permissions of %s have no DACL (everybody would have access): %v", dir, err)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%s: unexpected entry of type %d", dir, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if _, ok := want[sid]; !ok {
			return fmt.Errorf("%s: %s has access, it should not", dir, sid)
		}
		want[sid] = true
	}
	for sid, seen := range want {
		if !seen {
			return fmt.Errorf("%s: %s has no entry", dir, sid)
		}
	}
	return nil
}

// ── the other commands ──────────────────────────────────────────────────────

func openExisting(m *mgr.Mgr, name string) (*mgr.Service, error) {
	s, err := m.OpenService(name)
	if err != nil {
		return nil, fmt.Errorf("the service %q: %w", name, err)
	}
	return s, nil
}

func waitState(s *mgr.Service, want svc.State, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if st.State == svc.Stopped && want != svc.Stopped {
			return fmt.Errorf("the service stopped (exit code %d): see the log file in the data directory and the Event Log", st.Win32ExitCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the service is still in state %d after %s", st.State, d)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func stopService(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			return err
		}
	}
	return waitState(s, svc.Stopped, 60*time.Second)
}

func uninstallWindows(o *serviceOpts) error {
	if err := needElevation(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openExisting(m, o.Name)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := stopService(s); err != nil {
		return fmt.Errorf("stopping: %w", err)
	}
	if err := s.Delete(); err != nil {
		return err
	}
	// the event source is shared: remove it when no service of ours is left
	left := false
	for _, n := range []string{"agent-gate", "agent-gate-runner"} {
		if n == o.Name {
			continue
		}
		if x, err := m.OpenService(n); err == nil {
			x.Close()
			left = true
		}
	}
	if !left {
		eventlog.Remove(eventSource)
	}
	fmt.Printf("removed the service %q; the data directory %s is left (it holds the state)\n", o.Name, o.Data)
	return nil
}

func startWindows(o *serviceOpts) error {
	if err := needElevation(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openExisting(m, o.Name)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return err
	}
	return waitState(s, svc.Running, 20*time.Second)
}

func stopWindows(o *serviceOpts) error {
	if err := needElevation(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openExisting(m, o.Name)
	if err != nil {
		return err
	}
	defer s.Close()
	return stopService(s)
}

func stateName(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continuing"
	case svc.PausePending:
		return "pausing"
	case svc.Paused:
		return "paused"
	}
	return fmt.Sprintf("state %d", s)
}

// statusWindows needs no elevation: it asks the SCM for query rights only.
func statusWindows(o *serviceOpts) error {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	m := &mgr.Mgr{Handle: h}
	defer m.Disconnect()
	name, _ := windows.UTF16PtrFromString(o.Name)
	sh, err := windows.OpenService(h, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return fmt.Errorf("the service %q is not installed", o.Name)
		}
		return err
	}
	s := &mgr.Service{Name: o.Name, Handle: sh}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	fmt.Printf("service: %s (%s)\n", o.Name, stateName(st.State))
	if cfg, err := s.Config(); err == nil {
		fmt.Printf("account: %s, start: %s\ncommand: %s\n", cfg.ServiceStartName, startTypeName(cfg), cfg.BinaryPathName)
	}
	if st.State == svc.Stopped && st.Win32ExitCode != 0 {
		fmt.Printf("last exit code: %d (see %s and the Event Log)\n", st.Win32ExitCode, filepath.Join(o.Data, "logs"))
	}
	if o.Mode == modeRunner {
		fmt.Println()
		return printRunnerStatus(o.Config)
	}
	return nil
}

func startTypeName(c mgr.Config) string {
	switch {
	case c.StartType == mgr.StartAutomatic && c.DelayedAutoStart:
		return "automatic (delayed)"
	case c.StartType == mgr.StartAutomatic:
		return "automatic"
	case c.StartType == mgr.StartManual:
		return "manual"
	}
	return "disabled"
}

// ── running under the SCM ───────────────────────────────────────────────────

// maybeRunAsWindowsService: started by the SCM as `agent-gate serve …` or
// `agent-gate runner …` (a service registered by hand), run under the handler.
func maybeRunAsWindowsService() {
	if len(os.Args) < 2 {
		return
	}
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return
	}
	switch os.Args[1] {
	case "serve":
		serviceRun(&serviceOpts{Mode: modeGate, Config: flagValue(os.Args[2:], "config"), Data: defaultServiceData("windows", "agent-gate", os.Getenv)})
	case "runner":
		serviceRun(&serviceOpts{Mode: modeRunner, Config: flagValue(os.Args[2:], "config"), Data: defaultServiceData("windows", "agent-gate-runner", os.Getenv)})
	}
}

func flagValue(args []string, name string) string {
	for i, a := range args {
		a = strings.TrimLeft(a, "-")
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

// serviceRun is `service run`: under the SCM it reports to it; from a console
// (to try it) it runs in the foreground like serve / runner.
func serviceRun(o *serviceOpts) {
	isSvc, _ := svc.IsWindowsService()
	var runArgs []string
	if o.Config != "" {
		runArgs = []string{"--config", o.Config}
	}
	runner := func(ctx context.Context) error {
		if o.Mode == modeRunner {
			runnerRun(ctx, runArgs)
			return nil
		}
		return serveRun(ctx, runArgs)
	}
	if !isSvc {
		ctx, stop := consoleContext()
		defer stop()
		if err := runner(ctx); err != nil {
			fail(1, err.Error())
		}
		return
	}

	if code := runUnderSCM(o, runner); code != 0 {
		os.Exit(code)
	}
}

// runUnderSCM runs the handler with the log file and the Event Log set up and
// returns the process's exit code (deferred clean-up has run by then).
func runUnderSCM(o *serviceOpts, runner func(context.Context) error) int {
	logName := map[string]string{modeGate: "agent-gate.log", modeRunner: "agent-gate-runner.log"}[o.Mode]
	var logw io.Writer
	if lf, err := newRotatingFile(filepath.Join(o.Data, "logs", logName), logMaxSize, logKeep); err == nil {
		logw = lf
		defer lf.Close()
		log.SetOutput(lf)
		if restore, err := captureStdio(lf); err == nil {
			defer restore()
		}
	}
	var el *eventlog.Log
	if l, err := eventlog.Open(eventSource); err == nil {
		el = l
		defer el.Close()
	}
	// whatever ends the process at start-up is also written to the Event Log
	fatalHook = func(msg string) {
		if el != nil {
			el.Error(1, "agent-gate "+o.Mode+" stopped: "+msg)
		}
	}
	if logw == nil && el != nil {
		el.Warning(2, "the log file under "+o.Data+`\logs could not be opened: log lines are lost`)
	}
	if el != nil {
		el.Info(1, "agent-gate "+o.Mode+" starting")
	}
	h := &svcHandler{run: runner, stopWait: svcStopWait}
	if err := svc.Run(eventSource, h); err != nil {
		log.Printf("service control: %v", err)
		if el != nil {
			el.Error(1, "service control: "+err.Error())
		}
		return 1
	}
	if h.err != nil {
		log.Printf("agent-gate %s stopped: %v", o.Mode, h.err)
		if el != nil {
			el.Error(1, "agent-gate "+o.Mode+" stopped: "+h.err.Error())
		}
		return 1
	}
	return 0
}

// svcHandler maps the SCM's requests to a context: Stop and Shutdown cancel
// it, and the service is Stopped when run returns.
type svcHandler struct {
	run      func(ctx context.Context) error
	stopWait time.Duration
	err      error // why run ended, if it ended by itself or failed
}

const svcAccepts = svc.AcceptStop | svc.AcceptShutdown

// Execute is the service main loop: StartPending → Running → StopPending →
// Stopped (the svc package reports Stopped when Execute returns). A run that
// ends by itself is a failure: exit code 1, so that the recovery actions fire.
func (h *svcHandler) Execute(args []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending, WaitHint: 30000}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	s <- svc.Status{State: svc.Running, Accepts: svcAccepts}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending, WaitHint: uint32(h.stopWait / time.Millisecond)}
				cancel()
				select {
				case err := <-done:
					if err != nil {
						h.err = err
						return true, 1
					}
					return false, 0
				case <-time.After(h.stopWait):
					h.err = errors.New("did not stop in time")
					return true, 1
				}
			}
		case err := <-done:
			s <- svc.Status{State: svc.StopPending}
			if err == nil {
				err = errors.New("ended without being asked to")
			}
			h.err = err
			return true, 1
		}
	}
}
