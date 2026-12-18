//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/user"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestServiceCommandLine(t *testing.T) {
	got := strings.Join(serviceCommandLine(&serviceOpts{Mode: modeRunner, Data: `C:\ProgramData\agent-gate-runner`, Config: `C:\ProgramData\agent-gate-runner\runner.toml`}), " ")
	want := `service run --mode runner --data C:\ProgramData\agent-gate-runner --config C:\ProgramData\agent-gate-runner\runner.toml`
	if got != want {
		t.Fatalf("%s", got)
	}
	if got := strings.Join(serviceCommandLine(&serviceOpts{Mode: modeGate, Data: `D:\x`}), " "); strings.Contains(got, "--config") {
		t.Fatal(got)
	}
	if virtualAccount("agent-gate") != `NT SERVICE\agent-gate` {
		t.Fatal("account")
	}
}

// A runner's file outside the data directory is copied, and the service must be
// registered with the copy: with the original path the key and status were
// created beside it, outside the closed directory (v1.1.1).
func TestRunnerConfigPlan(t *testing.T) {
	data := `C:\ProgramData\agent-gate-runner`
	o := &serviceOpts{Mode: modeRunner, Data: data, Config: `D:\AgentGate-Runner\runner.toml`}
	from, cfg := runnerConfigPlan(o)
	if from != `D:\AgentGate-Runner\runner.toml` || cfg != data+`\runner.toml` {
		t.Fatalf("outside: %q %q", from, cfg)
	}
	so := *o
	so.Config = cfg
	got := strings.Join(serviceCommandLine(&so), " ")
	if want := `--config ` + data + `\runner.toml`; !strings.HasSuffix(got, want) || strings.Contains(got, `D:\`) {
		t.Fatalf("command line: %s", got)
	}
	inside := &serviceOpts{Mode: modeRunner, Data: data, Config: `c:\programdata\AGENT-GATE-RUNNER\runner.toml`}
	if from, cfg := runnerConfigPlan(inside); from != "" || cfg != inside.Config {
		t.Fatalf("inside: %q %q", from, cfg)
	}
	gate := &serviceOpts{Mode: modeGate, Data: `C:\ProgramData\agent-gate`, Config: `D:\gate.toml`}
	if from, cfg := runnerConfigPlan(gate); from != "" || cfg != gate.Config {
		t.Fatalf("gate: %q %q", from, cfg)
	}
}

func TestInstallNeedsElevation(t *testing.T) {
	if isElevated() {
		t.Skip("elevated: the refusal cannot be seen")
	}
	for _, act := range []string{"install", "uninstall", "start", "stop"} {
		err := serviceDo(&serviceOpts{Action: act, Mode: modeRunner, Name: "agent-gate-test-never", Data: t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), "elevated prompt") {
			t.Errorf("%s: %v", act, err)
		}
	}
}

func TestStatusOfMissingService(t *testing.T) {
	err := statusWindows(&serviceOpts{Name: "agent-gate-test-does-not-exist", Mode: modeGate})
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("%v", err)
	}
}

// The directory is closed to everybody but Administrators, SYSTEM and the
// account (here the current user, standing in for the service account).
func TestLockDownDirectory(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := verifyDirectoryACL(dir, u.Username); err == nil {
		t.Fatal("a temp directory inherits Users: the check must refuse it")
	}
	if err := lockDownDirectory(dir, u.Username); err != nil {
		t.Fatal(err)
	}
	// a file created now inherits only those entries
	f := dir + `\k`
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyDirectoryACL(dir, u.Username); err != nil {
		t.Fatal(err)
	}
}

func TestHandlerStopsOnRequest(t *testing.T) {
	started := make(chan struct{})
	h := &svcHandler{stopWait: 2 * time.Second, run: func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return nil
	}}
	r := make(chan svc.ChangeRequest)
	s := make(chan svc.Status, 10)
	type res struct {
		ssec bool
		code uint32
	}
	out := make(chan res)
	go func() { a, b := h.Execute(nil, r, s); out <- res{a, b} }()
	<-started
	r <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: svc.Status{State: svc.Running}}
	r <- svc.ChangeRequest{Cmd: svc.Shutdown}
	got := <-out
	if got.ssec || got.code != 0 {
		t.Fatalf("a requested stop is a clean exit: %+v", got)
	}
	close(s)
	var states []svc.State
	for st := range s {
		states = append(states, st.State)
	}
	want := []svc.State{svc.StartPending, svc.Running, svc.Running, svc.StopPending}
	if len(states) != len(want) {
		t.Fatalf("%v", states)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("%v, want %v", states, want)
		}
	}
}

func TestHandlerFailureAndTimeout(t *testing.T) {
	// the work ends by itself: failure, exit code 1 (so that recovery fires)
	h := &svcHandler{stopWait: time.Second, run: func(ctx context.Context) error { return errors.New("boom") }}
	s := make(chan svc.Status, 10)
	ssec, code := h.Execute(nil, make(chan svc.ChangeRequest), s)
	if !ssec || code != 1 || h.err == nil {
		t.Fatalf("%v %d %v", ssec, code, h.err)
	}
	// the work ends without error but nobody asked: also a failure
	h = &svcHandler{stopWait: time.Second, run: func(ctx context.Context) error { return nil }}
	if ssec, code := h.Execute(nil, make(chan svc.ChangeRequest), make(chan svc.Status, 10)); !ssec || code != 1 {
		t.Fatalf("%v %d", ssec, code)
	}
	// the work does not stop in time
	block := make(chan struct{})
	defer close(block)
	h = &svcHandler{stopWait: 100 * time.Millisecond, run: func(ctx context.Context) error { <-block; return nil }}
	r := make(chan svc.ChangeRequest, 1)
	r <- svc.ChangeRequest{Cmd: svc.Stop}
	if ssec, code := h.Execute(nil, r, make(chan svc.Status, 10)); !ssec || code != 1 {
		t.Fatalf("%v %d", ssec, code)
	}
}
