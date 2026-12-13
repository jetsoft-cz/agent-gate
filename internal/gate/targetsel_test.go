package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

func targetState(t *testing.T, g *Gate, name string) TargetInfo {
	t.Helper()
	st, err := g.Status(alice)
	if err != nil {
		t.Fatal(err)
	}
	for _, ti := range st.Targets {
		if ti.Name == name {
			return ti
		}
	}
	t.Fatalf("no target %s", name)
	return TargetInfo{}
}

// UNLOCK (OpenNone) loads the keys with every target closed; the person
// opens and closes targets one by one; a closed target is "locked" for the
// agent with its own message; Lock and a new UNLOCK ALL reset the choice.
func TestTargetOpenClose(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()

	if err := g.SetTargetOpen(ctx, alice, "box", true); code(err) != CodeLocked {
		t.Errorf("open without activation: %v", err)
	}
	if n, err := g.ActivateWith(ctx, alice, goodOTP, time.Hour, OpenNone); err != nil || n != 3 {
		t.Fatalf("activate none: %d %v", n, err)
	}
	st, _ := g.Status(alice)
	if !st.Active {
		t.Fatal("activation not live")
	}
	for _, ti := range st.Targets {
		if ti.Active || !ti.Closed {
			t.Errorf("%s: active %v closed %v after UNLOCK", ti.Name, ti.Active, ti.Closed)
		}
	}
	_, err := g.ROExec(ctx, alice, "box", "rm -rf /")
	if code(err) != CodeLocked || !strings.Contains(err.Error(), "closed target") {
		t.Errorf("closed target: %v", err)
	}
	if sh, _ := g.TargetSheet(ctx, alice, "box"); sh == nil || sh.Active || !sh.Closed {
		t.Errorf("sheet of a closed target: %+v", sh)
	}

	// open one: policy is reached (denied, not locked); the others stay closed
	if err := g.SetTargetOpen(ctx, alice, "box", true); err != nil {
		t.Fatal(err)
	}
	if _, err := g.ROExec(ctx, alice, "box", "rm -rf /"); code(err) != CodeDenied {
		t.Errorf("opened target: want denied, got %v", err)
	}
	if ti := targetState(t, g, "box"); !ti.Active || ti.Closed {
		t.Errorf("box after open: %+v", ti)
	}
	if ti := targetState(t, g, "api"); ti.Active || !ti.Closed {
		t.Errorf("api stays closed: %+v", ti)
	}
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/"}); code(err) != CodeLocked {
		t.Errorf("api: want locked, got %v", err)
	}

	// close it again
	g.SetTargetOpen(ctx, alice, "box", false)
	if _, err := g.ROExec(ctx, alice, "box", "rm -rf /"); code(err) != CodeLocked {
		t.Errorf("closed again: %v", err)
	}
	// a target the person cannot see is refused
	if err := g.SetTargetOpen(ctx, alice, "hidden", true); err == nil {
		t.Error("hidden target opened")
	}

	// activating again with OpenKeep keeps the choice
	g.SetTargetOpen(ctx, alice, "box", true)
	if _, err := g.ActivateWith(ctx, alice, goodOTP, time.Hour, OpenKeep); err != nil {
		t.Fatal(err)
	}
	if !targetState(t, g, "box").Active || !targetState(t, g, "api").Closed {
		t.Error("OpenKeep changed the choice")
	}
	// UNLOCK ALL opens everything
	g.ActivateWith(ctx, alice, goodOTP, time.Hour, OpenAll)
	if !targetState(t, g, "api").Active {
		t.Error("UNLOCK ALL left api closed")
	}
	// Lock clears the choice: a later plain Activate opens all
	g.ActivateWith(ctx, alice, goodOTP, time.Hour, OpenNone)
	g.Lock(ctx, alice)
	if ti := targetState(t, g, "api"); ti.Active || ti.Closed {
		t.Errorf("after lock: %+v", ti)
	}
	g.ActivateWith(ctx, alice, goodOTP, time.Hour, OpenKeep) // no live activation: all open
	if !targetState(t, g, "api").Active {
		t.Error("OpenKeep without a live activation did not open all")
	}
}
