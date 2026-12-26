package gate

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
	"github.com/jetsoft-cz/agent-gate/internal/vault/passbolttest"
)

func stateOf(t *testing.T, g *Gate, p access.Principal, name string) TargetInfo {
	t.Helper()
	st, err := g.Status(p)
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

func notOpenedAudit(m *memAudit, target string) string {
	msg := ""
	for _, ev := range m.all() {
		if ev.Type == audit.TypeWarning && ev.Code == "target_not_opened" && ev.Target == target {
			msg = ev.Message
		}
	}
	return msg
}

// A target whose key an unlock without Passbolt did not load is not open: the
// person sees why, the agent only that it is not, and it cannot be opened by
// hand. The targets with a key in the store are open.
func TestTargetNotOpenedWithoutPassbolt(t *testing.T) {
	e := newPassboltEnv(t)
	ctx := context.Background()
	if ti := stateOf(t, e.g, root, "box"); ti.NoKey || ti.Active {
		t.Fatalf("before the unlock: %+v", ti)
	}
	if _, err := e.unlockStoreOnly(t, LevelRW); err != nil {
		t.Fatal(err)
	}
	if ti := stateOf(t, e.g, root, "api"); !ti.Active || ti.NoKey || ti.WriteProblem != "" {
		t.Fatalf("api: %+v", ti)
	}
	ti := stateOf(t, e.g, root, "box")
	if ti.Active || ti.Until != nil || !ti.NoKey || !strings.Contains(ti.KeyProblem, "without Passbolt") {
		t.Fatalf("box: %+v", ti)
	}
	if msg := notOpenedAudit(e.rec, "box"); !strings.Contains(msg, "Passbolt was left out") || notOpenedAudit(e.rec, "api") != "" {
		t.Fatalf("audit: %q", msg)
	}
	b, _ := json.Marshal(ti)
	sh, err := e.g.TargetSheet(ctx, root, "box")
	if err != nil {
		t.Fatal(err)
	}
	if agent := string(b) + sh.Markdown(); !strings.Contains(agent, `"not_opened":true`) || !strings.Contains(agent, "Not open:") || strings.Contains(agent, "ssh:box") {
		t.Fatalf("what the agent sees: %s", agent)
	}
	if err := e.g.SetTargetOpen(ctx, root, "box", true); code(err) != CodeLocked || !strings.Contains(err.Error(), "cannot be opened") {
		t.Fatalf("opened by hand: %v", err)
	}
	e.g.Lock(ctx, root)
	if ti := stateOf(t, e.g, root, "box"); ti.NoKey {
		t.Fatalf("after the lock: %+v", ti)
	}
}

// A loaded key that is stored for another address or account does not open
// its target either; only an administrator is told the addresses.
func TestTargetNotOpenedBinding(t *testing.T) {
	e := newPassboltEnv(t)
	for _, c := range []struct{ uri, user, want string }{
		{"ssh://127.0.0.1", "root", ""},
		{"ssh://other.example", "root", "other.example"},
		{"ssh://127.0.0.1", "admin", `username "admin"`},
		{"", "root", "no URI"},
	} {
		uri := c.uri
		if tg := e.g.conf().Targets["box"]; strings.Contains(uri, "127.0.0.1") && tg.Port != 0 {
			uri += ":" + strconv.Itoa(tg.Port)
		}
		e.pb.SetResources(
			passbolttest.Resource{Name: "token:cam", Secret: "PB-CAM", Username: "viewer", URI: e.g.conf().Targets["api"].BaseURL},
			passbolttest.Resource{Name: "ssh:box", Secret: "PB-SSH-KEY", URI: uri, Username: c.user})
		e.clock.add(time.Minute)
		if _, err := e.unlockOTP(t, passbolttest.TOTP); err != nil {
			t.Fatal(err)
		}
		ti := stateOf(t, e.g, root, "box")
		if ok := c.want == ""; ti.Active != ok || ti.NoKey == ok || !strings.Contains(ti.KeyProblem, c.want) {
			t.Errorf("%+v: %+v", c, ti)
		}
		if c.want != "" && !strings.Contains(notOpenedAudit(e.rec, "box"), c.want) {
			t.Errorf("%+v: audit %q", c, notOpenedAudit(e.rec, "box"))
		}
	}
	k := e.g.keyCheck(alice).bound(e.g.conf().Targets["box"], vault.KindSSH, "box", vault.Meta{URI: "ssh://other.example", Username: "root"})
	if k == nil || strings.Contains(k.text, "other.example") || strings.Contains(k.text, "127.0.0.1") {
		t.Errorf("a member is told %+v", k)
	}
}

// Only the write key is unusable: the target reads, says that writes will
// not work, and a request cannot be approved – with a write key loaded by
// the approval, before the gesture. With the read key unusable, neither.
func TestTargetWriteKeyProblem(t *testing.T) {
	for _, jit := range []bool{true, false} {
		e, _ := newScopeEnv(t, false)
		requirePasskey(e.g, "wr", jit)
		ctx := context.Background()
		put := func(name, uri string) {
			t.Helper()
			e.clock.add(time.Minute)
			if err := e.store.RemoveRecord(name, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := e.store.Put(local.Entry{Name: name, Secret: []byte("another-secret"), URI: uri}, time.Now()); err != nil {
				t.Fatal(err)
			}
			e.unlockAt(t, root, e.rootKey, "", LevelRW)
		}
		base := e.g.conf().Targets["wr"].BaseURL
		e.unlockAt(t, root, e.rootKey, "", LevelRW)
		r, err := e.g.RWRequest(ctx, root, "wr", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x"}}}, "r")
		if err != nil {
			t.Fatal(err)
		}
		if ti := stateOf(t, e.g, root, "wr"); !ti.Active || ti.WriteProblem != "" {
			t.Fatalf("jit %t, usable: %+v", jit, ti)
		}
		if err := e.g.MayApprove(root, r); err != nil {
			t.Fatalf("jit %t, usable: %v", jit, err)
		}

		put("token:wr-write", "https://other.example")
		if ti := stateOf(t, e.g, root, "wr"); !ti.Active || ti.NoKey || !strings.Contains(ti.WriteProblem, "other.example") {
			t.Fatalf("jit %t, write key: %+v", jit, ti)
		}
		if err := e.g.MayApprove(root, r); code(err) != CodeTarget || !strings.Contains(err.Error(), "cannot be written to") {
			t.Fatalf("jit %t, write key: %v", jit, err)
		}
		if _, err := e.g.ROHTTP(ctx, root, "wr", httpexec.Request{Method: "GET", Path: "/"}); err != nil {
			t.Fatalf("jit %t, read: %v", jit, err)
		}
		e.unlockAt(t, root, e.rootKey, "", LevelRO)
		if ti := stateOf(t, e.g, root, "wr"); !ti.Active || ti.WriteProblem != "" {
			t.Fatalf("jit %t, read-only: %+v", jit, ti)
		}

		put("token:wr-write", base)
		put("token:wr-read", "https://other.example")
		if ti := stateOf(t, e.g, root, "wr"); ti.Active || !ti.NoKey {
			t.Fatalf("jit %t, read key: %+v", jit, ti)
		}
		if err := e.g.MayApprove(root, r); code(err) != CodeTarget {
			t.Fatalf("jit %t, read key: %v", jit, err)
		}
	}
}

// A write key that only the approval can fetch from Passbolt is not known
// before, and is no problem.
func TestTargetWriteKeyInPassbolt(t *testing.T) {
	e, _ := newScopeEnv(t, true)
	e.unlockAt(t, root, e.rootKey, passbolttest.TOTP, LevelRW)
	if ti := stateOf(t, e.g, root, "wr"); !ti.Active || ti.WriteProblem != "" {
		t.Fatalf("%+v", ti)
	}
}
