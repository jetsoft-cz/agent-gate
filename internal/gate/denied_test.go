package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
)

func (m *memAudit) denial(who access.Principal, op, code string) *audit.Event {
	for _, ev := range m.all() {
		if ev.Type == audit.TypeDenied && ev.Principal == who.OID && ev.PrincipalName == who.Name && ev.Message == op && ev.Code == code {
			return &ev
		}
	}
	return nil
}

// Every refused authorization leaves a denied record with the person, the
// operation, the request or target as given and a reason code.
func TestDenialsAudited(t *testing.T) {
	srv, _ := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g, ctx := e.g, context.Background()
	mem := &memAudit{}
	g.Audit = mem
	submit := func() *approval.Request {
		r, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "r")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := submit()

	approveT(t, g, ctx, alice, r.ID, r.Hash) // not activated
	activate(t, g, alice)
	activate(t, g, bob)
	approveT(t, g, ctx, bob, r.ID, r.Hash)
	approveT(t, g, ctx, admin, r.ID, r.Hash)
	approveT(t, g, ctx, alice, r.ID, strings.Repeat("0", 64))
	done, err := approveT(t, g, ctx, alice, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	approveT(t, g, ctx, alice, r.ID, r.Hash) // a second time
	g.Reject(ctx, bob, r.ID, "")
	g.Reject(ctx, alice, r.ID, "")
	g.RWStatus(ctx, bob, r.ID, 0)
	g.RWGet(bob, r.ID)
	g.LockAll(ctx, alice)
	g.Catalogue(alice)
	g.RWListAll(alice)
	long := strings.Repeat("a", 500) + "\x1b[31m"
	g.RWStatus(ctx, bob, long, 0)

	for _, c := range []struct {
		who      access.Principal
		op, code string
	}{
		{alice, "approve", CodeLocked},
		{bob, "approve", CodeNotFound},
		{admin, "approve", CodeForbidden},
		{alice, "approve", "hash_mismatch"},
		{alice, "approve", CodeNotPending},
		{bob, "reject", CodeNotFound},
		{alice, "reject", CodeNotPending},
		{bob, "rw_status", CodeNotFound},
		{bob, "rw_get", CodeNotFound},
		{alice, "lock_all", CodeForbidden},
		{alice, "catalogue", CodeForbidden},
		{alice, "rw_list_all", CodeForbidden},
	} {
		ev := mem.denial(c.who, c.op, c.code)
		if ev == nil {
			t.Errorf("no denied record: %s %s %s", c.who.Name, c.op, c.code)
			continue
		}
		if c.op != "lock_all" && c.op != "catalogue" && c.op != "rw_list_all" && ev.Request != r.ID {
			t.Errorf("%s %s: request %q", c.who.Name, c.op, ev.Request)
		}
	}
	// caller-supplied ids are bounded and printable
	for _, ev := range mem.all() {
		if len(ev.Request) > 64 || strings.ContainsRune(ev.Request, 0x1b) {
			t.Errorf("unbounded id in audit: %q", ev.Request)
		}
	}

	// an expired request
	g.Queue.TTL = time.Millisecond
	x := submit()
	time.Sleep(5 * time.Millisecond)
	if _, err := approveT(t, g, ctx, alice, x.ID, x.Hash); code(err) != CodeNotPending {
		t.Fatalf("approve expired: %v", err)
	}
	if ev := mem.denial(alice, "approve", CodeNotPending); ev == nil {
		t.Error("expired approve not audited")
	}
}
