package gate

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

// op is one gate operation on a target, as a person would invoke it.
type op struct {
	name string
	run  func(g *Gate, p access.Principal, target string) error
}

var targetOps = []op{
	{"ro_exec", func(g *Gate, p access.Principal, t string) error {
		_, err := g.ROExec(context.Background(), p, t, "cat /x")
		return err
	}},
	{"ro_http", func(g *Gate, p access.Principal, t string) error {
		_, err := g.ROHTTP(context.Background(), p, t, httpexec.Request{Method: "GET", Path: "/"})
		return err
	}},
	{"rw_request", func(g *Gate, p access.Principal, t string) error {
		_, err := g.RWRequest(context.Background(), p, t, []approval.Step{httpStep("POST", "/x", "")}, "r")
		return err
	}},
}

// A person without a right on a target gets exactly the answer of a
// non-existent target, on every path, whether they are activated or not, and
// the error never says "locked".
func TestNoRightIsNotFoundOnEveryPath(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g := e.g
	cases := []struct {
		who    access.Principal
		target string
	}{
		{bob, "hidden"}, {bob, "short"}, {bob, "box"}, {bob, "api-trusted"},
		{mallory, "api"}, {mallory, "hidden"},
		{admin, "api"}, {admin, "hidden"}, // the admin role grants no target
		{alice, "hidden"},
	}
	for _, activated := range []bool{false, true} {
		if activated {
			activate(t, g, alice)
			activate(t, g, bob)
		}
		for _, c := range cases {
			for _, o := range targetOps {
				err := o.run(g, c.who, c.target)
				ref := o.run(g, c.who, "does-not-exist")
				if code(err) != CodeNotFound || code(ref) != CodeNotFound {
					t.Errorf("activated=%v %s %s on %s: %v (non-existent: %v)", activated, c.who.Name, o.name, c.target, err, ref)
				}
				if strings.Replace(err.Error(), c.target, "X", 1) != strings.Replace(ref.Error(), "does-not-exist", "X", 1) {
					t.Errorf("%s %s: message differs from a non-existent target: %q vs %q", c.who.Name, o.name, err, ref)
				}
			}
		}
	}
	if len(hits()) != 0 || len(g.Queue.ListAll()) != 0 {
		t.Fatal("an unauthorized call reached a target or the queue")
	}
}

// Without the sign-in role (or without an oid) nothing works – not even with
// permission roles – and the vault is never touched.
func TestSignInDeniedEverywhere(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g, ctx := e.g, context.Background()
	activate(t, g, alice)
	r, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "r")
	if err != nil {
		t.Fatal(err)
	}
	logins := e.src.logins
	for _, p := range []access.Principal{outsider, noOID, {}} {
		for _, o := range targetOps {
			if err := o.run(g, p, "api"); code(err) != CodeForbidden {
				t.Errorf("%q %s: %v", p.Name, o.name, err)
			}
		}
		if _, err := g.Status(p); code(err) != CodeForbidden {
			t.Errorf("%q status: %v", p.Name, err)
		}
		if _, err := g.Activate(ctx, p, goodOTP, 0); code(err) != CodeForbidden {
			t.Errorf("%q activate: %v", p.Name, err)
		}
		if _, err := g.RWStatus(ctx, p, r.ID, 0); code(err) != CodeForbidden {
			t.Errorf("%q rw_status: %v", p.Name, err)
		}
		if _, err := g.RWGet(p, r.ID); code(err) != CodeForbidden {
			t.Errorf("%q rw get: %v", p.Name, err)
		}
		if _, err := approveT(t, g, ctx, p, r.ID, r.Hash); code(err) != CodeForbidden {
			t.Errorf("%q approve: %v", p.Name, err)
		}
		if err := g.Reject(ctx, p, r.ID, ""); code(err) != CodeForbidden {
			t.Errorf("%q reject: %v", p.Name, err)
		}
		if l := g.RWList(p); len(l) != 0 {
			t.Errorf("%q list: %d", p.Name, len(l))
		}
		if err := g.LockAll(ctx, p); code(err) != CodeForbidden {
			t.Errorf("%q lock all: %v", p.Name, err)
		}
	}
	// noOID shares alice's roles; it must not ride on anybody's activation
	if e.src.logins != logins || len(hits()) != 0 {
		t.Fatal("a refused person reached the vault or a target")
	}
	if got, _ := g.RWGet(alice, r.ID); got.State != approval.Pending {
		t.Fatal("request changed")
	}
}

// Read-only on a visible target: writes are refused (it may say so – the
// target is visible to the person).
func TestReadOnlyCannotWrite(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	if _, err := g.RWRequest(context.Background(), bob, "api", []approval.Step{httpStep("POST", "/x", "")}, "r"); code(err) != CodeForbidden {
		t.Fatalf("bob rw on api: %v", err)
	}
	if len(g.Queue.ListAll()) != 0 {
		t.Fatal("queued")
	}
}

// Activation is personal: alice's activation does not open anything for bob.
func TestActivationIsPersonal(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	g := newGate(t, srv.URL)
	ctx := context.Background()
	activate(t, g, alice)
	if _, err := g.ROHTTP(ctx, bob, "api", httpexec.Request{Method: "GET", Path: "/"}); code(err) != CodeLocked {
		t.Fatalf("bob without activation: %v", err)
	}
	if st, _ := g.Status(bob); st.Active || st.Targets[0].Active {
		t.Fatalf("bob status %+v", st)
	}
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatalf("alice: %v", err)
	}
	activate(t, g, bob)
	g.Lock(ctx, alice) // alice's lock must not close bob
	if _, err := g.ROHTTP(ctx, bob, "api", httpexec.Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatalf("bob after alice locked: %v", err)
	}
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/"}); code(err) != CodeLocked {
		t.Fatalf("alice after lock: %v", err)
	}
	if len(hits()) != 2 {
		t.Fatalf("hits %d", len(hits()))
	}
	// only an admin locks everybody
	if err := g.LockAll(ctx, bob); code(err) != CodeForbidden {
		t.Fatalf("member lock all: %v", err)
	}
	if err := g.LockAll(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := g.ROHTTP(ctx, bob, "api", httpexec.Request{Method: "GET", Path: "/"}); code(err) != CodeLocked {
		t.Fatalf("bob after lock all: %v", err)
	}
}

// A per-target unlock_ttl closes that target while others stay open.
func TestPerTargetExpiry(t *testing.T) {
	srv, _ := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g, ctx := e.g, context.Background()
	activate(t, g, alice)
	if _, err := g.ROHTTP(ctx, alice, "short", httpexec.Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatalf("short before expiry: %v", err)
	}
	e.clock.add(11 * time.Minute)
	if _, err := g.ROHTTP(ctx, alice, "short", httpexec.Request{Method: "GET", Path: "/"}); code(err) != CodeLocked {
		t.Fatalf("short after 11m: %v", err)
	}
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatalf("api after 11m: %v", err)
	}
	st, _ := g.Status(alice)
	for _, ti := range st.Targets {
		if want := ti.Name != "short"; ti.Active != want {
			t.Errorf("%s active=%v", ti.Name, ti.Active)
		}
	}
	// approving a write on the closed target is refused, while api still approves
	r, _ := g.RWRequest(ctx, alice, "short", []approval.Step{httpStep("POST", "/x", "")}, "r")
	if _, err := approveT(t, g, ctx, alice, r.ID, r.Hash); code(err) != CodeLocked {
		t.Fatalf("approve on expired target: %v", err)
	}
	r2, _ := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "r")
	done, err := approveT(t, g, ctx, alice, r2.ID, r2.Hash)
	if err != nil {
		t.Fatalf("approve on open target: %v", err)
	}
	<-done
}

func TestListTargetsVisibility(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	names := func(p access.Principal) (out []string, rw []string) {
		st, err := g.Status(p)
		if err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		for _, ti := range st.Targets {
			out = append(out, ti.Name)
			if ti.RW {
				rw = append(rw, ti.Name)
			}
		}
		return
	}
	if got, rw := names(alice); !slices.Equal(got, []string{"api", "api-trusted", "box", "short"}) || !slices.Equal(rw, []string{"api", "short"}) {
		t.Errorf("alice: %v rw %v", got, rw)
	}
	if got, rw := names(bob); !slices.Equal(got, []string{"api"}) || len(rw) != 0 {
		t.Errorf("bob: %v rw %v", got, rw)
	}
	for _, p := range []access.Principal{mallory, admin} {
		if got, _ := names(p); len(got) != 0 {
			t.Errorf("%s sees %v", p.Name, got)
		}
	}
}

// Nobody without targets activates (no secrets loaded for nothing) – except
// an administrator on a gate with a stored policy (TestPolicyItemsEachKind).
func TestActivateWithoutTargets(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	for _, p := range []access.Principal{mallory, admin} {
		if _, err := e.g.Activate(context.Background(), p, goodOTP, 0); code(err) != CodeForbidden {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
	if e.src.logins != 0 {
		t.Fatal("logged in for a person without targets")
	}
}

// Person B can neither see, read the status of, approve nor reject person A's
// request; an administrator sees and rejects it but cannot approve.
func TestRequestBelongsToRequester(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	g := newGate(t, srv.URL)
	ctx := context.Background()
	activate(t, g, alice)
	activate(t, g, bob)
	r, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "mine")
	if err != nil {
		t.Fatal(err)
	}
	carol := access.Principal{OID: "oid-carol", Name: "Carol", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}} // same rights as alice
	activate(t, g, carol)
	for _, p := range []access.Principal{bob, carol, mallory} {
		if _, err := g.RWStatus(ctx, p, r.ID, 0); code(err) != CodeNotFound {
			t.Errorf("%s rw_status: %v", p.Name, err)
		}
		if _, err := g.RWGet(p, r.ID); code(err) != CodeNotFound {
			t.Errorf("%s get: %v", p.Name, err)
		}
		if _, err := approveT(t, g, ctx, p, r.ID, r.Hash); code(err) != CodeNotFound {
			t.Errorf("%s approve: %v", p.Name, err)
		}
		if err := g.Reject(ctx, p, r.ID, "x"); code(err) != CodeNotFound {
			t.Errorf("%s reject: %v", p.Name, err)
		}
		if l := g.RWList(p); len(l) != 0 {
			t.Errorf("%s list: %d", p.Name, len(l))
		}
		if _, err := g.RWListAll(p); code(err) != CodeForbidden {
			t.Errorf("%s list all: %v", p.Name, err)
		}
	}
	// the admin sees it and may reject, not approve
	if got, err := g.RWGet(admin, r.ID); err != nil || got.ID != r.ID {
		t.Fatalf("admin get: %v", err)
	}
	if all, err := g.RWListAll(admin); err != nil || len(all) != 1 {
		t.Fatalf("admin list all: %v", err)
	}
	if _, err := approveT(t, g, ctx, admin, r.ID, r.Hash); code(err) != CodeForbidden {
		t.Fatalf("admin approve: %v", err)
	}
	if got, _ := g.RWGet(alice, r.ID); got.State != approval.Pending || len(hits()) != 0 {
		t.Fatal("request decided by someone else")
	}
	if err := g.Reject(ctx, admin, r.ID, "no"); err != nil {
		t.Fatalf("admin reject: %v", err)
	}
	if got, _ := g.RWStatus(ctx, alice, r.ID, 0); got.State != approval.Rejected || got.DecidedByOID != admin.OID {
		t.Fatalf("after admin reject %+v", got)
	}
}

// Roles (or assignments) removed between submission and approval block the
// approval.
func TestRolesRemovedBeforeApproval(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g, ctx := e.g, context.Background()
	activate(t, g, alice)
	r, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "r")
	if err != nil {
		t.Fatal(err)
	}
	// 1. alice signs in again without the permission role: the request is
	//    still hers, but the target is gone for her
	noRole := access.Principal{OID: alice.OID, Name: alice.Name, Roles: []string{access.RoleMember}}
	if _, err := approveT(t, g, ctx, noRole, r.ID, r.Hash); code(err) != CodeNotFound {
		t.Fatalf("approve without role: %v", err)
	}
	// 2. alice now only reads (role changed to viewer)
	viewer := access.Principal{OID: alice.OID, Name: alice.Name, Roles: []string{access.RoleMember, "agent-gate-scope-viewer"}}
	if _, err := approveT(t, g, ctx, viewer, r.ID, r.Hash); code(err) != CodeForbidden {
		t.Fatalf("approve with ro only: %v", err)
	}
	// 3. the assignment itself is removed
	if _, err := e.store.Remove("agent-gate-scope-ops", "api"); err != nil {
		t.Fatal(err)
	}
	if _, err := approveT(t, g, ctx, alice, r.ID, r.Hash); code(err) != CodeNotFound {
		t.Fatalf("approve after assignment removed: %v", err)
	}
	if got, _ := g.RWGet(alice, r.ID); got.State != approval.Pending || len(hits()) != 0 {
		t.Fatal("request ran or changed")
	}
}

// Rights are checked again right before execution: a request already approved
// (running) does not execute a step for a person who lost the right or whose
// activation ended.
func TestRecheckBeforeExecution(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g, ctx := e.g, context.Background()
	activate(t, g, alice)

	for _, tc := range []struct {
		name   string
		who    access.Principal
		before func()
	}{
		{"role removed", access.Principal{OID: alice.OID, Name: alice.Name, Roles: []string{access.RoleMember}}, func() {}},
		{"activation ended", alice, func() { g.Lock(ctx, alice) }},
	} {
		r, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", ""), httpStep("POST", "/y", "")}, "r")
		if err != nil {
			t.Fatal(err)
		}
		// move the request to running as the approval would
		run, err := g.Queue.Approve(r.ID, r.Hash, approval.Person{OID: alice.OID, Name: alice.Name})
		if err != nil {
			t.Fatal(err)
		}
		tc.before()
		g.execute(ctx, tc.who, run)
		st, _ := g.RWStatus(ctx, alice, r.ID, 0)
		if st.State != approval.Failed || len(st.Results) != 1 || !strings.HasPrefix(st.Results[0].Error, "not executed") {
			t.Errorf("%s: %+v", tc.name, st)
		}
		if len(hits()) != 0 {
			t.Fatalf("%s: target was called", tc.name)
		}
	}
}

func TestCatalogueAdminOnly(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	for _, p := range []access.Principal{alice, bob, mallory, outsider} {
		if _, _, err := e.g.Catalogue(p); code(err) != CodeForbidden {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
	defs, a, err := e.g.Catalogue(admin)
	if err != nil || len(defs) != 5 || len(a.Entries) != 6 {
		t.Fatalf("admin: %d defs, %+v, %v", len(defs), a, err)
	}
}
