package gate

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

// dave holds only a permission role that nothing is assigned to (yet).
var dave = access.Principal{OID: "oid-dave", Name: "Dave", Roles: []string{access.RoleMember, "agent-gate-scope-new"}}

func (m *memAudit) ofType(typ string) []audit.Event {
	var out []audit.Event
	for _, ev := range m.all() {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// Nobody but an administrator sets or removes an assignment – not a member
// with permission roles, not a person without the sign-in role, not an empty
// principal – and every refusal is a denied record. Nothing changes.
func TestAssignmentAdminOnly(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()
	mem := &memAudit{}
	g.Audit = mem
	before := e.store.Snapshot()
	// a person holding agent-gate-admin only as a principal without oid is not an admin
	adminNoOID := access.Principal{Name: "Ghost", Roles: []string{access.RoleAdmin}}
	for _, p := range []access.Principal{alice, bob, mallory, outsider, noOID, {}, adminNoOID} {
		if _, err := g.SetAssignment(ctx, p, "agent-gate-scope-viewer", "hidden", access.RO, access.None); code(err) != CodeForbidden {
			t.Errorf("%q set: %v", p.Name, err)
		}
		if _, err := g.RemoveAssignment(ctx, p, "agent-gate-scope-ops", "api", access.RW); code(err) != CodeForbidden {
			t.Errorf("%q remove: %v", p.Name, err)
		}
		if mem.denial(p, "assignment_set", CodeForbidden) == nil || mem.denial(p, "assignment_remove", CodeForbidden) == nil {
			t.Errorf("%q: refusal not audited", p.Name)
		}
	}
	if ev := mem.denial(alice, "assignment_set", CodeForbidden); ev == nil || ev.Target != "hidden" {
		t.Errorf("denied record: %+v", ev)
	}
	if !slices.Equal(e.store.Snapshot(), before) || len(mem.ofType(audit.TypeAssignment)) != 0 {
		t.Fatal("a refused change changed something")
	}
	// the same refusals for the catalogue
	for _, p := range []access.Principal{alice, mallory, outsider, {}} {
		if _, _, err := g.Catalogue(p); code(err) != CodeForbidden {
			t.Errorf("%q catalogue: %v", p.Name, err)
		}
	}
}

// An administrator sets, changes and removes; each change is exactly one
// assignment record with the administrator, role, target, old and new value.
func TestAssignmentAdminChangesAndAudit(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()
	mem := &memAudit{}
	g.Audit = mem
	steps := []struct {
		set         bool
		r, expect   access.Right
		old, newVal string
	}{
		{true, access.RO, access.None, "none", "ro"},
		{true, access.RW, access.RO, "ro", "rw"},
		{false, access.None, access.RW, "rw", "none"},
	}
	for i, s := range steps {
		var c access.Change
		var err error
		if s.set {
			c, err = g.SetAssignment(ctx, admin, "agent-gate-scope-new", "api", s.r, s.expect)
		} else {
			c, err = g.RemoveAssignment(ctx, admin, "agent-gate-scope-new", "api", s.expect)
		}
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if c.Old.String() != s.old || c.New.String() != s.newVal {
			t.Fatalf("step %d: %+v", i, c)
		}
		recs := mem.ofType(audit.TypeAssignment)
		if len(recs) != i+1 {
			t.Fatalf("step %d: %d assignment records", i, len(recs))
		}
		ev := recs[i]
		if ev.Principal != admin.OID || ev.PrincipalName != admin.Name || ev.Target != "api" ||
			ev.Message != "role=agent-gate-scope-new old="+s.old+" new="+s.newVal {
			t.Fatalf("step %d: record %+v", i, ev)
		}
	}
	// no-ops write and record nothing
	st, _ := os.Stat(e.store.Path())
	if c, err := g.SetAssignment(ctx, admin, "agent-gate-scope-ops", "api", access.RW, access.RW); err != nil || !c.NoOp() {
		t.Fatalf("no-op set: %+v %v", c, err)
	}
	if c, err := g.RemoveAssignment(ctx, admin, "agent-gate-scope-new", "api", access.None); err != nil || !c.NoOp() {
		t.Fatalf("no-op remove: %+v %v", c, err)
	}
	if st2, _ := os.Stat(e.store.Path()); !st2.ModTime().Equal(st.ModTime()) || st2.Size() != st.Size() {
		t.Fatal("no-op rewrote the file")
	}
	if n := len(mem.ofType(audit.TypeAssignment)); n != 3 {
		t.Fatalf("no-op recorded: %d records", n)
	}
}

// Validation: only permission roles, only configured targets for setting,
// rw only where the target defines rw. The submitted role is echoed bounded.
func TestAssignmentValidation(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()
	mem := &memAudit{}
	g.Audit = mem
	before := e.store.Snapshot()
	long := "agent-gate-scope-" + strings.Repeat("x", 300) + "<script>"
	cases := []struct {
		name, role, target string
		r, expect          access.Right
		want               string
	}{
		{"admin role", access.RoleAdmin, "api", access.RO, access.None, "sign-in role"},
		{"member role", access.RoleMember, "api", access.RO, access.None, "sign-in role"},
		{"no scope prefix", "ops", "api", access.RO, access.None, "agent-gate-scope-<name>"},
		{"other agent-gate role", "agent-gate-ops", "api", access.RO, access.None, "agent-gate-scope-<name>"},
		{"upper case", "agent-gate-scope-Ops", "api", access.RO, access.None, "lower case"},
		{"prefix only", "agent-gate-scope-", "api", access.RO, access.None, "not a permission role"},
		{"empty role", "", "api", access.RO, access.None, "not a permission role"},
		{"too long", long, "api", access.RO, access.None, "at most 63"},
		{"unknown target", "agent-gate-scope-new", "nope", access.RO, access.None, `"nope" is not in the configuration`},
		{"bad target name", "agent-gate-scope-new", "Bad<b>", access.RO, access.None, "invalid target name"},
		{"rw without rw", "agent-gate-scope-new", "box", access.RW, access.None, "defines no rw"},
		{"rw without rw (trusted)", "agent-gate-scope-new", "api-trusted", access.RW, access.None, "defines no rw"},
		{"set none", "agent-gate-scope-new", "api", access.None, access.None, "ro or rw"},
		{"bad right", "agent-gate-scope-new", "api", access.Right(9), access.None, "ro or rw"},
		{"bad expect", "agent-gate-scope-new", "api", access.RO, access.Right(9), "expected right"},
	}
	for _, c := range cases {
		_, err := g.SetAssignment(ctx, admin, c.role, c.target, c.r, c.expect)
		if code(err) != CodeBadRequest || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && len(err.Error()) > 600 {
			t.Errorf("%s: unbounded message (%d bytes)", c.name, len(err.Error()))
		}
	}
	if _, err := g.RemoveAssignment(ctx, admin, access.RoleAdmin, "api", access.None); code(err) != CodeBadRequest {
		t.Errorf("remove fixed role: %v", err)
	}
	if _, err := g.SetAssignment(ctx, admin, long, "api", access.RO, access.None); strings.Contains(err.Error(), "<script>") || strings.Contains(err.Error(), strings.Repeat("x", 100)) {
		t.Errorf("long role echoed in full: %v", err)
	}
	if !slices.Equal(e.store.Snapshot(), before) || len(mem.ofType(audit.TypeAssignment)) != 0 {
		t.Fatal("an invalid change changed something")
	}
}

// Optimistic concurrency: a stale expectation is a conflict and changes
// nothing – also against a change made by the CLI (directly in the file).
func TestAssignmentConflict(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()
	mem := &memAudit{}
	g.Audit = mem
	// two administrators saw "ro" for viewer → api
	admin2 := access.Principal{OID: "oid-admin2", Name: "Admin 2", Roles: []string{access.RoleAdmin}}
	if _, err := g.RemoveAssignment(ctx, admin, "agent-gate-scope-viewer", "api", access.RO); err != nil {
		t.Fatal(err)
	}
	c, err := g.SetAssignment(ctx, admin2, "agent-gate-scope-viewer", "api", access.RW, access.RO)
	var ge *Error
	if code(err) != CodeConflict || !errors.As(err, &ge) || !errors.Is(err, access.ErrConflict) || c.Old != access.None ||
		!strings.Contains(ge.Msg, "it is none now, the page showed ro") {
		t.Fatalf("stale set: %+v %v", c, err)
	}
	if e.store.Assignments().Get("agent-gate-scope-viewer", "api") != access.None {
		t.Fatal("stale set applied")
	}
	if _, err := g.RemoveAssignment(ctx, admin2, "agent-gate-scope-viewer", "api", access.RO); code(err) != CodeConflict {
		t.Fatalf("stale remove: %v", err)
	}
	// stale "none": somebody added it meanwhile
	if _, err := g.SetAssignment(ctx, admin, "agent-gate-scope-viewer", "box", access.RO, access.None); err != nil {
		t.Fatal(err)
	}
	if _, err := g.SetAssignment(ctx, admin2, "agent-gate-scope-viewer", "box", access.RO, access.None); code(err) != CodeConflict {
		t.Fatalf("stale add: %v", err)
	}
	// the CLI changes the file behind the gate's back (another Store on the same file)
	cli, err := access.Open(e.store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Set(g.access.Targets(), "agent-gate-scope-ops", "api", access.RO); err != nil {
		t.Fatal(err)
	}
	bumpMTime(t, e.store.Path())
	if _, err := g.RemoveAssignment(ctx, admin, "agent-gate-scope-ops", "api", access.RW); code(err) != CodeConflict {
		t.Fatalf("change over the CLI's: %v", err)
	}
	if got := e.store.Assignments().Get("agent-gate-scope-ops", "api"); got != access.RO {
		t.Fatalf("the CLI's change was not picked up / was overwritten: %s", got)
	}
	// records: one removal and one addition, none for the conflicts
	if n := len(mem.ofType(audit.TypeAssignment)); n != 3 { // remove, add, reloaded
		t.Fatalf("%d assignment records: %+v", n, mem.ofType(audit.TypeAssignment))
	}
}

// bumpMTime gives the file a distinct modification time, so a change within
// the file system's clock resolution is still seen.
func bumpMTime(t *testing.T, path string) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	mt := st.ModTime().Add(1e9)
	if err := os.Chtimes(path, mt, mt); err != nil {
		t.Fatal(err)
	}
}

// A grant takes effect at once for Effective, list_targets (Status) and the
// target calls of the person; a revoke makes the target not_found again on
// every path – including approval of a write the person submitted before.
func TestAssignmentTakesEffectImmediately(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g, ctx := e.g, context.Background()

	visible := func() []string {
		st, err := g.Status(dave)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, ti := range st.Targets {
			out = append(out, ti.Name)
		}
		return out
	}
	if len(visible()) != 0 || g.access.Effective(dave, "api") != access.None {
		t.Fatal("dave sees something before the grant")
	}
	if _, err := g.SetAssignment(ctx, admin, "agent-gate-scope-new", "api", access.RW, access.None); err != nil {
		t.Fatal(err)
	}
	if _, err := g.SetAssignment(ctx, admin, "agent-gate-scope-new", "box", access.RO, access.None); err != nil {
		t.Fatal(err)
	}
	if g.access.Effective(dave, "api") != access.RW || !slices.Equal(visible(), []string{"api", "box"}) {
		t.Fatalf("grant not effective: %v", visible())
	}
	activate(t, g, dave)
	if _, err := g.ROHTTP(ctx, dave, "api", httpexec.Request{Method: "GET", Path: "/state"}); err != nil {
		t.Fatalf("ro_http after grant: %v", err)
	}
	// box is an unreachable ssh target: authorization passes, the connection fails
	if _, err := g.ROExec(ctx, dave, "box", "cat /x"); code(err) == CodeNotFound || code(err) == CodeForbidden || err == nil {
		t.Fatalf("ro_exec after grant: %v", err)
	}
	r, err := g.RWRequest(ctx, dave, "api", []approval.Step{httpStep("POST", "/write", "x")}, "change")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.MayApprove(dave, r); err != nil {
		t.Fatalf("may approve before revoke: %v", err)
	}

	// revoke
	if _, err := g.RemoveAssignment(ctx, admin, "agent-gate-scope-new", "api", access.RW); err != nil {
		t.Fatal(err)
	}
	if _, err := g.RemoveAssignment(ctx, admin, "agent-gate-scope-new", "box", access.RO); err != nil {
		t.Fatal(err)
	}
	if g.access.Effective(dave, "api") != access.None || len(visible()) != 0 {
		t.Fatal("revoke not effective")
	}
	if _, err := g.ROHTTP(ctx, dave, "api", httpexec.Request{Method: "GET", Path: "/state"}); code(err) != CodeNotFound {
		t.Fatalf("ro_http after revoke: %v", err)
	}
	if _, err := g.ROExec(ctx, dave, "box", "cat /x"); code(err) != CodeNotFound {
		t.Fatalf("ro_exec after revoke: %v", err)
	}
	if _, err := g.RWRequest(ctx, dave, "api", []approval.Step{httpStep("POST", "/write", "y")}, "again"); code(err) != CodeNotFound {
		t.Fatalf("rw_request after revoke: %v", err)
	}
	if err := g.MayApprove(dave, r); code(err) != CodeNotFound {
		t.Fatalf("may approve after revoke: %v", err)
	}
	if _, err := approveT(t, g, ctx, dave, r.ID, r.Hash); code(err) != CodeNotFound {
		t.Fatalf("approve after revoke: %v", err)
	}
	if got, _ := g.RWGet(dave, r.ID); got.State != approval.Pending {
		t.Fatalf("request state %s", got.State)
	}
	for _, h := range hits() {
		if h.method != "GET" {
			t.Fatalf("a write reached the target: %+v", h)
		}
	}
}

// A dangling entry (target no longer configured) is shown and can be
// removed; it cannot be set.
func TestAssignmentRemoveDangling(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()
	if _, err := e.store.Set(access.Targets{"gone": {HasRW: true}}, "agent-gate-scope-ops", "gone", access.RW); err != nil {
		t.Fatal(err)
	}
	_, a, err := g.Catalogue(admin)
	if err != nil || len(a.Dangling) != 1 || a.Dangling[0].Target != "gone" {
		t.Fatalf("catalogue: %+v %v", a, err)
	}
	if _, err := g.SetAssignment(ctx, admin, "agent-gate-scope-ops", "gone", access.RO, access.RW); code(err) != CodeBadRequest {
		t.Fatalf("set on dangling: %v", err)
	}
	if c, err := g.RemoveAssignment(ctx, admin, "agent-gate-scope-ops", "gone", access.RW); err != nil || c.Old != access.RW {
		t.Fatalf("remove dangling: %+v %v", c, err)
	}
	if _, a, _ := g.Catalogue(admin); len(a.Dangling) != 0 {
		t.Fatal("still dangling")
	}
}

// The catalogue returns what the editor needs: targets with rw facts, the
// assignments, dangling and capped entries, and a broken file as Problem
// (audited once) – during which changes are refused and decisions keep the
// last good state.
func TestCatalogueAndBrokenFile(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()
	mem := &memAudit{}
	g.Audit = mem
	if _, err := e.store.Set(access.Targets{"box": {HasRW: true}}, "agent-gate-scope-viewer", "box", access.RW); err != nil {
		t.Fatal(err)
	}
	defs, a, err := g.Catalogue(admin)
	if err != nil {
		t.Fatal(err)
	}
	rw := map[string]bool{}
	for _, d := range defs {
		rw[d.Name] = d.RW
	}
	if len(defs) != 5 || !rw["api"] || rw["box"] || rw["api-trusted"] {
		t.Fatalf("defs: %+v", defs)
	}
	if len(a.Capped) != 1 || a.Capped[0].Target != "box" || a.Problem != nil || len(a.Entries) != 7 {
		t.Fatalf("assignments: %+v", a)
	}

	// the file is broken from outside
	if err := os.WriteFile(e.store.Path(), []byte(`{"roles":{"agent-gate-admin":{"api":"rw"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bumpMTime(t, e.store.Path())
	for i := 0; i < 3; i++ {
		_, a, _ = g.Catalogue(admin)
	}
	if a.Problem == nil || len(a.Entries) != 7 {
		t.Fatalf("broken file: %+v", a)
	}
	if errs := mem.ofType(audit.TypeError); len(errs) != 1 || errs[0].Code != "assignments_invalid" {
		t.Fatalf("error records: %+v", errs)
	}
	if _, err := g.SetAssignment(ctx, admin, "agent-gate-scope-new", "api", access.RO, access.None); code(err) != CodeUnavailable {
		t.Fatalf("set on a broken file: %v", err)
	}
	if g.access.Effective(alice, "api") != access.RW {
		t.Fatal("decision did not keep the last good state")
	}
	// fixed
	if err := os.WriteFile(e.store.Path(), []byte(`{"roles":{"agent-gate-scope-ops":{"api":"ro"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bumpMTime(t, e.store.Path())
	if _, a, _ = g.Catalogue(admin); a.Problem != nil || len(a.Entries) != 1 {
		t.Fatalf("after fix: %+v", a)
	}
	if recs := mem.ofType(audit.TypeAssignment); len(recs) != 1 || recs[0].Code != "reloaded" {
		t.Fatalf("reload records: %+v", recs)
	}
	if _, err := g.SetAssignment(ctx, admin, "agent-gate-scope-ops", "api", access.RW, access.RO); err != nil {
		t.Fatalf("set after fix: %v", err)
	}
}
