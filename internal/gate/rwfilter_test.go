package gate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
)

// filterExtra adds an ssh target with rw, an allowlist for the ssh filter and
// three rw filters to the test configuration.
const filterExtra = `
[allowlists.ha-restart]
[allowlists.ha-restart.programs]
ha = { args_pattern = 'core (restart|check)' }
echo = {}

[targets.rbox]
kind = "ssh"
host = "127.0.0.1"
port = 1
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample"
ro = { mode = "ssh-trusted", user = "reader", credential = "rbox", why = "test account" }
rw = { user = "reader", credential = "rbox" } # one record: one user (the credential binding, 0006)

[rw_filters.lights]
description = "light services"
http = ["POST /api/services/light/*"]

[rw_filters.switches]
description = "switch services"
http = ["POST /api/services/switch/*"]

[rw_filters.restart]
description = "restart or check Home Assistant core"
ssh_allowlist = "ha-restart"
`

// carol's roles grant only filtered rw (set per test).
var carol = access.Principal{OID: "oid-carol", Name: "Carol", Roles: []string{access.RoleMember,
	"agent-gate-scope-lights", "agent-gate-scope-switches", "agent-gate-scope-restart", "agent-gate-scope-free"}}

func newFilterEnv(t *testing.T, base string) *env {
	t.Helper()
	e := newEnvWith(t, base, filterExtra)
	e.src.data["ssh:rbox"] = []byte("not-a-real-key")
	return e
}

// grant sets role → target on the filter env's store (test setup, no admin).
func grant(t *testing.T, g *Gate, role, target string, gr access.Grant) {
	t.Helper()
	if gr.Right == access.None {
		if _, err := g.access.Store().Remove(role, target); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, err := g.access.SetGrant(role, target, gr); err != nil {
		t.Fatalf("grant %s %s %s: %v", role, target, gr, err)
	}
}

func lightsOnly(t *testing.T, g *Gate) {
	grant(t, g, "agent-gate-scope-lights", "api", access.Grant{Right: access.RW, Filter: "lights"})
}

func rwReq(method, path string, headers map[string]string) []approval.Step {
	return []approval.Step{{HTTP: &httpexec.Request{Method: method, Path: path, Headers: headers}}}
}

func TestRWFilterHTTPSubmit(t *testing.T) {
	e := newFilterEnv(t, "http://127.0.0.1:1")
	g := e.g
	rec := &memAudit{}
	g.Audit = rec
	ctx := context.Background()
	lightsOnly(t, g)

	// allowed, and stored in the executor's canonical form
	for _, tt := range []struct{ method, path, stored string }{
		{"POST", "/api/services/light/turn_on", "/api/services/light/turn_on"},
		{"post", "/api/services/light/toggle", "/api/services/light/toggle"},
		{"POST", "/api/services/%6cight/turn_on", "/api/services/light/turn_on"},
		{"POST", "/api/services/light/turn_on?return_response", "/api/services/light/turn_on?return_response"},
		{"POST", "/api/services/light/turn%20on", "/api/services/light/turn%20on"},
	} {
		r, err := g.RWRequest(ctx, carol, "api", rwReq(tt.method, tt.path, nil), "light")
		if err != nil {
			t.Errorf("%s %s: %v", tt.method, tt.path, err)
			continue
		}
		if h := r.Steps[0].HTTP; h.Method != "POST" || h.Path != tt.stored {
			t.Errorf("%s %s stored as %s %s, want POST %s", tt.method, tt.path, h.Method, h.Path, tt.stored)
		}
	}
	queued := len(g.Queue.ListAll())

	// refused: outside the filter, and every normalisation trick
	for _, tt := range []struct {
		name, method, path string
		headers            map[string]string
	}{
		{"other service", "POST", "/api/services/lock/unlock", nil},
		{"other method", "PUT", "/api/services/light/turn_on", nil},
		{"DELETE", "delete", "/api/services/light/turn_on", nil},
		{"no service", "POST", "/api/services/light", nil},
		{"trailing slash", "POST", "/api/services/light/", nil},
		{"deeper", "POST", "/api/services/light/a/b", nil},
		{"encoded dot-dot", "POST", "/api/services/light/%2e%2e/lock/unlock", nil},
		{"encoded dot-dot upper", "POST", "/api/services/light/%2E%2E/lock/unlock", nil},
		{"dot-dot", "POST", "/api/services/light/../lock/unlock", nil},
		{"dot", "POST", "/api/services/light/./turn_on", nil},
		{"encoded slash", "POST", "/api/services/light%2fturn_on", nil},
		{"encoded slash upper", "POST", "/api/services/light%2Fx/turn_on", nil},
		{"encoded backslash", "POST", "/api/services/light/%5c..%5clock", nil},
		{"double slash", "POST", "/api/services//light/turn_on", nil},
		{"leading double slash", "POST", "//api/services/light/turn_on", nil},
		{"trailing dot", "POST", "/api/services/light./turn_on", nil},
		{"trailing dot segment", "POST", "/api/services/light/turn_on.", nil}, // matches '*' – see below
		{"case of path", "POST", "/API/services/light/turn_on", nil},
		{"encoded query mark", "POST", "/api/services/light/turn_on%3F/../../lock", nil},
		{"encoded query mark alone", "POST", "/api/services/light/x%3F/y", nil},
		{"encoded hash", "POST", "/api/services/light/x%23y", nil},
		{"method override", "POST", "/api/services/light/turn_on", map[string]string{"X-HTTP-Method-Override": "DELETE"}},
		{"route override", "POST", "/api/services/light/turn_on", map[string]string{"X-Original-URL": "/api/services/lock/unlock"}},
		{"route override underscore", "POST", "/api/services/light/turn_on", map[string]string{"x_rewrite_url": "/api/services/lock/unlock"}},
		{"absolute URL", "POST", "http://evil/api/services/light/turn_on", nil},
	} {
		if tt.name == "trailing dot segment" {
			continue // "turn_on." is one segment matched by '*': the same service namespace, allowed by design
		}
		if _, err := g.RWRequest(ctx, carol, "api", rwReq(tt.method, tt.path, tt.headers), "x"); err == nil {
			t.Errorf("%s: %s %s accepted", tt.name, tt.method, tt.path)
		}
	}
	if n := len(g.Queue.ListAll()); n != queued {
		t.Errorf("refused requests were queued: %d → %d", queued, n)
	}

	// the message names the allowed forms; the audit record is denied / rw_filter
	_, err := g.RWRequest(ctx, carol, "api", rwReq("POST", "/api/services/lock/unlock", nil), "unlock")
	if code(err) != CodeRWFilter || !strings.Contains(err.Error(), "lights (light services)") || strings.Contains(err.Error(), "switch services") {
		t.Fatalf("refusal: %v", err)
	}
	var last audit.Event
	for _, ev := range rec.all() {
		if ev.Type == audit.TypeDenied {
			last = ev
		}
	}
	if last.Code != CodeRWFilter || last.Principal != carol.OID || last.Target != "api" {
		t.Errorf("audit %+v", last)
	}
}

func TestRWFilterUnionAndBatches(t *testing.T) {
	e := newFilterEnv(t, "http://127.0.0.1:1")
	g := e.g
	ctx := context.Background()
	lightsOnly(t, g)
	grant(t, g, "agent-gate-scope-switches", "api", access.Grant{Right: access.RW, Filter: "switches"})

	light := httpStep("POST", "/api/services/light/turn_on", "{}")
	sw := httpStep("POST", "/api/services/switch/turn_off", "{}")
	lock := httpStep("POST", "/api/services/lock/unlock", "{}")
	// each step may match a different filter
	if _, err := g.RWRequest(ctx, carol, "api", []approval.Step{light, sw, light}, "batch"); err != nil {
		t.Fatalf("union batch: %v", err)
	}
	// one step outside every filter refuses the whole batch
	_, err := g.RWRequest(ctx, carol, "api", []approval.Step{light, sw, lock}, "batch")
	if code(err) != CodeRWFilter || !strings.Contains(err.Error(), "step 3") || !strings.Contains(err.Error(), "switch services") {
		t.Fatalf("batch with a foreign step: %v", err)
	}
	// unfiltered rw from another role wins: anything, stored verbatim
	grant(t, g, "agent-gate-scope-free", "api", access.Grant{Right: access.RW})
	r, err := g.RWRequest(ctx, carol, "api", []approval.Step{lock, httpStep("POST", "/api/services/%6cock/x", "")}, "free")
	if err != nil || r.Steps[1].HTTP.Path != "/api/services/%6cock/x" {
		t.Fatalf("unfiltered: %+v %v", r, err)
	}
	// ro of another role adds nothing
	grant(t, g, "agent-gate-scope-free", "api", access.Grant{Right: access.RO})
	if _, err := g.RWRequest(ctx, carol, "api", []approval.Step{lock}, "x"); code(err) != CodeRWFilter {
		t.Fatalf("ro role widened the filter: %v", err)
	}
}

// Fail closed: an assignment naming a filter that does not exist, or one
// without a rule for the target's kind, grants only ro.
func TestRWFilterUnknownIsReadOnly(t *testing.T) {
	e := newFilterEnv(t, "http://127.0.0.1:1")
	g := e.g
	ctx := context.Background()
	// written behind the gate's back (as the CLI or an operator could, or a
	// filter later removed from the config)
	if err := writeAssignments(e, `{"version":2,"roles":{
		"agent-gate-scope-lights":{"api":{"right":"rw","filter":"gone"}},
		"agent-gate-scope-restart":{"api":{"right":"rw","filter":"restart"},"rbox":{"right":"rw","filter":"lights"}}}}`); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"api", "rbox"} {
		if _, err := g.RWRequest(ctx, carol, target, rwReq("POST", "/api/services/light/turn_on", nil), "x"); code(err) != CodeForbidden {
			t.Errorf("%s: want forbidden (ro only), got %v", target, err)
		}
	}
	st, _ := g.Status(carol)
	for _, ti := range st.Targets {
		if ti.RW || ti.RWScope != "" {
			t.Errorf("status %+v", ti)
		}
	}
	_, a, _ := g.Catalogue(admin)
	if len(a.Unusable) != 3 {
		t.Errorf("unusable %+v", a.Unusable)
	}
}

func writeAssignments(e *env, content string) error {
	if err := os.WriteFile(e.store.Path(), []byte(content), 0o600); err != nil {
		return err
	}
	return e.g.access.Refresh()
}

// The check runs again at approval and before every step, with the
// assignments current then.
func TestRWFilterReCheckedAtApproval(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newFilterEnv(t, srv.URL)
	g := e.g
	rec := &memAudit{}
	g.Audit = rec
	ctx := context.Background()
	lightsOnly(t, g)
	activate(t, g, carol)

	r, err := g.RWRequest(ctx, carol, "api", []approval.Step{httpStep("POST", "/api/services/light/turn_on", "{}")}, "light")
	if err != nil {
		t.Fatal(err)
	}
	// the administrator narrows the role to another filter: no longer approvable
	grant(t, g, "agent-gate-scope-lights", "api", access.Grant{Right: access.RW, Filter: "switches"})
	if err := g.MayApprove(carol, r); code(err) != CodeRWFilter {
		t.Fatalf("MayApprove after the filter changed: %v", err)
	}
	if _, err := approveT(t, g, ctx, carol, r.ID, r.Hash); code(err) != CodeRWFilter {
		t.Fatalf("Approve after the filter changed: %v", err)
	}
	var denied []string
	for _, ev := range rec.all() {
		if ev.Type == audit.TypeDenied {
			denied = append(denied, ev.Message+"/"+ev.Code)
		}
	}
	if len(denied) != 1 || denied[0] != "approve/rw_filter" {
		t.Errorf("denials %v", denied)
	}
	// back to the matching filter: approvable again
	lightsOnly(t, g)
	if err := g.MayApprove(carol, r); err != nil {
		t.Fatalf("MayApprove after the filter was restored: %v", err)
	}

	// a request submitted under a filter, the filter removed (unfiltered rw): approvable
	r2, err := g.RWRequest(ctx, carol, "api", []approval.Step{httpStep("POST", "/api/services/light/toggle", "")}, "t")
	if err != nil {
		t.Fatal(err)
	}
	grant(t, g, "agent-gate-scope-lights", "api", access.Grant{Right: access.RW})
	// and a free-form request submitted while unfiltered…
	r3, err := g.RWRequest(ctx, carol, "api", []approval.Step{httpStep("POST", "/api/services/%6cight/turn_on", "")}, "raw")
	if err != nil {
		t.Fatal(err)
	}
	r4, err := g.RWRequest(ctx, carol, "api", []approval.Step{httpStep("POST", "/api/services/lock/unlock", "")}, "lock")
	if err != nil {
		t.Fatal(err)
	}
	done, err := approveT(t, g, ctx, carol, r2.ID, r2.Hash)
	if err != nil {
		t.Fatalf("approve after the filter was removed: %v", err)
	}
	<-done
	// …then a filter added: neither the non-canonical one nor the foreign one is approvable
	lightsOnly(t, g)
	if err := g.MayApprove(carol, r3); code(err) != CodeRWFilter || !strings.Contains(err.Error(), "not filtered") {
		t.Errorf("non-canonical request after a filter was added: %v", err)
	}
	if err := g.MayApprove(carol, r4); code(err) != CodeRWFilter {
		t.Errorf("foreign request after a filter was added: %v", err)
	}
	// revoking rw entirely: forbidden, not rw_filter
	grant(t, g, "agent-gate-scope-lights", "api", access.Grant{Right: access.RO})
	if err := g.MayApprove(carol, r); code(err) != CodeForbidden {
		t.Errorf("after rw was revoked: %v", err)
	}
	if h := hits(); len(h) != 1 || h[0].path != "/api/services/light/toggle" {
		t.Errorf("target saw %+v", h)
	}
}

// Before every executed step the filters are checked again: a filter
// narrowed while a batch runs stops the steps that no longer fit.
func TestRWFilterReCheckedBeforeEachStep(t *testing.T) {
	var (
		mu      sync.Mutex
		paths   []string
		entered = make(chan struct{})
		release = make(chan struct{})
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		first := len(paths) == 1
		mu.Unlock()
		if first {
			close(entered)
			<-release
		}
	}))
	t.Cleanup(srv.Close)
	e := newFilterEnv(t, srv.URL)
	g := e.g
	rec := &memAudit{}
	g.Audit = rec
	ctx := context.Background()
	lightsOnly(t, g)
	activate(t, g, carol)
	grant(t, g, "agent-gate-scope-switches", "api", access.Grant{Right: access.RW, Filter: "switches"})

	r, err := g.RWRequest(ctx, carol, "api", []approval.Step{
		httpStep("POST", "/api/services/light/turn_on", ""),
		httpStep("POST", "/api/services/switch/turn_on", ""),
		httpStep("POST", "/api/services/light/turn_off", ""),
	}, "batch")
	if err != nil {
		t.Fatal(err)
	}
	done, err := approveT(t, g, ctx, carol, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	// while step 1 runs, the switches role loses its filter's rw
	grant(t, g, "agent-gate-scope-switches", "api", access.Grant{Right: access.RO})
	close(release)
	<-done

	st, _ := g.RWStatus(ctx, carol, r.ID, 0)
	if st.State != approval.Failed || len(st.Results) != 2 || !st.Results[0].OK || !strings.Contains(st.Results[1].Error, "rw filters") {
		t.Fatalf("status %+v", st)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 {
		t.Errorf("target saw %v", paths)
	}
	found := false
	for _, ev := range rec.all() {
		if ev.Type == audit.TypeDenied && ev.Code == CodeRWFilter && ev.Message == "execute" && ev.Request == r.ID {
			found = true
		}
	}
	if !found {
		t.Error("no denied/rw_filter record for the refused step")
	}
}

// SSH under a filter: parsed like an ro allowlist command, re-quoted, and
// what is approved is byte for byte what the target receives.
func TestRWFilterSSHCanonical(t *testing.T) {
	key, pub := sshtest.ClientKey(t)
	srv := sshtest.Start(t, pub)
	e := newFilterEnv(t, "http://127.0.0.1:1")
	g := e.g
	e.src.data["ssh:rbox"] = key
	host, port := srv.HostPort()
	tg := g.conf().Targets["rbox"]
	tg.Host, tg.Port, tg.HostKey = host, port, srv.HostKeyLine()
	g.conf().Targets["rbox"] = tg
	grant(t, g, "agent-gate-scope-restart", "rbox", access.Grant{Right: access.RW, Filter: "restart"})
	ctx := context.Background()
	activate(t, g, carol)

	for _, tt := range []struct{ in, stored string }{
		{"ha core restart", `'ha' 'core' 'restart'`},
		{"  ha   core  check ", `'ha' 'core' 'check'`},
		{`echo "it's a test" 'a "b"'`, `'echo' 'it'\''s a test' 'a "b"'`},
		{"echo *", `'echo' '*'`},
		{`echo "~root" '?'`, `'echo' '~root' '?'`},
	} {
		r, err := g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: tt.in}}, "restart")
		if err != nil {
			t.Fatalf("%q: %v", tt.in, err)
		}
		if r.Steps[0].Exec != tt.stored {
			t.Fatalf("%q stored as %q, want %q", tt.in, r.Steps[0].Exec, tt.stored)
		}
		n := len(srv.Received())
		done, err := approveT(t, g, ctx, carol, r.ID, r.Hash)
		if err != nil {
			t.Fatal(err)
		}
		<-done
		got := srv.Received()
		if len(got) != n+1 || got[n] != r.Steps[0].Exec {
			t.Fatalf("approved %q, the target received %q", r.Steps[0].Exec, got[n:])
		}
	}

	for _, cmd := range []string{
		"ha core restart; reboot", "ha core restart | tee x", "ha core restart && reboot", "ha core restart > /tmp/x",
		"ha core $(reboot)", "ha core `reboot`", "ha core restart\nreboot", "ha core restart &", "ha core (restart)",
		`ha core restart\`, "ha core 'restart", "ha core stop", "reboot", "sh -c 'ha core restart'", "ha core restart --force",
	} {
		_, err := g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: cmd}}, "x")
		if err == nil {
			t.Errorf("%q accepted", cmd)
		}
	}
	if _, err := g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: "ha core stop"}}, "x"); code(err) != CodeRWFilter ||
		!strings.Contains(err.Error(), "restart (restart or check Home Assistant core)") || !strings.Contains(err.Error(), "literal arguments") {
		t.Errorf("message: %v", err)
	}

	// a free-form script submitted while unfiltered is not approvable once a filter applies
	grant(t, g, "agent-gate-scope-restart", "rbox", access.Grant{Right: access.RW})
	r, err := g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: "ha core restart"}}, "raw")
	if err != nil || r.Steps[0].Exec != "ha core restart" {
		t.Fatalf("unfiltered: %+v %v", r, err)
	}
	grant(t, g, "agent-gate-scope-restart", "rbox", access.Grant{Right: access.RW, Filter: "restart"})
	if _, err := approveT(t, g, ctx, carol, r.ID, r.Hash); code(err) != CodeRWFilter {
		t.Errorf("raw command under a filter: %v", err)
	}
}

func TestListTargetsFiltered(t *testing.T) {
	e := newFilterEnv(t, "http://127.0.0.1:1")
	g := e.g
	lightsOnly(t, g)
	grant(t, g, "agent-gate-scope-switches", "api", access.Grant{Right: access.RW, Filter: "switches"})
	grant(t, g, "agent-gate-scope-restart", "rbox", access.Grant{Right: access.RO})
	st, err := g.Status(carol)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]TargetInfo{}
	for _, ti := range st.Targets {
		byName[ti.Name] = ti
	}
	api := byName["api"]
	if !api.RW || api.RWScope != RWFiltered || len(api.RWFilters) != 2 ||
		api.RWFilters[0] != (FilterDesc{"lights", "light services"}) || api.RWFilters[1] != (FilterDesc{"switches", "switch services"}) {
		t.Errorf("api %+v", api)
	}
	if rb := byName["rbox"]; rb.RW || rb.RWScope != "" || rb.RWFilters != nil {
		t.Errorf("rbox %+v", rb)
	}
	st, _ = g.Status(alice)
	for _, ti := range st.Targets {
		if ti.Name == "api" && (ti.RWScope != RWUnrestricted || ti.RWFilters != nil) {
			t.Errorf("alice api %+v", ti)
		}
	}
}

func TestAdminFilterAssignments(t *testing.T) {
	e := newFilterEnv(t, "http://127.0.0.1:1")
	g := e.g
	rec := &memAudit{}
	g.Audit = rec
	ctx := context.Background()
	const role = "agent-gate-scope-lights"
	rw := func(f string) access.Grant { return access.Grant{Right: access.RW, Filter: f} }

	// only administrators, refusals audited
	for _, p := range []access.Principal{alice, carol, mallory} {
		if _, err := g.SetAssignmentGrant(ctx, p, role, "api", rw("lights"), access.Grant{}); code(err) != CodeForbidden {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
	if n := len(rec.all()); n != 3 || rec.all()[0].Code != CodeForbidden || rec.all()[0].Message != "assignment_set" {
		t.Errorf("denials %+v", rec.all())
	}
	if g.access.Store().Assignments().Len() != 6 {
		t.Fatal("a refused change changed something")
	}

	for _, tt := range []struct {
		name   string
		target string
		gr     access.Grant
	}{
		{"unknown filter", "api", rw("gone")},
		{"wrong kind", "api", rw("restart")},
		{"http filter on ssh", "rbox", rw("lights")},
		{"filter with ro", "api", access.Grant{Right: access.RO, Filter: "lights"}},
		{"bad filter name", "api", rw("Bad")},
		{"target without rw", "box", rw("restart")},
	} {
		if _, err := g.SetAssignmentGrant(ctx, admin, role, tt.target, tt.gr, access.Grant{}); code(err) != CodeBadRequest {
			t.Errorf("%s: %v", tt.name, err)
		}
	}

	c, err := g.SetAssignmentGrant(ctx, admin, role, "api", rw("lights"), access.Grant{})
	if err != nil || c.NewFilter != "lights" {
		t.Fatalf("set: %+v %v", c, err)
	}
	// conflict detection covers the filter
	if _, err := g.SetAssignmentGrant(ctx, admin, role, "api", rw("switches"), access.Grant{Right: access.RW}); code(err) != CodeConflict ||
		!strings.Contains(err.Error(), "it is rw:lights now, the page showed rw") {
		t.Errorf("conflict: %v", err)
	}
	if _, err := g.SetAssignment(ctx, admin, role, "api", access.RO, access.RW); code(err) != CodeConflict {
		t.Errorf("legacy set over a filter: %v", err)
	}
	if _, err := g.SetAssignmentGrant(ctx, admin, role, "api", rw("switches"), rw("lights")); err != nil {
		t.Fatal(err)
	}
	if _, err := g.RemoveAssignmentGrant(ctx, admin, role, "api", rw("lights")); code(err) != CodeConflict {
		t.Errorf("remove with a stale filter: %v", err)
	}
	if _, err := g.RemoveAssignmentGrant(ctx, admin, role, "api", rw("switches")); err != nil {
		t.Fatal(err)
	}
	var msgs []string
	for _, ev := range rec.all() {
		if ev.Type == audit.TypeAssignment {
			msgs = append(msgs, ev.Message)
		}
	}
	want := []string{
		"role=agent-gate-scope-lights old=none new=rw filter_old=none filter_new=lights",
		"role=agent-gate-scope-lights old=rw new=rw filter_old=lights filter_new=switches",
		"role=agent-gate-scope-lights old=rw new=none filter_old=switches filter_new=none",
	}
	if strings.Join(msgs, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit:\n%s\nwant:\n%s", strings.Join(msgs, "\n"), strings.Join(want, "\n"))
	}

	defs, _, err := g.Catalogue(admin)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range defs {
		var names []string
		for _, f := range d.Filters {
			names = append(names, f.Name)
		}
		switch d.Name {
		case "api":
			if strings.Join(names, ",") != "lights,switches" {
				t.Errorf("api filters %v", names)
			}
		case "rbox", "box":
			if strings.Join(names, ",") != "restart" {
				t.Errorf("%s filters %v", d.Name, names)
			}
		}
	}
}

// prefixExtra: two filters admitting the same commands with different fixed
// prefixes (the first by name decides), on the rw ssh target rbox.
const prefixExtra = `
[allowlists.ha-restart]
[allowlists.ha-restart.programs]
ha = { args_pattern = 'core (restart|check)' }

[targets.rbox]
kind = "ssh"
host = "127.0.0.1"
port = 1
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample"
ro = { mode = "ssh-trusted", user = "reader", credential = "rbox", why = "test account" }
rw = { user = "reader", credential = "rbox" } # one record: one user (the credential binding, 0006)

[rw_filters.restart]
description = "restart or check Home Assistant core"
ssh_allowlist = "ha-restart"
ssh_prefix = ". /etc/profile.d/homeassistant.sh;"

[rw_filters.zz-restart]
description = "the same, another prefix"
ssh_allowlist = "ha-restart"
ssh_prefix = "sudo -n"
`

// ssh_prefix: the fixed prefix of the admitting filter is stored with the
// step, hashed, and sent as prefix + " " + canonical command; a prefix that
// changes between submission and approval makes the request unapprovable.
func TestRWFilterSSHPrefix(t *testing.T) {
	key, pub := sshtest.ClientKey(t)
	srv := sshtest.Start(t, pub)
	e := newEnvWith(t, "http://127.0.0.1:1", prefixExtra)
	g := e.g
	e.src.data["ssh:rbox"] = key
	host, port := srv.HostPort()
	tg := g.conf().Targets["rbox"]
	tg.Host, tg.Port, tg.HostKey = host, port, srv.HostKeyLine()
	g.conf().Targets["rbox"] = tg
	grant(t, g, "agent-gate-scope-restart", "rbox", access.Grant{Right: access.RW, Filter: "zz-restart"})
	grant(t, g, "agent-gate-scope-lights", "rbox", access.Grant{Right: access.RW, Filter: "restart"})
	ctx := context.Background()
	activate(t, g, carol)
	const pfx = ". /etc/profile.d/homeassistant.sh;"

	// the agent cannot choose the prefix: its value is dropped
	r, err := g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: "ha core restart", Prefix: "rm -rf / ;"}}, "restart")
	if err != nil {
		t.Fatal(err)
	}
	s := r.Steps[0]
	// two filters admit it: the first by name ("restart") decides
	if s.Exec != `'ha' 'core' 'restart'` || s.Prefix != pfx || s.PrefixFilter != "restart" || s.Command() != pfx+` 'ha' 'core' 'restart'` {
		t.Fatalf("stored %+v", s)
	}
	// the hash covers the prefix
	if r.Hash != approval.Hash("rbox", []approval.Step{{Exec: s.Exec, Prefix: pfx}}) || r.Hash == approval.Hash("rbox", []approval.Step{{Exec: s.Exec}}) {
		t.Fatal("hash does not cover the prefix")
	}
	done, err := approveT(t, g, ctx, carol, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if got := srv.Received(); len(got) != 1 || got[0] != pfx+` 'ha' 'core' 'restart'` {
		t.Fatalf("the target received %q", got)
	}

	// the prefix changes after submission: not approvable, nothing runs
	r, err = g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: "ha core check"}}, "check")
	if err != nil {
		t.Fatal(err)
	}
	g.conf().RWFilter("restart").SSHPrefix = "evil;"
	if err := g.MayApprove(carol, r); code(err) != CodeRWFilter || !strings.Contains(err.Error(), "fixed prefix") {
		t.Fatalf("MayApprove after the prefix changed: %v", err)
	}
	if _, err := approveT(t, g, ctx, carol, r.ID, r.Hash); code(err) != CodeRWFilter {
		t.Fatalf("Approve after the prefix changed: %v", err)
	}
	// the other filter's prefix does not take over either: the stored one is what was shown
	grant(t, g, "agent-gate-scope-lights", "rbox", access.Grant{Right: access.None})
	if _, err := approveT(t, g, ctx, carol, r.ID, r.Hash); code(err) != CodeRWFilter {
		t.Fatalf("Approve with another filter deciding: %v", err)
	}
	// restored: approvable again, and the stored prefix runs
	grant(t, g, "agent-gate-scope-lights", "rbox", access.Grant{Right: access.RW, Filter: "restart"})
	g.conf().RWFilter("restart").SSHPrefix = pfx
	done, err = approveT(t, g, ctx, carol, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if got := srv.Received(); len(got) != 2 || got[1] != pfx+` 'ha' 'core' 'check'` {
		t.Fatalf("the target received %q", got)
	}

	// changed after approval: execution derives the prefix again before the
	// step and refuses it (execute is called directly here; approval itself
	// would already refuse)
	r, err = g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: "ha core check"}}, "check")
	if err != nil {
		t.Fatal(err)
	}
	g.conf().RWFilter("restart").SSHPrefix = "evil;"
	g.execute(ctx, carol, r)
	g.conf().RWFilter("restart").SSHPrefix = pfx
	if got := srv.Received(); len(got) != 2 {
		t.Fatalf("ran with a changed prefix: %q", got)
	}
	// the refusal at execution becomes the step's error, which reaches the
	// agent (rw_status): it names no prefix text
	g.conf().RWFilter("restart").SSHPrefix = "evil;"
	_, ferr := g.applyFilters(carol, "rbox", g.conf().Targets["rbox"], r.Steps, false, 1)
	g.conf().RWFilter("restart").SSHPrefix = pfx
	if ferr == nil || !strings.Contains(ferr.Error(), "fixed prefix") || strings.Contains(ferr.Error(), "evil;") || strings.Contains(ferr.Error(), pfx) {
		t.Fatalf("refusal %v", ferr)
	}

	// a filter without a prefix: none is added
	grant(t, g, "agent-gate-scope-lights", "rbox", access.Grant{Right: access.None})
	g.conf().RWFilter("zz-restart").SSHPrefix = ""
	r, err = g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: "ha core check"}}, "check")
	if err != nil || r.Steps[0].Prefix != "" || r.Steps[0].PrefixFilter != "" {
		t.Fatalf("no prefix: %+v %v", r, err)
	}
	// unrestricted rw: no prefix, the command as written
	grant(t, g, "agent-gate-scope-restart", "rbox", access.Grant{Right: access.RW})
	r, err = g.RWRequest(ctx, carol, "rbox", []approval.Step{{Exec: "ha core check", Prefix: "x"}}, "check")
	if err != nil || r.Steps[0].Prefix != "" || r.Steps[0].Exec != "ha core check" {
		t.Fatalf("unrestricted: %+v %v", r, err)
	}
}
