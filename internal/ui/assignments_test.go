package ui

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
)

var assignmentRoutes = []string{"/assignments/set", "/assignments/remove"}

// postFull posts with the session's CSRF token and returns status and body.
func (b *browser) postFull(t *testing.T, p string, form url.Values, origin string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest("POST", b.e.srv.URL+path(p), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(body), resp.Header
}

// change submits an assignment form with the session's CSRF token.
func (b *browser) change(t *testing.T, route string, form url.Values) (int, string, http.Header) {
	t.Helper()
	form.Set("csrf", b.csrf)
	return b.postFull(t, route, form, "")
}

func setForm(role, target, right, expect string) url.Values {
	return url.Values{"role": {role}, "target": {target}, "right": {right}, "expect": {expect}}
}

func (e *env) right(role, target string) access.Right {
	return e.Store.Assignments().Get(role, target)
}

func (e *env) assignmentRecords() []audit.Event {
	var out []audit.Event
	for _, ev := range e.events.Recent(1000) {
		if ev.Type == audit.TypeAssignment {
			out = append(out, ev)
		}
	}
	return out
}

// Every new route refuses anonymous requests, members (also with a valid
// CSRF token, also with malformed values) and – for an administrator – a
// missing or foreign CSRF token and a cross-origin request. Nothing changes;
// refusals of signed-in non-administrators are audited.
func TestAssignmentRoutesRefuse(t *testing.T) {
	e := setup(t)
	before := e.Store.Snapshot()
	unchanged := func(where string) {
		t.Helper()
		if got := e.Store.Snapshot(); len(got) != len(before) || e.right("agent-gate-scope-viewer", "api") != access.RO || e.right("agent-gate-scope-new", "api") != access.None {
			t.Fatalf("%s: assignments changed", where)
		}
	}
	forms := map[string]url.Values{
		"/assignments/set":    setForm("agent-gate-scope-new", "api", "rw", "none"),
		"/assignments/remove": setForm("agent-gate-scope-viewer", "api", "", "ro"),
	}

	anon := e.browser()
	for _, r := range assignmentRoutes {
		if code, _, _ := anon.postFull(t, r, forms[r], ""); code != http.StatusUnauthorized {
			t.Errorf("anonymous %s: %d", r, code)
		}
	}
	if _, body := anon.get(t, "/settings"); !strings.Contains(body, "Sign in with Microsoft") || strings.Contains(body, "agent-gate-scope") {
		t.Error("anonymous sees the editor")
	}
	unchanged("anonymous")

	for _, u := range []entratest.User{alice, mallory} {
		b := e.signedIn(t, u)
		for _, r := range assignmentRoutes {
			code, body, _ := b.change(t, r, forms[r])
			if code != http.StatusForbidden || !strings.Contains(body, "administrators only") || strings.Contains(body, "agent-gate-scope") || strings.Contains(body, `name="csrf"`) {
				t.Errorf("%s %s: %d %q", u.Name, r, code, body)
			}
			// malformed values do not get past the administrator check either
			if code, _, _ := b.change(t, r, setForm("<x>", "<y>", "zz", "qq")); code != http.StatusForbidden {
				t.Errorf("%s %s malformed: %d", u.Name, r, code)
			}
		}
		if resp, body := b.get(t, "/settings"); resp.StatusCode != http.StatusForbidden || strings.Contains(withoutAriaHidden(body), "hidden") || strings.Contains(body, "agent-gate-scope") {
			t.Errorf("%s /settings: %d", u.Name, resp.StatusCode)
		}
		if _, page := b.get(t, "/"); strings.Contains(page, path("/settings")) {
			t.Errorf("%s sees the link to the editor", u.Name)
		}
		denied := map[string]bool{}
		for _, ev := range e.events.Recent(1000) {
			if ev.Type == audit.TypeDenied && ev.Principal == u.OID && ev.Code == "forbidden" {
				denied[ev.Message] = true
			}
		}
		if !denied["assignment_set"] || !denied["assignment_remove"] {
			t.Errorf("%s: refusals not audited: %v", u.Name, denied)
		}
	}
	unchanged("members")

	a := e.signedIn(t, admin)
	other := e.signedIn(t, bob)
	for _, r := range assignmentRoutes {
		if code, _, _ := a.postFull(t, r, forms[r], ""); code != http.StatusForbidden {
			t.Errorf("admin %s without csrf: %d", r, code)
		}
		f := forms[r]
		f.Set("csrf", "wrong")
		if code, _, _ := a.postFull(t, r, f, ""); code != http.StatusForbidden {
			t.Errorf("admin %s wrong csrf: %d", r, code)
		}
		f.Set("csrf", other.csrf)
		if code, _, _ := a.postFull(t, r, f, ""); code != http.StatusForbidden {
			t.Errorf("admin %s foreign csrf: %d", r, code)
		}
		f.Set("csrf", a.csrf)
		if code, _, _ := a.postFull(t, r, f, "https://evil.example"); code != http.StatusForbidden {
			t.Errorf("admin %s cross-origin: %d", r, code)
		}
		// a GET does not change anything either
		if resp, _ := a.get(t, r+"?"+f.Encode()); resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d", r, resp.StatusCode)
		}
	}
	unchanged("admin with bad checks")
	if n := len(e.assignmentRecords()); n != 0 {
		t.Fatalf("%d assignment records", n)
	}

	// the routes exist only under the prefix
	h := e.ui.Handler()
	for _, r := range assignmentRoutes {
		if w := serve(h, "POST", r); w != http.StatusNotFound {
			t.Errorf("POST %s without prefix: %d", r, w)
		}
	}
}

func serve(h http.Handler, method, p string) int {
	req, _ := http.NewRequest(method, "https://gate.test"+p, nil)
	w := &statusRecorder{header: http.Header{}}
	h.ServeHTTP(w, req)
	return w.code
}

type statusRecorder struct {
	header http.Header
	code   int
}

func (s *statusRecorder) Header() http.Header { return s.header }
func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = 200
	}
	return len(b), nil
}
func (s *statusRecorder) WriteHeader(c int) { s.code = c }

var expectRe = func(role, target string) *regexp.Regexp {
	return regexp.MustCompile(`name="role" value="` + regexp.QuoteMeta(role) + `"><input type="hidden" name="target" value="` +
		regexp.QuoteMeta(target) + `"><input type="hidden" name="expect" value="(\w+)"`)
}

// rendered returns the value the page's form for role → target carries.
func rendered(t *testing.T, body, role, target string) string {
	t.Helper()
	m := expectRe(role, target).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// An administrator adds an assignment for a new role, changes it and removes
// it; every step redirects back with a confirmation, applies at once and is
// one audit record naming the administrator.
func TestAssignmentAdminFlow(t *testing.T) {
	e := setup(t)
	dave := entratest.User{OID: "00000000-0000-0000-0000-0000000000f2", Name: "Dave", Roles: []string{access.RoleMember, "agent-gate-scope-new"}}
	visible := func() bool {
		st, _ := e.Gate.Status(principalOf(dave))
		return len(st.Targets) == 1 && st.Targets[0].Name == "api"
	}
	a := e.signedIn(t, admin)
	_, page := a.get(t, "/settings")
	if !strings.Contains(page, "apply <strong>immediately</strong>") || !strings.Contains(page, "<strong>Entra</strong>") {
		t.Fatal("hint missing")
	}
	if rendered(t, page, "agent-gate-scope-viewer", "api") != "ro" {
		t.Fatal("forms do not carry the rendered values")
	}
	// a role's card lists only its assigned targets; the others are offered in its "Add target" row
	if rendered(t, page, "agent-gate-scope-viewer", "box") != "" {
		t.Fatal("unassigned target listed in the role's card")
	}
	addRow := regexp.MustCompile(`(?s)name="role" value="agent-gate-scope-viewer"><input type="hidden" name="expect" value="none">.*?<select name="target"[^>]*>(.*?)</select>`).FindStringSubmatch(page)
	if addRow == nil || !strings.Contains(addRow[1], `<option value="box">box (ro only)</option>`) || strings.Contains(addRow[1], `value="api"`) {
		t.Fatalf("add-target row: %v", addRow)
	}

	// add (the new-role form)
	f := setForm("agent-gate-scope-new", "api", "ro", "none")
	f.Set("form", "add")
	code, _, hd := a.change(t, "/assignments/set", f)
	if code != http.StatusSeeOther || hd.Get("Location") != path("/settings") {
		t.Fatalf("add: %d %s", code, hd.Get("Location"))
	}
	if e.right("agent-gate-scope-new", "api") != access.RO || !visible() {
		t.Fatal("add not effective")
	}
	_, page = a.get(t, "/settings")
	if !strings.Contains(page, "agent-gate-scope-new → api: none → ro") || !strings.Contains(page, "<h3 class=\"mono\">agent-gate-scope-new</h3>") ||
		rendered(t, page, "agent-gate-scope-new", "api") != "ro" {
		t.Fatalf("after add: %s", page)
	}
	if _, page = a.get(t, "/settings"); strings.Contains(page, "none → ro") {
		t.Fatal("confirmation shown twice")
	}

	// change
	if code, _, hd := a.change(t, "/assignments/set", setForm("agent-gate-scope-new", "api", "rw", "ro")); code != http.StatusSeeOther || hd.Get("Location") != path("/settings") {
		t.Fatalf("change: %d", code)
	}
	if e.right("agent-gate-scope-new", "api") != access.RW {
		t.Fatal("change not effective")
	}
	if st, _ := e.Gate.Status(principalOf(dave)); !st.Targets[0].RW {
		t.Fatal("rw not effective")
	}
	// the same value again: no change, no record
	a.change(t, "/assignments/set", setForm("agent-gate-scope-new", "api", "rw", "rw"))
	if _, page = a.get(t, "/settings"); !strings.Contains(page, "no change: agent-gate-scope-new → api is already rw") {
		t.Fatal("no-op not reported")
	}

	// remove (none in the per-target form)
	if code, _, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-new", "api", "none", "rw")); code != http.StatusSeeOther {
		t.Fatalf("remove: %d", code)
	}
	if e.right("agent-gate-scope-new", "api") != access.None || visible() {
		t.Fatal("remove not effective")
	}
	_, page = a.get(t, "/settings")
	if !strings.Contains(page, "agent-gate-scope-new → api: rw → none") || strings.Contains(page, "<h3 class=\"mono\">agent-gate-scope-new</h3>") {
		t.Fatal("after remove")
	}

	recs := e.assignmentRecords()
	if len(recs) != 3 {
		t.Fatalf("%d assignment records", len(recs))
	}
	for _, ev := range recs {
		if ev.Principal != admin.OID || ev.PrincipalName != admin.Name || ev.Target != "api" || !strings.HasPrefix(ev.Message, "role=agent-gate-scope-new old=") {
			t.Errorf("record %+v", ev)
		}
	}
}

// A target is added to an existing role in the role's card ("Add target":
// expect none) and removed with the card's remove button.
func TestAssignmentRoleCardAddRemove(t *testing.T) {
	e := setup(t)
	a := e.signedIn(t, admin)
	code, _, hd := a.change(t, "/assignments/set", setForm("agent-gate-scope-viewer", "box", "ro", "none"))
	if code != http.StatusSeeOther || hd.Get("Location") != path("/settings") || e.right("agent-gate-scope-viewer", "box") != access.RO {
		t.Fatalf("add target: %d", code)
	}
	_, page := a.get(t, "/settings")
	if rendered(t, page, "agent-gate-scope-viewer", "box") != "ro" || !strings.Contains(page, "agent-gate-scope-viewer → box: none → ro") {
		t.Fatal("added target not in the role's card")
	}
	if m := regexp.MustCompile(`(?s)name="role" value="agent-gate-scope-viewer"><input type="hidden" name="expect" value="none">.*?<select name="target"[^>]*>(.*?)</select>`).FindStringSubmatch(page); m != nil && strings.Contains(m[1], `value="box"`) {
		t.Fatal("an assigned target is still offered in the add row")
	}
	if code, _, _ := a.change(t, "/assignments/remove", setForm("agent-gate-scope-viewer", "box", "", "ro")); code != http.StatusSeeOther || e.right("agent-gate-scope-viewer", "box") != access.None {
		t.Fatalf("remove from the card: %d", code)
	}
}

// The former address of the page redirects to Settings.
func TestTargetsMovedToSettings(t *testing.T) {
	e := setup(t)
	resp, _ := e.browser().get(t, "/targets")
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != path("/settings") {
		t.Fatalf("/targets: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// rw is not offered where the target defines no rw; submitting it anyway is
// refused with the reason, nothing changes.
func TestAssignmentRWOnlyWhereDefined(t *testing.T) {
	e := setup(t)
	a := e.signedIn(t, admin)
	_, page := a.get(t, "/settings")
	m := regexp.MustCompile(`(?s)name="target" value="box"><input type="hidden" name="expect" value="\w+">\s*<select name="right"[^>]*>(.*?)</select>`).FindAllStringSubmatch(page, -1)
	if len(m) == 0 {
		t.Fatal("no form for box")
	}
	for _, x := range m {
		if strings.Contains(x[1], `value="rw"`) {
			t.Fatalf("rw offered on box: %s", x[1])
		}
	}
	code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-viewer", "box", "rw", "none"))
	if code != http.StatusBadRequest || !strings.Contains(body, "defines no rw access") || !strings.Contains(body, "Nothing was changed") {
		t.Fatalf("rw on box: %d", code)
	}
	if e.right("agent-gate-scope-viewer", "box") != access.None {
		t.Fatal("changed")
	}
	// fixed roles and unknown targets
	for _, f := range []url.Values{
		setForm(access.RoleAdmin, "api", "ro", "none"),
		setForm("ops", "api", "ro", "none"),
		setForm("agent-gate-scope-new", "nope", "ro", "none"),
		setForm("agent-gate-scope-new", "api", "maybe", "none"),
	} {
		if code, body, _ := a.change(t, "/assignments/set", f); code != http.StatusBadRequest || !strings.Contains(body, "Nothing was changed") {
			t.Errorf("%v: %d", f, code)
		}
	}
	if len(e.assignmentRecords()) != 0 {
		t.Fatal("refused changes recorded")
	}
}

// A form rendered before somebody else's change is refused as a conflict:
// the page is shown again with a clear message and the current state, and
// nothing changes.
func TestAssignmentConflictPage(t *testing.T) {
	e := setup(t)
	a := e.signedIn(t, admin)
	_, page := a.get(t, "/settings")
	seen := rendered(t, page, "agent-gate-scope-viewer", "api") // "ro"
	// meanwhile the CLI (or another administrator) sets rw
	cli, err := access.Open(e.Store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Set(e.Config.AccessTargets(), "agent-gate-scope-viewer", "api", access.RW); err != nil {
		t.Fatal(err)
	}
	bump(t, e.Store.Path())

	code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-viewer", "api", "none", seen))
	if code != http.StatusConflict || !strings.Contains(body, "Nothing was changed") || !strings.Contains(body, "changed in the meantime") ||
		!strings.Contains(body, "it is rw now, the page showed ro") {
		t.Fatalf("conflict: %d %s", code, body)
	}
	if rendered(t, body, "agent-gate-scope-viewer", "api") != "rw" {
		t.Fatal("conflict page does not show the current state")
	}
	if e.right("agent-gate-scope-viewer", "api") != access.RW {
		t.Fatal("conflicting change applied")
	}
	// the remove button of a stale page, and the new-role form for an existing assignment
	if code, _, _ := a.change(t, "/assignments/remove", setForm("agent-gate-scope-viewer", "api", "", "ro")); code != http.StatusConflict {
		t.Fatalf("stale remove: %d", code)
	}
	f := setForm("agent-gate-scope-ops", "api", "ro", "none")
	f.Set("form", "add")
	if code, body, _ := a.change(t, "/assignments/set", f); code != http.StatusConflict || !strings.Contains(body, `value="agent-gate-scope-ops" placeholder`) {
		t.Fatalf("add over existing: %d", code)
	}
	if e.right("agent-gate-scope-ops", "api") != access.RW || len(e.assignmentRecords()) != 1 { // the reload record only
		t.Fatalf("changed: %+v", e.assignmentRecords())
	}
}

func bump(t *testing.T, p string) {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	mt := st.ModTime().Add(time.Second)
	os.Chtimes(p, mt, mt)
}

// Dangling and capped entries are flagged with a remove button that works.
func TestAssignmentFlaggedRemove(t *testing.T) {
	e := setup(t)
	if _, err := e.Store.Set(access.Targets{"gone": {HasRW: true}}, "agent-gate-scope-ops", "gone", access.RW); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.Set(access.Targets{"box": {HasRW: true}}, "agent-gate-scope-viewer", "box", access.RW); err != nil {
		t.Fatal(err)
	}
	a := e.signedIn(t, admin)
	_, page := a.get(t, "/settings")
	if !strings.Contains(page, "Needs attention") || !strings.Contains(page, "not in the configuration – ignored") || !strings.Contains(page, "defines no rw access – acts as ro") {
		t.Fatal("not flagged")
	}
	for _, x := range [][2]string{{"agent-gate-scope-ops", "gone"}, {"agent-gate-scope-viewer", "box"}} {
		if code, _, _ := a.change(t, "/assignments/remove", setForm(x[0], x[1], "", "rw")); code != http.StatusSeeOther {
			t.Fatalf("remove %v: %d", x, code)
		}
		if e.right(x[0], x[1]) != access.None {
			t.Fatalf("%v not removed", x)
		}
	}
	if _, page = a.get(t, "/settings"); strings.Contains(page, "Needs attention") {
		t.Fatal("still flagged")
	}
}

// Text from the request (an invalid role name) and from the configuration (a
// target description) is escaped; the echoed role is bounded.
func TestAssignmentPageEscapes(t *testing.T) {
	e := setup(t)
	a := e.signedIn(t, admin)
	_, page := a.get(t, "/settings")
	if strings.Contains(page, "<img src=x") || !strings.Contains(page, "&lt;img src=x onerror=alert(1)&gt; box &amp; &#34;co&#34;") {
		t.Fatal("description not escaped")
	}
	evil := `<script>alert(1)</script>"><b>` + strings.Repeat("A", 5000)
	f := setForm(evil, "api", "ro", "none")
	f.Set("form", "add")
	code, body, _ := a.change(t, "/assignments/set", f)
	if code != http.StatusBadRequest || !strings.Contains(body, "not a permission role") || !strings.Contains(body, "agent-gate-scope-&lt;name&gt;") {
		t.Fatalf("invalid role: %d", code)
	}
	if strings.Contains(body, "<script>alert") || strings.Contains(body, `"><b>`) || strings.Contains(body, strings.Repeat("A", 100)) {
		t.Fatal("submitted role echoed unescaped or unbounded")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("submitted role not echoed (escaped) at all")
	}
	if len(body) > len(page)+3000 {
		t.Fatalf("error page grew by %d bytes", len(body)-len(page))
	}
}

// The page never shows secrets, credentials, hosts or addresses – also while
// secrets are loaded.
func TestAssignmentPageNoSecrets(t *testing.T) {
	e := setup(t)
	e.Activate(t, principalOf(alice))
	a := e.signedIn(t, admin)
	_, page := a.get(t, "/settings")
	_, conflict, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-viewer", "api", "rw", "none"))
	for _, body := range []string{page, conflict} {
		for _, s := range []string{gatetest.Secret, "not-a-real-key", "passbolt-gate", "passbolt.test", "AAAAC3Nza", e.Config.Targets["api"].BaseURL, "127.0.0.1", "credential"} {
			if strings.Contains(body, s) {
				t.Errorf("page contains %q", s)
			}
		}
	}
}

// A broken file (changed outside the gate) is announced prominently, every
// change is refused without touching the file, and the error is audited once.
func TestAssignmentProblemBanner(t *testing.T) {
	e := setup(t)
	a := e.signedIn(t, admin)
	bad := []byte(`{"roles":{"agent-gate-scope-ops":{"api":"rw"}`)
	if err := os.WriteFile(e.Store.Path(), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	bump(t, e.Store.Path())
	_, page := a.get(t, "/settings")
	if !strings.Contains(page, `class="alert alert-danger alert-banner"`) || !strings.Contains(page, "does not load") || !strings.Contains(page, "<button disabled>Save</button>") ||
		!strings.Contains(page, "<h3 class=\"mono\">agent-gate-scope-ops</h3>") {
		t.Fatalf("no banner: %s", page)
	}
	code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-viewer", "api", "rw", "ro"))
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "Nothing was changed") || !strings.Contains(body, "is invalid") {
		t.Fatalf("change on a broken file: %d", code)
	}
	a.get(t, "/settings")
	if got, _ := os.ReadFile(e.Store.Path()); string(got) != string(bad) {
		t.Fatal("broken file overwritten")
	}
	n := 0
	for _, ev := range e.events.Recent(1000) {
		if ev.Type == audit.TypeError && ev.Code == "assignments_invalid" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d error records, want 1", n)
	}
	// decisions keep the last good state
	if r, err := e.Gate.Status(principalOf(alice)); err != nil || len(r.Targets) == 0 {
		t.Fatal("decisions fell back")
	}
}
