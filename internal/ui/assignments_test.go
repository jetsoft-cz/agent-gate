package ui

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
)

// Assignments are part of the policy (0006): a form prepares a change, the
// change page shows it, the administrator's passkey puts it into effect.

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

// change submits a form with the session's CSRF token.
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

// policyRecords are the audit records of applied policy changes.
func (e *env) policyRecords() []audit.Event {
	var out []audit.Event
	for _, ev := range e.events.Recent(1000) {
		if ev.Type == audit.TypePolicy {
			out = append(out, ev)
		}
	}
	return out
}

// assign prepares an assignment change as the administrator and confirms it
// with the passkey; it returns the page the browser lands on.
func (s *storedEnv) assign(t *testing.T, route string, form url.Values) string {
	t.Helper()
	return s.confirm(t, s.prepare(t, route, form))
}

// Every route refuses anonymous requests, members (also with a valid CSRF
// token, also with malformed values) and – for an administrator – a missing
// or foreign CSRF token and a cross-origin request. Nothing changes;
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
		n := 0
		for _, ev := range e.events.Recent(1000) {
			if ev.Type == audit.TypeDenied && ev.Principal == u.OID && ev.Code == "forbidden" && strings.HasPrefix(ev.Message, "policy_prepare") {
				n++
			}
		}
		if n < 4 {
			t.Errorf("%s: %d refusals audited", u.Name, n)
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
	// a gate without a stored policy (the test configuration file) does not
	// change assignments at all
	if code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-new", "api", "rw", "none")); code == http.StatusSeeOther || !strings.Contains(body, "Nothing was changed") {
		t.Errorf("change on a gate without a stored policy: %d", code)
	}
	unchanged("no stored policy")
	if n := len(e.policyRecords()); n != 0 {
		t.Fatalf("%d policy records", n)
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
	req, _ := http.NewRequest(method, p, nil)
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
// it; every step goes through the change page and the passkey, applies at
// once and is one policy record naming the administrator.
func TestAssignmentAdminFlow(t *testing.T) {
	s := storedSetup(t)
	e := s.env
	dave := entratest.User{OID: "00000000-0000-0000-0000-0000000000f2", Name: "Dave", Roles: []string{access.RoleMember, "agent-gate-scope-new"}}
	visible := func() bool {
		st, _ := e.Gate.Status(principalOf(dave))
		return len(st.Targets) == 1 && st.Targets[0].Name == "api"
	}
	a := s.admin
	n0 := len(e.policyRecords())
	_, page := a.get(t, "/settings")
	if !strings.Contains(page, "then applies <strong>immediately</strong>") || !strings.Contains(page, "<strong>Entra</strong>") {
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

	// add (the new-role form): nothing changes before the passkey
	f := setForm("agent-gate-scope-new", "api", "ro", "none")
	f.Set("form", "add")
	loc := s.prepare(t, "/assignments/set", f)
	if _, cp := a.get(t, loc); !strings.Contains(cp, "agent-gate-scope-new → api") || !strings.Contains(cp, "Confirm with passkey") {
		t.Fatalf("change page: %s", cp)
	}
	if e.right("agent-gate-scope-new", "api") != access.None {
		t.Fatal("changed before the passkey")
	}
	if page := s.confirm(t, loc); !strings.Contains(page, "the policy change is in effect") {
		t.Fatalf("after add: %s", page)
	}
	if e.right("agent-gate-scope-new", "api") != access.RO || !visible() {
		t.Fatal("add not effective")
	}
	_, page = a.get(t, "/settings")
	if !strings.Contains(page, "<h3 class=\"mono\">agent-gate-scope-new</h3>") || rendered(t, page, "agent-gate-scope-new", "api") != "ro" {
		t.Fatalf("after add: %s", page)
	}

	// change
	s.assign(t, "/assignments/set", setForm("agent-gate-scope-new", "api", "rw", "ro"))
	if e.right("agent-gate-scope-new", "api") != access.RW {
		t.Fatal("change not effective")
	}
	if st, _ := e.Gate.Status(principalOf(dave)); !st.Targets[0].RW {
		t.Fatal("rw not effective")
	}
	// the same value again: refused, no record
	if code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-new", "api", "rw", "rw")); code != http.StatusBadRequest || !strings.Contains(body, "unchanged") {
		t.Fatalf("no-op: %d", code)
	}

	// remove (none in the per-target form)
	s.assign(t, "/assignments/set", setForm("agent-gate-scope-new", "api", "none", "rw"))
	if e.right("agent-gate-scope-new", "api") != access.None || visible() {
		t.Fatal("remove not effective")
	}
	if _, page = a.get(t, "/settings"); strings.Contains(page, "<h3 class=\"mono\">agent-gate-scope-new</h3>") {
		t.Fatal("after remove")
	}

	var recs []audit.Event
	for _, ev := range e.policyRecords() {
		if ev.Code == gate.PolicyAssign {
			recs = append(recs, ev)
		}
	}
	if len(recs) != 3 || len(e.policyRecords()) != n0+3 {
		t.Fatalf("%d policy records", len(recs))
	}
	for _, ev := range recs {
		if ev.Principal != admin.OID || ev.PrincipalName != admin.Name || ev.Code != gate.PolicyAssign || !strings.Contains(ev.Message, "agent-gate-scope-new → api") {
			t.Errorf("record %+v", ev)
		}
	}
}

// A target is added to an existing role in the role's card ("Add target":
// expect none) and removed with the card's remove button.
func TestAssignmentRoleCardAddRemove(t *testing.T) {
	s := storedSetup(t)
	s.assign(t, "/assignments/set", setForm("agent-gate-scope-viewer", "box", "ro", "none"))
	if s.right("agent-gate-scope-viewer", "box") != access.RO {
		t.Fatal("add target not effective")
	}
	_, page := s.admin.get(t, "/settings")
	if rendered(t, page, "agent-gate-scope-viewer", "box") != "ro" {
		t.Fatal("added target not in the role's card")
	}
	if m := regexp.MustCompile(`(?s)name="role" value="agent-gate-scope-viewer"><input type="hidden" name="expect" value="none">.*?<select name="target"[^>]*>(.*?)</select>`).FindStringSubmatch(page); m != nil && strings.Contains(m[1], `value="box"`) {
		t.Fatal("an assigned target is still offered in the add row")
	}
	s.assign(t, "/assignments/remove", setForm("agent-gate-scope-viewer", "box", "", "ro"))
	if s.right("agent-gate-scope-viewer", "box") != access.None {
		t.Fatal("remove from the card")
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
	s := storedSetup(t)
	a := s.admin
	n0 := len(s.policyRecords())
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
	if s.right("agent-gate-scope-viewer", "box") != access.None {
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
	if len(s.policyRecords()) != n0 {
		t.Fatal("refused changes recorded")
	}
}

// A form rendered before somebody else's change is refused as a conflict:
// the page is shown again with a clear message and the current state, and
// nothing changes. A change confirmed after another one is refused too.
func TestAssignmentConflictPage(t *testing.T) {
	s := storedSetup(t)
	a := s.admin
	_, page := a.get(t, "/settings")
	seen := rendered(t, page, "agent-gate-scope-viewer", "api") // "ro"
	// two changes prepared on the same revision: the second is stale once the first applies
	first := s.prepare(t, "/assignments/set", setForm("agent-gate-scope-viewer", "api", "rw", seen))
	second := s.prepare(t, "/assignments/set", setForm("agent-gate-scope-ops", "box", "none", "ro"))
	s.confirm(t, first)
	if page := s.confirm(t, second); !strings.Contains(page, "not changed") || s.right("agent-gate-scope-ops", "box") != access.RO {
		t.Fatalf("stale change applied: %s", page)
	}

	code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-viewer", "api", "none", seen))
	if code != http.StatusConflict || !strings.Contains(body, "Nothing was changed") || !strings.Contains(body, "changed in the meantime") ||
		!strings.Contains(body, "it is rw now, the page showed ro") {
		t.Fatalf("conflict: %d %s", code, body)
	}
	if rendered(t, body, "agent-gate-scope-viewer", "api") != "rw" {
		t.Fatal("conflict page does not show the current state")
	}
	if s.right("agent-gate-scope-viewer", "api") != access.RW {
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
}

// Text from the request (an invalid role name) and from the policy (a
// target description) is escaped; the echoed role is bounded.
func TestAssignmentPageEscapes(t *testing.T) {
	s := storedSetup(t)
	a := s.admin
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
}

// The assignment part of the page never shows secrets – also while secrets
// are loaded; the policy definitions it shows name records, not secrets.
func TestAssignmentPageNoSecrets(t *testing.T) {
	s := storedSetup(t)
	_, page := s.admin.get(t, "/settings")
	_, conflict, _ := s.admin.change(t, "/assignments/set", setForm("agent-gate-scope-viewer", "api", "rw", "none"))
	for _, body := range []string{page, conflict} {
		for _, x := range []string{gatetest.Secret, "not-a-real-key", "passbolt-gate", "tenant_id", "client_id"} {
			if strings.Contains(body, x) {
				t.Errorf("page contains %q", x)
			}
		}
	}
}

// Policy files changed outside the gate: at the next unlock the seal does
// not match – a banner, every ordinary change refused, agents refused, one
// error record; restoring the last verified policy with the passkey repairs it.
func TestPolicySealMismatchInUI(t *testing.T) {
	s := storedSetup(t)
	a := s.admin
	p := filepath.Join(s.st.Dir, access.FileName)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	a.action(t, "/lock", nil)
	os.WriteFile(p, []byte(strings.Replace(string(b), `"ro"`, `"rw"`, 1)), 0o600)
	if code, _, page := a.ceremony(t, s.key, admin, "/activate/begin", "/activate/passkey"); code != 200 || !strings.Contains(page, "active until") {
		t.Fatalf("unlock: %d %s", code, page)
	}
	_, page := a.get(t, "/settings")
	if !strings.Contains(page, "does not match its seal") || !strings.Contains(page, path("/settings/seal")) {
		t.Fatalf("no banner: %s", page)
	}
	if code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-new", "api", "ro", "none")); code != http.StatusConflict || !strings.Contains(body, "Nothing was changed") {
		t.Fatalf("change while mismatched: %d", code)
	}
	if _, err := s.Gate.Status(principalOf(alice)); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range s.events.Recent(1000) {
		if ev.Type == audit.TypeError && ev.Code == "policy_seal" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d policy_seal records", n)
	}
	_, sp := a.get(t, "/settings/seal")
	if !strings.Contains(sp, "Restore") || !strings.Contains(sp, "Re-seal") {
		t.Fatalf("seal page: %s", sp)
	}
	loc := s.prepare(t, "/settings/seal/restore", url.Values{})
	if page := s.confirm(t, loc); !strings.Contains(page, "in effect") {
		t.Fatalf("restore: %s", page)
	}
	if _, page := a.get(t, "/settings"); strings.Contains(page, "does not match its seal") {
		t.Fatal("banner after the restore")
	}
	if got, _ := os.ReadFile(p); string(got) != string(b) {
		t.Fatal("the restore did not write the verified assignments back")
	}
}
