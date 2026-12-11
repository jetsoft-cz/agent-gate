package ui

import (
	"html"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
)

// selectFor returns the options of the per-target select of role → target.
func selectFor(t *testing.T, page, role, target string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)name="role" value="` + regexp.QuoteMeta(role) + `"><input type="hidden" name="target" value="` +
		regexp.QuoteMeta(target) + `"><input type="hidden" name="expect" value="[^"]*">\s*<select name="right"[^>]*>(.*?)</select>`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no form for %s → %s", role, target)
	}
	return m[1]
}

func renderedValue(page, role, target string) string {
	m := regexp.MustCompile(`name="role" value="` + regexp.QuoteMeta(role) + `"><input type="hidden" name="target" value="` +
		regexp.QuoteMeta(target) + `"><input type="hidden" name="expect" value="([^"]*)"`).FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return m[1]
}

// An administrator assigns rw narrowed by a filter: the select offers the
// filters that apply to the target's kind, the matrix shows the value, a
// change of the filter is one audit record with old and new filter, and a
// stale form (other filter) is a conflict.
func TestAssignmentFilterFlow(t *testing.T) {
	e := setup(t)
	a := e.signedIn(t, admin)
	_, page := a.get(t, "/settings")
	sel := selectFor(t, page, "agent-gate-scope-ops", "api")
	if !strings.Contains(sel, `value="rw:lights"`) || !strings.Contains(html.UnescapeString(sel), "rw – filter lights: light services only") ||
		strings.Contains(sel, `value="rw:cat-only"`) {
		t.Fatalf("api select: %s", sel)
	}
	if sel := selectFor(t, page, "agent-gate-scope-ops", "box"); strings.Contains(sel, "rw") {
		t.Fatalf("box (no rw) select: %s", sel)
	}
	if !strings.Contains(page, "rw filters</h3>") || !strings.Contains(page, "light services only") {
		t.Fatal("filter list missing")
	}

	// set rw:lights over the rendered rw
	code, _, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", "rw:lights", "rw"))
	if code != http.StatusSeeOther {
		t.Fatalf("set filter: %d", code)
	}
	if g := e.Store.Assignments().GetGrant("agent-gate-scope-ops", "api"); g != (access.Grant{Right: access.RW, Filter: "lights"}) {
		t.Fatalf("stored %v", g)
	}
	_, page = a.get(t, "/settings")
	if renderedValue(page, "agent-gate-scope-ops", "api") != "rw:lights" || !strings.Contains(page, "agent-gate-scope-ops → api: rw → rw:lights") {
		t.Fatal("matrix does not show the filter")
	}
	if st, _ := e.Gate.Status(principalOf(alice)); st.Targets[0].Name != "api" || st.Targets[0].RWScope != "filtered" {
		t.Errorf("not effective: %+v", st.Targets[0])
	}

	// a stale form (it saw rw without a filter) is a conflict, nothing changes
	code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", "ro", "rw"))
	if code != http.StatusConflict || !strings.Contains(body, "Nothing was changed") {
		t.Fatalf("stale form: %d", code)
	}
	if e.Store.Assignments().GetGrant("agent-gate-scope-ops", "api").Filter != "lights" {
		t.Fatal("changed by a conflict")
	}

	// invalid: unknown filter, filter of the wrong kind, filter with ro, empty name
	for _, v := range []string{"rw:gone", "rw:cat-only", "ro:lights", "rw:", "rw:Bad"} {
		code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", v, "rw:lights"))
		if code != http.StatusBadRequest || !strings.Contains(body, "Nothing was changed") {
			t.Errorf("%s: %d", v, code)
		}
	}

	// back to plain rw; both changes are audit records with the filter
	if code, _, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", "rw", "rw:lights")); code != http.StatusSeeOther {
		t.Fatal("unset filter")
	}
	var msgs []string
	for _, ev := range e.assignmentRecords() {
		msgs = append(msgs, ev.Message)
	}
	want := map[string]bool{
		"role=agent-gate-scope-ops old=rw new=rw filter_old=none filter_new=lights": true,
		"role=agent-gate-scope-ops old=rw new=rw filter_old=lights filter_new=none": true,
	}
	if len(msgs) != 2 || !want[msgs[0]] || !want[msgs[1]] {
		t.Errorf("records %q", msgs)
	}

	// the new-role form offers the filters too
	f := setForm("agent-gate-scope-lamps", "api", "rw:lights", "none")
	f.Set("form", "add")
	if code, _, _ := a.change(t, "/assignments/set", f); code != http.StatusSeeOther {
		t.Fatalf("add with filter: %d", code)
	}
	if e.Store.Assignments().GetGrant("agent-gate-scope-lamps", "api").Filter != "lights" {
		t.Fatal("add with filter not stored")
	}
}

// Only administrators set filters; a refusal is a denied record.
func TestAssignmentFilterAdminOnly(t *testing.T) {
	e := setup(t)
	for _, u := range []entratest.User{alice, bob, mallory} {
		b := e.signedIn(t, u)
		code, _, _ := b.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", "rw:lights", "rw"))
		if code != http.StatusForbidden {
			t.Errorf("%s: %d", u.Name, code)
		}
	}
	if e.Store.Assignments().GetGrant("agent-gate-scope-ops", "api").Filter != "" {
		t.Fatal("a non-administrator set a filter")
	}
	n := 0
	for _, ev := range e.events.Recent(1000) {
		if ev.Type == audit.TypeDenied && ev.Message == "assignment_set" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d denied records", n)
	}
}

// An assignment whose filter is not (or no longer) defined is flagged with a
// clear label and can be removed with its stored value as expect.
func TestAssignmentUnusableFilterFlagged(t *testing.T) {
	e := setup(t)
	os.WriteFile(e.Store.Path(), []byte(`{"version":2,"roles":{"agent-gate-scope-ops":{"api":{"right":"rw","filter":"gone"},"short":"rw"}}}`), 0o600)
	a := e.signedIn(t, admin)
	_, page := a.get(t, "/settings")
	if !strings.Contains(page, "Needs attention") || !strings.Contains(html.UnescapeString(page), `rw filter "gone" is not defined in the configuration – grants only ro`) ||
		!strings.Contains(page, "filter unusable – acts as ro") {
		t.Fatalf("not flagged:\n%s", page)
	}
	if sel := selectFor(t, page, "agent-gate-scope-ops", "api"); !strings.Contains(sel, `value="rw:gone" selected`) {
		t.Errorf("stored value not selectable: %s", sel)
	}
	if st, _ := e.Gate.Status(principalOf(alice)); len(st.Targets) == 0 || st.Targets[0].Name != "api" || st.Targets[0].RW {
		t.Errorf("unusable filter must be ro: %+v", st.Targets)
	}
	code, _, _ := a.change(t, "/assignments/remove", setForm("agent-gate-scope-ops", "api", "", "rw:gone"))
	if code != http.StatusSeeOther || e.Store.Assignments().GetGrant("agent-gate-scope-ops", "api").Right != access.None {
		t.Fatalf("remove: %d", code)
	}
}
