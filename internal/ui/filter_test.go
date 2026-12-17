package ui

import (
	"html"
	"net/http"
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
// stale form (other filter) is a conflict, invalid values are refused.
func TestAssignmentFilterFlow(t *testing.T) {
	s := storedSetup(t)
	a := s.admin
	_, page := a.get(t, "/settings")
	sel := selectFor(t, page, "agent-gate-scope-ops", "api")
	if !strings.Contains(sel, `value="rw:lights"`) || !strings.Contains(html.UnescapeString(sel), "rw – filter lights: light services only") ||
		strings.Contains(sel, `value="rw:cat-only"`) {
		t.Fatalf("api select: %s", sel)
	}
	if sel := selectFor(t, page, "agent-gate-scope-ops", "box"); strings.Contains(sel, "rw") {
		t.Fatalf("box (no rw) select: %s", sel)
	}

	// set rw:lights over the rendered rw
	s.assign(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", "rw:lights", "rw"))
	if g := s.Store.Assignments().GetGrant("agent-gate-scope-ops", "api"); g != (access.Grant{Right: access.RW, Filter: "lights"}) {
		t.Fatalf("stored %v", g)
	}
	_, page = a.get(t, "/settings")
	if renderedValue(page, "agent-gate-scope-ops", "api") != "rw:lights" {
		t.Fatal("matrix does not show the filter")
	}
	if st, _ := s.Gate.Status(principalOf(alice)); st.Targets[0].Name != "api" || st.Targets[0].RWScope != "filtered" {
		t.Errorf("not effective: %+v", st.Targets[0])
	}

	// a stale form (it saw rw without a filter) is a conflict, nothing changes
	code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", "ro", "rw"))
	if code != http.StatusConflict || !strings.Contains(body, "Nothing was changed") {
		t.Fatalf("stale form: %d", code)
	}

	// invalid: unknown filter, filter of the wrong kind, filter with ro, empty name
	for _, v := range []string{"rw:gone", "rw:cat-only", "ro:lights", "rw:", "rw:Bad"} {
		code, body, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", v, "rw:lights"))
		if code != http.StatusBadRequest || !strings.Contains(body, "Nothing was changed") {
			t.Errorf("%s: %d", v, code)
		}
	}

	// the new-role form offers the filters too
	f := setForm("agent-gate-scope-lamps", "api", "rw:lights", "none")
	f.Set("form", "add")
	s.assign(t, "/assignments/set", f)
	if s.Store.Assignments().GetGrant("agent-gate-scope-lamps", "api").Filter != "lights" {
		t.Fatal("add with filter not stored")
	}
	// a filter in use cannot be removed: the references are listed
	_, edit := a.get(t, "/settings/edit?kind=rw_filters&name=lights")
	m := regexp.MustCompile(`name="expect" value="([0-9a-f]+)"`).FindStringSubmatch(edit)
	if m == nil {
		t.Fatalf("editor: %s", edit)
	}
	code, body, _ = a.change(t, "/settings/prepare", map[string][]string{"kind": {"rw_filters"}, "name": {"lights"}, "remove": {"1"}, "expect": {m[1]}})
	if code == http.StatusSeeOther || !strings.Contains(body, "agent-gate-scope-lamps") {
		t.Fatalf("removing a filter in use: %d %s", code, body)
	}
}

// Only administrators set filters; a refusal is a denied record.
func TestAssignmentFilterAdminOnly(t *testing.T) {
	s := storedSetup(t)
	for _, u := range []entratest.User{alice, bob, mallory} {
		b := s.signedIn(t, u)
		code, _, _ := b.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "api", "rw:lights", "rw"))
		if code != http.StatusForbidden {
			t.Errorf("%s: %d", u.Name, code)
		}
	}
	if s.Store.Assignments().GetGrant("agent-gate-scope-ops", "api").Filter != "" {
		t.Fatal("a non-administrator set a filter")
	}
	n := 0
	for _, ev := range s.events.Recent(1000) {
		if ev.Type == audit.TypeDenied && strings.HasPrefix(ev.Message, "policy_prepare") {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d denied records", n)
	}
}
