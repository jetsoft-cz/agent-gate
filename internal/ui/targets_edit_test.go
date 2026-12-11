package ui

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

const uiDef = `kind = "http"
description = "plofka API"
base_url = "https://10.0.0.9:8123"
ro = { mode = "http-get", credential = "plofka", auth = "bearer" }
`

var changeLoc = regexp.MustCompile(`^/admin/settings/targets/change/([0-9a-f]{24})$`)

// An administrator defines a target on the settings page: editor → review →
// confirmation with the passkey → in effect, listed with an edit link; the
// change is audited. Without a passkey there is nothing to confirm with.
func TestTargetEditorFlow(t *testing.T) {
	e := pkSetup(t, true)
	a := e.signedIn(t, admin)

	_, page := a.get(t, "/settings")
	if !strings.Contains(page, `href="/admin/settings/targets/new?kind=http"`) || !strings.Contains(page, "configuration file") {
		t.Fatalf("settings: %s", page)
	}
	_, page = a.get(t, "/settings/targets/new?kind=ssh")
	if !strings.Contains(page, "New target") || !strings.Contains(page, `ro = { mode = &#34;ssh-allowlist&#34;`) || !strings.Contains(page, "agent-gate:read-only") {
		t.Fatalf("editor: %s", page)
	}

	// an invalid definition: refused, refilled, nothing prepared
	code, body, _ := a.change(t, "/settings/targets/prepare", url.Values{"name": {"plofka-api"}, "definition": {"kind = \"http\"\n"}, "expect": {""}})
	if code != http.StatusBadRequest || !strings.Contains(body, "Nothing was changed") || !strings.Contains(body, "not valid") || !strings.Contains(body, `value="plofka-api"`) {
		t.Fatalf("invalid: %d %s", code, body)
	}
	// a name of the configuration file
	if code, body, _ := a.change(t, "/settings/targets/prepare", url.Values{"name": {"api"}, "definition": {uiDef}}); code != http.StatusBadRequest || !strings.Contains(body, "configuration file") {
		t.Fatalf("config name: %d", code)
	}

	// prepared: the review page, without a passkey there is no confirm button
	code, _, hd := a.change(t, "/settings/targets/prepare", url.Values{"name": {"plofka-api"}, "definition": {uiDef}})
	m := changeLoc.FindStringSubmatch(hd.Get("Location"))
	if code != http.StatusSeeOther || m == nil {
		t.Fatalf("prepare: %d %s", code, hd.Get("Location"))
	}
	id := m[1]
	_, page = a.get(t, "/settings/targets/change/"+id)
	if !strings.Contains(html.UnescapeString(page), `base_url = "https://10.0.0.9:8123"`) || strings.Contains(page, "Confirm with passkey") || !strings.Contains(page, "Register a passkey") {
		t.Fatalf("review without passkey: %s", page)
	}

	key := passkeytest.New(t, true)
	a.registerPasskey(t, admin, key, "Admin key")
	_, page = a.get(t, "/settings/targets/change/"+id)
	if !strings.Contains(page, "Confirm with passkey") || !strings.Contains(page, `data-begin="/admin/settings/targets/change/`+id+`/begin"`) || !strings.Contains(page, `src="`+passkeyScriptPath+`"`) {
		t.Fatalf("review: %s", page)
	}
	hash := regexp.MustCompile(`name="hash" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if hash == nil {
		t.Fatal("no hash")
	}
	// a plain submission (no ceremony) is refused – and uses up the prepared change
	a.action(t, "/settings/targets/change/"+id+"/apply", url.Values{"hash": {hash[1]}})
	if _, page := a.get(t, "/settings"); !strings.Contains(page, "the target was not changed") || strings.Contains(page, "plofka-api") {
		t.Fatalf("plain apply: %s", page)
	}

	// prepare again and confirm with the passkey
	_, _, hd = a.change(t, "/settings/targets/prepare", url.Values{"name": {"plofka-api"}, "definition": {uiDef}})
	id = changeLoc.FindStringSubmatch(hd.Get("Location"))[1]
	_, page = a.get(t, "/settings/targets/change/"+id)
	hash = regexp.MustCompile(`name="hash" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	resp, opts := a.do(t, "POST", "/settings/targets/change/"+id+"/begin", a.form(), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(opts, `"publicKey"`) {
		t.Fatalf("begin: %d %s", resp.StatusCode, opts)
	}
	resp = a.action(t, "/settings/targets/change/"+id+"/apply", url.Values{"hash": {hash[1]}, "passkey": {string(key.Assert(t, []byte(opts), []byte(admin.OID), passkeytest.Tweak{}))}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/admin/settings#targets" {
		t.Fatalf("apply: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, page = a.get(t, "/settings")
	if !strings.Contains(page, "the target change is in effect") || !strings.Contains(page, `href="/admin/settings/targets/edit/plofka-api"`) {
		t.Fatalf("after apply: %s", page)
	}
	n := 0
	for _, ev := range e.events.Recent(1000) {
		if ev.Type == audit.TypeTarget && ev.Code == "create" && ev.Target == "plofka-api" && ev.Principal == admin.OID {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d target records", n)
	}

	// the editor of the new target carries its definition and hash; a role can be given a right on it
	_, page = a.get(t, "/settings/targets/edit/plofka-api")
	if !strings.Contains(page, "Edit target") || !strings.Contains(page, "plofka API") || !strings.Contains(page, "Remove this target") ||
		!regexp.MustCompile(`name="expect" value="[0-9a-f]{64}"`).MatchString(page) {
		t.Fatalf("edit page: %s", page)
	}
	if code, _, _ := a.change(t, "/assignments/set", setForm("agent-gate-scope-ops", "plofka-api", "ro", "none")); code != http.StatusSeeOther {
		t.Fatalf("assign: %d", code)
	}
	// removed: the right stays stored, and creating the name again says so
	expect := regexp.MustCompile(`name="expect" value="([0-9a-f]{64})"`).FindStringSubmatch(page)[1]
	_, _, hd = a.change(t, "/settings/targets/prepare", url.Values{"name": {"plofka-api"}, "remove": {"1"}, "expect": {expect}})
	id = changeLoc.FindStringSubmatch(hd.Get("Location"))[1]
	_, page = a.get(t, "/settings/targets/change/"+id)
	hash = regexp.MustCompile(`name="hash" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	_, opts = a.do(t, "POST", "/settings/targets/change/"+id+"/begin", a.form(), nil)
	if resp := a.action(t, "/settings/targets/change/"+id+"/apply", url.Values{"hash": {hash[1]}, "passkey": {string(key.Assert(t, []byte(opts), []byte(admin.OID), passkeytest.Tweak{}))}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove: %d", resp.StatusCode)
	}
	_, _, hd = a.change(t, "/settings/targets/prepare", url.Values{"name": {"plofka-api"}, "definition": {uiDef}})
	_, page = a.get(t, "/settings/targets/change/"+changeLoc.FindStringSubmatch(hd.Get("Location"))[1])
	if !strings.Contains(page, "still stored from an earlier target") || !strings.Contains(page, `<span class="mono">agent-gate-scope-ops</span>: ro`) {
		t.Fatalf("recreate: %s", page)
	}

	// targets of the file have no editor
	if resp, _ := a.get(t, "/settings/targets/edit/api"); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("edit config target: %d", resp.StatusCode)
	}
	if _, inFile := e.Config.Targets["plofka-api"]; inFile {
		t.Fatal("the file's configuration was changed in place")
	}
}

// Members get nothing from the target routes; the forms need the CSRF token.
func TestTargetEditorRefusals(t *testing.T) {
	e := pkSetup(t, false)
	b := e.signedIn(t, alice)
	for _, p := range []string{"/settings/targets/new", "/settings/targets/edit/x", "/settings/targets/change/0123456789abcdef01234567"} {
		if resp, body := b.get(t, p); resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound || strings.Contains(body, "Definition") {
			t.Errorf("member GET %s: %d", p, resp.StatusCode)
		}
	}
	if code, _, _ := b.change(t, "/settings/targets/prepare", url.Values{"name": {"x"}, "definition": {uiDef}}); code != http.StatusForbidden {
		t.Errorf("member prepare: %d", code)
	}
	a := e.signedIn(t, admin)
	if code, _, _ := a.postFull(t, "/settings/targets/prepare", url.Values{"name": {"x"}, "definition": {uiDef}}, ""); code != http.StatusForbidden {
		t.Errorf("admin without csrf: %d", code)
	}
	if list, _ := e.Gate.UITargets(principalOf(admin)); len(list) != 0 {
		t.Fatal("something was stored")
	}
}

// Where approvals need no passkey, a target change is confirmed with a plain
// button.
func TestTargetEditorWithoutPasskey(t *testing.T) {
	e := pkSetup(t, false)
	a := e.signedIn(t, admin)
	_, _, hd := a.change(t, "/settings/targets/prepare", url.Values{"name": {"plofka-api"}, "definition": {uiDef}})
	id := changeLoc.FindStringSubmatch(hd.Get("Location"))[1]
	_, page := a.get(t, "/settings/targets/change/"+id)
	if !strings.Contains(page, "Confirm change") || strings.Contains(page, "Confirm with passkey") || strings.Contains(page, "Register a passkey") {
		t.Fatalf("review: %s", page)
	}
	hash := regexp.MustCompile(`name="hash" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if resp := a.action(t, "/settings/targets/change/"+id+"/apply", url.Values{"hash": {hash[1]}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("apply: %d", resp.StatusCode)
	}
	if _, page := a.get(t, "/settings"); !strings.Contains(page, "the target change is in effect") || !strings.Contains(page, `href="/admin/settings/targets/edit/plofka-api"`) {
		t.Fatalf("after apply: %s", page)
	}
}

// With [server] ui_targets off the settings page offers no new target and the
// editor is not served, even to an administrator.
func TestTargetEditorOff(t *testing.T) {
	e := setupGate(t, gatetest.NewWithoutUITargets)
	a := e.signedIn(t, admin)
	_, body := a.get(t, "/settings")
	if strings.Contains(body, "/settings/targets/new") || !strings.Contains(body, "ui_targets = false") {
		t.Error("settings page offers UI targets while off")
	}
	for _, p := range []string{"/settings/targets/new", "/settings/targets/new?kind=ssh", "/settings/targets/edit/x"} {
		if resp, body := a.get(t, p); resp.StatusCode != http.StatusNotFound || strings.Contains(body, "Definition") {
			t.Errorf("admin GET %s while off: %d", p, resp.StatusCode)
		}
	}
}
