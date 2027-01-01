package ui

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

// storedEnv is an env whose gate keeps its policy in its state directory
// (0006), with an administrator who has created the store, unlocked and
// imported the test policy – all in the browser.
type storedEnv struct {
	*env
	st    *gatetest.StoredEnv
	admin *browser
	key   *passkeytest.Authenticator
}

func storedSetup(t *testing.T) *storedEnv {
	t.Helper()
	var st *gatetest.StoredEnv
	var base string
	e := setupGate(t, func(tb testing.TB, b, gateURL string) *gatetest.Env {
		st, base = gatetest.NewStored(tb, b, gateURL), b
		return st.Env
	})
	s := &storedEnv{env: e, st: st, key: passkeytest.New(t, true)}
	a := e.signedIn(t, admin)
	if _, page := a.get(t, "/settings"); !strings.Contains(page, "Import") {
		t.Fatalf("settings of an empty policy: %s", page)
	}
	a.registerPasskey(t, admin, s.key, "Laptop")
	resp, opts := a.do(t, "POST", "/passkeys/vault/enroll/begin", a.form(), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enrol begin: %d %s", resp.StatusCode, opts)
	}
	resp, page := a.do(t, "POST", "/passkeys/vault/enroll", a.form("response", string(s.key.Assert(t, []byte(opts), []byte(admin.OID), passkeytest.Tweak{})), "prf", s.key.PRF(t, []byte(opts))), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "shown only once") {
		t.Fatalf("creating the store: %d %s", resp.StatusCode, page)
	}
	a.action(t, "/passkeys/vault/recovery", url.Values{"stored": {"yes"}})
	st.ImportRecords(t, base)
	if code, _, page := a.ceremony(t, s.key, admin, "/activate/begin", "/activate/passkey"); code != 200 || !strings.Contains(page, "active until") {
		t.Fatalf("unlock: %d %s", code, page)
	}
	s.admin = a
	loc := s.prepare(t, "/settings/import", url.Values{"text": {st.Policy}})
	if _, page := a.get(t, loc); !strings.Contains(page, "targets.api") || !strings.Contains(page, "Confirm with passkey") {
		t.Fatalf("import change page: %s", page)
	}
	if page := s.confirm(t, loc); !strings.Contains(page, "the policy change is in effect") {
		t.Fatalf("import: %s", page)
	}
	return s
}

var changeLoc = regexp.MustCompile(`^` + regexp.QuoteMeta(Prefix) + `(/settings/change/[0-9a-f]{24})$`)

// prepare posts a form that prepares a policy change as the administrator
// and returns the change page's path (without the prefix).
func (s *storedEnv) prepare(t *testing.T, route string, form url.Values) string {
	t.Helper()
	code, body, hd := s.admin.change(t, route, form)
	m := changeLoc.FindStringSubmatch(hd.Get("Location"))
	if code != http.StatusSeeOther || m == nil {
		t.Fatalf("%s: %d %s %s", route, code, hd.Get("Location"), body)
	}
	return m[1]
}

// confirm confirms the change on page loc with the administrator's passkey
// and returns the page the browser lands on.
func (s *storedEnv) confirm(t *testing.T, loc string) string {
	t.Helper()
	return confirmAs(t, s.admin, admin, s.key, loc)
}

func confirmAs(t *testing.T, b *browser, u entratest.User, a *passkeytest.Authenticator, loc string) string {
	t.Helper()
	_, page := b.get(t, loc)
	m := regexp.MustCompile(`name="hash" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("change page without the hash: %s", page)
	}
	resp, opts := b.do(t, "POST", loc+"/begin", b.form(), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("begin: %d %s", resp.StatusCode, opts)
	}
	resp, _ = b.do(t, "POST", loc+"/apply", b.form("hash", m[1], "passkey", string(a.Assert(t, []byte(opts), []byte(u.OID), passkeytest.Tweak{})), "prf", a.PRF(t, []byte(opts))), nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("apply: %d", resp.StatusCode)
	}
	_, page = b.get(t, strings.TrimPrefix(resp.Header.Get("Location"), Prefix))
	return page
}

// The whole policy flow in the browser: an empty gate, the store created by
// the first administrator, the policy imported and in effect, an item edited
// with a diff, exported, and the seal page.
func TestStoredPolicyFlow(t *testing.T) {
	s := storedSetup(t)
	a := s.admin
	if got := len(s.Gate.Config().Targets); got != 4 {
		t.Fatalf("%d targets in effect after the import", got)
	}
	_, page := a.get(t, "/settings")
	for _, want := range []string{"kind=targets&amp;name=api", "kind=allowlists&amp;name=read", "kind=rw_filters&amp;name=lights", "agent-gate-scope-ops"} {
		if !strings.Contains(page, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
	// edit a target: the change page shows the diff; nothing changes before the passkey
	_, edit := a.get(t, "/settings/edit?kind=targets&name=api")
	m := regexp.MustCompile(`name="expect" value="([0-9a-f]*)"`).FindStringSubmatch(edit)
	if m == nil {
		t.Fatalf("editor without expect: %s", edit)
	}
	def := s.Gate.Config().Targets["api"]
	body := "kind = \"http\"\ndescription = \"changed in the UI\"\nbase_url = \"" + def.BaseURL + "\"\nallow_plain_http = true\nro = { mode = \"http-get\", credential = \"api\", auth = \"bearer\" }\nrw = { credential = \"api\", auth = \"bearer\" }\n"
	loc := s.prepare(t, "/settings/prepare", url.Values{"kind": {"targets"}, "name": {"api"}, "definition": {body}, "expect": {m[1]}})
	_, cp := a.get(t, loc)
	if !strings.Contains(cp, "changed in the UI") || !strings.Contains(cp, "test API") {
		t.Fatalf("change page without the diff: %s", cp)
	}
	if s.Gate.Config().Targets["api"].Description != "test API" {
		t.Fatal("changed before the passkey")
	}
	// another administrator's passkey ceremony is not this change's: a plain
	// apply without one is refused
	if resp, _ := a.do(t, "POST", loc+"/apply", a.form("hash", strings.Repeat("0", 64)), nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("apply without passkey: %d", resp.StatusCode)
	}
	if _, page := a.get(t, "/settings"); !strings.Contains(page, "not changed") || s.Gate.Config().Targets["api"].Description != "test API" {
		t.Fatalf("apply without passkey changed the policy: %s", page)
	}
	loc = s.prepare(t, "/settings/prepare", url.Values{"kind": {"targets"}, "name": {"api"}, "definition": {body}, "expect": {m[1]}})
	if page := s.confirm(t, loc); !strings.Contains(page, "in effect") || s.Gate.Config().Targets["api"].Description != "changed in the UI" {
		t.Fatalf("edit: %s", page)
	}
	// export
	resp, out := a.get(t, "/settings/export")
	if resp.StatusCode != 200 || !strings.Contains(out, "changed in the UI") || strings.Contains(out, gatetest.Secret) || strings.Contains(out, "tenant_id") {
		t.Fatalf("export: %d %s", resp.StatusCode, out)
	}
	// the seal page of a verified policy
	if _, sp := a.get(t, "/settings/seal"); !strings.Contains(sp, "matches its seal") {
		t.Fatalf("seal page: %s", sp)
	}
	// a member sees none of it
	b := s.signedIn(t, bob)
	for _, p := range []string{"/settings/edit?kind=targets&name=api", "/settings/export", "/settings/seal", loc} {
		if resp, body := b.get(t, p); resp.StatusCode != http.StatusForbidden || strings.Contains(body, "changed in the UI") {
			t.Errorf("member %s: %d", p, resp.StatusCode)
		}
	}
	if code, _, _ := b.change(t, "/settings/prepare", url.Values{"kind": {"allowlists"}, "name": {"x"}, "definition": {"[programs]\ncat = {}\n"}}); code != http.StatusForbidden {
		t.Errorf("member prepare: %d", code)
	}
}

// Every editor's example is a valid definition of its kind.
func TestKindExamplesParse(t *testing.T) {
	for _, k := range kindInfos {
		if _, err := config.ParseItem(k.Kind, k.Example); err != nil {
			t.Errorf("%s example: %v", k.Kind, err)
		}
	}
	if _, err := config.ParseItem(config.KindTarget, exampleSSH); err != nil {
		t.Errorf("ssh example: %v", err)
	}
	if _, err := config.ParseItem(config.KindTarget, exampleRules); err != nil {
		t.Errorf("rules example: %v", err)
	}
}
