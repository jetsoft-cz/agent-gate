package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// suSetup is a single-user UI (0008) on a virgin gate: a local secret store
// that does not exist yet, no passkey.
func suSetup(t *testing.T) *env { t.Helper(); e, _ := suSetupDir(t); return e }

// suSetupDir is suSetup that also returns the state directory.
func suSetupDir(t *testing.T) (*env, string) {
	t.Helper()
	ge := gatetest.New(t, "http://127.0.0.1:1", "https://gate.test")
	ge.Gate.SetLocalVault(local.Open(t.TempDir()))
	dir := t.TempDir()
	ge.Gate.SetPasskeyStateDir(dir)
	ge.Gate.SetSingleUser(true)
	ev := &memEvents{}
	ge.Gate.Audit = ev
	s := NewSingleUser(seamGate{ge.Gate}, ev, ge.Gate)
	srv := httptest.NewTLSServer(s.Handler())
	t.Cleanup(srv.Close)
	return &env{Env: ge, srv: srv, ui: s, events: ev, backend: func() int { return 0 }}, dir
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// setupFirst runs the setup path in b with a (with the permit's code, if
// given): it ends signed in.
func (b *browser) setupFirst(t *testing.T, a *passkeytest.Authenticator, label string, code ...string) *http.Response {
	t.Helper()
	form := url.Values{}
	if len(code) > 0 {
		form.Set("code", code[0])
	}
	resp, body := b.do(t, "POST", "/setup", form, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("setup: %d %s", resp.StatusCode, body)
	}
	_, page := b.get(t, "/setup")
	m := csrfRE.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("setup page without a form token: %s", page)
	}
	csrf := m[1]
	resp, opts := b.do(t, "POST", "/setup/register/begin", url.Values{"csrf": {csrf}}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup begin: %d %s", resp.StatusCode, opts)
	}
	resp, _ = b.do(t, "POST", "/setup/register", url.Values{"csrf": {csrf}, "label": {label},
		"response": {string(a.Register(t, []byte(opts), passkeytest.Tweak{}))}}, nil)
	if resp.StatusCode == http.StatusSeeOther {
		b.csrfFromPage(t)
	}
	return resp
}

func (b *browser) csrfFromPage(t *testing.T) {
	t.Helper()
	_, page := b.get(t, "/")
	m := csrfRE.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no csrf token in dashboard: %s", page)
	}
	b.csrf = m[1]
}

// passkeySignIn runs the sign-in with a; it returns the finish response.
func (b *browser) passkeySignIn(t *testing.T, a *passkeytest.Authenticator) *http.Response {
	t.Helper()
	resp, opts := b.do(t, "POST", "/login/begin", url.Values{}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login begin: %d %s", resp.StatusCode, opts)
	}
	resp, _ = b.do(t, "POST", "/login/finish", url.Values{"response": {string(a.Assert(t, []byte(opts), []byte(access.OwnerOID), passkeytest.Tweak{}))}}, nil)
	if resp.StatusCode == http.StatusSeeOther {
		b.csrfFromPage(t)
	}
	return resp
}

func (e *env) eventsOf(typ, code string) []audit.Event {
	e.events.mu.Lock()
	defer e.events.mu.Unlock()
	var out []audit.Event
	for _, ev := range e.events.events {
		if ev.Type == typ && (code == "" || ev.Code == code) {
			out = append(out, ev)
		}
	}
	return out
}

func TestSingleUserFirstSetupAndSignIn(t *testing.T) {
	e := suSetup(t)
	anon := e.browser()
	rec := anon.recorded()
	_, page := anon.get(t, "/")
	if !strings.Contains(page, "Set up this gate: register the first passkey") || strings.Contains(page, "Microsoft") ||
		strings.Contains(page, "Sign in with passkey") {
		t.Fatalf("virgin sign-in page: %s", page)
	}
	if resp, _ := anon.do(t, "POST", "/login/begin", url.Values{}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sign-in on a virgin gate: %d", resp.StatusCode)
	}
	// Entra routes do not exist
	for _, p := range []string{"/login", "/callback"} {
		if resp, _ := anon.get(t, p); resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusOK && p == "/callback" {
			t.Errorf("%s answers on a single-user gate: %d", p, resp.StatusCode)
		}
	}
	a := passkeytest.New(t, true)
	if resp := anon.setupFirst(t, a, "Laptop"); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != path("/passkeys") {
		t.Fatalf("setup register: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// the setup's browser is the owner now, the setup session is gone
	ss := anon.session(t)
	if ss.p.OID != access.OwnerOID || !access.IsAdmin(ss.p) {
		t.Fatalf("session after setup: %+v", ss.p)
	}
	if n := len(e.ui.setups); n != 0 {
		t.Fatalf("%d setup sessions left", n)
	}
	if cs, _ := e.Gate.Passkeys(access.Owner()); len(cs) != 1 {
		t.Fatalf("owner's passkeys: %d", len(cs))
	}
	// the setup is closed for everybody else
	other := e.browser()
	if _, page := other.get(t, "/"); strings.Contains(page, "Set up this gate") || !strings.Contains(page, "Sign in with passkey") {
		t.Fatalf("set-up sign-in page: %s", page)
	}
	if resp, _ := other.do(t, "POST", "/setup", url.Values{}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("setup after setup: %d", resp.StatusCode)
	}

	// sign-in with the passkey
	b := e.browser()
	rec2 := b.recorded()
	if resp := b.passkeySignIn(t, a); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
	if ss := b.session(t); ss.p.OID != access.OwnerOID {
		t.Fatalf("signed in as %+v", ss.p)
	}
	logins := e.eventsOf(audit.TypeLogin, "")
	last := logins[len(logins)-1]
	if last.Principal != access.OwnerOID || last.Source == "" || !strings.Contains(last.Message, "Laptop") {
		t.Errorf("sign-in record: %+v", last)
	}
	// the ceremony state never reached a browser
	e.ui.mu.Lock()
	n := len(e.ui.signIns)
	e.ui.mu.Unlock()
	if n != 0 {
		t.Errorf("%d sign-ins left in the table", n)
	}
	for _, r := range []*recording{rec, rec2} {
		if r.contains([]byte("agent-gate login v1")) || r.contains([]byte(`"oid"`)) {
			t.Error("ceremony state in a response")
		}
	}
	// the signed-in owner reaches the pages
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "Laptop") {
		t.Fatalf("passkeys page: %s", page)
	}
}

func TestSingleUserSignInRefusals(t *testing.T) {
	e := suSetup(t)
	a := passkeytest.New(t, true)
	if resp := e.browser().setupFirst(t, a, "Laptop"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.StatusCode)
	}
	cross := map[string]string{"Origin": "https://evil.example"}
	b := e.browser()
	if resp, _ := b.do(t, "POST", "/login/begin", url.Values{}, cross); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin begin: %d", resp.StatusCode)
	}
	if resp, _ := b.do(t, "POST", "/login/begin", url.Values{}, map[string]string{"Sec-Fetch-Site": "cross-site"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site begin: %d", resp.StatusCode)
	}
	resp, opts := b.do(t, "POST", "/login/begin", url.Values{}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode)
	}
	assertion := string(a.Assert(t, []byte(opts), []byte(access.OwnerOID), passkeytest.Tweak{}))
	if resp, _ := b.do(t, "POST", "/login/finish", url.Values{"response": {assertion}}, cross); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin finish: %d", resp.StatusCode)
	}
	// the cross-origin finish did not take the sign-in … but the cookie was
	// cleared: the entry is unreachable now, and expires
	resp, _ = b.do(t, "POST", "/login/finish", url.Values{"response": {assertion}}, nil)
	if resp.StatusCode == http.StatusSeeOther {
		t.Fatal("finished after the login cookie was cleared")
	}

	// replay: the same assertion with the same cookie, twice
	c := e.browser()
	resp, opts = c.do(t, "POST", "/login/begin", url.Values{}, nil)
	assertion = string(a.Assert(t, []byte(opts), []byte(access.OwnerOID), passkeytest.Tweak{}))
	srvURL, _ := url.Parse(e.srv.URL)
	var cookie *http.Cookie
	for _, ck := range c.client.Jar.Cookies(srvURL) {
		if ck.Name == loginCookie {
			cookie = ck
		}
	}
	if resp, _ := c.do(t, "POST", "/login/finish", url.Values{"response": {assertion}}, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("first finish: %d", resp.StatusCode)
	}
	d := e.browser()
	d.client.Jar.SetCookies(srvURL, []*http.Cookie{cookie})
	if resp, _ := d.do(t, "POST", "/login/finish", url.Values{"response": {assertion}}, nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed finish: %d", resp.StatusCode)
	}

	// a wrong passkey, a garbled response
	resp, opts = d.do(t, "POST", "/login/begin", url.Values{}, nil)
	stranger := passkeytest.New(t, true)
	if resp, _ := d.do(t, "POST", "/login/finish", url.Values{"response": {string(stranger.Assert(t, []byte(opts), []byte(access.OwnerOID), passkeytest.Tweak{}))}}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unknown passkey: %d", resp.StatusCode)
	}
	d.do(t, "POST", "/login/begin", url.Values{}, nil)
	if resp, _ := d.do(t, "POST", "/login/finish", url.Values{"response": {"{}"}}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("garbled: %d", resp.StatusCode)
	}
	if _, page := d.get(t, "/"); !strings.Contains(page, "Sign in with passkey") {
		t.Fatal("signed in after refusals")
	}
	// audited within the gate's budget for unauthenticated requests (then one
	// "suppressed" record)
	if len(e.eventsOf(audit.TypeLogin, "cross_origin")) == 0 || len(e.eventsOf(audit.TypeLogin, "state_expired")) == 0 ||
		len(e.eventsOf(audit.TypeDenied, "audit_suppressed")) != 1 {
		t.Error("refusals not audited")
	}

	// rate limit per source
	r := e.browser()
	limited := false
	for i := 0; i < ownerPerAddress+2; i++ {
		resp, _ := r.do(t, "POST", "/login/begin", url.Values{}, nil)
		if resp.StatusCode == http.StatusTooManyRequests {
			limited = resp.Header.Get("Retry-After") != ""
			break
		}
	}
	if !limited {
		t.Fatal("sign-ins not rate limited")
	}
	// the table stays bounded per source
	e.ui.mu.Lock()
	n := len(e.ui.signIns)
	e.ui.mu.Unlock()
	if n > maxSignInsPerAddress {
		t.Fatalf("%d sign-ins in flight from one source", n)
	}
}

// A setup session reaches nothing but its own routes; only the first of two
// concurrent setups wins.
func TestSingleUserSetupSession(t *testing.T) {
	e := suSetup(t)
	b1, b2 := e.browser(), e.browser()
	for _, b := range []*browser{b1, b2} {
		if resp, _ := b.do(t, "POST", "/setup", url.Values{}, nil); resp.StatusCode != http.StatusSeeOther {
			t.Fatal(resp.StatusCode)
		}
	}
	if resp, _ := e.browser().do(t, "POST", "/setup", url.Values{}, map[string]string{"Origin": "https://evil.example"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin setup: %d", resp.StatusCode)
	}
	_, page := b1.get(t, "/setup")
	csrf := csrfRE.FindStringSubmatch(page)[1]
	// no page, no action, no stream with a setup session
	for _, p := range []string{"/", "/passkeys", "/settings", "/history"} {
		if _, page := b1.get(t, p); !strings.Contains(page, "Sign in with passkey") && !strings.Contains(page, "Set up this gate") {
			t.Errorf("%s with a setup session: %.200s", p, page)
		}
	}
	for _, p := range []string{"/passkeys/register/begin", "/passkeys/step-up/begin", "/lock"} {
		if resp, _ := b1.do(t, "POST", p, url.Values{"csrf": {csrf}}, nil); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s with a setup session: %d", p, resp.StatusCode)
		}
	}
	// the setup's own routes want its form token and the same origin
	if resp, _ := b1.do(t, "POST", "/setup/register/begin", url.Values{"csrf": {"wrong"}}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong token: %d", resp.StatusCode)
	}
	if resp, _ := b1.do(t, "POST", "/setup/register/begin", url.Values{"csrf": {csrf}}, map[string]string{"Origin": "https://evil.example"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin: %d", resp.StatusCode)
	}
	if resp, _ := e.browser().do(t, "POST", "/setup/register/begin", url.Values{"csrf": {csrf}}, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without the setup cookie: %d", resp.StatusCode)
	}

	// both begin, the second finishes first – then the first is refused
	a1, a2 := passkeytest.New(t, true), passkeytest.New(t, true)
	_, opts1 := b1.do(t, "POST", "/setup/register/begin", url.Values{"csrf": {csrf}}, nil)
	_, page2 := b2.get(t, "/setup")
	csrf2 := csrfRE.FindStringSubmatch(page2)[1]
	_, opts2 := b2.do(t, "POST", "/setup/register/begin", url.Values{"csrf": {csrf2}}, nil)
	if resp, _ := b2.do(t, "POST", "/setup/register", url.Values{"csrf": {csrf2}, "label": {"second"},
		"response": {string(a2.Register(t, []byte(opts2), passkeytest.Tweak{}))}}, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("winner: %d", resp.StatusCode)
	}
	if resp, _ := b1.do(t, "POST", "/setup/register", url.Values{"csrf": {csrf}, "label": {"first"},
		"response": {string(a1.Register(t, []byte(opts1), passkeytest.Tweak{}))}}, nil); resp.StatusCode == http.StatusSeeOther {
		t.Fatal("the second setup registered too")
	}
	if cs, _ := e.Gate.Passkeys(access.Owner()); len(cs) != 1 || cs[0].Label != "second" {
		t.Fatalf("owner's passkeys: %+v", cs)
	}
	if _, page := b1.get(t, "/"); !strings.Contains(page, "Sign in with passkey") {
		t.Fatal("the losing setup is signed in")
	}

	// concurrently, many at once: exactly one wins
	e2 := suSetup(t)
	const n = maxSetupsPerAddress // all from one address
	type ready struct {
		b       *browser
		csrf    string
		opts    string
		a       *passkeytest.Authenticator
		success bool
	}
	rs := make([]*ready, n)
	for i := range rs {
		b := e2.browser()
		b.do(t, "POST", "/setup", url.Values{}, nil)
		_, page := b.get(t, "/setup")
		c := csrfRE.FindStringSubmatch(page)[1]
		_, opts := b.do(t, "POST", "/setup/register/begin", url.Values{"csrf": {c}}, nil)
		rs[i] = &ready{b: b, csrf: c, opts: opts, a: passkeytest.New(t, true)}
	}
	var wg sync.WaitGroup
	for _, r := range rs {
		resp := string(r.a.Register(t, []byte(r.opts), passkeytest.Tweak{}))
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _ := r.b.do(t, "POST", "/setup/register", url.Values{"csrf": {r.csrf}, "label": {"x"}, "response": {resp}}, nil)
			r.success = res.StatusCode == http.StatusSeeOther
		}()
	}
	wg.Wait()
	wins := 0
	for _, r := range rs {
		if r.success {
			wins++
		}
	}
	if cs, _ := e2.Gate.Passkeys(access.Owner()); wins != 1 || len(cs) != 1 {
		t.Fatalf("%d setups won, %d passkeys", wins, len(cs))
	}
}

// A permit of the host opens the path once more, on a gate set up already.
func TestSingleUserPermit(t *testing.T) {
	e, stateDir := suSetupDir(t)
	lost := passkeytest.New(t, true)
	if resp := e.browser().setupFirst(t, lost, "lost"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.StatusCode)
	}
	// a session from before the permit (a stolen cookie, say)
	old := e.browser()
	if resp := old.passkeySignIn(t, lost); resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.StatusCode)
	}
	expires, code, err := gate.WritePermit(stateDir, time.Now(), time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.ui.forgetSetupView()
	b := e.browser()
	_, page := b.get(t, "/")
	if !strings.Contains(page, "Register a new passkey") || !strings.Contains(page, `name="code"`) || !strings.Contains(page, "Sign in with passkey") {
		t.Fatalf("page with a permit: %s", page)
	}
	// anonymous visitors do not learn when it expires
	for _, f := range []string{time.RFC3339, "15:04", "2006-01-02"} {
		if strings.Contains(page, expires.Format(f)) || strings.Contains(page, expires.Local().Format(f)) || strings.Contains(page, expires.UTC().Format(f)) {
			t.Fatalf("the permit's expiry is shown: %s", page)
		}
	}
	// without the code, or a wrong one: no setup session
	for _, wrong := range []string{"", "AAAA-BBBB-CCCC"} {
		if resp, _ := b.do(t, "POST", "/setup", url.Values{"code": {wrong}}, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("code %q: %d", wrong, resp.StatusCode)
		}
	}
	if _, page := b.get(t, "/setup"); strings.Contains(page, "Register passkey") {
		t.Fatal("setup page without the code")
	}
	nw := passkeytest.New(t, true)
	if resp := b.setupFirst(t, nw, "new", code); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("permit setup: %d", resp.StatusCode)
	}
	// every session from before is ended; the new one lives
	if _, page := old.get(t, "/"); !strings.Contains(page, "Sign in with passkey") {
		t.Fatal("a session from before the permit survived it")
	}
	if ss := b.session(t); ss.p.OID != access.OwnerOID {
		t.Fatal("the permit's session ended")
	}
	if ls := e.eventsOf(audit.TypeLogin, "setup"); len(ls) == 0 || !strings.Contains(ls[len(ls)-1].Message, "2 other session(s) ended") {
		t.Errorf("setup record: %+v", ls)
	}
	if cs, _ := e.Gate.Passkeys(access.Owner()); len(cs) != 2 {
		t.Fatalf("owner's passkeys: %d", len(cs))
	}
	// consumed
	if _, page := e.browser().get(t, "/"); strings.Contains(page, "Register a new passkey") {
		t.Fatal("permit offered after use")
	}
	if resp, _ := e.browser().do(t, "POST", "/setup", url.Values{}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("setup after the permit was used: %d", resp.StatusCode)
	}
	// the new passkey signs in
	if resp := e.browser().passkeySignIn(t, nw); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in with the new passkey: %d", resp.StatusCode)
	}
}

// Registering another passkey takes a fresh assertion of a registered one,
// whatever the session's age; the last passkey cannot be removed.
func TestSingleUserStepUp(t *testing.T) {
	e := suSetup(t)
	a := passkeytest.New(t, true)
	b := e.browser()
	if resp := b.setupFirst(t, a, "first"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.StatusCode)
	}
	// the setup's session may not register a second one without the step-up
	if resp, _ := b.beginRegistration(t); resp.StatusCode == http.StatusOK {
		t.Fatal("registration without a step-up")
	}
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, `data-begin="`+path("/passkeys/step-up/begin")+`"`) || strings.Contains(page, "Microsoft") {
		t.Fatalf("passkeys page: %s", page)
	}
	// a step-up without a ceremony, and with a sign-in's assertion
	if resp, _ := b.do(t, "POST", "/passkeys/step-up", b.form("response", "{}"), nil); resp.StatusCode != http.StatusSeeOther || b.session(t).mayRegister.After(time.Now()) {
		t.Fatal("step-up without a ceremony")
	}
	_, signOpts := e.browser().do(t, "POST", "/login/begin", url.Values{}, nil)
	resp, opts := b.do(t, "POST", "/passkeys/step-up/begin", b.form(), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up begin: %d %s", resp.StatusCode, opts)
	}
	wrong := a.Assert(t, []byte(signOpts), []byte(access.OwnerOID), passkeytest.Tweak{})
	b.do(t, "POST", "/passkeys/step-up", b.form("response", string(wrong)), nil)
	if b.session(t).mayRegister.After(time.Now()) {
		t.Fatal("a sign-in's assertion passed as the step-up")
	}
	// the real one
	_, opts = b.do(t, "POST", "/passkeys/step-up/begin", b.form(), nil)
	b.do(t, "POST", "/passkeys/step-up", b.form("response", string(a.Assert(t, []byte(opts), []byte(access.OwnerOID), passkeytest.Tweak{}))), nil)
	if !b.session(t).mayRegister.After(time.Now()) {
		t.Fatal("step-up not accepted")
	}
	if len(e.eventsOf(audit.TypeLogin, "step_up")) != 1 || len(e.eventsOf(audit.TypeLogin, "step_up_failed")) != 1 {
		t.Error("step-ups not audited")
	}
	resp, opts = b.beginRegistration(t)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register begin: %d %s", resp.StatusCode, opts)
	}
	second := passkeytest.New(t, true)
	if resp, _ := b.do(t, "POST", "/passkeys/register", b.form("response", string(second.Register(t, []byte(opts), passkeytest.Tweak{})), "label", "second"), nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	cs, _ := e.Gate.Passkeys(access.Owner())
	if len(cs) != 2 {
		t.Fatalf("passkeys: %d", len(cs))
	}
	// one of two can go (with a passkey gesture), the last one cannot
	remove := func(id string) error {
		opts, pending, err := e.Gate.BeginRemovePasskey(context.Background(), access.Owner(), id)
		if err != nil {
			return err
		}
		return e.Gate.RemovePasskey(context.Background(), access.Owner(), id, &gate.PasskeyProof{Pending: pending, Response: a.Assert(t, opts, []byte(access.OwnerOID), passkeytest.Tweak{})})
	}
	if err := e.Gate.RemovePasskey(context.Background(), access.Owner(), cs[0].IDString(), nil); err == nil {
		t.Fatal("removed without a gesture")
	}
	if err := remove(cs[1].IDString()); err != nil {
		t.Fatal(err)
	}
	if err := remove(cs[0].IDString()); err == nil {
		t.Fatal("the last passkey removed")
	}
	if st := e.Gate.SetupState(); st.Open {
		t.Fatal("setup open again")
	}
}

// The owner's session lasts ownerSessionTTL (30 days); an Entra session
// still sessionTTL (12 hours). Both in the cookie and on the server.
func TestSessionLifetimePerMode(t *testing.T) {
	if ownerSessionTTL != 30*24*time.Hour || sessionTTL != 12*time.Hour {
		t.Fatalf("lifetimes: %s, %s", ownerSessionTTL, sessionTTL)
	}
	cookieAge := func(resp *http.Response) int {
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookie {
				if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
					t.Errorf("cookie attributes: %+v", c)
				}
				return c.MaxAge
			}
		}
		t.Fatal("no session cookie")
		return 0
	}

	e := suSetup(t)
	now := time.Now()
	var mu sync.Mutex
	e.ui.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	a := passkeytest.New(t, true)
	if resp := e.browser().setupFirst(t, a, "k"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.StatusCode)
	}
	b := e.browser()
	resp, opts := b.do(t, "POST", "/login/begin", url.Values{}, nil)
	resp, _ = b.do(t, "POST", "/login/finish", url.Values{"response": {string(a.Assert(t, []byte(opts), []byte(access.OwnerOID), passkeytest.Tweak{}))}}, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.StatusCode)
	}
	if age := cookieAge(resp); age != int(ownerSessionTTL.Seconds()) {
		t.Fatalf("single-user cookie MaxAge %d", age)
	}
	mu.Lock()
	now = now.Add(29 * 24 * time.Hour)
	mu.Unlock()
	if _, page := b.get(t, "/"); strings.Contains(page, "Sign in with passkey") {
		t.Fatal("owner session ended before 30 days")
	}
	mu.Lock()
	now = now.Add(24 * time.Hour)
	mu.Unlock()
	if _, page := b.get(t, "/"); !strings.Contains(page, "Sign in with passkey") {
		t.Fatal("owner session outlived 30 days")
	}

	// Entra: 12 hours, as before
	en := setup(t)
	enow := time.Now()
	en.ui.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return enow }
	eb := en.browser()
	r0, _ := eb.get(t, "/login")
	code, state := en.issuer.Authorize(r0.Header.Get("Location"), alice)
	r1, _ := eb.get(t, "/callback?state="+url.QueryEscape(state)+"&code="+url.QueryEscape(code))
	if age := cookieAge(r1); age != int(sessionTTL.Seconds()) {
		t.Fatalf("Entra cookie MaxAge %d", age)
	}
	mu.Lock()
	enow = enow.Add(sessionTTL - time.Minute)
	mu.Unlock()
	if _, page := eb.get(t, "/"); strings.Contains(page, "Sign in with Microsoft") {
		t.Fatal("Entra session ended early")
	}
	mu.Lock()
	enow = enow.Add(time.Minute)
	mu.Unlock()
	if _, page := eb.get(t, "/"); !strings.Contains(page, "Sign in with Microsoft") {
		t.Fatal("Entra session outlived 12 hours")
	}
}

// The single-user CSP sends forms nowhere but the gate.
func TestSingleUserCSP(t *testing.T) {
	e := suSetup(t)
	resp, _ := e.browser().get(t, "/")
	suCSP := resp.Header.Get("Content-Security-Policy")
	if suCSP != cspSingleUser || strings.Contains(suCSP, "microsoft") {
		t.Fatalf("CSP: %s", suCSP)
	}
	en := setup(t)
	resp, _ = en.browser().get(t, "/")
	if got := resp.Header.Get("Content-Security-Policy"); got != csp {
		t.Fatalf("Entra CSP changed: %s", got)
	}
}

// registerSecond registers another passkey for the owner in b (signed in
// with a): step-up, then registration. It returns the new credential's id.
func registerSecond(t *testing.T, e *env, b *browser, a *passkeytest.Authenticator) (*passkeytest.Authenticator, string) {
	t.Helper()
	_, opts := b.do(t, "POST", "/passkeys/step-up/begin", b.form(), nil)
	b.do(t, "POST", "/passkeys/step-up", b.form("response", string(a.Assert(t, []byte(opts), []byte(access.OwnerOID), passkeytest.Tweak{}))), nil)
	resp, opts := b.beginRegistration(t)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register begin: %d %s", resp.StatusCode, opts)
	}
	second := passkeytest.New(t, true)
	if resp, _ := b.do(t, "POST", "/passkeys/register", b.form("response", string(second.Register(t, []byte(opts), passkeytest.Tweak{})), "label", "second"), nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	cs, _ := e.Gate.Passkeys(access.Owner())
	for _, c := range cs {
		if c.Label == "second" {
			return second, c.IDString()
		}
	}
	t.Fatal("second passkey not registered")
	return nil, ""
}

// On a single-user gate removing a passkey takes a passkey gesture, and
// ends every other session.
func TestSingleUserPasskeyRemoval(t *testing.T) {
	e := suSetup(t)
	a := passkeytest.New(t, true)
	b := e.browser()
	if resp := b.setupFirst(t, a, "first"); resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.StatusCode)
	}
	_, id := registerSecond(t, e, b, a)
	other := e.browser()
	if resp := other.passkeySignIn(t, a); resp.StatusCode != http.StatusSeeOther {
		t.Fatal(resp.StatusCode)
	}
	// the page offers the gesture for a passkey that does not hold the store
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, `data-begin="`+path("/passkeys/remove/begin")+`"`) || !strings.Contains(page, "confirmed with one of your passkeys") {
		t.Fatalf("passkeys page: %s", page)
	}
	// without a gesture: refused
	b.do(t, "POST", "/passkeys/remove", b.form("id", id), nil)
	if cs, _ := e.Gate.Passkeys(access.Owner()); len(cs) != 2 {
		t.Fatal("removed without a gesture")
	}
	if ss := other.session(t); ss == nil {
		t.Fatal("the other session ended on a refused removal")
	}
	// with one
	resp, opts := b.do(t, "POST", "/passkeys/remove/begin", b.form("id", id), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remove begin: %d %s", resp.StatusCode, opts)
	}
	b.do(t, "POST", "/passkeys/remove", b.form("id", id, "passkey", string(a.Assert(t, []byte(opts), []byte(access.OwnerOID), passkeytest.Tweak{}))), nil)
	if cs, _ := e.Gate.Passkeys(access.Owner()); len(cs) != 1 {
		t.Fatalf("not removed with a gesture: %d", len(cs))
	}
	if _, page := other.get(t, "/"); !strings.Contains(page, "Sign in with passkey") {
		t.Fatal("another session survived the removal")
	}
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "1 other session(s) ended") {
		t.Fatalf("the remover's session: %.300s", page)
	}
}

// ownerLimited: per exact address, a ceiling per IPv6 /64, and a device
// cookie with its own budget nobody else can spend.
func TestSingleUserOwnerLimits(t *testing.T) {
	e := suSetup(t)
	s := e.ui
	try := func(addr string, cookie *http.Cookie) bool {
		r := httptest.NewRequest("POST", "/login/begin", nil)
		r.RemoteAddr = addr
		if cookie != nil {
			r.AddCookie(cookie)
		}
		ip, _ := ratelimit.RemoteAddr(r)
		return !s.ownerLimited(httptest.NewRecorder(), r, ip, true, "x")
	}
	// IPv4: per address
	for i := 0; i < ownerPerAddress; i++ {
		if !try("192.0.2.1:1000", nil) {
			t.Fatalf("limited after %d", i)
		}
	}
	if try("192.0.2.1:1000", nil) {
		t.Fatal("IPv4 address not limited")
	}
	if !try("192.0.2.2:1000", nil) {
		t.Fatal("the neighbour address is limited")
	}
	// a device cookie of this process: its own budget, also from the noisy address
	w := httptest.NewRecorder()
	s.setDevice(w, httptest.NewRequest("GET", "/", nil))
	dev := w.Result().Cookies()[0]
	if dev.Name != deviceCookie || !dev.Secure || !dev.HttpOnly || dev.SameSite != http.SameSiteStrictMode {
		t.Fatalf("device cookie: %+v", dev)
	}
	for i := 0; i < ownerPerDevice; i++ {
		if !try("192.0.2.1:1000", dev) {
			t.Fatalf("device limited after %d", i)
		}
	}
	if try("192.0.2.1:1000", dev) {
		t.Fatal("device not limited")
	}
	// a forged or foreign cookie is no device: the address counts
	forged := &http.Cookie{Name: deviceCookie, Value: strings.Repeat("A", 22) + ".forged"}
	if try("192.0.2.1:1000", forged) || !try("192.0.2.3:1000", forged) {
		t.Fatal("a forged device cookie changed the budget")
	}
	if s.deviceID(httptest.NewRequest("GET", "/", nil)) != "" {
		t.Fatal("device without a cookie")
	}
	// IPv6: per /128 …
	for i := 0; i < ownerPerAddress; i++ {
		try("[2001:db8::1]:1000", nil)
	}
	if try("[2001:db8::1]:1000", nil) {
		t.Fatal("IPv6 address not limited")
	}
	if !try("[2001:db8::2]:1000", nil) {
		t.Fatal("another host of the /64 is limited")
	}
	// … with a ceiling per /64
	hosts := 0
	for i := 3; i < ownerPerNet64+10; i++ {
		if !try(netip.AddrPortFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(i >> 8), 15: byte(i)}), 1).String(), nil) {
			break
		}
		hosts++
	}
	// ::1 spent ownerPerAddress+1, ::2 one: the /64 is full after the rest
	if want := ownerPerNet64 - ownerPerAddress - 2; hosts != want {
		t.Fatalf("%d further hosts of the /64 admitted, want %d", hosts, want)
	}
	if try("[2001:db8::ffff]:1", nil) {
		t.Fatal("a fresh host of a full /64 admitted")
	}
	if !try("[2001:db8:0:1::1]:1000", nil) {
		t.Fatal("the next /64 is limited")
	}
}

// The tables of sign-ins and setups in flight: per address capped (refused,
// nothing evicted), expired entries first, the oldest at the global bound.
func TestSingleUserTablePolicy(t *testing.T) {
	now := time.Now()
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	m := map[string]*pendingSignIn{}
	add := func(k string, addr netip.Addr, at time.Time) bool {
		if !admit(m, addr, now, 3, 5) {
			return false
		}
		m[k] = &pendingSignIn{bounded: bounded{addr: addr, at: at, expires: at.Add(passkey.Timeout)}}
		return true
	}
	add("b1", b, now.Add(-time.Second))
	for i := 0; i < 3; i++ {
		if !add("a"+strconv.Itoa(i), a, now) {
			t.Fatal("refused under the cap")
		}
	}
	// a's fourth is refused; b's is untouched
	if add("a3", a, now) || m["b1"] == nil {
		t.Fatalf("per-address cap: %v", m)
	}
	// expired entries go first
	m["old"] = &pendingSignIn{bounded: bounded{addr: b, at: now.Add(-time.Hour), expires: now.Add(-time.Minute)}}
	if !add("b2", b, now) || m["old"] != nil || m["b1"] == nil {
		t.Fatalf("expired: %v", m)
	}
	// global bound (5): the oldest goes
	c := netip.MustParseAddr("192.0.2.3")
	if !add("c1", c, now) || len(m) != 5 || m["b1"] != nil {
		t.Fatalf("global bound: %d %v", len(m), m)
	}
}

// countingOwner counts SetupState calls.
type countingOwner struct {
	OwnerGate
	mu sync.Mutex
	n  int
}

func (c *countingOwner) SetupState() gate.SetupState {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return c.OwnerGate.SetupState()
}

// The anonymous sign-in page reads the setup state at most every
// setupViewTTL, and shows no detail of a problem.
func TestSingleUserSignInPageBounded(t *testing.T) {
	ge := gatetest.New(t, "http://127.0.0.1:1", "https://gate.test")
	ge.Gate.SetLocalVault(local.Open(t.TempDir()))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, passkey.FileName), []byte("{broken detail xyzzy"), 0o600); err != nil {
		t.Fatal(err)
	}
	ge.Gate.SetPasskeyStateDir(dir)
	ge.Gate.SetSingleUser(true)
	var logged []string
	var lmu sync.Mutex
	ge.Gate.Logf = func(f string, a ...any) { lmu.Lock(); logged = append(logged, fmt.Sprintf(f, a...)); lmu.Unlock() }
	ev := &memEvents{}
	ge.Gate.Audit = ev
	co := &countingOwner{OwnerGate: ge.Gate}
	s := NewSingleUser(seamGate{ge.Gate}, ev, co)
	now := time.Now()
	s.now = func() time.Time { return now }
	srv := httptest.NewTLSServer(s.Handler())
	t.Cleanup(srv.Close)
	e := &env{Env: ge, srv: srv, ui: s, events: ev, backend: func() int { return 0 }}
	b := e.browser()
	var page string
	for i := 0; i < 20; i++ {
		_, page = b.get(t, "/")
	}
	if !strings.Contains(page, "Setup is not available") || strings.Contains(page, "xyzzy") || strings.Contains(page, passkey.FileName) {
		t.Fatalf("page: %s", page)
	}
	if co.n != 1 {
		t.Fatalf("setup state read %d times for 20 pages", co.n)
	}
	lmu.Lock()
	defer lmu.Unlock()
	if len(logged) != 1 || !strings.Contains(logged[0], "setup stays closed") {
		t.Fatalf("logged: %q", logged)
	}
}
