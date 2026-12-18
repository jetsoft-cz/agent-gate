package ui

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

// recording captures every response a browser receives (headers, cookies,
// body), to prove that ceremony state never reaches the browser.
type recording struct {
	base http.RoundTripper
	mu   sync.Mutex
	all  bytes.Buffer
}

func (rt *recording) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	rt.mu.Lock()
	for k, vs := range resp.Header {
		for _, v := range vs {
			rt.all.WriteString(k + ": " + v + "\n")
		}
	}
	rt.all.Write(body)
	rt.all.WriteString("\n")
	rt.mu.Unlock()
	return resp, nil
}

func (rt *recording) contains(b []byte) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return bytes.Contains(rt.all.Bytes(), b)
}

// pkSetup is setup with passkeys stored in a temporary directory (approval
// always needs one; required is kept for the callers).
func pkSetup(t *testing.T, required bool) *env {
	t.Helper()
	e := setup(t)
	e.Gate.SetPasskeyStateDir(t.TempDir())
	if required {
		for _, name := range e.Gate.TargetNames() {
			e.Gate.SetPasskeyAtApproval(name, true)
		}
	}
	return e
}

// recorded wraps the browser's transport with a recording.
func (b *browser) recorded() *recording {
	rt := &recording{base: b.client.Transport}
	b.client.Transport = rt
	return rt
}

// do sends a request with optional extra headers and returns status and body.
func (b *browser) do(t *testing.T, method, p string, form url.Values, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, b.e.srv.URL+path(p), body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(out)
}

// form is the CSRF token plus pairs.
func (b *browser) form(kv ...string) url.Values {
	f := url.Values{"csrf": {b.csrf}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return f
}

// session returns the server-side session of the browser.
func (b *browser) session(t *testing.T) *session {
	t.Helper()
	u, _ := url.Parse(b.e.srv.URL)
	for _, c := range b.client.Jar.Cookies(u) {
		if c.Name == sessionCookie {
			b.e.ui.mu.Lock()
			defer b.e.ui.mu.Unlock()
			return b.e.ui.sessions[c.Value]
		}
	}
	t.Fatal("no session cookie")
	return nil
}

// stepUp starts the step-up and completes the Entra sign-in as u; it
// returns the callback's status and body and the authorization URL.
func (b *browser) stepUp(t *testing.T, u entratest.User) (int, string, string) {
	t.Helper()
	resp, _ := b.do(t, "POST", "/passkeys/step-up", b.form(), nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("step-up: %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	code, state := b.e.issuer.Authorize(loc, u)
	resp, body := b.get(t, "/callback?state="+url.QueryEscape(state)+"&code="+url.QueryEscape(code))
	return resp.StatusCode, body, loc
}

// beginRegistration posts the registration begin.
func (b *browser) beginRegistration(t *testing.T) (*http.Response, string) {
	t.Helper()
	return b.do(t, "POST", "/passkeys/register/begin", b.form(), nil)
}

// registerPasskey does the whole registration (step-up included).
func (b *browser) registerPasskey(t *testing.T, u entratest.User, a *passkeytest.Authenticator, label string) {
	t.Helper()
	if code, body, _ := b.stepUp(t, u); code != http.StatusOK {
		t.Fatalf("step-up: %d %s", code, body)
	}
	resp, opts := b.beginRegistration(t)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register begin: %d %s", resp.StatusCode, opts)
	}
	resp, _ = b.do(t, "POST", "/passkeys/register", b.form("response", string(a.Register(t, []byte(opts), passkeytest.Tweak{})), "label", label), nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("register: %d", resp.StatusCode)
	}
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "added") {
		t.Fatalf("registration not confirmed: %s", page)
	}
}

func (b *browser) beginApproval(t *testing.T, id string) (*http.Response, string) {
	t.Helper()
	return b.do(t, "POST", "/rw/"+id+"/approve/begin", b.form(), nil)
}

func (e *env) state(t *testing.T, id string) string {
	t.Helper()
	r, err := e.Gate.Queue.GetAny(id)
	if err != nil {
		t.Fatal(err)
	}
	return r.State
}

func TestPasskeyApprovalInUI(t *testing.T) {
	e := pkSetup(t, true)
	a := passkeytest.New(t, true)
	b := e.signedIn(t, alice)
	rec := b.recorded()
	r := e.request(t, alice, "api", "x")

	// no passkey yet: no approve button at all, a link to register
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	_, page := b.get(t, "/rw/"+r.ID)
	if strings.Contains(page, "Approve and run") || strings.Contains(page, "Approve with passkey") ||
		!strings.Contains(page, "none registered") || !strings.Contains(page, `href="/admin/passkeys">Add a passkey`) {
		t.Fatalf("page without a passkey: %s", page)
	}

	b.registerPasskey(t, alice, a, "Laptop")
	_, page = b.get(t, "/rw/"+r.ID)
	// the plain form is absent where a passkey is required
	if strings.Contains(page, "Approve and run") || !strings.Contains(page, "Approve with passkey") ||
		!strings.Contains(page, `data-begin="/admin/rw/`+r.ID+`/approve/begin"`) || !strings.Contains(page, "<noscript>") ||
		!strings.Contains(page, `src="`+passkeyScriptPath+`"`) || !strings.Contains(page, `src="`+uiScriptPath+`"`) {
		t.Fatalf("passkey page: %s", page)
	}
	// a plain POST without ceremony material is refused by the gate
	b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}})
	if _, page := b.get(t, "/rw/"+r.ID); !strings.Contains(page, "not approved") || e.state(t, r.ID) != approval.Pending {
		t.Fatalf("plain approval: %s", page)
	}

	// a second begin replaces the first
	_, opts1 := b.beginApproval(t, r.ID)
	p1 := b.session(t).approval.pending
	resp, opts2 := b.beginApproval(t, r.ID)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" || !strings.Contains(opts2, `"publicKey"`) {
		t.Fatalf("begin: %d %s", resp.StatusCode, opts2)
	}
	p2 := b.session(t).approval.pending
	if bytes.Equal(p1, p2) || b.session(t).approval.requestID != r.ID {
		t.Fatal("second begin did not replace the first")
	}
	// answering the first (replaced) ceremony fails, and the attempt clears the session
	b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}, "passkey": {string(a.Assert(t, []byte(opts1), []byte(alice.OID), passkeytest.Tweak{}))}, "prf": {a.PRF(t, []byte(opts1))}})
	if b.session(t).approval != nil || e.state(t, r.ID) != approval.Pending {
		t.Fatal("finish attempt did not clear the ceremony / approved a replaced ceremony")
	}
	if _, page := b.get(t, "/rw/"+r.ID); !strings.Contains(page, "passkey check failed") {
		t.Fatalf("message: %s", page)
	}
	// the ceremony was deleted: the right answer to the second one now fails too
	b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}, "passkey": {string(a.Assert(t, []byte(opts2), []byte(alice.OID), passkeytest.Tweak{}))}, "prf": {a.PRF(t, []byte(opts2))}})
	if e.state(t, r.ID) != approval.Pending {
		t.Fatal("approved without a ceremony in the session")
	}

	// the full flow
	_, opts := b.beginApproval(t, r.ID)
	pend := b.session(t).approval.pending
	b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}, "passkey": {string(a.Assert(t, []byte(opts), []byte(alice.OID), passkeytest.Tweak{}))}, "prf": {a.PRF(t, []byte(opts))}})
	if _, page := b.get(t, "/rw/"+r.ID); !strings.Contains(page, "approved – running") && !strings.Contains(page, "approved by") {
		t.Fatalf("approval: %s", page)
	}
	for i := 0; i < 100 && e.state(t, r.ID) == approval.Running; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if e.state(t, r.ID) != approval.Done || e.backend() != 1 {
		t.Fatalf("state %s, backend hits %d", e.state(t, r.ID), e.backend())
	}

	// the pending blobs never reached the browser: not in any body, header or cookie
	for _, blob := range [][]byte{p1, p2, pend, []byte("agpk1.")} {
		if rec.contains(blob) {
			t.Fatal("ceremony state reached the browser")
		}
	}
	u, _ := url.Parse(e.srv.URL)
	for _, c := range b.client.Jar.Cookies(u) {
		if strings.Contains(c.Value, "agpk1") || len(c.Value) > 200 {
			t.Fatalf("cookie %s", c.Name)
		}
	}
}

// The begin and finish routes: session, CSRF and a same-origin Origin are
// required (a real browser sends Origin on POST; "null" is refused), and
// only the requester may begin.
func TestPasskeyRoutesRefuse(t *testing.T) {
	e := pkSetup(t, true)
	a := passkeytest.New(t, false)
	b := e.signedIn(t, alice)
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	b.registerPasskey(t, alice, a, "Key")
	r := e.request(t, alice, "api", "x")
	begin, finish := "/rw/"+r.ID+"/approve/begin", "/rw/"+r.ID+"/approve"

	anon := e.browser()
	for _, p := range []string{begin, finish, "/passkeys/step-up", "/passkeys/register/begin", "/passkeys/register", "/passkeys/remove", "/passkeys/people/remove"} {
		if resp, _ := anon.do(t, "POST", p, url.Values{}, nil); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("anonymous %s: %d", p, resp.StatusCode)
		}
		if resp, _ := b.do(t, "POST", p, url.Values{"csrf": {"wrong"}}, nil); resp.StatusCode != http.StatusForbidden {
			t.Errorf("wrong csrf %s: %d", p, resp.StatusCode)
		}
		for _, origin := range []string{"null", "https://evil.example", "http://" + strings.TrimPrefix(e.srv.URL, "https://")} {
			if resp, _ := b.do(t, "POST", p, b.form(), map[string]string{"Origin": origin}); resp.StatusCode != http.StatusForbidden {
				t.Errorf("Origin %s on %s: %d", origin, p, resp.StatusCode)
			}
		}
		// without the prefix the route does not exist
		req, _ := http.NewRequest("POST", e.srv.URL+p, strings.NewReader(b.form().Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if resp, err := b.client.Do(req); err != nil || resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s without prefix: %v %v", p, resp.StatusCode, err)
		}
	}
	if b.session(t).approval != nil {
		t.Fatal("a refused request started a ceremony")
	}
	// the gate's own origin, as a real browser sends it: accepted
	own := map[string]string{"Origin": e.srv.URL}
	resp, body := b.do(t, "POST", begin, b.form(), own)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"publicKey"`) {
		t.Fatalf("same-origin begin: %d %s", resp.StatusCode, body)
	}
	resp, _ = b.do(t, "POST", finish, b.form("hash", r.Hash, "passkey", string(a.Assert(t, []byte(body), []byte(alice.OID), passkeytest.Tweak{})), "prf", a.PRF(t, []byte(body))), own)
	if resp.StatusCode != http.StatusSeeOther || e.state(t, r.ID) == approval.Pending {
		t.Fatalf("same-origin finish: %d %s", resp.StatusCode, e.state(t, r.ID))
	}

	// another person's request: no ceremony (not found), nothing in the session
	r2 := e.request(t, alice, "api", "y")
	for _, u := range []entratest.User{bob, admin} {
		o := e.signedIn(t, u)
		resp, body := o.beginApproval(t, r2.ID)
		if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "publicKey") || o.session(t).approval != nil {
			t.Errorf("%s begins for alice's request: %d %s", u.Name, resp.StatusCode, body)
		}
	}
	if resp, body := b.do(t, "POST", "/rw/zzz/approve/begin", b.form(), nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("bad id: %d %s", resp.StatusCode, body)
	}
}

func TestPasskeyLogoutClearsCeremony(t *testing.T) {
	e := pkSetup(t, true)
	a := passkeytest.New(t, false)
	b := e.signedIn(t, alice)
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	b.registerPasskey(t, alice, a, "Key")
	r := e.request(t, alice, "api", "x")
	b.beginApproval(t, r.ID)
	ss := b.session(t)
	if ss.approval == nil {
		t.Fatal("no ceremony")
	}
	b.action(t, "/logout", nil)
	e.ui.mu.Lock()
	gone := ss.approval == nil && ss.registration == nil && len(e.ui.sessions) == 0
	e.ui.mu.Unlock()
	if !gone {
		t.Fatal("logout left ceremony state")
	}
}

// A target without approval_passkey (the default) is approved with a click
// of the requester while the target is active: the plain form, no passkey
// registered, no ceremony.
func TestClickApprovalInUI(t *testing.T) {
	e := pkSetup(t, false)
	b := e.signedIn(t, alice)
	r := e.request(t, alice, "api", "x")
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	_, page := b.get(t, "/rw/"+r.ID)
	if !strings.Contains(page, "Approve and run") || strings.Contains(page, "Approve with passkey") || strings.Contains(page, "none registered") {
		t.Fatalf("page: %s", page)
	}
	b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}})
	if st := e.state(t, r.ID); st == approval.Pending {
		t.Fatalf("still %s after the click", st)
	}
}

func TestPasskeyRegistrationStepUp(t *testing.T) {
	e := pkSetup(t, false)
	b := e.signedIn(t, alice)
	rec := b.recorded()

	// the page offers the step-up, not the registration
	_, page := b.get(t, "/passkeys")
	if !strings.Contains(page, "Add a passkey") || strings.Contains(page, "data-passkey-register") || !strings.Contains(page, "no passkey registered") {
		t.Fatalf("page: %s", page)
	}
	// without a step-up: refused
	if resp, body := b.beginRegistration(t); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "fresh sign-in") {
		t.Fatalf("begin without step-up: %d %s", resp.StatusCode, body)
	}
	// the step-up asks Entra for a new interactive sign-in
	sessions := len(e.ui.sessions)
	e.issuer.SetAuthTime(func(_ entratest.User, fresh bool) (time.Time, bool) { return time.Now().Add(-6 * time.Minute), true })
	code, body, loc := b.stepUp(t, alice)
	if q, _ := url.Parse(loc); q.Query().Get("prompt") != "login" || q.Query().Get("max_age") != "0" {
		t.Fatalf("step-up URL %s", loc)
	}
	// auth_time too old
	if code != http.StatusForbidden || !strings.Contains(body, "not a fresh sign-in") {
		t.Fatalf("stale step-up: %d %s", code, body)
	}
	if resp, _ := b.beginRegistration(t); resp.StatusCode != http.StatusForbidden {
		t.Fatal("registration after a stale step-up")
	}
	// a recent sign-in made before the step-up began (Entra reused it because
	// prompt=login was dropped): refused although within stepUpMaxAge
	e.issuer.SetAuthTime(func(entratest.User, bool) (time.Time, bool) { return time.Now().Add(-30 * time.Second), true })
	if code, body, _ := b.stepUp(t, alice); code != http.StatusForbidden || !strings.Contains(body, "not a fresh sign-in") {
		t.Fatalf("sign-in before the step-up: %d %s", code, body)
	}
	if resp, _ := b.beginRegistration(t); resp.StatusCode != http.StatusForbidden {
		t.Fatal("registration after a step-up answered by an earlier sign-in")
	}
	// auth_time missing: refused with a clear message
	e.issuer.SetAuthTime(func(entratest.User, bool) (time.Time, bool) { return time.Time{}, false })
	if code, body, _ := b.stepUp(t, alice); code != http.StatusForbidden || !strings.Contains(body, "auth_time") {
		t.Fatalf("no auth_time: %d %s", code, body)
	}
	// auth_time in the future beyond the skew
	e.issuer.SetAuthTime(func(entratest.User, bool) (time.Time, bool) { return time.Now().Add(10 * time.Minute), true })
	if code, _, _ := b.stepUp(t, alice); code != http.StatusForbidden {
		t.Fatalf("future auth_time: %d", code)
	}
	e.issuer.SetAuthTime(nil)
	// another account at Entra
	if code, body, _ := b.stepUp(t, bob); code != http.StatusForbidden || !strings.Contains(body, "different account") {
		t.Fatalf("other oid: %d %s", code, body)
	}
	if resp, _ := b.beginRegistration(t); resp.StatusCode != http.StatusForbidden {
		t.Fatal("registration after a step-up as another person")
	}
	// a step-up never creates a session
	if len(e.ui.sessions) != sessions {
		t.Fatal("step-up created a session")
	}

	// valid: one registration may begin; a second needs a new step-up
	if code, body, _ := b.stepUp(t, alice); code != http.StatusOK || !strings.Contains(body, path("/passkeys")) {
		t.Fatalf("step-up: %d %s", code, body)
	}
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "data-passkey-register") || !strings.Contains(page, "<noscript>") {
		t.Fatalf("page after step-up: %s", page)
	}
	a := passkeytest.New(t, false)
	resp, opts := b.beginRegistration(t)
	if resp.StatusCode != http.StatusOK || !strings.Contains(opts, `"publicKey"`) {
		t.Fatalf("begin: %d %s", resp.StatusCode, opts)
	}
	pend := b.session(t).registration
	if resp, _ := b.beginRegistration(t); resp.StatusCode != http.StatusForbidden {
		t.Fatal("a second registration without a new step-up")
	}
	label := `<img src=x onerror=alert(1)> Laptop`
	b.do(t, "POST", "/passkeys/register", b.form("response", string(a.Register(t, []byte(opts), passkeytest.Tweak{})), "label", label), nil)
	if b.session(t).registration != nil {
		t.Fatal("registration pending kept after finish")
	}
	_, page = b.get(t, "/passkeys")
	if !strings.Contains(page, "&lt;img src=x onerror=alert(1)&gt; Laptop") || strings.Contains(page, "<img src=x") {
		t.Fatalf("label not escaped: %s", page)
	}
	if rec.contains(pend) || rec.contains([]byte("agpk1.")) {
		t.Fatal("registration state reached the browser")
	}
	// a replay of the finish (nothing in the session any more): refused
	b.do(t, "POST", "/passkeys/register", b.form("response", "{}", "label", "again"), nil)
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "no passkey registration in progress") {
		t.Fatalf("replay: %s", page)
	}

	// the marker expires after five minutes
	if code, _, _ := b.stepUp(t, alice); code != http.StatusOK {
		t.Fatal("step-up")
	}
	e.ui.now = func() time.Time { return time.Now().Add(stepUpMaxAge + time.Second) }
	resp, _ = b.beginRegistration(t)
	e.ui.now = time.Now
	if resp.StatusCode != http.StatusForbidden {
		t.Fatal("expired marker accepted")
	}
	// audit: the step-ups and the refusals
	codes := map[string]int{}
	for _, ev := range e.events.Recent(500) {
		if ev.Type == audit.TypeLogin {
			codes[ev.Code]++
		}
	}
	if codes["step_up"] != 2 || codes["step_up_stale"] != 3 || codes["step_up_no_auth_time"] != 1 || codes["step_up_other_person"] != 1 {
		t.Fatalf("login records %v", codes)
	}
}

func TestPasskeyManagementUI(t *testing.T) {
	e := pkSetup(t, false)
	b := e.signedIn(t, alice)
	a := passkeytest.New(t, false)
	b.registerPasskey(t, alice, a, "Laptop")
	cs, _ := e.Gate.Passkeys(principalOf(alice))
	if len(cs) != 1 {
		t.Fatal(cs)
	}
	id := cs[0].IDString()

	// another member cannot remove it, nor see or use the admin view
	m := e.signedIn(t, bob)
	m.do(t, "POST", "/passkeys/remove", m.form("id", id), nil)
	if _, page := m.get(t, "/passkeys"); !strings.Contains(page, "not removed") {
		t.Fatalf("bob removes alice's: %s", page)
	}
	// the removed page is gone for everybody
	if resp, body := m.get(t, "/passkeys/people"); resp.StatusCode != http.StatusNotFound || strings.Contains(body, alice.OID) {
		t.Fatalf("/passkeys/people: %d", resp.StatusCode)
	}
	if resp, _ := m.do(t, "POST", "/passkeys/people/remove", m.form("oid", alice.OID), nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member removes all: %d", resp.StatusCode)
	}
	if cs, _ := e.Gate.Passkeys(principalOf(alice)); len(cs) != 1 {
		t.Fatal("removed by a member")
	}
	// a member's passkey page: only their own, no people's section
	if _, page := m.get(t, "/passkeys"); strings.Contains(page, "Passkeys of all people") || strings.Contains(page, alice.OID) ||
		strings.Contains(page, "/passkeys/people/remove") || strings.Contains(page, ">Alice<") {
		t.Fatal("a member sees other people's passkeys")
	}

	// administrators: their own passkeys and below them everybody's, with
	// the name last seen, and removal (back to the same page)
	ad := e.signedIn(t, admin)
	_, page := ad.get(t, "/passkeys")
	people := page[strings.Index(page, "Your passkeys</h2>"):]
	if i := strings.Index(people, "Passkeys of all people</h2>"); i < 0 {
		t.Fatalf("admin passkeys page lacks the people's section: %s", page)
	} else {
		people = people[i:]
	}
	if !strings.Contains(people, alice.OID) || !strings.Contains(people, "<td>Alice</td>") || !strings.Contains(people, "<td>1</td>") ||
		!strings.Contains(people, `action="`+path("/passkeys/people/remove")+`"`) || !strings.Contains(people, `name="csrf" value="`+ad.csrf+`"`) {
		t.Fatalf("admin view: %s", people)
	}
	// CSRF as everywhere
	if resp, _ := ad.do(t, "POST", "/passkeys/people/remove", url.Values{"oid": {alice.OID}}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("remove all without the form token: %d", resp.StatusCode)
	}
	// a signed-in session alone removes nothing: the gesture is needed
	ad.do(t, "POST", "/passkeys/people/remove", ad.form("oid", alice.OID), nil)
	if cs, _ := e.Gate.Passkeys(principalOf(alice)); len(cs) == 0 {
		t.Fatal("removed without a gesture")
	}
	f := ad.gestureForm(t, ad.passkey(t), admin, "/passkeys/people/remove/begin", "oid", alice.OID)
	f.Set("csrf", ad.csrf)
	resp, _ := ad.do(t, "POST", "/passkeys/people/remove", f, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != path("/passkeys") {
		t.Fatalf("remove all: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if cs, _ := e.Gate.Passkeys(principalOf(alice)); len(cs) != 0 {
		t.Fatal("admin removal")
	}
	if _, page := ad.get(t, "/passkeys"); !strings.Contains(page, "1 passkeys removed") {
		t.Error("removal not confirmed on the passkeys page")
	}

	// own removal
	b.registerPasskey(t, alice, passkeytest.New(t, false), "Phone")
	cs, _ = e.Gate.Passkeys(principalOf(alice))
	b.do(t, "POST", "/passkeys/remove", b.form("id", cs[0].IDString()), nil)
	if cs, _ := e.Gate.Passkeys(principalOf(alice)); len(cs) != 0 {
		t.Fatal("own removal")
	}
}

// The static scripts are served with the right bytes, type and caching,
// and the CSP allows them while forbidding inline script; no page carries an
// inline script or event handler.
func TestStaticScriptsAndCSP(t *testing.T) {
	e := pkSetup(t, true)
	b := e.browser()
	for _, s := range []struct{ path, content string }{{passkeyScriptPath, passkey.Script}, {uiScriptPath, uiScript}} {
		resp, err := b.client.Get(e.srv.URL + s.path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != s.content || resp.Header.Get("Content-Type") != "text/javascript; charset=utf-8" ||
			!strings.Contains(resp.Header.Get("Cache-Control"), "max-age=31536000") || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: %d %v", s.path, resp.StatusCode, resp.Header)
		}
		if !strings.HasPrefix(s.path, Prefix+"/static/") {
			t.Fatalf("%s outside %s/static", s.path, Prefix)
		}
	}
	if sri(passkey.Script) != passkey.ScriptIntegrity {
		t.Fatal("integrity")
	}
	resp, _ := b.get(t, "/")
	got := resp.Header.Get("Content-Security-Policy")
	directives := map[string]string{}
	for _, d := range strings.Split(got, ";") {
		f := strings.Fields(d)
		if len(f) > 0 {
			directives[f[0]] = strings.Join(f[1:], " ")
		}
	}
	if directives["script-src"] != "'self'" || directives["default-src"] != "'none'" || directives["connect-src"] != "'self'" ||
		directives["form-action"] != "'self' https://login.microsoftonline.com" || directives["frame-ancestors"] != "'none'" || strings.Contains(got, "unsafe-eval") {
		t.Fatalf("CSP %q", got)
	}

	// every page: scripts only by src, no inline handlers
	a := passkeytest.New(t, false)
	al := e.signedIn(t, alice)
	al.unlock(t, url.Values{"otp": {gatetest.OTP}})
	al.registerPasskey(t, alice, a, "Key")
	r := e.request(t, alice, "api", "x")
	if code, _, _ := al.stepUp(t, alice); code != 200 {
		t.Fatal("step-up")
	}
	ad := e.signedIn(t, admin)
	tag := regexp.MustCompile(`(?i)<script[^>]*>`)
	handler := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	pages := []struct {
		p  string
		br *browser
	}{{"/", al}, {"/rw/" + r.ID, al}, {"/passkeys", al}, {"/", ad}, {"/settings", ad}, {"/passkeys", ad}}
	for _, pg := range pages {
		p, br := pg.p, pg.br
		_, body := br.get(t, p)
		for _, m := range tag.FindAllString(body, -1) {
			if !strings.Contains(m, ` src="`+Prefix+`/static/`) {
				t.Errorf("%s: inline script %q", p, m)
			}
		}
		// the target description contains an escaped onerror=…: only real attributes count
		if loc := handler.FindStringIndex(body); loc != nil && !strings.Contains(body[max(0, loc[0]-20):loc[1]], "&lt;") {
			t.Errorf("%s: inline event handler near %q", p, body[max(0, loc[0]-40):loc[1]])
		}
	}
}

// The approval page shows the full string that will be sent, with the
// prefix fixed by an rw filter marked as such.
func TestApprovalPageShowsFixedPrefix(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	ss := b.session(t)
	r := &approval.Request{ID: "0123456789abcdef01234567", Target: "box", Kind: "ssh", State: approval.Done, Requester: alice.OID,
		Steps: []approval.Step{{Exec: `'ha' 'core' 'restart'`, Prefix: ". /etc/profile.d/homeassistant.sh;", PrefixFilter: "ha-restart"}}}
	var out bytes.Buffer
	if err := detailPage.Execute(&out, struct {
		header
		R rwView
	}{header{CSRF: ss.csrf}, e.ui.view(ss, r)}); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	// (the newline after <pre> is eaten by the HTML parser, see rwCard)
	if !strings.Contains(page, "<pre class=\"code\">\n"+`<span class="fixed" title="fixed by policy (rw filter ha-restart)">. /etc/profile.d/homeassistant.sh;</span> &#39;ha&#39; &#39;core&#39; &#39;restart&#39;</pre>`) ||
		!strings.Contains(page, "fixed by policy (rw filter ha-restart), sent before the command") {
		t.Fatalf("page: %s", page)
	}
}

// A structural check of our UI script (no JS engine needed; node --check if
// installed).
func TestUIScriptSanity(t *testing.T) {
	for _, bad := range []string{"eval(", "new Function", "innerHTML", "outerHTML", "document.write", "setTimeout(\"", "http://", "https://", "import(", "onclick", "onload", "localStorage", "cookie"} {
		if strings.Contains(uiScript, bad) {
			t.Errorf("ui.js contains %q", bad)
		}
	}
	for _, want := range []string{"\"use strict\"", "agentGatePasskey.approve", "agentGatePasskey.register", "credentials: \"same-origin\"", "textContent", "addEventListener"} {
		if !strings.Contains(uiScript, want) {
			t.Errorf("ui.js lacks %q", want)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Log("node not installed: JavaScript syntax not checked by an engine")
		return
	}
	f := filepath.Join(t.TempDir(), "ui.js")
	os.WriteFile(f, []byte(uiScript), 0o600)
	if out, err := exec.Command(node, "--check", f).CombinedOutput(); err != nil {
		t.Fatalf("node --check: %v\n%s", err, out)
	}
}
