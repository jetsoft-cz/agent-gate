package ui

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
)

var (
	alice    = entratest.User{OID: "00000000-0000-0000-0000-0000000000a1", Name: "Alice", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	bob      = entratest.User{OID: "00000000-0000-0000-0000-0000000000b1", Name: "Bob", Roles: []string{access.RoleMember, "agent-gate-scope-viewer"}}
	mallory  = entratest.User{OID: "00000000-0000-0000-0000-0000000000c1", Name: "Mallory", Roles: []string{access.RoleMember}}
	outsider = entratest.User{OID: "00000000-0000-0000-0000-0000000000d1", Name: "Outsider", Roles: []string{"agent-gate-scope-ops"}}
	admin    = entratest.User{OID: "00000000-0000-0000-0000-0000000000e1", Name: "Admin", Roles: []string{access.RoleAdmin}}
)

// withoutAriaHidden removes the aria-hidden attributes of the decorative
// icons, so a page can be searched for the fixture target named "hidden".
func withoutAriaHidden(body string) string {
	return strings.ReplaceAll(body, ` aria-hidden="true"`, "")
}

func principalOf(u entratest.User) access.Principal {
	return access.Principal{OID: u.OID, Name: u.Name, Roles: u.Roles}
}

type memEvents struct {
	mu        sync.Mutex
	events    []audit.Event
	observers map[int]func(audit.Event)
	next      int
}

func (m *memEvents) Record(e audit.Event) {
	m.mu.Lock()
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	m.events = append(m.events, e)
	var obs []func(audit.Event)
	for _, f := range m.observers {
		obs = append(obs, f)
	}
	m.mu.Unlock()
	for _, f := range obs {
		f(e)
	}
}

func (m *memEvents) Observe(f func(audit.Event)) func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.observers == nil {
		m.observers = map[int]func(audit.Event){}
	}
	id := m.next
	m.next++
	m.observers[id] = f
	return func() { m.mu.Lock(); delete(m.observers, id); m.mu.Unlock() }
}
func (m *memEvents) Recent(n int) []audit.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []audit.Event
	for i := len(m.events) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, m.events[i])
	}
	return out
}

type env struct {
	*gatetest.Env
	srv     *httptest.Server
	ui      *Server
	issuer  *entratest.Issuer
	events  *memEvents
	backend func() int
}

// browser is one signed-in (or anonymous) browser.
type browser struct {
	e      *env
	client *http.Client
	csrf   string
}

func setup(t *testing.T) *env { t.Helper(); return setupGate(t, gatetest.New) }

// setupGate is setup with the gate built by newGate (gatetest.New or a variant).
func setupGate(t *testing.T, newGate func(testing.TB, string, string) *gatetest.Env) *env {
	t.Helper()
	var hmu sync.Mutex
	hits := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hmu.Lock()
		hits++
		hmu.Unlock()
		w.Write([]byte("ok"))
	}))
	t.Cleanup(backend.Close)
	iss := entratest.New(t)
	auth, err := entra.NewAuthenticator(context.Background(), iss.Config("https://gate.test/mcp"), "https://gate.test/admin/callback", iss.Option())
	if err != nil {
		t.Fatal(err)
	}
	ge := newGate(t, backend.URL, "https://gate.test")
	ev := &memEvents{}
	ge.Gate.Audit = ev
	s := New(ge.Gate, ev, auth)
	srv := httptest.NewTLSServer(s.Handler())
	t.Cleanup(srv.Close)
	return &env{Env: ge, srv: srv, ui: s, issuer: iss, events: ev,
		backend: func() int { hmu.Lock(); defer hmu.Unlock(); return hits }}
}

func (e *env) browser() *browser {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: e.srv.Client().Transport, Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &browser{e: e, client: c}
}

func (b *browser) get(t *testing.T, p string) (*http.Response, string) {
	t.Helper()
	resp, err := b.client.Get(b.e.srv.URL + path(p))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func (b *browser) post(t *testing.T, p string, form url.Values) *http.Response {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	resp, err := b.client.PostForm(b.e.srv.URL+path(p), form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// action posts with the session's CSRF token.
func (b *browser) action(t *testing.T, p string, form url.Values) *http.Response {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", b.csrf)
	return b.post(t, p, form)
}

// signIn runs the Entra flow as u; it returns the callback status.
func (b *browser) signIn(t *testing.T, u entratest.User) (int, string) {
	t.Helper()
	resp, _ := b.get(t, "/login")
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("/login: %d", resp.StatusCode)
	}
	code, state := b.e.issuer.Authorize(resp.Header.Get("Location"), u)
	resp, body := b.get(t, "/callback?state="+url.QueryEscape(state)+"&code="+url.QueryEscape(code))
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, body
	}
	_, page := b.get(t, "/")
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no csrf token in dashboard: %s", page)
	}
	b.csrf = m[1]
	return resp.StatusCode, page
}

func (e *env) signedIn(t *testing.T, u entratest.User) *browser {
	t.Helper()
	b := e.browser()
	if code, body := b.signIn(t, u); code != http.StatusOK {
		t.Fatalf("sign-in %s: %d %s", u.Name, code, body)
	}
	return b
}

func (e *env) request(t *testing.T, u entratest.User, target, exec string) *approval.Request {
	t.Helper()
	r, err := e.Gate.RWRequest(context.Background(), principalOf(u), target,
		[]approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Body: exec}}}, "restart <b>core</b> now")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSignInRequired(t *testing.T) {
	e := setup(t)
	b := e.browser()
	_, body := b.get(t, "/")
	if !strings.Contains(body, "Sign in with Microsoft") || strings.Contains(body, "Activate") {
		t.Fatal("anonymous user must see only the sign-in page")
	}
	for _, path := range []string{"/activate", "/lock", "/lock-all", "/logout", "/rw/0123456789abcdef01234567/approve", "/rw/0123456789abcdef01234567/reject"} {
		if r := b.post(t, path, url.Values{"otp": {gatetest.OTP}}); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("anonymous %s: %d", path, r.StatusCode)
		}
	}
	for _, path := range []string{"/settings"} {
		if _, body := b.get(t, path); !strings.Contains(body, "Sign in") {
			t.Errorf("anonymous %s shows content", path)
		}
	}
	if e.Source.Logins() != 0 {
		t.Fatal("gate called without sign-in")
	}
}

// A valid Entra sign-in without agent-gate-member/admin is refused with a
// clear page that says nothing about targets.
func TestNonMemberRefused(t *testing.T) {
	e := setup(t)
	b := e.browser()
	code, body := b.signIn(t, outsider)
	if code != http.StatusForbidden || !strings.Contains(body, "not allowed to use agent-gate") || strings.Contains(body, "api") || strings.Contains(body, "csrf") {
		t.Fatalf("outsider: %d %s", code, body)
	}
	if _, body := b.get(t, "/"); !strings.Contains(body, "Sign in") {
		t.Fatal("outsider got a session")
	}
	if r := b.post(t, "/activate", url.Values{"otp": {gatetest.OTP}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("outsider activate: %d", r.StatusCode)
	}
	found := false
	for _, ev := range e.events.Recent(10) {
		if ev.Type == audit.TypeLogin && ev.Code == "not_allowed" && ev.Principal == outsider.OID {
			found = true
		}
	}
	if !found {
		t.Error("refused sign-in not audited")
	}
}

func TestActivateAndLock(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	_, page := b.get(t, "/")
	if !strings.Contains(page, "Alice") || !strings.Contains(page, "not active") || !strings.Contains(page, ">api<") || strings.Contains(page, ">hidden<") {
		t.Fatalf("dashboard: %s", page)
	}
	if r := b.action(t, "/activate", url.Values{"otp": {gatetest.OTP}, "ttl": {"2h"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("activate: %d", r.StatusCode)
	}
	st, _ := e.Gate.Status(principalOf(alice))
	if !st.Active {
		t.Fatal("not activated")
	}
	_, page = b.get(t, "/")
	if !strings.Contains(page, "activated (2 credentials loaded)") || !strings.Contains(page, "active until") {
		t.Fatalf("after activation: %s", page)
	}
	// bob's activation is his own; alice's lock leaves it open
	bb := e.signedIn(t, bob)
	bb.action(t, "/activate", url.Values{"otp": {gatetest.OTP}})
	b.action(t, "/lock", nil)
	if st, _ := e.Gate.Status(principalOf(alice)); st.Active {
		t.Fatal("alice still active after lock")
	}
	if st, _ := e.Gate.Status(principalOf(bob)); !st.Active {
		t.Fatal("alice's lock closed bob")
	}
}

func TestActivateWithoutTargets(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, mallory)
	b.action(t, "/activate", url.Values{"otp": {gatetest.OTP}})
	if _, page := b.get(t, "/"); !strings.Contains(page, "no targets are assigned") {
		t.Fatalf("mallory: %s", page)
	}
	if e.Source.Logins() != 0 {
		t.Fatal("Passbolt login for a person without targets")
	}
}

func TestLockAllAdminOnly(t *testing.T) {
	e := setup(t)
	e.Activate(t, principalOf(bob))
	b := e.signedIn(t, alice)
	if _, page := b.get(t, "/"); strings.Contains(page, "Lock all") {
		t.Fatal("member sees Lock all")
	}
	if r := b.action(t, "/lock-all", nil); r.StatusCode != http.StatusForbidden {
		t.Fatalf("member lock-all: %d", r.StatusCode)
	}
	if st, _ := e.Gate.Status(principalOf(bob)); !st.Active {
		t.Fatal("member locked everybody")
	}
	a := e.signedIn(t, admin)
	if r := a.action(t, "/lock-all", nil); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin lock-all: %d", r.StatusCode)
	}
	if st, _ := e.Gate.Status(principalOf(bob)); st.Active {
		t.Fatal("lock all did not lock bob")
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	if r := b.post(t, "/activate", url.Values{"otp": {gatetest.OTP}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("missing csrf: %d", r.StatusCode)
	}
	if r := b.post(t, "/lock", url.Values{"csrf": {"wrong"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong csrf: %d", r.StatusCode)
	}
	// another person's CSRF token does not work in this session
	other := e.signedIn(t, bob)
	if r := b.post(t, "/activate", url.Values{"csrf": {other.csrf}, "otp": {gatetest.OTP}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign csrf: %d", r.StatusCode)
	}
	req, _ := http.NewRequest("POST", e.srv.URL+path("/activate"), strings.NewReader(url.Values{"csrf": {b.csrf}, "otp": {gatetest.OTP}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	resp, _ := b.client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin: %d", resp.StatusCode)
	}
	if e.Source.Logins() != 0 {
		t.Fatal("gate called despite failed checks")
	}
}

func TestSignInRejections(t *testing.T) {
	e := setup(t)
	b := e.browser()
	// a code the tenant never issued
	resp, _ := b.get(t, "/login")
	_, state := e.issuer.Authorize(resp.Header.Get("Location"), alice)
	if resp, _ := b.get(t, "/callback?state="+url.QueryEscape(state)+"&code=forged"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged code: %d", resp.StatusCode)
	}
	// state not issued by this browser
	if resp, _ := b.get(t, "/callback?state=forged&code=x"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("forged state: %d", resp.StatusCode)
	}
	// state reuse from another browser
	resp, _ = b.get(t, "/login")
	code, state := e.issuer.Authorize(resp.Header.Get("Location"), alice)
	cb := "/callback?state=" + url.QueryEscape(state) + "&code=" + url.QueryEscape(code)
	b.get(t, cb)
	if resp, _ := e.browser().get(t, cb); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed callback: %d", resp.StatusCode)
	}
}

func TestSessionLifetime(t *testing.T) {
	e := setup(t)
	now := time.Now()
	var mu sync.Mutex
	e.ui.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	b := e.signedIn(t, alice)
	mu.Lock()
	now = now.Add(sessionTTL)
	mu.Unlock()
	if _, page := b.get(t, "/"); !strings.Contains(page, "Sign in") {
		t.Fatal("session outlived sessionTTL")
	}
	if r := b.action(t, "/lock", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("action after expiry: %d", r.StatusCode)
	}
}

func TestOTPLockoutPerPerson(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	for i := 0; i < personOTPLimit+2; i++ {
		b.action(t, "/activate", url.Values{"otp": {"000000"}})
	}
	if e.Source.Logins() != personOTPLimit {
		t.Fatalf("gate tried %d times, want %d (then blocked)", e.Source.Logins(), personOTPLimit)
	}
	b.action(t, "/activate", url.Values{"otp": {gatetest.OTP}})
	if e.Source.Logins() != personOTPLimit {
		t.Fatal("blocked person must not be tried even with the right OTP")
	}
	// another person is not blocked by alice's failures
	bb := e.signedIn(t, bob)
	bb.action(t, "/activate", url.Values{"otp": {gatetest.OTP}})
	if st, _ := e.Gate.Status(principalOf(bob)); !st.Active {
		t.Fatal("bob blocked by alice's failures")
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := setup(t)
	resp, _ := e.browser().get(t, "/")
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers %v", resp.Header)
	}
	// no-referrer would make browsers send "Origin: null" on same-origin form POSTs,
	// which withSession refuses as cross-origin.
	if got := resp.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("Referrer-Policy = %q, want same-origin", got)
	}
}

func TestRWApproveInUI(t *testing.T) {
	e := setup(t)
	r := e.request(t, alice, "api", "ha core restart\n<script>alert(1)</script>")

	// anonymous: no content
	if _, body := e.browser().get(t, "/rw/"+r.ID); strings.Contains(body, "ha core restart") {
		t.Fatal("anonymous user sees request content")
	}

	b := e.signedIn(t, alice)
	_, body := b.get(t, "/")
	if !strings.Contains(body, "Waiting for your approval (1)") || !strings.Contains(body, "ha core restart\n&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("dashboard does not show the verbatim, escaped request: %s", body)
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "<b>core") || !strings.Contains(body, "restart &lt;b&gt;core&lt;/b&gt;") {
		t.Fatal("reason not escaped")
	}
	// not activated: no approve button, a reason instead
	if strings.Contains(body, "Approve and run") || !strings.Contains(body, "activate it first") {
		t.Fatalf("approve offered without activation: %s", body)
	}
	b.action(t, "/activate", url.Values{"otp": {gatetest.OTP}})
	_, body = b.get(t, "/")
	// the content is shown verbatim, never masked (a request containing a
	// secret is refused instead – TestRWPreviewNotMasked)
	if m := regexp.MustCompile(`<p class="reason">([^<]*)</p>`).FindStringSubmatch(body); m == nil || m[1] != "restart &lt;b&gt;core&lt;/b&gt; now" {
		t.Fatalf("reason not shown verbatim: %v", m)
	}
	if !strings.Contains(body, `name="hash" value="`+r.Hash+`"`) {
		t.Fatal("approve form must carry the content hash")
	}

	if resp := b.post(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approve without csrf: %d", resp.StatusCode)
	}
	resp := b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != path("/rw/"+r.ID) {
		t.Fatalf("approve: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	waitFinal(t, e, alice, r.ID)
	_, body = b.get(t, "/rw/"+r.ID)
	if !strings.Contains(body, "approved – running") || !strings.Contains(body, "approved by Alice") || strings.Contains(body, "Approve and run") {
		t.Fatalf("detail after approve: %s", body)
	}
	if e.backend() != 1 {
		t.Fatalf("target hits %d", e.backend())
	}
	// a second approval is refused by the gate and reported
	b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}})
	if _, body = b.get(t, "/rw/"+r.ID); !strings.Contains(body, "not approved") {
		t.Fatal("second approval not reported")
	}
}

func waitFinal(t *testing.T, e *env, u entratest.User, id string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		r, err := e.Gate.RWGet(principalOf(u), id)
		if err == nil && r.Final() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("request did not finish")
}

// Another person can neither see, approve nor reject a request; an admin
// sees and rejects it but cannot approve.
func TestRWOtherPersonAndAdmin(t *testing.T) {
	e := setup(t)
	r := e.request(t, alice, "api", "x")
	e.Activate(t, principalOf(bob))
	carol := entratest.User{OID: "00000000-0000-0000-0000-0000000000f1", Name: "Carol", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	e.Activate(t, principalOf(carol))

	for _, u := range []entratest.User{bob, carol, mallory} {
		b := e.signedIn(t, u)
		if resp, body := b.get(t, "/rw/"+r.ID); resp.StatusCode != http.StatusNotFound || strings.Contains(body, "requested by") {
			t.Errorf("%s sees alice's request: %d", u.Name, resp.StatusCode)
		}
		if _, page := b.get(t, "/"); strings.Contains(page, r.ID) {
			t.Errorf("%s's dashboard lists alice's request", u.Name)
		}
		b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}})
		b.action(t, "/rw/"+r.ID+"/reject", url.Values{"note": {"mine now"}})
		if _, page := b.get(t, "/"); !strings.Contains(page, "not rejected: no rw request") {
			t.Errorf("%s: rejection not refused as not found", u.Name)
		}
		for _, path := range []string{"/settings"} {
			if resp, body := b.get(t, path); resp.StatusCode != http.StatusForbidden || strings.Contains(withoutAriaHidden(body), "hidden") {
				t.Errorf("%s %s: %d", u.Name, path, resp.StatusCode)
			}
		}
	}
	if got, _ := e.Gate.RWGet(principalOf(alice), r.ID); got.State != approval.Pending {
		t.Fatalf("decided by someone else: %s", got.State)
	}

	a := e.signedIn(t, admin)
	resp, body := a.get(t, "/rw/"+r.ID)
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "Approve and run") || !strings.Contains(body, ">Reject<") {
		t.Fatalf("admin detail: %d %s", resp.StatusCode, body)
	}
	a.action(t, "/view-all", url.Values{"all": {"1"}})
	if _, body := a.get(t, "/"); !strings.Contains(body, r.ID) {
		t.Fatal("admin list misses the request")
	}
	a.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}})
	if _, body := a.get(t, "/rw/"+r.ID); !strings.Contains(body, "not approved: only the person who submitted") {
		t.Fatalf("admin approve not refused: %s", body)
	}
	a.action(t, "/rw/"+r.ID+"/reject", url.Values{"note": {"no"}})
	if got, _ := e.Gate.RWGet(principalOf(alice), r.ID); got.State != approval.Rejected || got.DecidedBy != "Admin" {
		t.Fatalf("admin reject: %+v", got)
	}
	if e.backend() != 0 {
		t.Fatal("target called")
	}
}

// Roles removed between submission and approval: the requester, signed in
// again without the role, cannot approve.
func TestRWRolesRemovedBeforeApproval(t *testing.T) {
	e := setup(t)
	r := e.request(t, alice, "api", "x")
	reduced := alice
	reduced.Roles = []string{access.RoleMember, "agent-gate-scope-viewer"} // ro on api now
	e.Activate(t, principalOf(reduced))
	b := e.signedIn(t, reduced)
	b.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}})
	if _, body := b.get(t, "/rw/"+r.ID); !strings.Contains(body, "not approved: you have only read access") {
		t.Fatalf("approve with ro only: %s", body)
	}
	// and the assignment removed entirely
	if _, err := e.Store.Remove("agent-gate-scope-ops", "api"); err != nil {
		t.Fatal(err)
	}
	full := e.signedIn(t, alice)
	full.action(t, "/activate", url.Values{"otp": {gatetest.OTP}})
	full.action(t, "/rw/"+r.ID+"/approve", url.Values{"hash": {r.Hash}})
	if _, body := full.get(t, "/rw/"+r.ID); !strings.Contains(body, "not approved: target") {
		t.Fatalf("approve after assignment removed: %s", body)
	}
	if got, _ := e.Gate.RWGet(principalOf(alice), r.ID); got.State != approval.Pending || e.backend() != 0 {
		t.Fatal("request ran")
	}
}

// An expired per-target activation blocks approval on that target while
// another target still approves.
func TestRWPerTargetExpiry(t *testing.T) {
	e := setup(t)
	short := e.request(t, alice, "short", "x")
	api := e.request(t, alice, "api", "y")
	b := e.signedIn(t, alice)
	b.action(t, "/activate", url.Values{"otp": {gatetest.OTP}})
	e.Clock.Add(11 * time.Minute)
	b.action(t, "/rw/"+short.ID+"/approve", url.Values{"hash": {short.Hash}})
	if _, body := b.get(t, "/rw/"+short.ID); !strings.Contains(body, "not approved: your access to target") {
		t.Fatalf("short: %s", body)
	}
	b.action(t, "/rw/"+api.ID+"/approve", url.Values{"hash": {api.Hash}})
	waitFinal(t, e, alice, api.ID)
	if got, _ := e.Gate.RWGet(principalOf(alice), api.ID); got.State != approval.Done {
		t.Fatalf("api: %s", got.State)
	}
}

func TestAdminTargetsPage(t *testing.T) {
	e := setup(t)
	// a dangling and a capped assignment, as an older file could contain
	if _, err := e.Store.Set(map[string]access.TargetInfo{"gone": {HasRW: true}}, "agent-gate-scope-ops", "gone", access.RW); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Store.Set(map[string]access.TargetInfo{"box": {HasRW: true}}, "agent-gate-scope-viewer", "box", access.RW); err != nil {
		t.Fatal(err)
	}
	a := e.signedIn(t, admin)
	resp, body := a.get(t, "/settings")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, ">hidden<") || !strings.Contains(body, "agent-gate-scope-nobody-has-this") ||
		!strings.Contains(body, "not in the configuration – ignored") || !strings.Contains(body, "acts as ro") {
		t.Fatalf("admin targets: %d %s", resp.StatusCode, body)
	}
	// the editor (G2): forms for the roles, the new-role form, remove buttons
	if !strings.Contains(body, `name="role"`) || !strings.Contains(body, path("/assignments/remove")) {
		t.Fatal("no editor forms")
	}
}

// A member sees only their own events on the dashboard.
func TestOwnEventsOnly(t *testing.T) {
	e := setup(t)
	e.Activate(t, principalOf(bob))
	b := e.signedIn(t, alice)
	if _, page := b.get(t, "/"); strings.Contains(page, ">Bob<") {
		t.Fatal("alice sees bob's events")
	}
}

func TestShortDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{30 * time.Minute: "30m", time.Hour: "1h", 90 * time.Minute: "90m", 24 * time.Hour: "24h"} {
		if got := shortDuration(d); got != want {
			t.Errorf("%s: %q", d, got)
		}
		if p, err := time.ParseDuration(shortDuration(d)); err != nil || p != d {
			t.Errorf("%s does not round-trip", d)
		}
	}
}
