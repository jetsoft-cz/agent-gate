package ui

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
)

func (m *memEvents) has(match func(audit.Event) bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.events {
		if match(e) {
			return true
		}
	}
	return false
}

// The approval preview shows the request content verbatim, never masked; a
// request that contains a loaded secret is shown but cannot be approved.
func TestRWPreviewNotMasked(t *testing.T) {
	e := setup(t)
	r := e.request(t, alice, "api", "token="+gatetest.Secret) // submitted before secrets are loaded
	b := e.signedIn(t, alice)
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	_, body := b.get(t, "/rw/"+r.ID)
	if strings.Contains(body, "«masked") || !strings.Contains(body, "token="+gatetest.Secret) {
		t.Fatalf("preview masked: %s", body)
	}
	if strings.Contains(body, "Approve and run") || !strings.Contains(body, "cannot be approved – reject it") || !strings.Contains(body, ">Reject<") {
		t.Fatalf("request with a secret offered for approval: %s", body)
	}
	b.approve(t, r.ID, url.Values{"hash": {r.Hash}})
	if _, body := b.get(t, "/rw/"+r.ID); !strings.Contains(body, "not approved: this request contains a value matching") || !strings.Contains(body, "pending") {
		t.Fatalf("approve of a request with a secret: %s", body)
	}
	if e.backend() != 0 {
		t.Fatal("target called")
	}
	n := 0
	for _, ev := range e.events.Recent(1000) {
		if ev.Type == audit.TypeDenied && ev.Code == "secret_in_request" && ev.Principal == alice.OID {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d secret_in_request records, want 1", n)
	}
}

// Parallel activations of one person cannot pass the per-person check
// together: at most personOTPLimit wrong OTPs reach Passbolt, and the lockout
// is audited.
func TestOTPLockoutParallel(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	e.Source.Delay = 20 * time.Millisecond
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// begin and finish of the passkey step race with the other
			// goroutines (one ceremony per session): some finishes find none
			if resp, err := b.client.PostForm(b.e.srv.URL+path("/activate/begin"), url.Values{"csrf": {b.csrf}}); err == nil {
				resp.Body.Close()
			}
			form := url.Values{"otp": {"000000"}, "csrf": {b.csrf}, "response": {"{}"}, "prf": {"seam"}}
			resp, err := b.client.PostForm(b.e.srv.URL+path("/activate/passkey"), form)
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	if n := e.Source.Logins(); n > personOTPLimit || n == 0 {
		t.Fatalf("%d wrong OTPs reached Passbolt, want 1..%d", n, personOTPLimit)
	}
	// keep going until the person is blocked, then check the audit
	for i := 0; i < personOTPLimit; i++ {
		b.unlock(t, url.Values{"otp": {"000000"}})
	}
	if n := e.Source.Logins(); n > personOTPLimit {
		t.Fatalf("%d wrong OTPs reached Passbolt, want at most %d", n, personOTPLimit)
	}
	if !e.events.has(func(ev audit.Event) bool {
		return ev.Type == audit.TypeDenied && ev.Code == "otp_lockout" && ev.Principal == alice.OID
	}) {
		t.Fatal("per-person lockout not audited")
	}
}

// Parallel approvals of one request in the UI run it exactly once.
func TestRWConcurrentApprovalsInUI(t *testing.T) {
	e := setup(t)
	r := e.request(t, alice, "api", "x")
	// several sessions of the person, each with its own answered ceremony
	var forms []url.Values
	var browsers []*browser
	for i := 0; i < 8; i++ {
		b := e.signedIn(t, alice)
		if i == 0 {
			b.unlock(t, url.Values{"otp": {gatetest.OTP}})
		}
		f := b.approveForm(t, r.ID, url.Values{"hash": {r.Hash}, "csrf": {b.csrf}})
		forms, browsers = append(forms, f), append(browsers, b)
	}
	var wg sync.WaitGroup
	for i := range forms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := browsers[i]
			if resp, err := b.client.PostForm(b.e.srv.URL+path("/rw/"+r.ID+"/approve"), forms[i]); err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	waitFinal(t, e, alice, r.ID)
	if n := e.backend(); n != 1 {
		t.Fatalf("target hit %d times", n)
	}
}

// An expired request and a changed hash cannot be approved in the UI, and
// both refusals are audited; so is the administrator's approve.
func TestRWApproveRefusalsInUI(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})

	r := e.request(t, alice, "api", "x")
	b.approve(t, r.ID, url.Values{"hash": {strings.Repeat("0", 64)}})
	if _, body := b.get(t, "/rw/"+r.ID); !strings.Contains(body, "not approved: the request differs from what was shown") {
		t.Fatalf("hash mismatch: %s", body)
	}
	a := e.signedIn(t, admin)
	a.approve(t, r.ID, url.Values{"hash": {r.Hash}})

	e.Gate.Queue.TTL = time.Millisecond
	x := e.request(t, alice, "api", "y")
	time.Sleep(5 * time.Millisecond)
	b.approve(t, x.ID, url.Values{"hash": {x.Hash}})
	if _, body := b.get(t, "/rw/"+x.ID); !strings.Contains(body, "not approved: request "+x.ID+" is no longer pending") || !strings.Contains(body, "expired") {
		t.Fatalf("expired: %s", body)
	}
	if e.backend() != 0 {
		t.Fatal("target called")
	}
	for _, c := range []struct{ who, code string }{{alice.OID, "hash_mismatch"}, {admin.OID, "forbidden"}, {alice.OID, "not_pending"}} {
		if !e.events.has(func(ev audit.Event) bool {
			return ev.Type == audit.TypeDenied && ev.Principal == c.who && ev.Code == c.code && ev.Message == "approve"
		}) {
			t.Errorf("approve refusal %s not audited", c.code)
		}
	}
}

// personOTPLimit is the gate's per-person limit of rejected OTPs.
const personOTPLimit = 5

// panicGate panics on ActivateWithPasskey while armed.
type panicGate struct {
	Gate
	armed bool
}

func (p *panicGate) ActivateWithPasskey(ctx context.Context, pr access.Principal, proof *gate.VaultProof, otp string, ttl time.Duration, o gate.Opening, l gate.Level, storeOnly bool) (int, error) {
	if p.armed {
		panic("activation exploded")
	}
	return p.Gate.ActivateWithPasskey(ctx, pr, proof, otp, ttl, o, l, storeOnly)
}

// A panic during activation does not leave the person "in progress".
func TestActivationPanicDoesNotLeak(t *testing.T) {
	e := setup(t)
	pg := &panicGate{Gate: e.ui.gate, armed: true}
	e.ui.gate = pg
	b := e.signedIn(t, alice)
	b.do(t, "POST", "/activate/begin", b.form(), nil)
	form := url.Values{"otp": {gatetest.OTP}, "csrf": {b.csrf}, "response": {"{}"}, "prf": {"seam"}}
	if resp, err := b.client.PostForm(b.e.srv.URL+path("/activate/passkey"), form); err == nil {
		resp.Body.Close()
	}
	e.ui.mu.Lock()
	stuck := e.ui.activating[alice.OID]
	e.ui.mu.Unlock()
	if stuck {
		t.Fatal("person left in flight after a panic")
	}
	pg.armed = false
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	if st, _ := e.Gate.Status(principalOf(alice)); !st.Active {
		t.Fatal("activation impossible after a panic")
	}
}

// Malformed OTPs and wrong ones are told apart in the UI, and junk does not
// count towards the person's limit.
func TestActivationMessages(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	for i := 0; i < 3*personOTPLimit; i++ {
		b.unlock(t, url.Values{"otp": {"abc"}})
	}
	if _, body := b.get(t, "/"); !strings.Contains(body, "6 to 8 digits") {
		t.Fatalf("no format message: %s", body)
	}
	b.unlock(t, url.Values{"otp": {"000000"}})
	if _, body := b.get(t, "/"); !strings.Contains(body, "wrong OTP") {
		t.Fatalf("no rejection message: %s", body)
	}
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	if st, _ := e.Gate.Status(principalOf(alice)); !st.Active {
		t.Fatal("junk OTPs blocked the person")
	}
}

// GET /login is limited per source (IPv4 address / IPv6 /64), so one source
// cannot start sign-ins without end; other sources
// are unaffected.
func TestLoginRateLimitedPerSource(t *testing.T) {
	e := setup(t)
	h := e.ui.Handler()
	get := func(remote string) int {
		r := httptest.NewRequest("GET", path("/login"), nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	codes := map[int]int{}
	for i := 0; i < 3*loginPerSource; i++ {
		codes[get(fmt.Sprintf("[2001:db8:1:2::%x]:5000", i+1))]++ // one /64
	}
	if codes[http.StatusFound] != loginPerSource || codes[http.StatusTooManyRequests] != 2*loginPerSource {
		t.Fatalf("codes %v", codes)
	}
	if c := get("198.51.100.7:5000"); c != http.StatusFound {
		t.Fatalf("another source: %d", c)
	}
	e.signedIn(t, alice)
}

// Everything reachable without a session is bounded: /callback calls Entra's
// token endpoint only with a login cookie sealed by this server for that
// state, at most loginPerSource times per window and source; refusals add at
// most 6 audit records per window; the per-source tables stay bounded from
// any number of addresses, and nothing is stored per started sign-in.
func TestUnauthenticatedUIBounded(t *testing.T) {
	e := setup(t)
	// One window of the unauthenticated audit budget (30 s) and of the
	// sign-in limit (1 min) for the whole flood, however slow the machine
	// (GOARCH=386 in CI).
	frozen := time.Now()
	e.Gate.SetClock(func() time.Time { return frozen })
	e.ui.now = func() time.Time { return frozen }
	h := e.ui.Handler()
	serve := func(method, target, remote, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, nil)
		r.RemoteAddr = remote
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: loginCookie, Value: cookie})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	addr := func(i int) string { return fmt.Sprintf("10.%d.%d.%d:5000", i>>16&255, i>>8&255, i&255) }
	login := func(i int) (state, cookie string) { // a new sign-in from addr(i)
		w := serve("GET", path("/login"), addr(i), "")
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != http.StatusFound {
			t.Fatalf("login %d: %d", i, w.Code)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == loginCookie {
				cookie = c.Value
			}
		}
		return u.Query().Get("state"), cookie
	}
	calls := e.issuer.TokenCalls

	// forged callbacks: no cookie, wrong cookie, cookie = state
	for i := 0; i < 3000; i++ {
		st := fmt.Sprintf("forged-%d", i)
		cookie := []string{"", "other", st}[i%3]
		if w := serve("GET", path("/callback?code=x&state=")+st, addr(i), cookie); w.Code < 400 {
			t.Fatalf("forged callback %d: %d", i, w.Code)
		}
	}
	// a real sign-in: without its cookie no exchange
	st, ck := login(1)
	serve("GET", path("/callback?code=x&state=")+st, addr(2), "")
	if calls() != 0 {
		t.Fatalf("%d token endpoint calls from forged callbacks", calls())
	}
	// with it, replayed: at most loginPerSource exchanges for the source
	for i := 0; i < 3*loginPerSource; i++ {
		serve("GET", path("/callback?code=x&state=")+st, addr(1), ck)
	}
	if n := calls(); n != loginPerSource {
		t.Fatalf("%d token endpoint calls from one source in one window, limit %d", n, loginPerSource)
	}
	// unauthenticated audit records: one budget for the whole process
	if n := len(e.events.Recent(100000)); n > 6 {
		t.Fatalf("%d audit records from unauthenticated requests", n)
	}
	// tables
	for i := 0; i < 30000; i++ {
		serve("GET", path("/login"), fmt.Sprintf("[2001:db8:%x:%x::1]:5000", i>>16, i&0xffff), "")
	}
	e.ui.mu.Lock()
	sessions := len(e.ui.sessions)
	e.ui.mu.Unlock()
	if e.ui.loginRate.Len() > loginTrack || e.ui.exchanges.Len() > loginTrack || sessions != 0 {
		t.Fatalf("sources %d / %d, sessions %d", e.ui.loginRate.Len(), e.ui.exchanges.Len(), sessions)
	}
	// unauthenticated actions are refused without reading the body
	for _, p := range []string{"/activate/passkey", "/lock", "/lock-all", "/logout", "/rw/0123456789abcdef01234567/approve"} {
		r := httptest.NewRequest("POST", path(p), &failReader{t: t})
		r.RemoteAddr = addr(7)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without a session: %d", p, w.Code)
		}
	}
	// a legitimate sign-in from another source was never affected
	e.signedIn(t, alice)
}

type failReader struct{ t *testing.T }

func (f *failReader) Read([]byte) (int, error) {
	f.t.Error("body of an unauthenticated request read")
	return 0, io.EOF
}

// A decision taken on the dashboard returns to the dashboard (back=dash, which
// the dashboard's cards carry and the request's own page does not); any other
// value of back is ignored – it is never a URL.
func TestDecisionReturnsToDashboard(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	b.passkey(t) // approval always needs one (0006)

	r := e.request(t, alice, "api", "x")
	_, dash := b.get(t, "/")
	card := cardOf(t, dash, r.ID)
	if strings.Count(card, `<input type="hidden" name="back" value="dash">`) != 2 { // approve and reject
		t.Fatalf("dashboard card without back=dash: %s", card)
	}
	if _, page := b.get(t, "/rw/"+r.ID); strings.Contains(page, `name="back"`) {
		t.Fatal("the request's own page sends back=dash")
	}
	resp := b.approve(t, r.ID, url.Values{"hash": {r.Hash}, "back": {"dash"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != path("/") {
		t.Fatalf("approve from the dashboard: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, page := b.get(t, "/"); !strings.Contains(page, "approved – running") {
		t.Error("no flash on the dashboard after approving")
	}

	x := e.request(t, alice, "api", "y")
	resp = b.action(t, "/rw/"+x.ID+"/reject", url.Values{"back": {"dash"}})
	if resp.Header.Get("Location") != path("/") {
		t.Fatalf("reject from the dashboard: %s", resp.Header.Get("Location"))
	}
	y := e.request(t, alice, "api", "z")
	for _, back := range []string{"", "https://evil.example/", "//evil.example"} {
		resp = b.action(t, "/rw/"+y.ID+"/reject", url.Values{"back": {back}})
		if resp.Header.Get("Location") != path("/rw/"+y.ID) {
			t.Fatalf("back=%q: %s", back, resp.Header.Get("Location"))
		}
	}
}
