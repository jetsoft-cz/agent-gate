package ui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// anonymous drives the sign-in endpoints directly from a given source address.
type anonymous struct {
	t      *testing.T
	h      http.Handler
	remote string
}

func (e *env) from(t *testing.T, remote string) *anonymous {
	return &anonymous{t: t, h: e.ui.Handler(), remote: remote}
}

// login starts a sign-in; it returns the state sent to Entra and the login
// cookie value.
func (a *anonymous) login() (state, cookie string) {
	state, cookie, _ = a.loginURL()
	return
}

// loginURL is login that also returns the authorization URL.
func (a *anonymous) loginURL() (state, cookie, location string) {
	a.t.Helper()
	r := httptest.NewRequest("GET", path("/login"), nil)
	r.RemoteAddr = a.remote
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	if w.Code != http.StatusFound {
		a.t.Fatalf("login from %s: %d", a.remote, w.Code)
	}
	u, _ := url.Parse(w.Header().Get("Location"))
	for _, c := range w.Result().Cookies() {
		if c.Name == loginCookie {
			cookie = c.Value
		}
	}
	return u.Query().Get("state"), cookie, w.Header().Get("Location")
}

// callback completes a sign-in with the given values.
func (a *anonymous) callback(state, code, cookie string) *httptest.ResponseRecorder {
	a.t.Helper()
	r := httptest.NewRequest("GET", path("/callback?state=")+url.QueryEscape(state)+"&code="+url.QueryEscape(code), nil)
	r.RemoteAddr = a.remote
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: loginCookie, Value: cookie})
	}
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	return w
}

// B: token-endpoint exchanges are limited per source, not globally: junk
// callbacks from three sources do not affect a sign-in from a fourth, and a
// source over its limit gets 429 on its own.
func TestJunkCallbacksDoNotBlockOthers(t *testing.T) {
	e := setup(t)
	for i := 1; i <= 3; i++ {
		a := e.from(t, fmt.Sprintf("10.0.0.%d:5000", i))
		codes := map[int]int{}
		var st, ck string
		for j := 0; j < loginPerSource; j++ {
			st, ck = a.login()
			codes[a.callback(st, "junk", ck).Code]++
		}
		for j := 0; j < 5; j++ { // replays beyond the source's limit
			codes[a.callback(st, "junk", ck).Code]++
		}
		if codes[http.StatusForbidden] != loginPerSource || codes[http.StatusTooManyRequests] != 5 {
			t.Fatalf("source %d: %v", i, codes)
		}
	}
	if n := e.issuer.TokenCalls(); n != 3*loginPerSource {
		t.Fatalf("%d token endpoint calls, want %d", n, 3*loginPerSource)
	}
	e.signedIn(t, alice) // a fourth source
}

// C: a flood of sign-in starts from many sources does not evict an in-flight
// sign-in (there is nothing to evict: the login state lives in the cookie).
func TestLoginFloodDoesNotBreakInFlightSignIn(t *testing.T) {
	e := setup(t)
	b := e.browser()
	resp, _ := b.get(t, "/login")
	code, state := e.issuer.Authorize(resp.Header.Get("Location"), alice)
	h := e.ui.Handler()
	for i := 0; i < 20000; i++ {
		r := httptest.NewRequest("GET", path("/login"), nil)
		r.RemoteAddr = fmt.Sprintf("[2001:db8:%x:%x::1]:5000", i>>16, i&0xffff)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	resp, body := b.get(t, "/callback?state="+url.QueryEscape(state)+"&code="+url.QueryEscape(code))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "continue") {
		t.Fatalf("in-flight sign-in after the flood: %d %s", resp.StatusCode, body)
	}
	if _, page := b.get(t, "/"); !strings.Contains(page, "Alice") {
		t.Fatal("not signed in")
	}
}

// C: the sealed login cookie is refused when tampered with, expired, issued
// for another state, or sealed before a restart (another key); none of these
// reaches Entra's token endpoint. The success path clears the cookie.
func TestLoginCookieRefusals(t *testing.T) {
	e := setup(t)
	a := e.from(t, "192.0.2.1:5000")
	refused := func(name string, w *httptest.ResponseRecorder) {
		t.Helper()
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Header().Get("Set-Cookie"), loginCookie+"=;") {
			t.Errorf("%s: login cookie not cleared: %q", name, w.Header().Get("Set-Cookie"))
		}
	}

	st, ck := a.login()
	if len(ck) < 40 || strings.Contains(ck, st) {
		t.Fatalf("login cookie %q must be sealed, not the state itself", ck)
	}
	flip := []byte(ck)
	flip[len(flip)/2] ^= 1
	if flip[len(flip)/2] == '-' || flip[len(flip)/2] == '_' {
		flip[len(flip)/2] = 'A'
	}
	refused("tampered", a.callback(st, "x", string(flip)))
	refused("truncated", a.callback(st, "x", ck[:len(ck)-4]))
	refused("garbage", a.callback(st, "x", "not-base64!"))
	refused("no cookie", a.callback(st, "x", ""))
	refused("cookie = state", a.callback(st, "x", st))

	st2, _ := a.login()
	refused("state mismatch", a.callback(st2, "x", ck))
	refused("empty state", a.callback("", "x", ck))

	// expired
	st, ck = a.login()
	e.ui.now = func() time.Time { return time.Now().Add(loginTTL + time.Second) }
	refused("expired", a.callback(st, "x", ck))
	e.ui.now = time.Now

	// sealed by the process before a restart
	st, ck = a.login()
	restarted := New(seamGate{e.Gate}, e.events, e.ui.auth)
	b := &anonymous{t: t, h: restarted.Handler(), remote: a.remote}
	refused("before restart", b.callback(st, "x", ck))

	if n := e.issuer.TokenCalls(); n != 0 {
		t.Fatalf("%d token endpoint calls for refused callbacks", n)
	}

	// success: Entra's code with the matching sealed state; the cookie is
	// cleared and a session cookie set
	st, ck, loc := a.loginURL()
	code, _ := e.issuer.Authorize(loc, alice)
	w := a.callback(st, code, ck)
	if w.Code != http.StatusOK {
		t.Fatalf("success path: %d %s", w.Code, w.Body.String())
	}
	var cleared, session bool
	for _, c := range w.Result().Cookies() {
		cleared = cleared || (c.Name == loginCookie && c.MaxAge < 0)
		session = session || (c.Name == sessionCookie && c.Value != "")
	}
	if !cleared || !session {
		t.Fatalf("success path cookies: %v", w.Header().Values("Set-Cookie"))
	}
	// a replayed callback reaches Entra (bounded per source) and is refused
	// there: the authorization code is single-use
	if w := a.callback(st, code, ck); w.Code != http.StatusForbidden {
		t.Fatalf("replayed callback: %d", w.Code)
	}
}
