package ui

import (
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
)

// Every UI route answers only under Prefix; the same path without the prefix
// is 404 (so no state-changing UI route is reachable outside /admin).
func TestRoutesOnlyUnderPrefix(t *testing.T) {
	e := setup(t)
	h := e.ui.Handler()
	concrete := strings.NewReplacer("{id}", "0123456789abcdef01234567", "{$}", "")
	routes := e.ui.routes()
	if len(routes) < 12 {
		t.Fatalf("only %d routes", len(routes))
	}
	for _, r := range routes {
		method, p, _ := strings.Cut(r.pattern, " ")
		p = concrete.Replace(p)
		if !strings.HasPrefix(p, Prefix+"/") {
			t.Errorf("route %q outside %s", r.pattern, Prefix)
			continue
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, p, nil))
		if w.Code == http.StatusNotFound || w.Code == http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", method, p, w.Code)
		}
		bare := strings.TrimPrefix(p, Prefix)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, bare, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s %s (without prefix): %d", method, bare, w.Code)
		}
	}
}

// Every link, form action and redirect in the rendered pages stays under
// Prefix.
func TestLinksUnderPrefix(t *testing.T) {
	e := setup(t)
	r := e.request(t, alice, "api", "x")
	attr := regexp.MustCompile(`(?:href|action)="([^"]*)"|url=([^"]*)"`)
	check := func(where, body string) {
		t.Helper()
		ms := attr.FindAllStringSubmatch(body, -1)
		if len(ms) == 0 {
			t.Errorf("%s: no links found", where)
		}
		for _, m := range ms {
			// the skip link to the page's own main content is the one exception
			if u := m[1] + m[2]; !strings.HasPrefix(u, Prefix+"/") && u != "#main" {
				t.Errorf("%s: link %q outside %s", where, u, Prefix)
			}
		}
	}
	_, body := e.browser().get(t, "/")
	check("sign-in page", body)
	a := e.signedIn(t, admin)
	for _, p := range []string{"/", "/passkeys", "/settings", "/rw/" + r.ID} {
		_, body := a.get(t, p)
		check(p, body)
	}
	b := e.signedIn(t, alice)
	_, body = b.get(t, "/")
	check("dashboard", body)
	for _, p := range []string{"/activate/passkey", "/lock", "/rw/" + r.ID + "/reject", "/logout"} {
		if loc := b.action(t, p, nil).Header.Get("Location"); !strings.HasPrefix(loc, Prefix+"/") {
			t.Errorf("%s redirects to %q", p, loc)
		}
	}
	// the sign-in redirect chain ends under the prefix too
	c := e.browser()
	resp, _ := c.get(t, "/login")
	code, state := e.issuer.Authorize(resp.Header.Get("Location"), alice)
	_, body = c.get(t, "/callback?state="+state+"&code="+code)
	check("callback", body)
}

// The former Events, All requests and People's passkeys pages are gone: no
// route, no redirect – 404 for everybody, also as fragments.
func TestRemovedPagesAre404(t *testing.T) {
	e := setup(t)
	clients := map[string]*browser{"anonymous": e.browser(), "member": e.signedIn(t, alice), "admin": e.signedIn(t, admin)}
	for who, b := range clients {
		for _, p := range []string{"/events", "/events?fragment=events", "/requests", "/requests?fragment=pending", "/passkeys/people", "/passkeys/people/"} {
			resp, body := b.get(t, p)
			if resp.StatusCode != http.StatusNotFound || resp.Header.Get("Location") != "" || strings.Contains(body, "Sign in with Microsoft") {
				t.Errorf("%s GET %s: %d %s", who, p, resp.StatusCode, resp.Header.Get("Location"))
			}
		}
	}
	for _, r := range e.ui.routes() {
		for _, gone := range []string{path("/events"), path("/requests"), "GET " + path("/passkeys/people")} {
			if strings.HasSuffix(r.pattern, " "+gone) || r.pattern == gone {
				t.Errorf("route %s still registered", r.pattern)
			}
		}
	}
}

// The top bar: Dashboard and My passkeys for everybody, Settings
// assignments for administrators – nothing else.
func TestNavEntries(t *testing.T) {
	e := setup(t)
	entry := regexp.MustCompile(`<li><a href="([^"]+)"[^>]*>(?:<svg[^>]*>.*?</svg>)([^<]+)</a></li>`)
	navOf := func(page string) []string {
		t.Helper()
		i := strings.Index(page, `<nav class="nav" aria-label="Main"><ul>`)
		j := strings.Index(page, `</ul></nav>`)
		if i < 0 || j < i {
			t.Fatal("no navigation")
		}
		var out []string
		for _, m := range entry.FindAllStringSubmatch(page[i:j], -1) {
			out = append(out, m[1]+" "+html.UnescapeString(m[2]))
		}
		if n := strings.Count(page[i:j], "<li>"); n != len(out) {
			t.Errorf("%d entries, %d parsed", n, len(out))
		}
		return out
	}
	for _, c := range []struct {
		u    entratest.User
		want []string
	}{
		{alice, []string{path("/") + " Dashboard", path("/history") + " History", path("/passkeys") + " My passkeys"}},
		{admin, []string{path("/") + " Dashboard", path("/history") + " History", path("/passkeys") + " My passkeys", path("/settings") + " Settings"}},
	} {
		b := e.signedIn(t, c.u)
		for _, p := range []string{"/", "/passkeys"} {
			_, page := b.get(t, p)
			if got := navOf(page); !slices.Equal(got, c.want) {
				t.Errorf("%s %s: nav %q, want %q", c.u.Name, p, got, c.want)
			}
		}
	}
}
