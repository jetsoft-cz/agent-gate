package router

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A single-user gate (PublicURL set): requests for another Host are refused
// on both sides (DNS rebinding), a foreign Origin on the MCP side; an Entra
// gate (no PublicURL) is unaffected.
func TestBrowserGuard(t *testing.T) {
	f := &fakes{}
	mcp, ui := f.handlers()
	guarded := New(Options{MCP: mcp, UI: ui, PublicURL: "https://Gate.Example.org"})
	open := New(Options{MCP: mcp, UI: ui})
	for _, c := range []struct {
		name, path, host string
		origin           []string
		want             int // with the guard
	}{
		{"mcp, own host", "/mcp", "gate.example.org", nil, 200},
		{"mcp, own host with :443", "/mcp", "gate.example.org:443", nil, 200},
		{"mcp, own host upper case", "/mcp", "GATE.example.org", nil, 200},
		{"mcp, same origin", "/mcp", "gate.example.org", []string{"https://gate.example.org"}, 200},
		{"mcp, rebound name", "/mcp", "attacker.example", nil, http.StatusMisdirectedRequest},
		{"mcp, address", "/mcp", "192.168.1.10", nil, http.StatusMisdirectedRequest},
		{"mcp, other port", "/mcp", "gate.example.org:8443", nil, http.StatusMisdirectedRequest},
		{"mcp, foreign origin", "/mcp", "gate.example.org", []string{"https://attacker.example"}, http.StatusForbidden},
		{"mcp, null origin", "/mcp", "gate.example.org", []string{"null"}, http.StatusForbidden},
		{"mcp, http origin", "/mcp", "gate.example.org", []string{"http://gate.example.org"}, http.StatusForbidden},
		{"mcp, two origins", "/mcp", "gate.example.org", []string{"https://gate.example.org", "https://attacker.example"}, http.StatusForbidden},
		{"metadata, rebound", "/.well-known/oauth-protected-resource/mcp", "attacker.example", nil, http.StatusMisdirectedRequest},
		{"ui, own host", "/admin/", "gate.example.org", nil, 200},
		{"ui, rebound name", "/admin/", "attacker.example", nil, http.StatusMisdirectedRequest},
		// the UI keeps its own Origin check (same origin + CSRF); the router
		// does not refuse there
		{"ui, foreign origin", "/admin/", "gate.example.org", []string{"https://attacker.example"}, 200},
	} {
		t.Run(c.name, func(t *testing.T) {
			do := func(h http.Handler) int {
				r := httptest.NewRequest("POST", c.path, nil)
				r.Host = c.host
				for _, o := range c.origin {
					r.Header.Add("Origin", o)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w.Code
			}
			if got := do(guarded); got != c.want {
				t.Errorf("guarded: %d, want %d", got, c.want)
			}
			if got := do(open); got != 200 {
				t.Errorf("Entra gate: %d", got)
			}
		})
	}
	// never guard against nothing
	defer func() {
		if recover() == nil {
			t.Fatal("a relative PublicURL was accepted")
		}
	}()
	New(Options{MCP: mcp, UI: ui, PublicURL: "/relative"})
}

// On /mcp of a single-user gate a browser's cross-site (or same-site)
// request is refused even without an Origin; agents send no Sec-Fetch-Site.
func TestBrowserGuardFetchSite(t *testing.T) {
	f := &fakes{}
	mcp, ui := f.handlers()
	guarded := New(Options{MCP: mcp, UI: ui, PublicURL: "https://gate.example.org"})
	open := New(Options{MCP: mcp, UI: ui})
	for site, want := range map[string]int{"": 200, "same-origin": 200, "none": 200, "same-site": http.StatusForbidden, "cross-site": http.StatusForbidden} {
		for _, h := range []http.Handler{guarded, open} {
			r := httptest.NewRequest("GET", "/mcp", nil)
			r.Host = "gate.example.org"
			if site != "" {
				r.Header.Set("Sec-Fetch-Site", site)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			exp := want
			if h == open {
				exp = 200
			}
			if w.Code != exp {
				t.Errorf("Sec-Fetch-Site %q (guarded %v): %d, want %d", site, h == guarded, w.Code, exp)
			}
		}
	}
}
