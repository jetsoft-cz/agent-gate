package router

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// fakes records which side served a request and what it saw.
type fakes struct {
	mu      sync.Mutex
	mcp, ui []string // paths served
	cookies []string // Cookie header seen by the MCP side
}

func (f *fakes) handlers() (mcp, ui http.Handler) {
	mcp = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.mcp = append(f.mcp, r.URL.Path)
		f.cookies = append(f.cookies, r.Header.Get("Cookie"))
		f.mu.Unlock()
		w.Write([]byte("mcp"))
	})
	ui = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.ui = append(f.ui, r.URL.Path)
		f.mu.Unlock()
		w.Write([]byte("ui"))
	})
	return
}

func serve(h http.Handler, method, path, remote string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if remote != "" {
		r.RemoteAddr = remote
	}
	r.Header.Set("Cookie", "__Host-agate=session")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The MCP endpoint and the metadata go to the MCP side, everything under
// /admin to the UI (with the full path), / redirects to /admin/, anything
// else is 404 – UI routes without the prefix never reach the UI.
func TestRouting(t *testing.T) {
	f := &fakes{}
	mcp, ui := f.handlers()
	h := New(Options{MCP: mcp, UI: ui})

	for _, p := range []string{"/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		for _, m := range []string{"GET", "POST", "DELETE"} {
			if w := serve(h, m, p, ""); w.Code != 200 || w.Body.String() != "mcp" {
				t.Errorf("%s %s: %d %q", m, p, w.Code, w.Body.String())
			}
		}
	}
	uiPaths := []string{"/admin/", "/admin/login", "/admin/callback", "/admin/activate", "/admin/lock", "/admin/lock-all",
		"/admin/logout", "/admin/rw/0123456789abcdef01234567", "/admin/rw/0123456789abcdef01234567/approve",
		"/admin/rw/0123456789abcdef01234567/reject", "/admin/targets"}
	for _, p := range uiPaths {
		for _, m := range []string{"GET", "POST"} {
			if w := serve(h, m, p, ""); w.Code != 200 || w.Body.String() != "ui" {
				t.Errorf("%s %s: %d %q", m, p, w.Code, w.Body.String())
			}
		}
		bare := strings.TrimPrefix(p, "/admin")
		if bare == "/" {
			continue
		}
		for _, m := range []string{"GET", "POST"} {
			if w := serve(h, m, bare, ""); w.Code != http.StatusNotFound {
				t.Errorf("%s %s (UI route without prefix): %d", m, bare, w.Code)
			}
		}
	}
	for _, p := range []string{"/mcp/", "/mcpx", "/mcp/x", "/.well-known/oauth-protected-resource/other", "/.well-known/x", "/adminx", "/favicon.ico", "/x/admin/"} {
		if w := serve(h, "GET", p, ""); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	if w := serve(h, "GET", "/", ""); w.Code != http.StatusFound || w.Header().Get("Location") != "/admin/" {
		t.Errorf("GET /: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := serve(h, "HEAD", "/", ""); w.Code != http.StatusFound {
		t.Errorf("HEAD /: %d", w.Code)
	}
	if w := serve(h, "POST", "/", ""); w.Code != http.StatusNotFound {
		t.Errorf("POST /: %d", w.Code)
	}
	if w := serve(h, "GET", "/admin", ""); w.Code/100 != 3 || w.Header().Get("Location") != "/admin/" {
		t.Errorf("GET /admin: %d %q", w.Code, w.Header().Get("Location"))
	}
	for _, p := range f.ui {
		if !strings.HasPrefix(p, "/admin/") {
			t.Errorf("UI got %q", p)
		}
	}
}

// The MCP side never sees a cookie (the UI's session cookie has Path=/).
func TestMCPSideWithoutCookies(t *testing.T) {
	f := &fakes{}
	mcp, ui := f.handlers()
	h := New(Options{MCP: mcp, UI: ui})
	serve(h, "POST", "/mcp", "")
	serve(h, "GET", "/.well-known/oauth-protected-resource/mcp", "")
	for _, c := range f.cookies {
		if c != "" {
			t.Fatalf("MCP side saw Cookie %q", c)
		}
	}
	if len(f.cookies) != 2 {
		t.Fatalf("%d MCP requests", len(f.cookies))
	}
}

// mcp_allowed_sources applies to /mcp and the metadata only, ui_allowed_sources
// to /admin only; the connection's address decides, never X-Forwarded-For.
func TestSourceLists(t *testing.T) {
	f := &fakes{}
	mcp, ui := f.handlers()
	h := New(Options{MCP: mcp, UI: ui,
		MCPAllowedSources: []netip.Prefix{netip.MustParsePrefix("160.79.104.0/21")},
		UIAllowedSources:  []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("2001:db8:1::/48")},
	})
	const (
		agent   = "160.79.104.10:5000"
		person  = "192.168.1.14:5000"
		person6 = "[2001:db8:1:2::7]:5000"
		other   = "203.0.113.9:5000"
	)
	mcpPaths := []string{"/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"}
	uiPaths := []string{"/admin/", "/admin/login", "/admin/callback", "/admin/activate", "/admin/rw/0123456789abcdef01234567/approve"}
	for _, c := range []struct {
		remote      string
		mcpOK, uiOK bool
	}{{agent, true, false}, {person, false, true}, {person6, false, true}, {other, false, false}, {"not-an-address", false, false}} {
		for _, p := range mcpPaths {
			w := serve(h, "POST", p, c.remote)
			if ok := w.Code == 200; ok != c.mcpOK || (!ok && w.Code != http.StatusForbidden) {
				t.Errorf("%s from %s: %d", p, c.remote, w.Code)
			}
		}
		for _, p := range uiPaths {
			w := serve(h, "POST", p, c.remote)
			if ok := w.Code == 200; ok != c.uiOK || (!ok && w.Code != http.StatusForbidden) {
				t.Errorf("%s from %s: %d", p, c.remote, w.Code)
			}
		}
		// the root redirect and 404s are not restricted (they serve nothing)
		if w := serve(h, "GET", "/", c.remote); w.Code != http.StatusFound {
			t.Errorf("/ from %s: %d", c.remote, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = other
	r.Header.Set("X-Forwarded-For", "160.79.104.10")
	r.Header.Set("Forwarded", "for=160.79.104.10")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("forwarded header honoured: %d", w.Code)
	}

	// empty lists: no restriction
	open := New(Options{MCP: mcp, UI: ui})
	for _, p := range append(mcpPaths, uiPaths...) {
		if w := serve(open, "POST", p, other); w.Code != 200 {
			t.Errorf("unrestricted %s: %d", p, w.Code)
		}
	}
}

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
