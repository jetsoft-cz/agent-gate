package router

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/listen"
	"github.com/jetsoft-cz/agent-gate/internal/mcpserver"
	"github.com/jetsoft-cz/agent-gate/internal/ui"
)

type memEvents struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memEvents) Record(e audit.Event) { m.mu.Lock(); m.events = append(m.events, e); m.mu.Unlock() }

// Observe: no live updates in these tests.
func (m *memEvents) Observe(func(audit.Event)) func() { return func() {} }
func (m *memEvents) Recent(n int) []audit.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []audit.Event
	for i := len(m.events) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, m.events[i])
	}
	return out
}

const gateURL = "https://gate.test"

var alice = entratest.User{OID: "00000000-0000-0000-0000-0000000000a1", Name: "Alice", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}

// The real MCP handler and the real UI on one server with the real server
// settings: what each path answers, which headers each side sends, and that
// a UI session cookie means nothing on /mcp.
func TestOneServer(t *testing.T) {
	iss := entratest.New(t)
	cfg := iss.Config(gateURL + "/mcp")
	verifier, err := entra.NewVerifier(context.Background(), cfg, iss.Option())
	if err != nil {
		t.Fatal(err)
	}
	auth, err := entra.NewAuthenticator(context.Background(), cfg, gateURL+"/admin/callback", iss.Option())
	if err != nil {
		t.Fatal(err)
	}
	ge := gatetest.New(t, "http://127.0.0.1:1", gateURL)
	ev := &memEvents{}
	ge.Gate.Audit = ev
	h := New(Options{
		MCP: mcpserver.Handler(mcpserver.Options{Gate: ge.Gate, Verifier: verifier}),
		UI:  ui.New(ge.Gate, ev, auth).Handler(),
	})
	srv := httptest.NewUnstartedServer(h)
	srv.Config = listen.NewServer("", h, nil, nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: srv.Client().Transport, Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, path string, hdr map[string]string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp, readAll(t, resp.Body)
	}
	uiHeaders := func(where string, resp *http.Response) {
		t.Helper()
		if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") || resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: UI security headers missing: %v", where, resp.Header)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: CORS header on a UI page", where)
		}
	}
	noUIHeaders := func(where string, resp *http.Response) {
		t.Helper()
		for _, k := range []string{"Content-Security-Policy", "X-Frame-Options"} {
			if resp.Header.Get(k) != "" {
				t.Errorf("%s: UI header %s on the MCP side", where, k)
			}
		}
	}

	resp, _ := do("GET", "/", nil)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/admin/" {
		t.Fatalf("/: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body := do("GET", "/admin/", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, `href="/admin/login"`) {
		t.Fatalf("/admin/: %d %s", resp.StatusCode, body)
	}
	uiHeaders("/admin/", resp)

	resp, body = do("GET", "/.well-known/oauth-protected-resource/mcp", nil)
	var md struct{ Resource string }
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &md) != nil || md.Resource != gateURL+"/mcp" ||
		resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("metadata: %d %s %v", resp.StatusCode, body, resp.Header)
	}
	noUIHeaders("metadata", resp)

	resp, _ = do("POST", "/mcp", map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusUnauthorized ||
		!strings.Contains(resp.Header.Get("WWW-Authenticate"), `resource_metadata="https://gate.test/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("/mcp without token: %d %v", resp.StatusCode, resp.Header)
	}
	noUIHeaders("/mcp", resp)

	// UI routes do not exist outside /admin
	for _, p := range []string{"/login", "/callback", "/activate", "/lock", "/lock-all", "/logout", "/rw/0123456789abcdef01234567", "/settings"} {
		for _, m := range []string{"GET", "POST"} {
			if resp, _ := do(m, p, nil); resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s: %d", m, p, resp.StatusCode)
			}
		}
	}

	// sign in to the UI; the session cookie (Path=/) is then also sent to /mcp,
	// where it means nothing
	resp, _ = do("GET", "/admin/login", nil)
	code, state := iss.Authorize(resp.Header.Get("Location"), alice)
	resp, body = do("GET", "/admin/callback?state="+url.QueryEscape(state)+"&code="+url.QueryEscape(code), nil)
	if resp.StatusCode != 200 || !strings.Contains(body, "url=/admin/") {
		t.Fatalf("callback: %d %s", resp.StatusCode, body)
	}
	if _, body := do("GET", "/admin/", nil); !strings.Contains(body, "Alice") {
		t.Fatalf("not signed in: %s", body)
	}
	u, _ := url.Parse(srv.URL)
	if len(jar.Cookies(&url.URL{Scheme: "https", Host: u.Host, Path: "/mcp"})) == 0 {
		t.Fatal("test setup: the session cookie is not sent to /mcp")
	}
	resp, _ = do("POST", "/mcp", map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/mcp with a UI session cookie but no token: %d", resp.StatusCode)
	}
}
