package mcpserver

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/router"
)

// deadlineRecorder records every write deadline set through
// http.ResponseController.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(t time.Time) error {
	d.deadlines = append(d.deadlines, t)
	return nil
}

// Every answer of the MCP side to a client without a valid sign-in keeps a
// finite write deadline (otherwise a client that never opens its receive
// window, e.g. HTTP/2 SETTINGS_INITIAL_WINDOW_SIZE=0, stalls the handler and
// pins the stream and its connection for ever); only an authenticated
// request has it cleared, before the MCP handler serves it.
func TestWriteDeadlineUntilAuthenticated(t *testing.T) {
	e := setup(t, nil)
	ui := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Errorf("UI reached: %s", r.URL.Path) })
	open := router.New(router.Options{MCP: e.handler, UI: ui})
	filtered := router.New(router.Options{MCP: e.handler, UI: ui, MCPAllowedSources: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})

	serve := func(h http.Handler, method, path, src, auth string) *deadlineRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://gate.test"+path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
		req.RemoteAddr = src + ":40000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		start := time.Now()
		h.ServeHTTP(rec, req)
		if len(rec.deadlines) == 0 || rec.deadlines[0].IsZero() || rec.deadlines[0].Before(start) {
			t.Fatalf("%s %s from %s: first write deadline %v, want a finite one", method, path, src, rec.deadlines)
		}
		return rec
	}
	bounded := func(name string, rec *deadlineRecorder, code int) {
		t.Helper()
		if rec.Code != code {
			t.Errorf("%s: status %d, want %d", name, rec.Code, code)
		}
		for _, d := range rec.deadlines {
			if d.IsZero() {
				t.Errorf("%s: write deadline cleared before authentication: %v", name, rec.deadlines)
			}
		}
	}

	member := "Bearer " + e.issuer.AccessToken(alice)
	bounded("filtered source", serve(filtered, "POST", "/mcp", "192.0.2.1", member), http.StatusForbidden)
	bounded("no token", serve(open, "POST", "/mcp", "192.0.2.2", ""), http.StatusUnauthorized)
	bounded("bad token", serve(open, "POST", "/mcp", "192.0.2.2", "Bearer garbage"), http.StatusUnauthorized)
	bounded("not a member", serve(open, "POST", "/mcp", "192.0.2.2", "Bearer "+e.issuer.AccessToken(outsider)), http.StatusForbidden)
	bounded("metadata", serve(open, "GET", "/.well-known/oauth-protected-resource/mcp", "192.0.2.2", ""), http.StatusOK)
	for i := 0; i < rejectMax; i++ {
		serve(open, "POST", "/mcp", "192.0.2.3", "Bearer garbage")
	}
	bounded("limited source", serve(open, "POST", "/mcp", "192.0.2.3", member), http.StatusTooManyRequests)

	rec := serve(open, "POST", "/mcp", "192.0.2.4", member)
	if rec.Code != http.StatusOK || rec.Header().Get(sessionIDHeader) == "" {
		t.Fatalf("authenticated initialize: %d %q", rec.Code, rec.Body.String())
	}
	if n := len(rec.deadlines); n != 2 || !rec.deadlines[1].IsZero() {
		t.Fatalf("authenticated: deadlines %v, want a finite one, then cleared", rec.deadlines)
	}
}
