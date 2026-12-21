package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
)

// suEnv is a single-user MCP endpoint (0008): no verifier, every request is
// the owner, who has rw on api and ro on box.
func suEnv(t *testing.T) (*env, *memAudit) {
	t.Helper()
	var hmu sync.Mutex
	hits := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hmu.Lock()
		hits++
		hmu.Unlock()
		w.Write([]byte(`{"state":"on"}`))
	}))
	t.Cleanup(backend.Close)
	e := &env{Env: gatetest.New(t, backend.URL, gateURL)}
	e.backend = func() int { hmu.Lock(); defer hmu.Unlock(); return hits }
	e.Gate.SetSingleUser(true)
	targets := e.Config.AccessTargets()
	for _, a := range []struct {
		target string
		r      access.Right
	}{{"api", access.RW}, {"box", access.RO}} {
		if _, err := e.Store.Set(targets, access.OwnerRole, a.target, a.r); err != nil {
			t.Fatal(err)
		}
	}
	mem := &memAudit{}
	e.Gate.Audit = mem
	e.handler = Handler(Options{Gate: e.Gate, SingleUser: true})
	e.srv = httptest.NewTLSServer(e.handler)
	t.Cleanup(e.srv.Close)
	e.url = e.srv.URL + "/mcp"
	return e, mem
}

// anonymous is an agent without any token.
func (e *env) anonymous() *agent { return e.agent("") }

func TestSingleUserActsAsOwner(t *testing.T) {
	e, mem := suEnv(t)
	cs, err := e.connect(t, e.anonymous())
	if err != nil {
		t.Fatalf("connect without a token: %v", err)
	}
	defer cs.Close()
	// locked: nothing is shown, nothing happens
	if text, isErr := call(t, cs, "ro_http", map[string]any{"target": "api", "method": "GET", "path": "/api/states"}); !isErr || !strings.Contains(text, "locked") {
		t.Fatalf("locked: %v %s", isErr, text)
	}
	if e.backend() != 0 {
		t.Fatal("the target was reached while locked")
	}
	e.Activate(t, access.Owner())
	text, isErr := call(t, cs, "list_targets", map[string]any{})
	if isErr || strings.Join(targetNames(t, text), ",") != "api,box" {
		t.Fatalf("list_targets: %s", text)
	}
	if text, isErr := call(t, cs, "ro_http", map[string]any{"target": "api", "method": "GET", "path": "/api/states"}); isErr || !strings.Contains(text, "state") {
		t.Fatalf("ro_http: %v %s", isErr, text)
	}
	text, isErr = call(t, cs, "rw_request", map[string]any{"target": "api", "reason": "light",
		"steps": []any{map[string]any{"method": "POST", "path": "/api/services/light/turn_on", "body": `{}`}}})
	if isErr {
		t.Fatalf("rw_request: %s", text)
	}
	var r struct{ ID, Requester string }
	json.Unmarshal([]byte(text), &r)
	if r.Requester != access.OwnerOID {
		t.Fatalf("requester: %s", text)
	}
	req, err := e.Gate.RWGet(access.Owner(), r.ID)
	if err != nil || req.Source != "127.0.0.1" {
		t.Fatalf("request source: %v %+v", err, req)
	}
	if text, isErr := call(t, cs, "rw_status", map[string]any{"id": r.ID}); isErr || !strings.Contains(text, r.ID) {
		t.Fatalf("rw_status: %s", text)
	}
	// every record of the MCP side names the owner and the source
	n := 0
	for _, ev := range mem.all() {
		if ev.Target == "" && ev.Type != audit.TypeRWRequest {
			continue
		}
		n++
		if ev.Principal != access.OwnerOID || ev.Source != "127.0.0.1" {
			t.Errorf("record without owner or source: %+v", ev)
		}
	}
	if n < 2 {
		t.Fatalf("only %d records", n)
	}
}

// No protected-resource metadata, no WWW-Authenticate, and a client's own
// source header is not believed.
func TestSingleUserNoOAuth(t *testing.T) {
	e, mem := suEnv(t)
	for _, p := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		resp, err := e.srv.Client().Get(e.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest("POST", e.url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer whatever")
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("initialize: %d %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}

	// a forged source header
	a := e.anonymous()
	a.client.Transport = headerRT{h: map[string]string{sourceHeader: "10.9.9.9"}, next: a.client.Transport}
	cs, err := e.connect(t, a)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	e.Activate(t, access.Owner())
	call(t, cs, "ro_http", map[string]any{"target": "api", "method": "GET", "path": "/x"})
	for _, ev := range mem.all() {
		if ev.Source == "10.9.9.9" {
			t.Fatalf("forged source believed: %+v", ev)
		}
	}
}

type headerRT struct {
	h    map[string]string
	next http.RoundTripper
}

func (h headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range h.h {
		r.Header.Set(k, v)
	}
	return h.next.RoundTrip(r)
}

// The session cap is per client address: more than maxSessionsPerPerson sessions
// from one address close its oldest.
func TestSingleUserSessionsCappedPerSource(t *testing.T) {
	e, _ := suEnv(t)
	var sessions []*mcp.ClientSession
	for i := 0; i < maxSessionsPerPerson+2; i++ {
		cs, err := e.connect(t, e.anonymous())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cs.Close() })
		sessions = append(sessions, cs)
	}
	works := func(cs *mcp.ClientSession) bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_targets", Arguments: map[string]any{}})
		return err == nil
	}
	for i, cs := range sessions {
		if want := i >= 2; works(cs) != want {
			t.Errorf("session %d works=%v, want %v", i, !want, want)
		}
	}
}

// The handler wants exactly one identity.
func TestOptionsIdentity(t *testing.T) {
	e, _ := suEnv(t)
	for name, o := range map[string]Options{
		"neither": {Gate: e.Gate},
		"both":    {Gate: e.Gate, SingleUser: true, Verifier: setup(t, nil).verifier},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			Handler(o)
		}()
	}
}

// A locked single-user gate shows nothing of the policy to anybody on /mcp:
// every tool answers "locked", gate_help names no target; the generic
// help stays.
func TestSingleUserLockedRevealsNothing(t *testing.T) {
	e, _ := suEnv(t)
	cs, err := e.connect(t, e.anonymous())
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	secretish := []string{"api", "box", "rw_available", "ro_mode"}
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"list_targets", map[string]any{}},
		{"ro_http", map[string]any{"target": "api", "method": "GET", "path": "/"}},
		{"ro_http", map[string]any{"target": "nonexistent", "method": "GET", "path": "/"}},
		{"ro_exec", map[string]any{"target": "box", "command": "uptime"}},
		{"rw_request", map[string]any{"target": "api", "reason": "x", "steps": []any{map[string]any{"method": "POST", "path": "/x", "body": `{}`}}}},
		{"rw_status", map[string]any{"id": "rw-nonexistent"}},
		{"gate_help", map[string]any{"target": "api"}},
		{"gate_help", map[string]any{"target": "nonexistent"}},
	} {
		text, isErr := call(t, cs, c.tool, c.args)
		if !isErr || !strings.Contains(text, "locked") {
			t.Errorf("%s %v: %v %s", c.tool, c.args, isErr, text)
		}
		// the same answer whether the target exists or not
		if strings.Contains(text, "not found") || strings.Contains(text, "unknown target") {
			t.Errorf("%s %v tells targets apart: %s", c.tool, c.args, text)
		}
	}
	text, isErr := call(t, cs, "gate_help", map[string]any{})
	if isErr || !strings.Contains(text, "Not shown: the gate is locked") {
		t.Fatalf("help index: %s", text)
	}
	for _, w := range secretish {
		if strings.Contains(text, "`"+w+"`") || strings.Contains(text, `target="`+w+`"`) {
			t.Errorf("help index names %q while locked: %s", w, text)
		}
	}
	if text, isErr := call(t, cs, "gate_help", map[string]any{"topic": "writing"}); isErr || text == "" {
		t.Fatalf("generic topic while locked: %s", text)
	}
	if e.backend() != 0 {
		t.Fatal("the target was reached while locked")
	}
	// unlocked: the index lists the owner's targets
	e.Activate(t, access.Owner())
	if text, _ := call(t, cs, "gate_help", map[string]any{}); strings.Contains(text, "Not shown") || !strings.Contains(text, "api") {
		t.Fatalf("help index unlocked: %s", text)
	}
	if text, isErr := call(t, cs, "gate_help", map[string]any{"target": "api"}); isErr {
		t.Fatalf("target sheet unlocked: %s", text)
	}
}

// The session cap of a single-user gate counts per exact address: two
// hosts of one IPv6 /64 do not share it.
func TestSingleUserSessionKeyPerAddress(t *testing.T) {
	key := func(addr string) string {
		r := httptest.NewRequest("POST", "/mcp", nil)
		r.RemoteAddr = addr
		return ownerIdentity{}.sessionKey(r)
	}
	if a, b := key("[2001:db8::1]:1000"), key("[2001:db8::2]:1000"); a == b {
		t.Fatalf("one /64, one key: %s", a)
	}
	if a, b := key("[2001:db8::1]:1000"), key("[2001:db8::1]:2000"); a != b {
		t.Fatalf("one address, two keys: %s %s", a, b)
	}
	if a, b := key("192.0.2.1:1"), key("192.0.2.2:1"); a == b {
		t.Fatal("two IPv4 addresses, one key")
	}
}
