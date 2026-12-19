package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/router"
)

const (
	gateURL = "https://gate.test"
	mcpURL  = gateURL + "/mcp"
)

var (
	alice    = entratest.User{OID: "00000000-0000-0000-0000-0000000000a1", Name: "Alice", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	bob      = entratest.User{OID: "00000000-0000-0000-0000-0000000000b1", Name: "Bob", Roles: []string{access.RoleMember, "agent-gate-scope-viewer"}}
	mallory  = entratest.User{OID: "00000000-0000-0000-0000-0000000000c1", Name: "Mallory", Roles: []string{access.RoleMember}}
	outsider = entratest.User{OID: "00000000-0000-0000-0000-0000000000d1", Name: "Outsider", Roles: []string{"agent-gate-scope-ops"}}
	admin    = entratest.User{OID: "00000000-0000-0000-0000-0000000000e1", Name: "Admin", Roles: []string{access.RoleAdmin}}
)

func principalOf(u entratest.User) access.Principal {
	return access.Principal{OID: u.OID, Name: u.Name, Roles: u.Roles}
}

// bearer adds an Authorization header to every request; the token can be
// swapped (a refreshed sign-in).
type bearer struct {
	mu    *sync.Mutex
	token *string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	b.mu.Lock()
	tok := *b.token
	b.mu.Unlock()
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	return b.next.RoundTrip(r)
}

type env struct {
	*gatetest.Env
	url      string
	srv      *httptest.Server
	issuer   *entratest.Issuer
	backend  func() int // hits on the http target
	rejects  []error
	verifier *entra.Verifier
	handler  http.Handler // the MCP handler served by srv
	mu       sync.Mutex
}

type agent struct {
	client *http.Client
	mu     sync.Mutex
	token  string
}

func (a *agent) setToken(t string) { a.mu.Lock(); a.token = t; a.mu.Unlock() }

func setup(t *testing.T, mut func(*Options)) *env {
	t.Helper()
	var hmu sync.Mutex
	hits := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hmu.Lock()
		hits++
		hmu.Unlock()
		w.Write([]byte(`{"state":"on","auth":"` + r.Header.Get("Authorization") + `"}`))
	}))
	t.Cleanup(backend.Close)

	iss := entratest.New(t)
	v, err := entra.NewVerifier(context.Background(), iss.Config(mcpURL), iss.Option())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{Env: gatetest.New(t, backend.URL, gateURL), issuer: iss, verifier: v}
	e.backend = func() int { hmu.Lock(); defer hmu.Unlock(); return hits }
	o := Options{Gate: e.Gate, Verifier: v, OnReject: func(_ *http.Request, err error) {
		e.mu.Lock()
		e.rejects = append(e.rejects, err)
		e.mu.Unlock()
	}}
	if mut != nil {
		mut(&o)
	}
	e.handler = Handler(o)
	e.srv = httptest.NewTLSServer(e.handler)
	t.Cleanup(e.srv.Close)
	e.url = e.srv.URL + "/mcp"
	return e
}

func (e *env) agent(token string) *agent {
	a := &agent{token: token}
	a.client = &http.Client{Transport: bearer{mu: &a.mu, token: &a.token, next: e.srv.Client().Transport}, Timeout: 10 * time.Second}
	return a
}

func (e *env) agentFor(u entratest.User) *agent { return e.agent(e.issuer.AccessToken(u)) }

func (e *env) connect(t *testing.T, a *agent) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	return c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: e.url, HTTPClient: a.client, DisableStandaloneSSE: true, MaxRetries: -1,
	}, nil)
}

func (e *env) session(t *testing.T, u entratest.User) *mcp.ClientSession {
	t.Helper()
	cs, err := e.connect(t, e.agentFor(u))
	if err != nil {
		t.Fatalf("connect %s: %v", u.Name, err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: protocol error %v", tool, err)
	}
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String(), res.IsError
}

func targetNames(t *testing.T, text string) []string {
	t.Helper()
	var st gate.Status
	if err := json.Unmarshal([]byte(text), &st); err != nil {
		t.Fatalf("list_targets: %v: %s", err, text)
	}
	var out []string
	for _, ti := range st.Targets {
		out = append(out, ti.Name)
	}
	return out
}

func TestToolsForPerson(t *testing.T) {
	e := setup(t, nil)
	cs := e.session(t, alice)

	text, isErr := call(t, cs, "list_targets", map[string]any{})
	if isErr || strings.Join(targetNames(t, text), ",") != "api,box,short" || !strings.Contains(text, `"active":false`) {
		t.Fatalf("list_targets: %s", text)
	}
	if text, isErr := call(t, cs, "ro_exec", map[string]any{"target": "box", "command": "rm -rf /"}); !isErr || !strings.Contains(text, "locked") {
		t.Fatalf("ro_exec before activation: %v %s", isErr, text)
	}
	if text, isErr := call(t, cs, "ro_http", map[string]any{"target": "api", "method": "GET", "path": "/api/states"}); !isErr || !strings.Contains(text, "locked") || !strings.Contains(text, "activate") {
		t.Fatalf("locked: %v %s", isErr, text)
	}

	e.Activate(t, principalOf(alice))
	if text, isErr := call(t, cs, "ro_exec", map[string]any{"target": "box", "command": "rm -rf /"}); !isErr || !strings.Contains(text, "denied") {
		t.Fatalf("ro_exec rm: %v %s", isErr, text)
	}
	text, isErr = call(t, cs, "ro_http", map[string]any{"target": "api", "method": "GET", "path": "/api/states"})
	if isErr || !strings.Contains(text, "state") || strings.Contains(text, gatetest.Secret) {
		t.Fatalf("ro_http: %v %s", isErr, text)
	}
	var res struct{ Status int }
	json.Unmarshal([]byte(text), &res)
	if res.Status != 200 {
		t.Fatalf("status: %s", text)
	}
}

// For each tool: a signed-in person without the right gets not_found, never
// "locked", even while activated; nothing reaches the target.
func TestEveryToolWithoutRight(t *testing.T) {
	e := setup(t, nil)
	e.Activate(t, principalOf(alice))
	e.Activate(t, principalOf(bob))
	aliceCS := e.session(t, alice)
	text, isErr := call(t, aliceCS, "rw_request", map[string]any{"target": "api", "reason": "x", "steps": []any{map[string]any{"method": "POST", "path": "/x"}}})
	if isErr {
		t.Fatal(text)
	}
	var req struct{ ID string }
	json.Unmarshal([]byte(text), &req)
	if req.ID == "" {
		t.Fatalf("no request id: %s", text)
	}

	for _, u := range []entratest.User{bob, mallory, admin} {
		cs := e.session(t, u)
		cases := []struct {
			tool string
			args map[string]any
		}{
			{"ro_exec", map[string]any{"target": "box", "command": "cat /x"}},
			{"ro_http", map[string]any{"target": "hidden", "method": "GET", "path": "/"}},
			{"ro_http", map[string]any{"target": "short", "method": "GET", "path": "/"}},
			{"rw_request", map[string]any{"target": "hidden", "reason": "x", "steps": []any{map[string]any{"method": "POST", "path": "/x"}}}},
			{"rw_status", map[string]any{"id": req.ID}},
		}
		for _, c := range cases {
			text, isErr := call(t, cs, c.tool, c.args)
			if !isErr || !strings.HasPrefix(text, "not_found") || strings.Contains(text, "locked") {
				t.Errorf("%s %s %v: %v %s", u.Name, c.tool, c.args, isErr, text)
			}
		}
		text, _ := call(t, cs, "list_targets", map[string]any{})
		for _, n := range targetNames(t, text) {
			if n != "api" || u.Name != "Bob" {
				t.Errorf("%s sees %s", u.Name, n)
			}
		}
	}
	// bob reads api but may not write it
	bobCS := e.session(t, bob)
	if text, isErr := call(t, bobCS, "rw_request", map[string]any{"target": "api", "reason": "x", "steps": []any{map[string]any{"method": "POST", "path": "/x"}}}); !isErr || !strings.HasPrefix(text, "forbidden") {
		t.Errorf("bob rw on ro target: %s", text)
	}
	if e.backend() != 0 {
		t.Fatal("an unauthorized call reached the target")
	}
	if all := e.Gate.Queue.ListAll(); len(all) != 1 {
		t.Fatalf("queue: %d", len(all))
	}
}

func TestUnauthenticated(t *testing.T) {
	e := setup(t, nil)
	post := func(auth string) *http.Response {
		req, _ := http.NewRequest("POST", e.url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	resp := post("")
	ch := resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(ch, `resource_metadata="https://gate.test/.well-known/oauth-protected-resource/mcp"`) || !strings.Contains(ch, `scope="`+mcpURL+`/mcp"`) || strings.Contains(ch, "invalid_token") {
		t.Fatalf("no token: %d %q", resp.StatusCode, ch)
	}
	for _, bad := range []string{"Bearer garbage", "Basic dXNlcjpwYXNz", "Bearer " + e.issuer.Sign(map[string]any{"oid": "x"})} {
		resp := post(bad)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Errorf("%.20s: %d %q", bad, resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
		}
	}
	// an expired token of a real member
	c := e.issuer.AccessClaims(alice)
	c["exp"] = time.Now().Add(-time.Hour).Unix()
	if resp := post("Bearer " + e.issuer.Sign(c)); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expired: %d", resp.StatusCode)
	}
	// a token without the mcp scope
	c = e.issuer.AccessClaims(alice)
	c["scp"] = "User.Read"
	if resp := post("Bearer " + e.issuer.Sign(c)); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong scope: %d", resp.StatusCode)
	}
	e.mu.Lock()
	n := len(e.rejects)
	e.mu.Unlock()
	if n == 0 {
		t.Error("rejections must be reported for the server log")
	}
}

func TestMetadata(t *testing.T) {
	e := setup(t, nil)
	resp, err := e.srv.Client().Get(e.srv.URL + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var md struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	json.NewDecoder(resp.Body).Decode(&md)
	if resp.StatusCode != 200 || md.Resource != mcpURL || len(md.AuthorizationServers) != 1 || !strings.HasSuffix(md.AuthorizationServers[0], "/"+entratest.Tenant+"/v2.0") {
		t.Fatalf("metadata %d %+v", resp.StatusCode, md)
	}
}

// A valid Entra token of a person without agent-gate-member/admin: 403 with
// no detail.
func TestNonMemberRefused(t *testing.T) {
	e := setup(t, nil)
	if cs, err := e.connect(t, e.agentFor(outsider)); err == nil {
		cs.Close()
		t.Fatal("outsider connected")
	}
	req, _ := http.NewRequest("POST", e.url, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+e.issuer.AccessToken(outsider))
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || strings.TrimSpace(string(body)) != "forbidden" || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("outsider: %d %q", resp.StatusCode, body)
	}
	// the admin role alone may sign in (and sees no targets)
	cs := e.session(t, admin)
	if text, isErr := call(t, cs, "list_targets", map[string]any{}); isErr || len(targetNames(t, text)) != 0 {
		t.Fatalf("admin: %s", text)
	}
}

// A session belongs to the person who created it.
func TestSessionBoundToPerson(t *testing.T) {
	e := setup(t, nil)
	cs := e.session(t, alice)
	body := `{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"list_targets","arguments":{}}}`
	for _, u := range []entratest.User{bob, admin} {
		req, _ := http.NewRequest("POST", e.url, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Session-Id", cs.ID())
		req.Header.Set("Authorization", "Bearer "+e.issuer.AccessToken(u))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s reusing alice's session: status %d, want 403", u.Name, resp.StatusCode)
		}
	}
}

// Roles come from the token of each request: a refreshed token with fewer
// roles takes effect in the running session.
func TestRolesPerRequest(t *testing.T) {
	e := setup(t, nil)
	e.Activate(t, principalOf(alice))
	a := e.agentFor(alice)
	cs, err := e.connect(t, a)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if _, isErr := call(t, cs, "ro_http", map[string]any{"target": "api", "method": "GET", "path": "/"}); isErr {
		t.Fatal("alice with ops")
	}
	reduced := alice
	reduced.Roles = []string{access.RoleMember}
	a.setToken(e.issuer.AccessToken(reduced))
	if text, isErr := call(t, cs, "ro_http", map[string]any{"target": "api", "method": "GET", "path": "/"}); !isErr || !strings.HasPrefix(text, "not_found") {
		t.Fatalf("after role removal: %v %s", isErr, text)
	}
}

func TestRWTools(t *testing.T) {
	e := setup(t, nil)
	e.Gate.UIURL = "https://gate.test/admin"
	cs := e.session(t, alice)

	if text, isErr := call(t, cs, "rw_request", map[string]any{"target": "box", "reason": "x", "steps": []any{map[string]any{"exec": "reboot"}}}); !isErr || !strings.Contains(text, "only read access") {
		t.Fatalf("rw on ro target: %v %s", isErr, text)
	}
	text, isErr := call(t, cs, "rw_request", map[string]any{
		"target": "api", "reason": "turn on the light",
		"steps": []any{map[string]any{"method": "POST", "path": "/api/services/light/turn_on", "body": `{"entity_id":"light.a"}`}},
	})
	if isErr {
		t.Fatalf("rw_request: %s", text)
	}
	var r struct {
		ID, State, URL, Hash, Requester string
	}
	json.Unmarshal([]byte(text), &r)
	if r.State != "pending" || r.URL != "https://gate.test/admin/rw/"+r.ID || len(r.Hash) != 64 || r.Requester != alice.OID {
		t.Fatalf("request: %s", text)
	}

	// another person cannot see it
	bobCS := e.session(t, bob)
	if text, isErr := call(t, bobCS, "rw_status", map[string]any{"id": r.ID}); !isErr || !strings.Contains(text, "not_found") {
		t.Fatalf("bob reads alice's request: %v %s", isErr, text)
	}

	ap := principalOf(alice)
	e.Activate(t, ap)
	go func() {
		time.Sleep(50 * time.Millisecond)
		gatetest.Approve(t, e.Gate, context.Background(), ap, r.ID, r.Hash)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		text, isErr = call(t, cs, "rw_status", map[string]any{"id": r.ID, "wait_seconds": 3})
		if isErr {
			t.Fatalf("rw_status: %s", text)
		}
		json.Unmarshal([]byte(text), &r)
		if r.State != "pending" && r.State != "running" {
			break
		}
	}
	if r.State != "done" || strings.Contains(text, gatetest.Secret) || !strings.Contains(text, `"status":200`) {
		t.Fatalf("final: %s", text)
	}
}

// Rejected requests are limited per source address, so a flood of tokens
// with unknown key IDs does not make the gate refetch keys without end.
func TestRejectRateLimit(t *testing.T) {
	now := time.Now()
	var cmu sync.Mutex
	e := setup(t, func(o *Options) {
		o.Now = func() time.Time { cmu.Lock(); defer cmu.Unlock(); return now }
	})
	bad := "Bearer " + e.issuer.SignWithKid(e.issuer.AccessClaims(alice), "unknown-kid")
	codes := map[int]int{}
	for i := 0; i < rejectMax+10; i++ {
		req, _ := http.NewRequest("POST", e.url, strings.NewReader(`{}`))
		req.Header.Set("Authorization", bad)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		codes[resp.StatusCode]++
		if resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") == "" {
			t.Error("429 without Retry-After")
		}
	}
	if codes[http.StatusUnauthorized] != rejectMax || codes[http.StatusTooManyRequests] != 10 {
		t.Fatalf("codes %v", codes)
	}
	fetches := e.issuer.KeyFetches()
	// even a valid token is refused while limited (the address is cut off)…
	req, _ := http.NewRequest("POST", e.url, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+e.issuer.AccessToken(alice))
	resp, _ := e.srv.Client().Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || e.issuer.KeyFetches() != fetches {
		t.Fatalf("limited: %d, fetches %d→%d", resp.StatusCode, fetches, e.issuer.KeyFetches())
	}
	// …until the window has passed
	cmu.Lock()
	now = now.Add(rejectWindow + time.Second)
	cmu.Unlock()
	if _, err := e.connect(t, e.agentFor(alice)); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

// behindRouter serves the MCP handler of e through the gate's router with the
// given mcp_allowed_sources (and a UI that must never be reached).
func (e *env) behindRouter(t *testing.T, allowed ...netip.Prefix) {
	t.Helper()
	ui := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Errorf("UI reached: %s", r.URL.Path) })
	srv := httptest.NewTLSServer(router.New(router.Options{MCP: e.handler, UI: ui, MCPAllowedSources: allowed}))
	t.Cleanup(srv.Close)
	e.srv, e.url = srv, srv.URL+"/mcp"
}

// mcp_allowed_sources, applied by the router in front of the MCP handler.
func TestAllowedSources(t *testing.T) {
	e := setup(t, nil)
	e.behindRouter(t, netip.MustParsePrefix("10.0.0.0/8"))
	if cs, err := e.connect(t, e.agentFor(alice)); err == nil {
		cs.Close()
		t.Fatal("connected from a source outside mcp_allowed_sources")
	}
	resp, err := e.srv.Client().Get(e.srv.URL + "/.well-known/oauth-protected-resource/mcp")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("metadata from outside: %d", resp.StatusCode)
	}
	// X-Forwarded-For is never trusted
	req, _ := http.NewRequest("POST", e.url, strings.NewReader(`{}`))
	req.Header.Set("X-Forwarded-For", "10.1.2.3")
	req.Header.Set("Authorization", "Bearer "+e.issuer.AccessToken(alice))
	resp, _ = e.srv.Client().Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forwarded header honoured: %d", resp.StatusCode)
	}

	ok := setup(t, nil)
	ok.behindRouter(t, netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"))
	cs, err := ok.connect(t, ok.agentFor(alice))
	if err != nil {
		t.Fatalf("allowed source refused: %v", err)
	}
	cs.Close()
}

// list_targets tells the agent where the person's rw is filtered and what the
// filters allow; a submit outside them is refused with the rw_filter code.
func TestListTargetsShowsFilters(t *testing.T) {
	e := setup(t, nil)
	if _, err := e.Store.SetGrant(e.Config.AccessTargets(), e.Config.AccessFilters(), "agent-gate-scope-ops", "api",
		access.Grant{Right: access.RW, Filter: "lights"}); err != nil {
		t.Fatal(err)
	}
	cs := e.session(t, alice)
	text, isErr := call(t, cs, "list_targets", map[string]any{})
	if isErr {
		t.Fatal(text)
	}
	var st gate.Status
	json.Unmarshal([]byte(text), &st)
	for _, ti := range st.Targets {
		switch ti.Name {
		case "api":
			if !ti.RW || ti.RWScope != "filtered" || len(ti.RWFilters) != 1 || ti.RWFilters[0].Description != "light services only" ||
				!strings.Contains(text, `"rw":"filtered"`) {
				t.Errorf("api: %+v (%s)", ti, text)
			}
		case "short":
			if ti.RWScope != "unrestricted" || ti.RWFilters != nil {
				t.Errorf("short: %+v", ti)
			}
		case "box":
			if ti.RW || ti.RWScope != "" {
				t.Errorf("box: %+v", ti)
			}
		}
	}
	text, isErr = call(t, cs, "rw_request", map[string]any{"target": "api", "reason": "x", "steps": []any{map[string]any{"method": "POST", "path": "/api/services/lock/unlock"}}})
	if !isErr || !strings.HasPrefix(text, "rw_filter") || !strings.Contains(text, "light services only") {
		t.Errorf("outside the filter: %v %s", isErr, text)
	}
	if text, isErr := call(t, cs, "rw_request", map[string]any{"target": "api", "reason": "x", "steps": []any{map[string]any{"method": "POST", "path": "/api/services/light/turn_on"}}}); isErr {
		t.Errorf("inside the filter: %s", text)
	}
}

// A pending write tells the agent to message its human (rw_request and
// rw_status while pending); a final state does not.
func TestRWNextTellsHuman(t *testing.T) {
	e := setup(t, nil)
	e.Activate(t, principalOf(alice))
	cs := e.session(t, alice)
	text, isErr := call(t, cs, "rw_request", map[string]any{"target": "api", "reason": "x", "steps": []any{map[string]any{"method": "POST", "path": "/x"}}})
	if isErr {
		t.Fatal(text)
	}
	var r struct{ ID, State, URL, Next string }
	json.Unmarshal([]byte(text), &r)
	if r.State != "pending" || !strings.Contains(r.Next, "message") || (r.URL != "" && !strings.Contains(r.Next, r.URL)) {
		t.Fatalf("rw_request: %s", text)
	}
	text, isErr = call(t, cs, "rw_status", map[string]any{"id": r.ID})
	if isErr {
		t.Fatal(text)
	}
	var s struct{ State, Next string }
	json.Unmarshal([]byte(text), &s)
	if s.State != "pending" || !strings.Contains(s.Next, "Still waiting") {
		t.Fatalf("rw_status: %s", text)
	}
}

// At read-only (0007) a write can still be submitted; the result tells the
// agent that its human must unlock for writing before approving.
func TestRWNextAtReadOnly(t *testing.T) {
	e := setup(t, nil)
	if _, err := e.Gate.ActivateLevel(context.Background(), principalOf(alice), gatetest.OTP, 0, gate.OpenAll, gate.LevelRO); err != nil {
		t.Fatal(err)
	}
	cs := e.session(t, alice)
	text, isErr := call(t, cs, "rw_request", map[string]any{"target": "api", "reason": "x", "steps": []any{map[string]any{"method": "POST", "path": "/x"}}})
	if isErr {
		t.Fatal(text)
	}
	var r struct{ ID, State, Next string }
	json.Unmarshal([]byte(text), &r)
	if r.State != "pending" || !strings.Contains(r.Next, "read-only") || !strings.Contains(r.Next, "READ + WRITE") || !strings.Contains(r.Next, "never ask for the OTP") {
		t.Fatalf("rw_request at read-only: %s", text)
	}
	// at read + write the note is gone
	e.Activate(t, principalOf(alice))
	text, _ = call(t, cs, "rw_status", map[string]any{"id": r.ID})
	if strings.Contains(text, "read-only") {
		t.Fatalf("rw_status at read + write: %s", text)
	}
}
