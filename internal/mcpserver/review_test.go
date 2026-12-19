package mcpserver

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
)

type memAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memAudit) Record(e audit.Event) { m.mu.Lock(); m.events = append(m.events, e); m.mu.Unlock() }
func (m *memAudit) all() []audit.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]audit.Event(nil), m.events...)
}

// The limiter keys IPv6 by /64, stays bounded under many source addresses
// and never forgets a limited address because others flood it.
func TestLimiterManySources(t *testing.T) {
	now := time.Now()
	l := newLimiter(func() time.Time { return now })
	limitedV4 := netip.MustParseAddr("192.0.2.1")
	for i := 0; i < rejectMax; i++ {
		l.reject(limitedV4)
	}
	if _, lim := l.limited(limitedV4); !lim {
		t.Fatal("address not limited")
	}
	// rotating within one /64 is one source
	for i := 0; i < rejectMax; i++ {
		l.reject(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1)))
	}
	if _, lim := l.limited(netip.MustParseAddr("2001:db8:1:2:ffff::9")); !lim {
		t.Fatal("IPv6 rotation within a /64 evades the limit")
	}
	if _, lim := l.limited(netip.MustParseAddr("2001:db8:1:3::1")); lim {
		t.Fatal("another /64 limited")
	}
	// a distributed flood from many addresses
	for i := 0; i < 3*rejectTrack; i++ {
		l.reject(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
	}
	if n := l.rejects.Len(); n > rejectTrack {
		t.Fatalf("%d sources tracked, cap %d", n, rejectTrack)
	}
	if _, lim := l.limited(limitedV4); !lim {
		t.Fatal("the flood reset a limited address")
	}
	// expired windows are dropped first and stop limiting
	now = now.Add(rejectWindow + time.Second)
	if _, lim := l.limited(limitedV4); lim {
		t.Fatal("limited after the window")
	}
}

// 401 and 403 are audited: 403 with the verified person, 401 with the source
// address only, and the volume of 401 records is bounded per source.
func TestRejectionsAudited(t *testing.T) {
	e := setup(t, nil)
	mem := &memAudit{}
	e.Gate.Audit = mem
	post := func(auth string) int {
		req, _ := http.NewRequest("POST", e.url, strings.NewReader(`{}`))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := post("Bearer " + e.issuer.AccessToken(outsider)); c != http.StatusForbidden {
		t.Fatalf("outsider: %d", c)
	}
	if c := post(""); c != http.StatusUnauthorized {
		t.Fatalf("no token: %d", c)
	}
	bad := "Bearer " + e.issuer.SignWithKid(e.issuer.AccessClaims(alice), "unknown")
	for i := 0; i < rejectMax+5; i++ {
		post(bad)
	}
	var forbidden, unauth, suppressed int
	for _, ev := range mem.all() {
		if ev.Type != audit.TypeDenied {
			t.Errorf("unexpected record %+v", ev)
			continue
		}
		if strings.Contains(ev.Message+ev.Code+ev.Source, "eyJ") {
			t.Errorf("token in audit: %+v", ev)
		}
		switch ev.Code {
		case "not_allowed":
			forbidden++
			if ev.Principal != outsider.OID || ev.PrincipalName != outsider.Name || ev.Source == "" {
				t.Errorf("403 record %+v", ev)
			}
		case "no_token", "invalid_token":
			unauth++
			if ev.Principal != "" || ev.Source != "127.0.0.1" {
				t.Errorf("401 record %+v", ev)
			}
		case "audit_suppressed":
			suppressed++
		}
	}
	if forbidden != 1 || unauth == 0 || unauth+suppressed > 6 || suppressed != 1 {
		t.Fatalf("records: 403=%d 401=%d suppressed=%d", forbidden, unauth, suppressed)
	}
}

// A valid session id is worth nothing without a valid token.
func TestSessionIDWithoutToken(t *testing.T) {
	e := setup(t, nil)
	cs := e.session(t, alice)
	body := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_targets","arguments":{}}}`
	expired := e.issuer.AccessClaims(alice)
	expired["exp"] = time.Now().Add(-time.Minute).Unix()
	for name, auth := range map[string]string{"no token": "", "expired token": "Bearer " + e.issuer.Sign(expired)} {
		req, _ := http.NewRequest("POST", e.url, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Session-Id", cs.ID())
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s with a valid session id: %d", name, resp.StatusCode)
		}
	}
}

// A person has at most maxPerPerson sessions: opening more closes their
// oldest; other people's sessions are untouched.
func TestSessionsCappedPerPerson(t *testing.T) {
	const maxPerPerson = maxSessionsPerPerson
	e := setup(t, nil)
	bobCS := e.session(t, bob)
	var sessions []*mcp.ClientSession
	for i := 0; i < maxPerPerson+3; i++ {
		sessions = append(sessions, e.session(t, alice))
	}
	works := func(cs *mcp.ClientSession) bool {
		_, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_targets", Arguments: map[string]any{}})
		return err == nil
	}
	for i, cs := range sessions {
		if want := i >= 3; works(cs) != want {
			t.Errorf("session %d works=%v, want %v", i, !want, want)
		}
	}
	if !works(bobCS) {
		t.Fatal("alice's sessions closed bob's")
	}
}

// Unauthenticated requests from unlimited addresses: at most 6 audit records
// (and OnReject log lines) per window for the whole process, at most one key
// download however many unknown key IDs arrive, no session created, the body
// never read.
func TestUnauthenticatedFloodBounded(t *testing.T) {
	var logMu sync.Mutex
	logLines := 0
	e := setup(t, func(o *Options) {
		o.OnReject = func(*http.Request, error) { logMu.Lock(); logLines++; logMu.Unlock() }
	})
	mem := &memAudit{}
	e.Gate.Audit = mem
	// One window of the audit budget and of the key-download interval (30 s
	// each) for the whole flood, however slow the machine: on a slow runner
	// (GOARCH=386 in CI) the 20000 requests took longer than a window and the
	// budget, then the key download, was granted twice.
	frozen := time.Now()
	stopped := func() time.Time { return frozen }
	e.Gate.SetClock(stopped)
	v, err := entra.NewVerifier(context.Background(), e.issuer.Config(mcpURL), e.issuer.Option(), entra.WithClock(stopped))
	if err != nil {
		t.Fatal(err)
	}
	h := Handler(Options{Gate: e.Gate, Verifier: v, OnReject: func(*http.Request, error) { logMu.Lock(); logLines++; logMu.Unlock() }})
	fetches := e.issuer.KeyFetches()
	for i := 0; i < 20000; i++ {
		var auth string
		switch i % 4 {
		case 1:
			auth = "Bearer " + e.issuer.SignWithKid(e.issuer.AccessClaims(alice), fmt.Sprintf("kid-%d", i))
		case 2:
			auth = "Bearer garbage"
		case 3:
			auth = "Basic x"
		}
		body := &countingReader{}
		req := httptest.NewRequest("POST", "/mcp", body)
		req.RemoteAddr = fmt.Sprintf("[2001:db8:%x:%x::1]:443", i>>16, i&0xffff)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: %d", i, w.Code)
		}
		if w.Header().Get(sessionIDHeader) != "" {
			t.Fatal("session created without a valid token")
		}
		if body.n != 0 {
			t.Fatal("body of an unauthenticated request read")
		}
	}
	if n := len(mem.all()); n > 6 {
		t.Fatalf("%d audit records from unauthenticated requests", n)
	}
	if logLines > 6 {
		t.Fatalf("%d log lines from unauthenticated requests", logLines)
	}
	if d := e.issuer.KeyFetches() - fetches; d > 1 {
		t.Fatalf("%d key downloads caused by unauthenticated requests", d)
	}
}

type countingReader struct{ n int }

func (c *countingReader) Read(p []byte) (int, error) {
	c.n++
	return 0, io.EOF
}

// A verified person without the sign-in role (403) is not signed in: the
// refusals are audited with the person, but within the budget for
// unauthenticated requests (and their log lines too), and they count in the
// per-source limiter.
func TestForbiddenBudgeted(t *testing.T) {
	var logMu sync.Mutex
	logLines := 0
	e := setup(t, func(o *Options) {
		o.OnReject = func(*http.Request, error) { logMu.Lock(); logLines++; logMu.Unlock() }
	})
	mem := &memAudit{}
	e.Gate.Audit = mem
	tok := "Bearer " + e.issuer.AccessToken(outsider)
	codes := map[int]int{}
	for i := 0; i < 100; i++ {
		req, _ := http.NewRequest("POST", e.url, strings.NewReader(`{}`))
		req.Header.Set("Authorization", tok)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		codes[resp.StatusCode]++
		if resp.StatusCode == http.StatusForbidden && strings.TrimSpace(string(body)) != "forbidden" {
			t.Fatalf("request %d: body %q", i, body)
		}
	}
	if codes[http.StatusForbidden] != rejectMax || codes[http.StatusTooManyRequests] != 100-rejectMax {
		t.Fatalf("status codes %v, want %d × 403, then 429", codes, rejectMax)
	}
	named, all := 0, mem.all()
	for _, ev := range all {
		if ev.Code == "not_allowed" && ev.Principal == outsider.OID && ev.PrincipalName == outsider.Name {
			named++
		}
	}
	if named == 0 || len(all) > 6 {
		t.Fatalf("%d records (%d naming the person), want at most 6", len(all), named)
	}
	if logLines > 6 {
		t.Fatalf("%d log lines", logLines)
	}
}

// A POST without a session id that does not create a session (not an
// initialize, or a broken one) closes none of the person's sessions.
func TestSessionCapOnlyOnCreation(t *testing.T) {
	e := setup(t, nil)
	var sessions []*mcp.ClientSession
	for i := 0; i < maxSessionsPerPerson; i++ {
		sessions = append(sessions, e.session(t, alice))
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
		`not json`,
	} {
		req, _ := http.NewRequest("POST", e.url, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+e.issuer.AccessToken(alice))
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if id := resp.Header.Get(sessionIDHeader); id != "" {
			t.Fatalf("%s created a session", body)
		}
	}
	for i, cs := range sessions {
		if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_targets", Arguments: map[string]any{}}); err != nil {
			t.Fatalf("session %d closed by a request that created none: %v", i, err)
		}
	}
}

// Concurrent initializes of one person never leave more than the cap usable.
func TestSessionCapConcurrent(t *testing.T) {
	e := setup(t, nil)
	var (
		mu       sync.Mutex
		sessions []*mcp.ClientSession
		wg       sync.WaitGroup
	)
	for i := 0; i < 3*maxSessionsPerPerson; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if cs, err := e.connect(t, e.agentFor(alice)); err == nil {
				mu.Lock()
				sessions = append(sessions, cs)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	usable := 0
	for _, cs := range sessions {
		if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_targets", Arguments: map[string]any{}}); err == nil {
			usable++
		}
		cs.Close()
	}
	if usable == 0 || usable > maxSessionsPerPerson {
		t.Fatalf("%d of %d sessions usable, cap %d", usable, len(sessions), maxSessionsPerPerson)
	}
}
