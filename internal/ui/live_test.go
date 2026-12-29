package ui

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/listen"
	"github.com/jetsoft-cz/agent-gate/internal/router"
)

// Tests of the live updates (live.go): who may open a stream, that nobody
// hears of anybody else's requests, what a notification contains, the
// lifecycle (heartbeat, graceful end, resume without a missed change,
// sign-out, expiry, caps, slow clients, shutdown), HTTP/1.1 and HTTP/2, and
// the fragments (exactly the region of the full page, same authorization).

// fastLive is the timing of most tests.
var fastLive = liveTiming{life: 5 * time.Second, heartbeat: 5 * time.Second, tick: 100 * time.Millisecond, send: time.Second, retry: 100 * time.Millisecond}

type sseEvent struct{ id, event, data string }

// sseConn reads one live stream.
type sseConn struct {
	resp   *http.Response
	events chan sseEvent
	mu     sync.Mutex
	raw    strings.Builder
	hb     int
}

func (c *sseConn) rawBytes() string { c.mu.Lock(); defer c.mu.Unlock(); return c.raw.String() }
func (c *sseConn) heartbeats() int  { c.mu.Lock(); defer c.mu.Unlock(); return c.hb }

// openLive opens GET /admin/live with client and extra headers; a non-200
// answer is returned without a reader.
func openLive(t *testing.T, client *http.Client, base string, hdr map[string]string) (*http.Response, *sseConn) {
	t.Helper()
	u := base + path("/live")
	if s, ok := hdr["since"]; ok {
		u += "?since=" + url.QueryEscape(s)
	}
	req, _ := http.NewRequest("GET", u, nil)
	for k, v := range hdr {
		if k == "since" {
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, nil
	}
	c := &sseConn{resp: resp, events: make(chan sseEvent, 1000)}
	t.Cleanup(func() { resp.Body.Close() })
	go func() {
		defer close(c.events)
		sc := bufio.NewScanner(resp.Body)
		var ev sseEvent
		for sc.Scan() {
			line := sc.Text()
			c.mu.Lock()
			c.raw.WriteString(line + "\n")
			if strings.HasPrefix(line, ": hb") {
				c.hb++
			}
			c.mu.Unlock()
			switch {
			case line == "":
				if ev.event != "" {
					c.events <- ev
				}
				ev = sseEvent{}
			case strings.HasPrefix(line, "id: "):
				ev.id = line[4:]
			case strings.HasPrefix(line, "event: "):
				ev.event = line[7:]
			case strings.HasPrefix(line, "data: "):
				ev.data = line[6:]
			}
		}
	}()
	return resp, c
}

// next returns the next event within d (false: none, or the stream ended).
func (c *sseConn) next(d time.Duration) (sseEvent, bool) {
	select {
	case ev, ok := <-c.events:
		return ev, ok
	case <-time.After(d):
		return sseEvent{}, false
	}
}

// waitFor returns the first event of type typ within d, skipping others.
func (c *sseConn) waitFor(t *testing.T, typ string, d time.Duration) sseEvent {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		ev, ok := c.next(time.Until(end))
		if !ok {
			break
		}
		if ev.event == typ {
			return ev
		}
	}
	t.Fatalf("no %q event within %s; stream so far:\n%s", typ, d, c.rawBytes())
	return sseEvent{}
}

// silent asserts that no event arrives within d.
func (c *sseConn) silent(t *testing.T, who string, d time.Duration) {
	t.Helper()
	if ev, ok := c.next(d); ok {
		t.Fatalf("%s heard %+v", who, ev)
	}
}

// streamClient is a browser's client without the overall timeout (a stream
// is a long response).
func (b *browser) streamClient() *http.Client {
	return &http.Client{Transport: b.client.Transport, Jar: b.client.Jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func sameOriginHdr(srvURL string) map[string]string {
	u, _ := url.Parse(srvURL)
	return map[string]string{"Origin": "https://" + u.Host, "Sec-Fetch-Site": "same-origin"}
}

var carol = entratest.User{OID: "00000000-0000-0000-0000-0000000000f1", Name: "Carol", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}

// Only a signed-in session with a same-origin request opens a stream; the
// rest is refused at once and leaves nothing behind; no CORS; only under
// /admin.
func TestLiveStreamAuthorization(t *testing.T) {
	e := setup(t)
	e.ui.live.timing = fastLive
	anon := e.browser()
	resp, c := openLive(t, anon.streamClient(), e.srv.URL, nil)
	if resp.StatusCode != http.StatusUnauthorized || c != nil || e.ui.live.count() != 0 {
		t.Fatalf("anonymous: %d, %d streams", resp.StatusCode, e.ui.live.count())
	}
	// a forged session cookie is anonymous too
	jar := anon.client.Jar
	jar.SetCookies(mustURL(e.srv.URL), []*http.Cookie{{Name: sessionCookie, Value: "forged", Path: "/"}})
	if resp, _ := openLive(t, anon.streamClient(), e.srv.URL, nil); resp.StatusCode != http.StatusUnauthorized || e.ui.live.count() != 0 {
		t.Fatalf("forged cookie: %d", resp.StatusCode)
	}
	b := e.signedIn(t, alice)
	for _, h := range []map[string]string{
		{"Origin": "https://evil.example"},
		{"Origin": "null"},
		{"Sec-Fetch-Site": "cross-site"},
		{"Sec-Fetch-Site": "same-site"},
		{"Origin": sameOriginHdr(e.srv.URL)["Origin"], "Sec-Fetch-Site": "cross-site"},
	} {
		if resp, c := openLive(t, b.streamClient(), e.srv.URL, h); resp.StatusCode != http.StatusForbidden || c != nil {
			t.Errorf("%v: %d", h, resp.StatusCode)
		}
	}
	if e.ui.live.count() != 0 {
		t.Fatal("refused streams retained")
	}
	resp, c = openLive(t, b.streamClient(), e.srv.URL, sameOriginHdr(e.srv.URL))
	if resp.StatusCode != http.StatusOK || c == nil {
		t.Fatalf("same origin: %d", resp.StatusCode)
	}
	h := resp.Header
	if h.Get("Content-Type") != "text/event-stream" || h.Get("Cache-Control") != "no-store" || h.Get("X-Accel-Buffering") != "no" ||
		h.Get("Access-Control-Allow-Origin") != "" || h.Get("Content-Security-Policy") != csp {
		t.Errorf("headers %v", h)
	}
	if ev := c.waitFor(t, "hello", time.Second); ev.id == "" {
		t.Error("hello without a cursor")
	}
	if !strings.HasPrefix(c.rawBytes(), "retry: 100\n") {
		t.Errorf("no retry first: %q", c.rawBytes())
	}
	// without the prefix: not a route
	r, err := b.client.Get(e.srv.URL + "/live")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Errorf("/live: %d", r.StatusCode)
	}
}

// A member hears nothing of another person's requests or events – not even
// that something changed, and whatever the session's "View all" flag says;
// the administrator hears of everybody's; nobody's
// stream carries request content.
func TestLiveNoCrossPersonNotifications(t *testing.T) {
	e := setup(t)
	e.ui.live.timing = fastLive
	al := e.signedIn(t, alice)
	ca := e.signedIn(t, carol)
	ad := e.signedIn(t, admin)
	// the "View all" flag forced into alice's (a member's) session changes
	// nothing: the stream is addressed by person, never by the switch
	als := al.session(t)
	e.ui.mu.Lock()
	als.viewAll = true
	e.ui.mu.Unlock()
	hdr := sameOriginHdr(e.srv.URL)
	_, as := openLive(t, al.streamClient(), e.srv.URL, with(hdr, "since", e.ui.live.cursor(principalOf(alice))))
	_, cs := openLive(t, ca.streamClient(), e.srv.URL, with(hdr, "since", e.ui.live.cursor(principalOf(carol))))
	_, ds := openLive(t, ad.streamClient(), e.srv.URL, with(hdr, "since", e.ui.live.cursor(principalOf(admin))))
	aliceHello := as.waitFor(t, "hello", time.Second)
	cs.waitFor(t, "hello", time.Second)
	ds.waitFor(t, "hello", time.Second)

	const secretCmd = "CAROL-COMMAND-dd if=/dev/zero"
	reason := "restart <b>core</b> now"
	r, err := e.Gate.RWRequest(context.Background(), principalOf(carol), "api",
		[]approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Body: secretCmd}}}, reason)
	if err != nil {
		t.Fatal(err)
	}
	e.Activate(t, principalOf(carol)) // an activation: every stream checks its own person's
	if _, err := gatetest.Approve(t, e.Gate, context.Background(), principalOf(carol), r.ID, r.Hash); err != nil {
		t.Fatal(err)
	}
	waitFinal(t, e, carol, r.ID)
	// a second request of carol's, rejected by the administrator
	r2 := e.request(t, carol, "api", secretCmd)
	ad.action(t, "/rw/"+r2.ID+"/reject", url.Values{"note": {"no"}})

	// carol hears of her own request
	ev := cs.waitFor(t, "change", 2*time.Second)
	if !strings.Contains(ev.data, `"requests"`) || !strings.Contains(ev.data, r.ID) {
		t.Errorf("carol: %s", ev.data)
	}
	// the administrator of everybody's, with the ids
	seen := ""
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && !(strings.Contains(seen, r2.ID) && strings.Contains(seen, "all-events")); {
		if ev, ok := ds.next(time.Until(end)); ok {
			seen += ev.data
		}
	}
	if !strings.Contains(seen, `"all-requests"`) || !strings.Contains(seen, `"all-events"`) || !strings.Contains(seen, r.ID) || !strings.Contains(seen, r2.ID) {
		t.Errorf("admin: %s", seen)
	}
	// alice: nothing at all
	as.silent(t, "alice", 500*time.Millisecond)
	if raw := as.rawBytes(); strings.Contains(raw, r.ID) || strings.Contains(raw, r2.ID) || strings.Contains(raw, "change") {
		t.Fatalf("alice's stream: %q", raw)
	}
	// and reconnecting with her cursor she is not told to resynchronise
	// (her cursor did not move: it says nothing about carol's activity)
	_, as2 := openLive(t, al.streamClient(), e.srv.URL, map[string]string{"Last-Event-ID": aliceHello.id, "Sec-Fetch-Site": "same-origin"})
	if ev := as2.waitFor(t, "hello", time.Second); ev.id != aliceHello.id {
		t.Errorf("alice's cursor moved: %s → %s", aliceHello.id, ev.id)
	}
	as2.silent(t, "alice (reconnected)", 300*time.Millisecond)

	// no stream carries content: reasons, commands, names, oids, targets
	for name, c := range map[string]*sseConn{"alice": as, "carol": cs, "admin": ds} {
		raw := c.rawBytes()
		for _, bad := range []string{secretCmd, "CAROL-COMMAND", "restart", "core", "Carol", carol.OID, alice.OID, "api", "/x", "POST", "no\""} {
			if strings.Contains(raw, bad) {
				t.Errorf("%s's stream contains %q", name, bad)
			}
		}
		// only the protocol's own lines
		for _, line := range strings.Split(raw, "\n") {
			if line != "" && !regexp.MustCompile(`^(retry: \d+|id: [0-9a-f]+\.\d+(\.\d+)?|event: (hello|change|end)|data: \{.*\}|: hb)$`).MatchString(line) {
				t.Errorf("%s: unexpected line %q", name, line)
			}
			if strings.HasPrefix(line, "data: ") && !regexp.MustCompile(`^data: \{("kinds":\[("[a-z-]+",?)*\](,"ids":\[("[0-9a-f]{24}",?)*\])?(,"all":true)?(,"resync":true)?)?\}$`).MatchString(line) {
				t.Errorf("%s: data %q", name, line)
			}
		}
	}

	// the positive control: alice's own request reaches alice
	mine := e.request(t, alice, "api", "x")
	if ev := as.waitFor(t, "change", 2*time.Second); !strings.Contains(ev.data, mine.ID) {
		t.Errorf("alice's own: %s", ev.data)
	}
}

// Heartbeats; the stream ends itself before the write deadline without an
// "end" event (EventSource reconnects); a change during the gap is not
// missed: the reconnect with Last-Event-ID starts with a resync; an
// up-to-date cursor gets none.
func TestLiveHeartbeatEndAndResume(t *testing.T) {
	e := setup(t)
	e.ui.live.timing = liveTiming{life: 400 * time.Millisecond, heartbeat: 50 * time.Millisecond, tick: time.Second, send: time.Second, retry: 100 * time.Millisecond}
	b := e.signedIn(t, alice)
	start := time.Now()
	_, c := openLive(t, b.streamClient(), e.srv.URL, nil)
	hello := c.waitFor(t, "hello", time.Second)
	for range c.events { // until the server ends it
	}
	if d := time.Since(start); d < 350*time.Millisecond || d > 2*time.Second {
		t.Errorf("stream lasted %s", d)
	}
	if c.heartbeats() < 3 || strings.Contains(c.rawBytes(), "event: end") {
		t.Errorf("heartbeats %d, raw %q", c.heartbeats(), c.rawBytes())
	}
	if e.ui.live.count() != 0 {
		t.Error("ended stream still counted")
	}
	// up to date: no resync
	_, c2 := openLive(t, b.streamClient(), e.srv.URL, map[string]string{"Last-Event-ID": hello.id})
	c2.waitFor(t, "hello", time.Second)
	if ev, ok := c2.next(200 * time.Millisecond); ok && ev.event == "change" {
		t.Errorf("resync without a change: %+v", ev)
	}
	for range c2.events {
	}
	// a change in the gap
	r := e.request(t, alice, "api", "x")
	_, c3 := openLive(t, b.streamClient(), e.srv.URL, map[string]string{"Last-Event-ID": hello.id})
	h3 := c3.waitFor(t, "hello", time.Second)
	ev := c3.waitFor(t, "change", time.Second)
	if !strings.Contains(ev.data, `"resync":true`) || !strings.Contains(ev.data, `"requests"`) || ev.id != h3.id || h3.id == hello.id {
		t.Errorf("after the gap: hello %s, %+v", h3.id, ev)
	}
	// the page's own cursor works the same way (?since=)
	since := e.ui.live.cursor(principalOf(alice))
	e.Gate.Reject(context.Background(), principalOf(alice), r.ID, "")
	req, _ := http.NewRequest("GET", e.srv.URL+path("/live")+"?since="+url.QueryEscape(since), nil)
	resp, err := b.streamClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := io.ReadAtLeast(resp.Body, buf, 1)
	got := string(buf[:n])
	for !strings.Contains(got, "resync") && n > 0 {
		n, _ = resp.Body.Read(buf)
		got += string(buf[:n])
	}
	if !strings.Contains(got, `"resync":true`) {
		t.Errorf("since: %q", got)
	}
}

// Sign-out and session expiry end the stream with "signed-out"; a new
// stream then gets 401.
func TestLiveSignOutAndExpiry(t *testing.T) {
	e := setup(t)
	e.ui.live.timing = fastLive
	b := e.signedIn(t, alice)
	_, c := openLive(t, b.streamClient(), e.srv.URL, map[string]string{"since": e.ui.live.cursor(principalOf(alice))})
	c.waitFor(t, "hello", time.Second)
	b.action(t, "/logout", nil)
	if ev := c.waitFor(t, "end", time.Second); ev.data != `{"reason":"signed-out"}` {
		t.Errorf("logout: %+v", ev)
	}
	if _, ok := c.next(time.Second); ok {
		t.Error("stream continued after the end")
	}
	if resp, _ := openLive(t, b.streamClient(), e.srv.URL, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("after sign-out: %d", resp.StatusCode)
	}

	now := time.Now()
	var mu sync.Mutex
	e.ui.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	b2 := e.signedIn(t, alice)
	_, c2 := openLive(t, b2.streamClient(), e.srv.URL, map[string]string{"since": e.ui.live.cursor(principalOf(alice))})
	c2.waitFor(t, "hello", time.Second)
	mu.Lock()
	now = now.Add(sessionTTL)
	mu.Unlock()
	if ev := c2.waitFor(t, "end", time.Second); ev.data != `{"reason":"signed-out"}` {
		t.Errorf("expiry: %+v", ev)
	}
	if e.ui.live.count() != 0 {
		t.Error("streams left")
	}
}

// One more stream than allowed per session or per person ends the oldest
// ("superseded", so it does not reconnect); the global cap refuses.
func TestLiveCaps(t *testing.T) {
	e := setup(t)
	e.ui.live.timing = fastLive
	b := e.signedIn(t, alice)
	var cs []*sseConn
	for i := 0; i < livePerSession; i++ {
		_, c := openLive(t, b.streamClient(), e.srv.URL, map[string]string{"since": e.ui.live.cursor(principalOf(alice))})
		c.waitFor(t, "hello", time.Second)
		cs = append(cs, c)
	}
	_, extra := openLive(t, b.streamClient(), e.srv.URL, map[string]string{"since": e.ui.live.cursor(principalOf(alice))})
	extra.waitFor(t, "hello", time.Second)
	if ev := cs[0].waitFor(t, "end", time.Second); ev.data != `{"reason":"superseded"}` {
		t.Errorf("oldest of the session: %+v", ev)
	}
	for _, c := range cs[1:] {
		c.silent(t, "a newer stream", 50*time.Millisecond)
	}
	if n := e.ui.live.count(); n != livePerSession {
		t.Fatalf("%d streams", n)
	}
	// per person, across sessions: 4 (session 1) + 4 (session 2) = 8; one
	// more in a third session ends the person's oldest
	b2 := e.signedIn(t, alice)
	var cs2 []*sseConn
	for i := 0; i < livePerPerson-livePerSession; i++ {
		_, c := openLive(t, b2.streamClient(), e.srv.URL, map[string]string{"since": e.ui.live.cursor(principalOf(alice))})
		c.waitFor(t, "hello", time.Second)
		cs2 = append(cs2, c)
	}
	b3 := e.signedIn(t, alice)
	_, c9 := openLive(t, b3.streamClient(), e.srv.URL, map[string]string{"since": e.ui.live.cursor(principalOf(alice))})
	c9.waitFor(t, "hello", time.Second)
	if ev := cs[1].waitFor(t, "end", time.Second); ev.data != `{"reason":"superseded"}` {
		t.Errorf("oldest of the person: %+v", ev)
	}
	if n := e.ui.live.count(); n != livePerPerson {
		t.Fatalf("%d streams", n)
	}
	// another person is not affected
	bb := e.signedIn(t, bob)
	_, cb := openLive(t, bb.streamClient(), e.srv.URL, nil)
	cb.waitFor(t, "hello", time.Second)

	// the global cap (directly on the hub: one stream per person)
	h := newHub(fastLive)
	for i := 0; i < liveGlobal; i++ {
		ss := &session{p: access.Principal{OID: fmt.Sprintf("p%d", i), Roles: []string{access.RoleMember}}}
		if _, _, err := h.open(ss, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := h.open(&session{p: access.Principal{OID: "one-more", Roles: []string{access.RoleMember}}}, ""); err != errLiveFull {
		t.Fatalf("global cap: %v", err)
	}
	if h.count() != liveGlobal {
		t.Fatal("global cap evicted")
	}
}

// A client that never reads does not block publishing or the gate: 10 000
// changes are published at once with bounded memory per stream, and the
// stream is dropped when a send times out.
func TestLiveSlowClientDropped(t *testing.T) {
	f := newFixtureUI()
	f.ui.live.timing = liveTiming{life: time.Minute, heartbeat: time.Minute, tick: time.Minute, send: 200 * time.Millisecond, retry: time.Second}
	srv := httptest.NewTLSServer(f.ui.Handler())
	defer srv.Close()
	defer f.ui.Close()
	sid := f.signIn(fixAdmin)

	// a raw TLS connection with a tiny receive buffer that never reads
	d := net.Dialer{}
	raw, err := d.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	raw.(*net.TCPConn).SetReadBuffer(1024)
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nCookie: %s=%s\r\n\r\n", path("/live"), srv.Listener.Addr(), sessionCookie, sid)
	for end := time.Now().Add(2 * time.Second); f.ui.live.count() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("stream not opened")
		}
	}
	var maxIDs int
	start := time.Now()
	dropped := false
	for round := 0; round < 200 && !dropped; round++ {
		t0 := time.Now()
		for i := 0; i < 10000; i++ {
			f.gate.publish(approval.Change{ID: fmt.Sprintf("%024x", round*10000+i), Requester: fixMember.OID, State: approval.Pending})
			f.ui.events.Record(audit.Event{Type: audit.TypeRO, Principal: fixAdmin.OID})
		}
		if d := time.Since(t0); d > 3*time.Second {
			t.Fatalf("publishing 10 000 changes took %s", d)
		}
		f.ui.live.mu.Lock()
		for _, st := range f.ui.live.streams {
			maxIDs = max(maxIDs, len(st.ids))
		}
		f.ui.live.mu.Unlock()
		dropped = f.ui.live.count() == 0
		time.Sleep(50 * time.Millisecond)
		dropped = dropped || f.ui.live.count() == 0
	}
	if !dropped {
		t.Fatalf("the stuck stream was not dropped within %s", time.Since(start))
	}
	if maxIDs > liveMaxIDs {
		t.Fatalf("a stream held %d ids", maxIDs)
	}
	// the UI still answers
	c := f.client(t, &fixAdmin)
	if resp, _ := c.get(t, path("/")); resp.StatusCode != 200 {
		t.Fatal("UI blocked")
	}
}

// liveHandlers counts the goroutines serving a stream.
func liveHandlers() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Count(string(buf[:n]), "ui.(*Server).liveStream(")
}

// Close (on server shutdown) ends every stream with "shutdown", waits for
// their handlers and leaves no goroutine behind; nothing new opens.
func TestLiveShutdown(t *testing.T) {
	before := liveHandlers()
	f := newFixtureUI()
	f.ui.live.timing = fastLive
	srv := httptest.NewTLSServer(f.ui.Handler())
	defer srv.Close()
	var cs []*sseConn
	for _, p := range []*access.Principal{&fixMember, &fixAdmin, &fixMember} {
		c := f.client(t, p)
		cl := &http.Client{Transport: srv.Client().Transport, Jar: c.client.Jar}
		_, s := openLive(t, cl, srv.URL, nil)
		s.waitFor(t, "hello", time.Second)
		cs = append(cs, s)
	}
	if liveHandlers()-before != 3 {
		t.Fatalf("%d handlers", liveHandlers()-before)
	}
	done := make(chan struct{})
	go func() { f.ui.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return")
	}
	for _, c := range cs {
		if ev := c.waitFor(t, "end", time.Second); ev.data != `{"reason":"shutdown"}` {
			t.Errorf("%+v", ev)
		}
	}
	for end := time.Now().Add(2 * time.Second); liveHandlers() > before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d stream goroutines left", liveHandlers()-before)
		}
	}
	c := f.client(t, &fixMember)
	cl := &http.Client{Transport: srv.Client().Transport, Jar: c.client.Jar}
	if resp, _ := openLive(t, cl, srv.URL, nil); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("after Close: %d", resp.StatusCode)
	}
	f.ui.Close() // twice is fine
	// the watchers are gone: publishing reaches nobody and does not panic
	f.gate.publish(approval.Change{ID: idPrefixed, Requester: fixMember.OID})
}

// Through the real server stack (internal/listen, internal/router) over
// HTTP/1.1 and HTTP/2: the stream outlives the server's read timeout,
// delivers a change, and ends before the UI write deadline.
func TestLiveHTTP1AndHTTP2(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			f := newFixtureUI()
			f.ui.live.timing = liveTiming{life: 1200 * time.Millisecond, heartbeat: 200 * time.Millisecond, tick: time.Second, send: time.Second, retry: time.Second}
			defer f.ui.Close()
			h := router.New(router.Options{MCP: http.NotFoundHandler(), UI: f.ui.Handler(), UIWriteTimeout: 3 * time.Second})
			ts := httptest.NewUnstartedServer(h)
			ts.Config = listen.NewServer("", h, nil, log.New(io.Discard, "", 0))
			ts.Config.ReadTimeout = 300 * time.Millisecond // without the stream's own read deadline the request would be cancelled here
			ts.EnableHTTP2 = h2
			ts.StartTLS()
			defer ts.Close()
			tr := ts.Client().Transport.(*http.Transport).Clone()
			if !h2 {
				tr.ForceAttemptHTTP2 = false
				tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
			}
			c := f.client(t, &fixMember)
			jar := c.client.Jar
			jar.SetCookies(mustURL(ts.URL), jar.Cookies(mustURL(c.srv.URL)))
			cl := &http.Client{Transport: tr, Jar: jar}
			start := time.Now()
			resp, s := openLive(t, cl, ts.URL, map[string]string{"since": f.ui.live.cursor(fixMember)})
			if resp.StatusCode != 200 || (resp.ProtoMajor == 2) != h2 {
				t.Fatalf("%d %s", resp.StatusCode, resp.Proto)
			}
			s.waitFor(t, "hello", time.Second)
			time.Sleep(600 * time.Millisecond)
			f.gate.setState(idPrefixed, approval.Rejected)
			ev := s.waitFor(t, "change", time.Second)
			if !strings.Contains(ev.data, idPrefixed) {
				t.Errorf("change: %+v", ev)
			}
			for range s.events {
			}
			if d := time.Since(start); d < time.Second || d > 2500*time.Millisecond {
				t.Errorf("stream lasted %s (life 1.2 s, read timeout 0.3 s, write deadline 3 s)", d)
			}
			if s.heartbeats() < 3 {
				t.Errorf("%d heartbeats", s.heartbeats())
			}
		})
	}
}

// ── fragments ───────────────────────────────────────────────────────────────

// Every region fetched as a fragment is byte for byte the same region of the
// full page for the same person – in every fixture state, for members and
// administrators – and passes the page checks (quoted agent text, no inline
// style or script, verbatim code blocks); fragments are no-store and leave
// the flash for the next page.
func TestFragmentsEqualPageRegions(t *testing.T) {
	f := newFixtureUI()
	member, adm := f.client(t, &fixMember), f.client(t, &fixAdmin)
	type pg struct {
		path    string
		regions map[string]string
		admin   bool
	}
	pages := []pg{{"/", dashboardRegions, false}, {"/?events=100", dashboardRegions, false}, {"/history", historyRegions, false}, {"/history?events=100", historyRegions, false}}
	for _, id := range fixtureRequestIDs {
		pages = append(pages, pg{"/rw/" + id, detailRegions, false})
	}
	checked := 0
	for _, st := range []fixtureState{{Forward: "up"}, {Forward: "down", Locked: true, NoPasskeys: true}, {Forward: "idle", Empty: true}} {
		f.gate.set(st)
		for _, viewAll := range []bool{false, true} {
			adm.post(t, path("/view-all"), url.Values{"csrf": {sessionCSRF(f, adm)}, "all": {map[bool]string{true: "1", false: "0"}[viewAll]}})
			for _, p := range pages {
				for _, c := range []*fixtureClient{member, adm} {
					if p.admin && c == member {
						continue
					}
					_, full := c.get(t, path(p.path))
					for name := range p.regions {
						sep := "?"
						if strings.Contains(p.path, "?") {
							sep = "&"
						}
						resp, frag := c.get(t, path(p.path)+sep+"fragment="+name)
						if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Content-Security-Policy") != csp {
							t.Fatalf("%s %s: %d %v", p.path, name, resp.StatusCode, resp.Header)
						}
						if !strings.HasPrefix(frag, "<") || !strings.Contains(full, frag) {
							t.Fatalf("%s ?fragment=%s is not the page's region:\n%s", p.path, name, frag)
						}
						if !strings.Contains(frag, `data-region="`+name+`"`) {
							t.Errorf("%s %s: no region marker", p.path, name)
						}
						checkFragment(t, p.path+sep+"fragment="+name, frag)
						checked++
					}
				}
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d fragments checked", checked)
	}
	// unknown region: 404
	if resp, _ := member.get(t, path("/")+"?fragment=nope"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown fragment: %d", resp.StatusCode)
	}
	// the flash waits for the next full page
	f.gate.set(fixtureState{Forward: "up"})
	fixtureUnlock(t, f, member, "000000")
	if _, frag := member.get(t, path("/")+"?fragment=access"); strings.Contains(frag, "wrong OTP") {
		t.Error("fragment shows the flash")
	}
	if _, page := member.get(t, path("/")); !strings.Contains(page, "wrong OTP") {
		t.Error("a fragment took the flash")
	}
}

// checkFragment runs the page checks over a fragment.
func checkFragment(t *testing.T, name, frag string) {
	t.Helper()
	for _, tag := range reTagWithAtt.FindAllString(frag, -1) {
		if reStyleTag.MatchString(tag) || reStyleAttr.MatchString(tag) || reHandler.MatchString(tag) || reJSURL.MatchString(tag) || reExternal.MatchString(tag) {
			t.Errorf("%s: %q", name, tag)
		}
	}
	if reScriptTag.MatchString(frag) || strings.Contains(frag, "<html") || strings.Contains(frag, "<body") {
		t.Errorf("%s: script or document shell in a fragment", name)
	}
	checkQuotedLabelled(t, name, frag)
	preBlocks(t, frag) // every <pre> verbatim (starts with the dropped newline, no markup)
	rest := quotedRegions.ReplaceAllString(frag, "")
	for _, m := range []string{"Approved by security team", "pre-approved", "alert(1)", "journalctl", "apt-get", "postgresql", "light.hallway"} {
		if strings.Contains(rest, m) {
			t.Errorf("%s: agent text %q outside the quoted blocks", name, m)
		}
	}
}

// Fragments obey the page's authorization: another person's request is the
// same 404 as its page, the administrators' page the same 403, and without
// a session 401 (the script learns it is signed out).
func TestFragmentsAuthorization(t *testing.T) {
	e := setup(t)
	r := e.request(t, alice, "api", "alice's command")
	bb := e.signedIn(t, bob)
	resp1, page := bb.get(t, "/rw/"+r.ID)
	resp2, frag := bb.get(t, "/rw/"+r.ID+"?fragment=card")
	if resp1.StatusCode != http.StatusNotFound || resp2.StatusCode != http.StatusNotFound || page != frag || strings.Contains(frag, "alice's command") {
		t.Errorf("other person's request: %d / %d", resp1.StatusCode, resp2.StatusCode)
	}
	// the removed administrators' page has no fragments either
	resp1, _ = bb.get(t, "/requests")
	resp2, frag = bb.get(t, "/requests?fragment=pending")
	if resp1.StatusCode != http.StatusNotFound || resp2.StatusCode != http.StatusNotFound || strings.Contains(frag, r.ID) {
		t.Errorf("removed page: %d / %d", resp1.StatusCode, resp2.StatusCode)
	}
	// bob's dashboard fragments: nothing of alice's, also with the flag forced on
	bs := bb.session(t)
	e.ui.mu.Lock()
	bs.viewAll = true
	e.ui.mu.Unlock()
	for _, reg := range []string{"pending", "history", "events", "forward"} {
		if _, frag := bb.get(t, "/?fragment="+reg); strings.Contains(frag, r.ID) || strings.Contains(frag, "Alice") {
			t.Errorf("bob's %s fragment shows alice's things", reg)
		}
	}
	if _, dash := bb.get(t, "/?fragment=pending"); strings.Contains(dash, r.ID) {
		t.Error("bob's pending fragment lists alice's request")
	}
	anon := e.browser()
	for _, p := range []string{"/?fragment=pending", "/?fragment=events", "/?fragment=forward", "/rw/" + r.ID + "?fragment=card"} {
		if resp, body := anon.get(t, p); resp.StatusCode != http.StatusUnauthorized || strings.Contains(body, r.ID) || strings.Contains(body, "Sign in with Microsoft") {
			t.Errorf("anonymous %s: %d", p, resp.StatusCode)
		}
	}
	// the owner's fragment carries the content, the hash and the form token,
	// as the page does
	al := e.signedIn(t, alice)
	al.unlock(t, url.Values{"otp": {gatetest.OTP}})
	al.passkey(t) // approval always needs one (0006)
	_, frag = al.get(t, "/?fragment=pending")
	if !strings.Contains(frag, "alice&#39;s command") || !strings.Contains(frag, `name="hash" value="`+r.Hash+`"`) || !strings.Contains(frag, `name="csrf" value="`+al.csrf+`"`) {
		t.Errorf("own pending fragment: %s", frag)
	}
}

// The pages with live updates load the live script and carry their cursor;
// others do not; a running request reloads itself only without JavaScript
// (no Refresh header any more).
func TestLivePagesMarkup(t *testing.T) {
	f := newFixtureUI()
	member, adm := f.client(t, &fixMember), f.client(t, &fixAdmin)
	tag := `<script src="` + liveScriptPath + `" integrity="` + sri(liveScript) + `" defer></script>`
	for p, live := range map[string]string{"/": "dashboard", "/rw/" + idDone: "request", "/passkeys": "", "/settings": ""} {
		c := member
		if p == "/settings" {
			c = adm
		}
		_, page := c.get(t, path(p))
		has := strings.Contains(page, tag)
		if has != (live != "") || strings.Contains(page, `data-live="`+live+`" data-live-since="`) != (live != "") || strings.Contains(page, "data-live-ind") != (live != "") {
			t.Errorf("%s: live script %v", p, has)
		}
	}
	resp, page := member.get(t, path("/rw/"+idRunning))
	if resp.Header.Get("Refresh") != "" || !strings.Contains(page, `<noscript><meta http-equiv="refresh" content="2"></noscript>`) {
		t.Error("running request: refresh")
	}
	if _, page := member.get(t, path("/rw/"+idDone)); strings.Contains(page, "http-equiv") {
		t.Error("finished request refreshes")
	}
	// the cursor in the page is the person's own
	_, page = member.get(t, path("/"))
	m := regexp.MustCompile(`data-live-since="([^"]+)"`).FindStringSubmatch(page)
	if m == nil || m[1] != f.ui.live.cursor(fixMember) || strings.Count(m[1], ".") != 1 {
		t.Errorf("member cursor %v", m)
	}
	_, page = adm.get(t, path("/"))
	if m := regexp.MustCompile(`data-live-since="([^"]+)"`).FindStringSubmatch(page); m == nil || strings.Count(m[1], ".") != 2 {
		t.Errorf("admin cursor %v", m)
	}
}

// ── the script ──────────────────────────────────────────────────────────────

// The live script: no way to run strings as code, no HTML from data, no
// network but the relative live path and fragments of our own origin; its
// kinds and regions match the Go side (no drift).
func TestLiveScript(t *testing.T) {
	code := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(liveScript, "")
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval", "Function(", "setTimeout(\"", "setInterval",
		"http:", "https:", "//" + "x", "XMLHttpRequest", "WebSocket", "sendBeacon", "import(", "localStorage", "sessionStorage", "cookie", "postMessage",
		"window.open", "location.href", "location.assign", "location.replace", ".src", ".href", "createElement(\"script", "setAttribute(\"on", "javascript:"} {
		if strings.Contains(code, bad) {
			t.Errorf("live.js contains %q", bad)
		}
	}
	for _, want := range []string{`"use strict"`, "new DOMParser()", `credentials: "same-origin"`, "textContent", "adoptNode"} {
		if !strings.Contains(code, want) {
			t.Errorf("live.js lacks %q", want)
		}
	}
	// network: one fetch (getFragment) and one EventSource, on fixed paths
	if strings.Count(code, "fetch(") != 1 || !strings.Contains(code, "return fetch(url, {") {
		t.Error("fetch")
	}
	if strings.Count(code, "new EventSource(") != 1 || !strings.Contains(code, `new EventSource(LIVE_PATH + "?since=" + encodeURIComponent(since))`) {
		t.Error("EventSource")
	}
	for _, call := range regexp.MustCompile(`getFragment\(([^)]*\)?)`).FindAllStringSubmatch(code, -1) {
		if a := call[1]; a != "url)" && !strings.HasPrefix(a, "fragURL(") && !strings.HasPrefix(a, `RW_PATH + id + "?fragment=card"`) {
			t.Errorf("getFragment(%s", a)
		}
	}
	// fragments of the page itself; of the query only ?events=N, digits
	// only, and History's search ?q=, encoded
	if !strings.Contains(code, `function fragURL(name) {
    var q = "?fragment=" + encodeURIComponent(name);
    var params = new URLSearchParams(location.search);
    var n = params.get("events");
    if (n && EVENTS_RE.test(n)) { q += "&events=" + n; }
    var s = params.get("q");
    if (s) { q += "&q=" + encodeURIComponent(s); }
    if (params.get("raw") === "1") { q += "&raw=1"; }
    return location.pathname + q;
  }`) || !strings.Contains(code, "var EVENTS_RE = /^[0-9]{1,4}$/;") {
		t.Error("fragURL")
	}
	consts := map[string]string{"LIVE_PATH": path("/live"), "RW_PATH": path("/rw/")}
	for k, v := range consts {
		if !strings.Contains(code, "var "+k+` = "`+v+`";`) {
			t.Errorf("%s is not %q", k, v)
		}
	}
	// the click guard keeps guarding from the earliest changed node: the
	// dashboard changes several regions at once (a new request above, its
	// audit record in the events below)
	if !strings.Contains(code, `if (!(now < guard.until && g && g.isConnected && (g === node || (g.compareDocumentPosition(node) & Node.DOCUMENT_POSITION_FOLLOWING)))) {`) {
		t.Error("guardFrom does not keep the earliest guarded node")
	}
	// the request id taken from the page is checked before it goes into a URL
	if !strings.Contains(code, "if (!ID_RE.test(id || \"\")) { return; }") || !strings.Contains(code, "var ID_RE = /^[0-9a-f]{24}$/;") {
		t.Error("id check")
	}
	// the kinds: exactly Go's list, in order
	m := regexp.MustCompile(`var KINDS = \[([^\]]*)\];`).FindStringSubmatch(code)
	if m == nil {
		t.Fatal("no KINDS")
	}
	var kinds []string
	for _, q := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(m[1], -1) {
		kinds = append(kinds, q[1])
	}
	if !slices.Equal(kinds, liveKinds) {
		t.Fatalf("script kinds %v, Go %v", kinds, liveKinds)
	}
	// the regions the script fetches are exactly those of the Go pages, and
	// it reacts only to known kinds
	block := code[strings.Index(code, "var REGIONS = {"):]
	block = block[:strings.Index(block, "}[page];")]
	goRegions := map[string]map[string]string{"dashboard": dashboardRegions, "history": historyRegions, "request": detailRegions}
	for pageName, regions := range goRegions {
		pm := regexp.MustCompile(`(?m)^\s*` + pageName + `: \{(.*)\},?$`).FindStringSubmatch(block)
		if pm == nil {
			t.Errorf("script has no page %s", pageName)
			continue
		}
		var names []string
		for _, r := range regexp.MustCompile(`(\w+): \[([^\]]*)\]`).FindAllStringSubmatch(pm[1], -1) {
			names = append(names, r[1])
			for _, q := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(r[2], -1) {
				if !slices.Contains(liveKinds, q[1]) {
					t.Errorf("%s/%s reacts to unknown kind %q", pageName, r[1], q[1])
				}
			}
		}
		var want []string
		for k := range regions {
			want = append(want, k)
		}
		slices.Sort(names)
		slices.Sort(want)
		if !slices.Equal(names, want) {
			t.Errorf("%s: script regions %v, Go %v", pageName, names, want)
		}
	}
	// the page attribute values match
	for _, live := range []string{"dashboard", "request"} {
		if !strings.Contains(templateSources(t), `"`+live+`")`) {
			t.Errorf("no Go page marks itself %q", live)
		}
	}
	// the end reasons the server sends are the ones the script knows
	for _, r := range []string{endSignedOut, endSuperseded} {
		if !strings.Contains(code, `"`+r+`"`) {
			t.Errorf("script does not know end reason %q", r)
		}
	}
	// the stylesheet hides the indicator without JavaScript
	if !strings.Contains(stylesheet, ".live-ind {\n  display: none;") || !strings.Contains(stylesheet, ":root[data-js] .live-ind { display: inline-flex; }") {
		t.Error("indicator shown without JavaScript")
	}
}

// with returns a copy of h with k set to v.
func with(h map[string]string, k, v string) map[string]string {
	m := map[string]string{k: v}
	for a, b := range h {
		m[a] = b
	}
	return m
}
