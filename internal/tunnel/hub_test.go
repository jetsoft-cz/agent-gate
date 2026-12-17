package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
)

const gateURL = "https://gate.test"

type hubEnv struct {
	h        *Hub
	srv      *httptest.Server
	identity ed25519.PrivateKey
}

func newHub(t *testing.T, lim Limits) *hubEnv {
	t.Helper()
	h := New(Options{GateURL: gateURL, Limits: lim, Logf: func(string, ...any) {}})
	srv := httptest.NewServer(h)
	t.Cleanup(func() { h.Close(); srv.Close() })
	_, id, _ := ed25519.GenerateKey(rand.Reader)
	h.SetIdentity(id)
	return &hubEnv{h: h, srv: srv, identity: id}
}

type fakeRunner struct {
	key      ed25519.PrivateKey
	pub      ed25519.PublicKey
	instance string
}

func newFakeRunner() *fakeRunner {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	return &fakeRunner{key: key, pub: pub, instance: "i-" + proto.RunnerID(pub)}
}

func (r *fakeRunner) id() string { return proto.RunnerID(r.pub) }

func (e *hubEnv) approve(rs ...*fakeRunner) {
	m := map[string]config.Runner{}
	for i, r := range rs {
		m[string(rune('a'+i))+"-site"] = config.Runner{PublicKey: proto.FormatKey(r.pub)}
	}
	e.h.SetRunners(m)
}

// conn is a handshaken connection of a fake runner.
type conn struct {
	ws               *websocket.Conn
	gateNonce, nonce []byte
	first            *proto.Msg // the gate's first answer (welcome or proof)
	closeCode        int
}

// connect does the handshake; mutate may spoil the hello.
func (e *hubEnv) connect(t *testing.T, r *fakeRunner, purpose, openID string, mutate func(*proto.Msg)) *conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path := proto.ControlPath
	if purpose == proto.PurposeStream {
		path = proto.StreamPath
	}
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.srv.URL, "http")+path, &websocket.DialOptions{Subprotocols: []string{proto.Subprotocol}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	ch, err := proto.ReadMsg(ctx, ws, proto.TChallenge)
	if err != nil {
		t.Fatal(err)
	}
	c := &conn{ws: ws, gateNonce: ch.Nonce, nonce: proto.Nonce()}
	var info *proto.Info
	if purpose == proto.PurposeControl {
		info = &proto.Info{Machine: "m", Version: "v", Connections: 2, Destinations: []string{"db.lan:5432"}}
	}
	hello := &proto.Msg{T: proto.THello, V: proto.Version, Purpose: purpose, Key: proto.FormatKey(r.pub), Instance: r.instance,
		Nonce: c.nonce, GateURL: gateURL, OpenID: openID, Info: info}
	hello.Sig = ed25519.Sign(r.key, proto.HelloSigned(purpose, c.gateNonce, c.nonce, r.pub, r.instance, openID, gateURL, info))
	if mutate != nil {
		mutate(hello)
	}
	if err := proto.WriteMsg(ctx, ws, hello); err != nil {
		t.Fatal(err)
	}
	m, err := proto.ReadMsg(ctx, ws, "")
	if err != nil {
		c.closeCode, _ = proto.CloseCode(err)
		return c
	}
	c.first = m
	return c
}

func (e *hubEnv) proofOK(r *fakeRunner, c *conn, purpose, openID string, sig []byte) bool {
	return ed25519.Verify(e.identity.Public().(ed25519.PublicKey), proto.ProofSigned(purpose, r.pub, c.gateNonce, c.nonce, openID, gateURL), sig)
}

// control connects a control connection and reads up to its proof.
func (e *hubEnv) control(t *testing.T, r *fakeRunner) *conn {
	t.Helper()
	c := e.connect(t, r, proto.PurposeControl, "", nil)
	if c.first == nil || c.first.T != proto.TWelcome || !c.first.Ready {
		t.Fatalf("welcome: %+v close %d", c.first, c.closeCode)
	}
	m, err := proto.ReadMsg(context.Background(), c.ws, proto.TProof)
	if err != nil || !e.proofOK(r, c, proto.PurposeControl, "", m.Sig) {
		t.Fatalf("the gate's proof: %+v %v", m, err)
	}
	return c
}

func TestHubUnknownKeyIsPending(t *testing.T) {
	e := newHub(t, Limits{})
	r := newFakeRunner()
	c := e.connect(t, r, proto.PurposeControl, "", nil)
	if c.closeCode != proto.ClosePending {
		t.Fatalf("close %d", c.closeCode)
	}
	p, ok := e.h.PendingByID(r.id())
	if !ok || p.Key != proto.FormatKey(r.pub) || p.Info.Destinations[0] != "db.lan:5432" {
		t.Fatalf("pending %+v", p)
	}
	if !e.h.Dismiss(r.id()) {
		t.Fatal("dismiss")
	}
	if c := e.connect(t, r, proto.PurposeControl, "", nil); c.closeCode != proto.CloseRejected {
		t.Fatalf("a dismissed key is refused, got %d", c.closeCode)
	}
	e.approve(r)
	e.control(t, r)
}

func TestHubRefusesForgedHello(t *testing.T) {
	e := newHub(t, Limits{})
	r := newFakeRunner()
	e.approve(r)
	other := newFakeRunner()
	cases := map[string]func(*proto.Msg){
		"signed by another key": func(m *proto.Msg) {
			m.Sig = ed25519.Sign(other.key, proto.HelloSigned(m.Purpose, nil, m.Nonce, r.pub, m.Instance, "", gateURL, m.Info))
		},
		"another gate URL": func(m *proto.Msg) { m.GateURL = "https://other.test" },
		"info changed":     func(m *proto.Msg) { m.Info.Destinations = append(m.Info.Destinations, "x.lan:1") },
		"short nonce":      func(m *proto.Msg) { m.Nonce = m.Nonce[:8] },
		"bad version":      func(m *proto.Msg) { m.V = 99 },
		"wrong purpose":    func(m *proto.Msg) { m.Purpose = proto.PurposeStream },
	}
	for name, mut := range cases {
		c := e.connect(t, r, proto.PurposeControl, "", mut)
		if c.closeCode != proto.CloseInvalid || c.first != nil {
			t.Errorf("%s: close %d, msg %+v", name, c.closeCode, c.first)
		}
	}
	if len(e.h.Pending()) != 0 {
		t.Fatal("a forged hello must not become pending")
	}
}

// The gate's side of an open: the fake runner answers the open by a stream.
func (e *hubEnv) serveOpen(t *testing.T, r *fakeRunner, ctl *conn, dest net.Conn) (stream *conn, open *proto.Msg) {
	t.Helper()
	m, err := proto.ReadMsg(context.Background(), ctl.ws, proto.TOpen)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(e.identity.Public().(ed25519.PublicKey), proto.OpenSigned(r.pub, ctl.gateNonce, ctl.nonce, m.ID, m.Host, m.Port), m.Sig) {
		t.Fatal("the open is not signed by the gate")
	}
	s := e.connect(t, r, proto.PurposeStream, m.ID, nil)
	if s.first == nil || s.first.T != proto.TProof || !e.proofOK(r, s, proto.PurposeStream, m.ID, s.first.Sig) {
		t.Fatalf("stream proof: %+v close %d", s.first, s.closeCode)
	}
	if dest != nil {
		nc := websocket.NetConn(context.Background(), s.ws, websocket.MessageBinary)
		go func() { io.Copy(nc, dest); nc.Close() }()
		go func() { io.Copy(dest, nc); dest.Close() }()
	}
	return s, m
}

func TestHubOpenAndReplay(t *testing.T) {
	e := newHub(t, Limits{OpenTimeout: time.Second})
	r := newFakeRunner()
	e.approve(r)
	ctl := e.control(t, r)
	type res struct {
		c   net.Conn
		err error
	}
	got := make(chan res, 1)
	go func() {
		c, err := e.h.Dial(context.Background(), "a-site", "db.lan", 5432)
		got <- res{c, err}
	}()
	a, b := net.Pipe()
	_, open := e.serveOpen(t, r, ctl, b)
	rs := <-got
	if rs.err != nil {
		t.Fatal(rs.err)
	}
	go a.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(rs.c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("data through the stream: %q %v", buf, err)
	}
	rs.c.Close()
	// the open id is single use
	if s := e.connect(t, r, proto.PurposeStream, open.ID, nil); s.closeCode != proto.CloseInvalid {
		t.Fatalf("a replayed open id: close %d %+v", s.closeCode, s.first)
	}
	// another runner cannot take an open of this one
	other := newFakeRunner()
	e.approve(r, other)
	go func() {
		c, err := e.h.Dial(context.Background(), "a-site", "db.lan", 5432)
		got <- res{c, err}
	}()
	m, err := proto.ReadMsg(context.Background(), ctl.ws, proto.TOpen)
	if err != nil {
		t.Fatal(err)
	}
	if s := e.connect(t, other, proto.PurposeStream, m.ID, nil); s.closeCode != proto.CloseInvalid {
		t.Fatalf("another runner's stream: close %d", s.closeCode)
	}
	if rs := <-got; rs.err == nil {
		t.Fatal("the open must fail")
	}
}

func TestHubRefusalReachesCaller(t *testing.T) {
	e := newHub(t, Limits{})
	r := newFakeRunner()
	e.approve(r)
	ctl := e.control(t, r)
	errc := make(chan error, 1)
	go func() {
		_, err := e.h.Dial(context.Background(), "a-site", "db.lan", 5432)
		errc <- err
	}()
	m, _ := proto.ReadMsg(context.Background(), ctl.ws, proto.TOpen)
	proto.WriteMsg(context.Background(), ctl.ws, &proto.Msg{T: proto.TRefused, ID: m.ID, Reason: proto.ReasonNotAllowed})
	err := <-errc
	var oe *OpenError
	if !errors.As(err, &oe) || oe.Reason != proto.ReasonNotAllowed {
		t.Fatalf("refusal: %v", err)
	}
	for _, w := range []string{"a-site", "db.lan", "not_allowed"} {
		if strings.Contains(oe.Error(), w) {
			t.Fatalf("the neutral text names %q", w)
		}
	}
	if !strings.Contains(oe.Detail(), "db.lan:5432") || !strings.Contains(oe.Detail(), "a-site") {
		t.Fatalf("detail %q", oe.Detail())
	}
}

func TestHubLimits(t *testing.T) {
	e := newHub(t, Limits{MaxStreams: 2, OpenTimeout: 200 * time.Millisecond})
	r := newFakeRunner()
	e.approve(r)
	e.control(t, r) // the opens are never answered: they wait until the timeout
	var wg sync.WaitGroup
	reasons := make(chan string, 3)
	for range 3 {
		wg.Go(func() {
			_, err := e.h.Dial(context.Background(), "a-site", "db.lan", 5432)
			var oe *OpenError
			errors.As(err, &oe)
			reasons <- oe.Reason
		})
		time.Sleep(20 * time.Millisecond)
	}
	wg.Wait()
	close(reasons)
	n := map[string]int{}
	for r := range reasons {
		n[r]++
	}
	if n[ReasonGateBusy] != 1 || n[ReasonOpenTimeout] != 2 {
		t.Fatalf("reasons %v", n)
	}
	// cancelled by the caller
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.h.Dial(ctx, "a-site", "db.lan", 5432); err == nil || !strings.Contains(err.(*OpenError).Reason, ReasonCancelled) {
		t.Fatalf("cancelled: %v", err)
	}
}

func TestHubPendingBounds(t *testing.T) {
	e := newHub(t, Limits{MaxPending: 2, NewPending: 3, NewPendingWindow: time.Hour})
	rs := []*fakeRunner{newFakeRunner(), newFakeRunner(), newFakeRunner(), newFakeRunner()}
	for _, r := range rs[:3] {
		if c := e.connect(t, r, proto.PurposeControl, "", nil); c.closeCode != proto.ClosePending {
			t.Fatalf("close %d", c.closeCode)
		}
		time.Sleep(2 * time.Millisecond)
	}
	if p := e.h.Pending(); len(p) != 2 || p[0].ID != rs[2].id() || p[1].ID != rs[1].id() {
		t.Fatalf("the oldest goes: %+v", p)
	}
	// the fourth new key within the window is rate limited
	c := e.connect(t, rs[3], proto.PurposeControl, "", nil)
	if c.closeCode != proto.CloseRateLimited {
		t.Fatalf("close %d", c.closeCode)
	}
	// a known pending key is still seen
	if c := e.connect(t, rs[2], proto.PurposeControl, "", nil); c.closeCode != proto.ClosePending {
		t.Fatalf("close %d", c.closeCode)
	}
}

func TestHubFailuresPerSource(t *testing.T) {
	e := newHub(t, Limits{MaxFailures: 3, FailureWindow: time.Hour})
	r := newFakeRunner()
	for range 3 {
		e.connect(t, r, proto.PurposeControl, "", func(m *proto.Msg) { m.Sig[0] ^= 1 })
	}
	// a source over the limit: an unknown key is refused after its hello …
	if c := e.connect(t, newFakeRunner(), proto.PurposeControl, "", nil); c.closeCode != proto.CloseRateLimited {
		t.Fatalf("unknown key from a limited source: close %d", c.closeCode)
	}
	// … an approved runner behind the same address is served (junk from a
	// shared NAT must not keep it out)
	ok := newFakeRunner()
	e.approve(ok)
	e.control(t, ok)
}

// The id is a prefix of the key's hash: a key that is not the approved one
// is refused even under the approved runner's id.
func TestHubComparesTheWholeKey(t *testing.T) {
	e := newHub(t, Limits{})
	r := newFakeRunner()
	e.approve(r)
	if !e.h.isApproved(r.pub) {
		t.Fatal("approved runner")
	}
	e.h.mu.Lock()
	other := newFakeRunner()
	e.h.runners[proto.RunnerID(other.pub)] = e.h.runners[proto.RunnerID(r.pub)] // as if the ids collided
	e.h.mu.Unlock()
	if e.h.isApproved(other.pub) {
		t.Fatal("another key under the same id is approved")
	}
	if c := e.connect(t, other, proto.PurposeControl, "", nil); c.closeCode != proto.CloseInvalid {
		t.Fatalf("another key under the same id: close %d %+v", c.closeCode, c.first)
	}
}

func TestHubSubprotocolRequired(t *testing.T) {
	e := newHub(t, Limits{})
	ws, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(e.srv.URL, "http")+proto.ControlPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	_, _, err = ws.Read(context.Background())
	if code, _ := proto.CloseCode(err); code != proto.CloseProtocol {
		t.Fatalf("close %d (%v)", code, err)
	}
}

// Disabling, removing and replacing close everything at once; locking
// closes the streams and tells the control connections.
func TestHubCloses(t *testing.T) {
	e := newHub(t, Limits{})
	r := newFakeRunner()
	e.approve(r)
	ctl := e.control(t, r)
	got := make(chan net.Conn, 1)
	go func() {
		c, _ := e.h.Dial(context.Background(), "a-site", "db.lan", 5432)
		got <- c
	}()
	a, b := net.Pipe()
	defer a.Close()
	e.serveOpen(t, r, ctl, b)
	sc := <-got
	e.h.Lock()
	sc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := sc.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("lock closes streams: %v", err)
	}
	m, err := proto.ReadMsg(context.Background(), ctl.ws, proto.TGate)
	if err != nil || m.Ready {
		t.Fatalf("lock tells the runner: %+v %v", m, err)
	}
	if st := e.h.Runners()["a-site"]; st.State() != "waitingForGate" {
		t.Fatalf("state %s", st.State())
	}
	e.h.SetIdentity(e.identity)
	if m, err := proto.ReadMsg(context.Background(), ctl.ws, proto.TGate); err != nil || !m.Ready {
		t.Fatalf("unlock tells the runner: %+v %v", m, err)
	}
	// a new instance with the same key replaces the connection set
	r2 := &fakeRunner{key: r.key, pub: r.pub, instance: "other"}
	e.control(t, r2)
	if _, err := proto.ReadMsg(context.Background(), ctl.ws, ""); err == nil {
		t.Fatal("the replaced connection must close")
	} else if code, _ := proto.CloseCode(err); code != proto.CloseReplaced {
		t.Fatalf("close %d", code)
	}
	// removal
	e.h.SetRunners(nil)
	if st := e.h.Runners(); len(st) != 0 {
		t.Fatalf("runners %v", st)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
