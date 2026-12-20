package runner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel/tunneltest"
)

const gateURL = "https://gate.test"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// fakeGate is a gate that does what a test says on the control connection;
// streams get a proof by streamKey.
type fakeGate struct {
	t         *testing.T
	key       ed25519.PrivateKey // the real gate key (in the runner's file)
	streamKey ed25519.PrivateKey
	control   func(c *ctlSide)
	refusals  chan *proto.Msg
	streams   chan net.Conn
}

type ctlSide struct {
	g                *fakeGate
	ws               *websocket.Conn
	gateNonce, nonce []byte
	runner           ed25519.PublicKey
}

func (c *ctlSide) send(m *proto.Msg) { proto.WriteMsg(context.Background(), c.ws, m) }

func (c *ctlSide) proof(key ed25519.PrivateKey) {
	c.send(&proto.Msg{T: proto.TProof, Ready: true, Sig: ed25519.Sign(key, proto.ProofSigned(proto.PurposeControl, c.runner, c.gateNonce, c.nonce, "", gateURL))})
}

func (c *ctlSide) open(key ed25519.PrivateKey, id, host string, port int) {
	c.send(&proto.Msg{T: proto.TOpen, ID: id, Host: host, Port: port, Sig: ed25519.Sign(key, proto.OpenSigned(c.runner, c.gateNonce, c.nonce, id, host, port))})
}

func (g *fakeGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{proto.Subprotocol}})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ctx := context.Background()
	gn := proto.Nonce()
	proto.WriteMsg(ctx, ws, &proto.Msg{T: proto.TChallenge, V: proto.Version, Nonce: gn})
	h, err := proto.ReadMsg(ctx, ws, proto.THello)
	if err != nil {
		return
	}
	pub, _ := proto.ParseKey(h.Key)
	if r.URL.Path == proto.StreamPath {
		proto.WriteMsg(ctx, ws, &proto.Msg{T: proto.TProof, Ready: true, Sig: ed25519.Sign(g.streamKey, proto.ProofSigned(proto.PurposeStream, pub, gn, h.Nonce, h.OpenID, gateURL))})
		done := make(chan struct{})
		g.streams <- &closeConn{Conn: websocket.NetConn(ctx, ws, websocket.MessageBinary), done: done}
		select { // until the test closes it
		case <-done:
		case <-time.After(10 * time.Second):
		}
		return
	}
	proto.WriteMsg(ctx, ws, &proto.Msg{T: proto.TWelcome, RunnerID: proto.RunnerID(pub), Ready: true})
	c := &ctlSide{g: g, ws: ws, gateNonce: gn, nonce: h.Nonce, runner: pub}
	go g.control(c)
	for {
		m, err := proto.ReadMsg(ctx, ws, "")
		if err != nil {
			return
		}
		g.refusals <- m
	}
}

type env struct {
	g     *fakeGate
	r     *Runner
	log   *syncBuf
	dials chan string
	stop  context.CancelFunc // ends Run's ctx (the runner then drains)
	done  chan struct{}     // closed when Run returned
}

func start(t *testing.T, mutate func(*Config), control func(*ctlSide)) *env {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	g := &fakeGate{t: t, key: key, streamKey: key, control: control, refusals: make(chan *proto.Msg, 16), streams: make(chan net.Conn, 16)}
	gw := tunneltest.StartGate(t, "gate.test", g)
	c := Config{GateURL: gateURL, GateKey: proto.FormatKey(key.Public().(ed25519.PublicKey)), Connections: 1,
		Destinations: []string{"echo.lan:7"}}
	if mutate != nil {
		mutate(&c)
	}
	cfg, err := ConfigFromFields(c, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	echo := echoAddr(t)
	e := &env{g: g, log: &syncBuf{}, dials: make(chan string, 16)}
	r, err := New(cfg, Options{RootCAs: gw.Roots, DialGate: gw.Dial, Out: e.log,
		DialDest: func(ctx context.Context, n, a string) (net.Conn, error) {
			e.dials <- a
			var d net.Dialer
			return d.DialContext(ctx, n, echo)
		}})
	if err != nil {
		t.Fatal(err)
	}
	e.r = r
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	e.stop, e.done = cancel, done
	go func() { defer close(done); r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return e
}

func echoAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 1024)
				for {
					n, err := c.Read(b)
					if err != nil {
						return
					}
					c.Write(b[:n])
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func (e *env) refusal(t *testing.T, id string) string {
	t.Helper()
	select {
	case m := <-e.g.refusals:
		if m.T != proto.TRefused || m.ID != id {
			t.Fatalf("unexpected %+v", m)
		}
		return m.Reason
	case <-time.After(5 * time.Second):
		t.Fatal("no refusal")
	}
	return ""
}

func (e *env) noDial(t *testing.T) {
	t.Helper()
	select {
	case a := <-e.dials:
		t.Fatalf("the runner dialed %s", a)
	default:
	}
}

func otherKey() ed25519.PrivateKey {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return k
}

// Nothing is opened before the gate has proven its identity key.
func TestOpenBeforeProofRefused(t *testing.T) {
	e := start(t, nil, func(c *ctlSide) { c.open(c.g.key, "o1", "echo.lan", 7) })
	if r := e.refusal(t, "o1"); r != proto.ReasonNotProven {
		t.Fatalf("reason %q", r)
	}
	e.noDial(t)
}

// An imposter without the gate's key: its proof fails, the runner closes
// the connection, is not connected and opens nothing.
func TestImposterProofRefused(t *testing.T) {
	e := start(t, nil, func(c *ctlSide) {
		c.proof(otherKey())
		c.open(c.g.key, "o1", "echo.lan", 7)
	})
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(e.log.String(), "SECURITY: the gate failed to prove its identity") {
		if time.Now().After(deadline) {
			t.Fatalf("log:\n%s", e.log.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s := e.r.State(); s == StateConnected {
		t.Fatalf("state %s", s)
	}
	e.noDial(t)
}

// An open not signed by the gate key, an id used twice and a destination
// not on the list are refused; a good open is served and logged.
func TestOpenChecks(t *testing.T) {
	e := start(t, nil, func(c *ctlSide) {
		c.proof(c.g.key)
		c.open(otherKey(), "bad", "echo.lan", 7)
		c.open(c.g.key, "nope", "db.lan", 5432)
		c.open(c.g.key, "o1", "ECHO.lan", 7) // the host compares case-insensitively
	})
	got := map[string]string{}
	for range 2 {
		select {
		case m := <-e.g.refusals:
			got[m.ID] = m.Reason
		case <-time.After(5 * time.Second):
			t.Fatal("no refusal")
		}
	}
	if got["bad"] != proto.ReasonBadSignature || got["nope"] != proto.ReasonNotAllowed {
		t.Fatalf("refusals %v", got)
	}
	nc := <-e.g.streams
	nc.Write([]byte("hi"))
	b := make([]byte, 2)
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := nc.Read(b); err != nil || string(b) != "hi" {
		t.Fatalf("echo %q %v", b, err)
	}
	nc.Close()
	if a := <-e.dials; a != "ECHO.lan:7" {
		t.Fatalf("dialed %s", a)
	}
	for _, want := range []string{"refused echo.lan:7: SECURITY: the open is not signed", "refused db.lan:5432: not on the destination list", "open ECHO.lan:7"} {
		if !strings.Contains(e.log.String(), want) {
			t.Fatalf("log lacks %q:\n%s", want, e.log.String())
		}
	}
}

func TestOpenReplayRefused(t *testing.T) {
	var ctl *ctlSide
	ready := make(chan struct{})
	e := start(t, nil, func(c *ctlSide) {
		ctl = c
		c.proof(c.g.key)
		c.open(c.g.key, "o1", "echo.lan", 7)
		close(ready)
	})
	<-ready
	nc := <-e.g.streams
	defer nc.Close()
	ctl.open(ctl.g.key, "o1", "echo.lan", 7)
	if r := e.refusal(t, "o1"); r != proto.ReasonBadSignature {
		t.Fatalf("replayed open: %q", r)
	}
}

// A stream whose proof fails passes nothing: the destination connection is
// closed and the open refused.
func TestStreamImposterRefused(t *testing.T) {
	e := start(t, nil, func(c *ctlSide) {
		c.g.streamKey = otherKey()
		c.proof(c.g.key)
		c.open(c.g.key, "o1", "echo.lan", 7)
	})
	if r := e.refusal(t, "o1"); r != proto.ReasonStream {
		t.Fatalf("reason %q", r)
	}
	if !strings.Contains(e.log.String(), "identity proof on the stream does not verify") {
		t.Fatalf("log:\n%s", e.log.String())
	}
}

func TestMaxStreams(t *testing.T) {
	e := start(t, func(c *Config) { c.MaxStreams = 1 }, func(c *ctlSide) {
		c.proof(c.g.key)
		c.open(c.g.key, "o1", "echo.lan", 7)
		time.Sleep(200 * time.Millisecond)
		c.open(c.g.key, "o2", "echo.lan", 7)
	})
	nc := <-e.g.streams
	defer nc.Close()
	if r := e.refusal(t, "o2"); r != proto.ReasonBusy {
		t.Fatalf("reason %q", r)
	}
}

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	key := proto.FormatKey(otherKey().Public().(ed25519.PublicKey))
	write := func(s string) string {
		p := filepath.Join(dir, "runner.toml")
		os.WriteFile(p, []byte(s), 0o600)
		return p
	}
	good := "gate_url = \"https://gate.example.com/\"\ngate_key = \"" + key + "\"\ndestinations = [\"10.0.0.5:22\", \"nas.lan:443\", \"[fd00::1]:22\"]\n"
	c, err := LoadConfig(write(good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Connections != 2 || c.GateURLNormalized() != "https://gate.example.com" || !c.Allowed("NAS.lan", 443) || c.Allowed("nas.lan", 22) || !c.Allowed("fd00::1", 22) {
		t.Fatalf("config %+v", c)
	}
	if c.KeyFile != filepath.Join(dir, "runner.key") {
		t.Fatalf("key file %s", c.KeyFile)
	}
	for name, bad := range map[string]string{
		"plain http":   strings.Replace(good, "https://", "http://", 1),
		"wildcard":     strings.Replace(good, "nas.lan:443", "*.lan:443", 1),
		"no port":      strings.Replace(good, "nas.lan:443", "nas.lan", 1),
		"bad key":      strings.Replace(good, key, "ed25519:AAAA", 1),
		"unknown key":  good + "insecure = true\n",
		"connections":  good + "connections = 17\n",
		"idle timeout": good + "idle_timeout = \"1s\"\n",
	} {
		if _, err := LoadConfig(write(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k", "runner.key")
	k1, created, err := LoadOrCreateKey(p)
	if err != nil || !created {
		t.Fatal(err)
	}
	k2, created, err := LoadOrCreateKey(p)
	if err != nil || created || !k1.Equal(k2) {
		t.Fatal("the key must be read back")
	}
}

type closeConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *closeConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// waitLog waits until the runner's log contains want.
func (e *env) waitLog(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(e.log.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("log lacks %q:\n%s", want, e.log.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A stopping runner lets an open connection finish (it still passes bytes),
// refuses new opens with "stopping", and stops once the connection ends.
func TestStopDrainsOpenConnections(t *testing.T) {
	var ctl *ctlSide
	ready := make(chan struct{})
	e := start(t, nil, func(c *ctlSide) {
		ctl = c
		c.proof(c.g.key)
		c.open(c.g.key, "o1", "echo.lan", 7)
		close(ready)
	})
	<-ready
	nc := <-e.g.streams
	e.stop()
	e.waitLog(t, "stopping: waiting up to 15s for 1 open connection(s)")

	ctl.open(ctl.g.key, "o2", "echo.lan", 7)
	if r := e.refusal(t, "o2"); r != proto.ReasonStopping {
		t.Fatalf("open while stopping: %q", r)
	}
	nc.Write([]byte("hi"))
	b := make([]byte, 2)
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := nc.Read(b); err != nil || string(b) != "hi" {
		t.Fatalf("echo while stopping %q %v", b, err)
	}
	select {
	case <-e.done:
		t.Fatal("the runner stopped with a connection still open")
	default:
	}
	nc.Close()
	select {
	case <-e.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the runner did not stop after the connection ended")
	}
	if !strings.Contains(e.log.String(), "stopping: open connections finished") {
		t.Fatalf("log:\n%s", e.log.String())
	}
}

// After DrainTimeout the remaining connections are closed.
func TestStopDrainTimeout(t *testing.T) {
	e := start(t, func(c *Config) { c.DrainTimeout = duration{200 * time.Millisecond} }, func(c *ctlSide) {
		c.proof(c.g.key)
		c.open(c.g.key, "o1", "echo.lan", 7)
	})
	nc := <-e.g.streams
	defer nc.Close()
	start := time.Now()
	e.stop()
	select {
	case <-e.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the runner did not stop after the drain timeout")
	}
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("stopped after %s, before the drain timeout", d)
	}
	if !strings.Contains(e.log.String(), "still open after 200ms – closing them") {
		t.Fatalf("log:\n%s", e.log.String())
	}
}

// Without open connections a runner stops at once.
func TestStopWithoutConnections(t *testing.T) {
	e := start(t, nil, func(c *ctlSide) { c.proof(c.g.key) })
	e.waitLog(t, "starting")
	start := time.Now()
	e.stop()
	<-e.done
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s", d)
	}
	if !strings.Contains(e.log.String(), "stopping: no open connections") {
		t.Fatalf("log:\n%s", e.log.String())
	}
}
