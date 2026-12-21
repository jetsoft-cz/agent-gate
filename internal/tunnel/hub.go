// Package tunnel is the gate's side of its runners (0006 §7): the endpoints
// a runner connects to (proto.ControlPath, proto.StreamPath), the runners
// approved by the policy, the pending ones, the gate's proof of identity and
// the opens that hand an executor a TCP connection inside a runner's
// network.
//
// Ownership. Every connection is served by the HTTP handler that accepted
// it; the goroutines it starts (one writer and one pinger per control
// connection) end before the handler returns. The hub's own context ends
// every connection at Close. A runner that is disabled or removed by a
// policy change, or replaced by a connection set with the same key, has
// every connection closed at once; when the gate locks (Lock: the last
// activation ended) every stream is closed and the control connections
// wait for the next proof.
package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coder/websocket"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
)

// Limits of the hub. Zero fields take the defaults (DefaultLimits).
type Limits struct {
	// MaxStreams bounds the live streams of one runner.
	MaxStreams int
	// MaxPendingOpens bounds the opens of one runner waiting for their
	// stream; MaxOpens those of all runners together.
	MaxPendingOpens int
	MaxOpens        int
	// MaxPending bounds the pending (unknown) runners kept; the one seen
	// least recently goes. PendingTTL drops one not seen for that long.
	MaxPending int
	PendingTTL time.Duration
	// NewPending bounds new pending entries per NewPendingWindow, gate-wide;
	// beyond it a new key is refused as rate limited.
	NewPending       int
	NewPendingWindow time.Duration
	// MaxFailures bounds failed handshakes per source (IPv4 address or IPv6
	// /64) per FailureWindow; beyond it the source gets HTTP 429 before any
	// upgrade.
	MaxFailures   int
	FailureWindow time.Duration
	// MaxHandshakes bounds the connections that have not sent a valid hello
	// yet, gate-wide, MaxHandshakesPerSource those of one source, and
	// MaxHandshakesLimited those of a source over MaxFailures; beyond them a
	// request gets HTTP 503 before any upgrade. Whoever has not proven a key
	// can so hold only these, never the server's connections (review
	// 2026-12-21 A12-1: behind a proxy there is no per-source connection cap).
	MaxHandshakes          int
	MaxHandshakesPerSource int
	MaxHandshakesLimited   int
	// DismissFor is how long a dismissed key is refused.
	DismissFor time.Duration
	// OpenTimeout bounds an open (proto.OpenTimeout).
	OpenTimeout time.Duration
}

// DefaultLimits are the limits of a gate.
var DefaultLimits = Limits{
	MaxStreams: 16, MaxPendingOpens: 16, MaxOpens: 256,
	MaxPending: 32, PendingTTL: time.Hour,
	NewPending: 10, NewPendingWindow: 10 * time.Minute,
	MaxFailures: 30, FailureWindow: 5 * time.Minute,
	MaxHandshakes: 256, MaxHandshakesPerSource: 32, MaxHandshakesLimited: 4,
	DismissFor:  24 * time.Hour,
	OpenTimeout: proto.OpenTimeout,
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	set := func(v *int, def int) {
		if *v <= 0 {
			*v = def
		}
	}
	setD := func(v *time.Duration, def time.Duration) {
		if *v <= 0 {
			*v = def
		}
	}
	set(&l.MaxStreams, d.MaxStreams)
	set(&l.MaxPendingOpens, d.MaxPendingOpens)
	set(&l.MaxOpens, d.MaxOpens)
	set(&l.MaxPending, d.MaxPending)
	setD(&l.PendingTTL, d.PendingTTL)
	set(&l.NewPending, d.NewPending)
	setD(&l.NewPendingWindow, d.NewPendingWindow)
	set(&l.MaxFailures, d.MaxFailures)
	set(&l.MaxHandshakes, d.MaxHandshakes)
	set(&l.MaxHandshakesPerSource, d.MaxHandshakesPerSource)
	set(&l.MaxHandshakesLimited, d.MaxHandshakesLimited)
	setD(&l.FailureWindow, d.FailureWindow)
	setD(&l.DismissFor, d.DismissFor)
	setD(&l.OpenTimeout, d.OpenTimeout)
	return l
}

// Options configures a hub.
type Options struct {
	// GateURL is the gate's public URL; a runner's hello must name it
	// (proto.NormalizeGateURL). Required.
	GateURL string
	// Record writes an audit record about a runner the policy knows or a
	// pending one (connected, disconnected, replaced, new pending). nil:
	// none.
	Record func(audit.Event)
	// Unauth writes a record about a refused handshake within the gate's
	// budget for unauthenticated requests. nil: none.
	Unauth func(audit.Event) ratelimit.Decision
	// Logf is the server log (nil: log.Printf).
	Logf   func(format string, a ...any)
	Now    func() time.Time
	Limits Limits
}

// Hub is the gate's side of its runners. Safe for concurrent use.
type Hub struct {
	opt    Options
	lim    Limits
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // closers started by the hub
	wgMu   sync.Mutex     // orders wg.Go against Close's Wait
	closed bool           // Close has begun waiting (under wgMu)

	mu        sync.Mutex
	identity  ed25519.PrivateKey // nil while nobody is activated
	runners   map[string]*runner // approved, by id
	byName    map[string]string  // name → id
	pending   map[string]*Pending
	dismissed map[string]time.Time
	opens     map[string]*openReq
	failures  *ratelimit.Counter[netip.Prefix]
	shaking   map[netip.Prefix]int // connections before a valid hello, by source
	shakingN  int
	newPend   *ratelimit.Counter[struct{}]
}

// New returns a hub. Close it at shutdown.
func New(opt Options) *Hub {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Logf == nil {
		opt.Logf = log.Printf
	}
	if u, err := proto.NormalizeGateURL(opt.GateURL); err == nil {
		opt.GateURL = u
	}
	h := &Hub{opt: opt, lim: opt.Limits.withDefaults(), runners: map[string]*runner{}, byName: map[string]string{},
		pending: map[string]*Pending{}, dismissed: map[string]time.Time{}, opens: map[string]*openReq{}}
	h.ctx, h.cancel = context.WithCancel(context.Background())
	h.failures = ratelimit.NewCounter[netip.Prefix](h.lim.FailureWindow, 4096, func() time.Time { return h.opt.Now() })
	h.newPend = ratelimit.NewCounter[struct{}](h.lim.NewPendingWindow, 1, func() time.Time { return h.opt.Now() })
	return h
}

// Close ends every connection and waits for the hub's own goroutines.
func (h *Hub) Close() {
	h.cancel()
	h.wgMu.Lock()
	h.closed = true
	h.wgMu.Unlock()
	h.wg.Wait()
}

// goCloser runs f as a closer Close waits for – or, once Close is waiting,
// on its own (a WaitGroup must not grow from zero while Wait runs).
func (h *Hub) goCloser(f func()) {
	h.wgMu.Lock()
	defer h.wgMu.Unlock()
	if h.closed {
		go f()
		return
	}
	h.wg.Go(f)
}

// runner is an approved runner and its connections.
type runner struct {
	id, name string
	key      ed25519.PublicKey
	disabled bool
	instance string // the connection set in use
	info     *proto.Info
	lastSeen time.Time
	since    time.Time // first control connection of the current set
	controls map[*controlConn]struct{}
	streams  map[*streamConn]struct{}
	opens    int // waiting for their stream
	rr       int
}

func (r *runner) killAll(h *Hub, code int, reason string) {
	for cc := range r.controls {
		cc.kill(h, code, reason)
	}
	for sc := range r.streams {
		sc.cancel()
	}
}

// Pending is a runner the gate does not know yet: shown on the Runners
// page for an administrator to approve (or dismiss). Nothing of it is
// policy until approved.
type Pending struct {
	ID        string
	Key       string // proto.FormatKey
	Info      proto.Info
	Source    string
	FirstSeen time.Time
	LastSeen  time.Time
	Attempts  int
}

// ── policy ──────────────────────────────────────────────────────────────────

// SetRunners puts the approved runners of the policy in effect. A runner
// that is removed, disabled or whose key changed has its connections closed
// at once; a pending entry whose key is now approved is dropped.
func (h *Hub) SetRunners(rs map[string]config.Runner) {
	h.mu.Lock()
	defer h.mu.Unlock()
	next := map[string]*runner{}
	byName := map[string]string{}
	for name, cr := range rs {
		key, err := proto.ParseKey(cr.PublicKey)
		if err != nil {
			continue // the policy is validated; defence in depth
		}
		id := proto.RunnerID(key)
		r := h.runners[id]
		if r == nil {
			r = &runner{id: id, key: key, controls: map[*controlConn]struct{}{}, streams: map[*streamConn]struct{}{}}
		}
		r.name = name
		if cr.Disabled && !r.disabled {
			r.killAll(h, proto.CloseDisabled, "disabled")
		}
		r.disabled = cr.Disabled
		next[id] = r
		byName[name] = id
		delete(h.pending, id)
		delete(h.dismissed, id)
	}
	for id, r := range h.runners {
		if _, ok := next[id]; !ok {
			r.killAll(h, proto.CloseRejected, "removed")
		}
	}
	h.runners, h.byName = next, byName
}

// ── identity ────────────────────────────────────────────────────────────────

// SetIdentity makes the gate able to prove itself (the store was opened):
// every control connection still waiting gets its proof now.
func (h *Hub) SetIdentity(priv ed25519.PrivateKey) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.identity = slices.Clone(priv)
	for _, r := range h.runners {
		for cc := range r.controls {
			if !cc.proven {
				cc.prove(h.identity, h.opt.GateURL, r)
			} else {
				cc.send(&proto.Msg{T: proto.TGate, Ready: true})
			}
		}
	}
}

// Lock drops the identity key (the last activation ended): no open can be
// signed any more, every stream is closed, and the control connections are
// told the gate is waiting (they stay up; a proof already given on one
// stays valid for that connection's life – the gate cannot open anything
// without the key anyway).
func (h *Hub) Lock() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.identity == nil {
		return
	}
	clear(h.identity)
	h.identity = nil
	for _, r := range h.runners {
		for sc := range r.streams {
			sc.cancel()
		}
		for cc := range r.controls {
			cc.send(&proto.Msg{T: proto.TGate})
		}
	}
}

// IdentityReady reports whether the gate can prove itself now.
func (h *Hub) IdentityReady() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.identity != nil
}

// ── views ───────────────────────────────────────────────────────────────────

// Status is the state of an approved runner.
type Status struct {
	ID, Name    string
	Disabled    bool
	Connections int // control connections now
	Proven      int // of them, proven by the gate
	Streams     int
	Info        *proto.Info // as reported by the runner (nil: never connected since the start)
	LastSeen    time.Time
	Since       time.Time
}

// State is the runner's state for the Runners page: disabled, offline,
// waitingForGate, connected.
func (s Status) State() string {
	switch {
	case s.Disabled:
		return "disabled"
	case s.Connections == 0:
		return "offline"
	case s.Proven == 0:
		return "waitingForGate"
	}
	return "connected"
}

// Runners returns the state of every approved runner, by name.
func (h *Hub) Runners() map[string]Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]Status{}
	for _, r := range h.runners {
		s := Status{ID: r.id, Name: r.name, Disabled: r.disabled, Connections: len(r.controls), Streams: len(r.streams),
			LastSeen: r.lastSeen, Since: r.since}
		if r.info != nil {
			i := *r.info
			i.Destinations = slices.Clone(r.info.Destinations)
			s.Info = &i
		}
		if h.identity != nil {
			for cc := range r.controls {
				if cc.proven {
					s.Proven++
				}
			}
		}
		out[r.name] = s
	}
	return out
}

// Pending returns the pending runners, most recently seen first.
func (h *Hub) Pending() []Pending {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.prunePendingLocked()
	out := make([]Pending, 0, len(h.pending))
	for _, p := range h.pending {
		c := *p
		c.Info.Destinations = slices.Clone(p.Info.Destinations)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// PendingByID returns one pending runner.
func (h *Hub) PendingByID(id string) (Pending, bool) {
	for _, p := range h.Pending() {
		if p.ID == id {
			return p, true
		}
	}
	return Pending{}, false
}

// Dismiss drops a pending runner and refuses its key for Limits.DismissFor
// (it would otherwise come back with its next attempt).
func (h *Hub) Dismiss(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.pending[id]; !ok {
		return false
	}
	delete(h.pending, id)
	h.dismissed[id] = h.opt.Now().Add(h.lim.DismissFor)
	return true
}

func (h *Hub) prunePendingLocked() {
	now := h.opt.Now()
	for id, p := range h.pending {
		if now.Sub(p.LastSeen) > h.lim.PendingTTL {
			delete(h.pending, id)
		}
	}
	for id, until := range h.dismissed {
		if !now.Before(until) {
			delete(h.dismissed, id)
		}
	}
}

// ── opens ───────────────────────────────────────────────────────────────────

// OpenError is a failed open. Its Error is neutral – it may reach an agent
// (wrapped by an executor's message) and names neither the runner nor why;
// Detail is for the audit log.
type OpenError struct {
	Runner string
	Dest   string
	Reason string
	Err    error
}

func (e *OpenError) Error() string {
	return "the target cannot be reached at the moment (its network connection to the gate is unavailable)"
}

// Detail is the precise reason, for the audit record (no secret: names and
// addresses of the policy, a reason class).
func (e *OpenError) Detail() string {
	s := fmt.Sprintf("via runner %s to %s: %s", e.Runner, e.Dest, e.Reason)
	if e.Err != nil {
		s += " (" + e.Err.Error() + ")"
	}
	return s
}

func (e *OpenError) Unwrap() error { return e.Err }

// Transient reports whether another open may succeed at once: the control
// connection or the stream broke while the open was under way (a restarted
// runner, a dropped proxy connection). exec.IsTransient asks it.
func (e *OpenError) Transient() bool {
	return e.Reason == ReasonConnLost || e.Reason == proto.ReasonStream || e.Reason == proto.ReasonStopping
}

// Reasons of a failed open beyond the runner's (proto.Reason*).
const (
	ReasonGateLocked   = "gate_locked"      // nobody is activated: the open cannot be signed
	ReasonUnknown      = "unknown_runner"   // not in the policy
	ReasonDisabled     = "disabled"         // disabled in the policy
	ReasonOffline      = "offline"          // no control connection
	ReasonWaiting      = "waiting_for_gate" // no proven control connection
	ReasonGateBusy     = "gate_busy"        // the gate's own limits (streams, opens)
	ReasonOpenTimeout  = "open_timeout"     // no stream within the open timeout
	ReasonCancelled    = "cancelled"        // the caller's context ended
	ReasonConnLost     = "connection_lost"  // the control connection ended meanwhile
	ReasonStreamNoAuth = "stream_refused"   // the stream arrived but could not be proven
)

type openReq struct {
	id      string
	r       *runner
	cc      *controlConn
	dest    string
	expires time.Time
	ch      chan *streamConn // exactly one value once taken by a stream (nil: it failed)
	refused chan string      // the runner's refusal
	taken   bool             // a stream took it (under Hub.mu): it sends one value on ch
}

// Dial opens a TCP connection to host:port through the runner named
// runner. Cancelling ctx aborts the open (not the connection it returned:
// the caller closes that). Every failure is an *OpenError.
func (h *Hub) Dial(ctx context.Context, runnerName, host string, port int) (net.Conn, error) {
	dest := proto.FormatDest(host, port)
	fail := func(reason string, err error) error {
		return &OpenError{Runner: runnerName, Dest: dest, Reason: reason, Err: err}
	}
	h.mu.Lock()
	id, ok := h.byName[runnerName]
	r := h.runners[id]
	switch {
	case h.identity == nil:
		h.mu.Unlock()
		return nil, fail(ReasonGateLocked, nil)
	case !ok || r == nil:
		h.mu.Unlock()
		return nil, fail(ReasonUnknown, nil)
	case r.disabled:
		h.mu.Unlock()
		return nil, fail(ReasonDisabled, nil)
	case len(r.controls) == 0:
		h.mu.Unlock()
		return nil, fail(ReasonOffline, nil)
	case len(r.streams)+r.opens >= h.lim.MaxStreams, r.opens >= h.lim.MaxPendingOpens, len(h.opens) >= h.lim.MaxOpens:
		h.mu.Unlock()
		return nil, fail(ReasonGateBusy, nil)
	}
	var ccs []*controlConn
	for cc := range r.controls {
		if cc.proven {
			ccs = append(ccs, cc)
		}
	}
	if len(ccs) == 0 {
		h.mu.Unlock()
		return nil, fail(ReasonWaiting, nil)
	}
	sort.Slice(ccs, func(i, j int) bool { return ccs[i].seq < ccs[j].seq })
	r.rr++
	cc := ccs[r.rr%len(ccs)]
	op := &openReq{id: randomHex(16), r: r, cc: cc, dest: dest, expires: h.opt.Now().Add(h.lim.OpenTimeout),
		ch: make(chan *streamConn, 1), refused: make(chan string, 1)}
	h.opens[op.id] = op
	r.opens++
	sig := ed25519.Sign(h.identity, proto.OpenSigned(r.key, cc.gateNonce, cc.runnerNonce, op.id, host, port))
	cc.send(&proto.Msg{T: proto.TOpen, ID: op.id, Host: host, Port: port, Sig: sig})
	h.mu.Unlock()

	timer := time.NewTimer(h.lim.OpenTimeout)
	defer timer.Stop()
	var reason string
	var cause error
	select {
	case sc := <-op.ch:
		h.finishOpen(op)
		if sc == nil {
			return nil, fail(ReasonStreamNoAuth, nil)
		}
		return sc, nil
	case reason = <-op.refused:
	case <-ctx.Done():
		reason, cause = ReasonCancelled, ctx.Err()
	case <-timer.C:
		reason = ReasonOpenTimeout
	case <-cc.ctx.Done():
		reason = ReasonConnLost
	}
	if h.finishOpen(op) {
		// a stream took the open meanwhile: it sends exactly one value
		if sc := <-op.ch; sc != nil {
			sc.Close()
		}
	}
	return nil, fail(reason, cause)
}

// finishOpen removes op; it reports whether a stream had taken it first.
func (h *Hub) finishOpen(op *openReq) (taken bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	op.r.opens--
	if h.opens[op.id] == op {
		delete(h.opens, op.id)
		return false
	}
	return op.taken
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// ── connections ─────────────────────────────────────────────────────────────

type controlConn struct {
	ws          *websocket.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	out         chan *proto.Msg
	gateNonce   []byte
	runnerNonce []byte
	purpose     string
	seq         uint64
	proven      bool // under Hub.mu
	killOnce    sync.Once
}

// send queues m without blocking; a connection whose queue is full is too
// slow and is closed.
func (cc *controlConn) send(m *proto.Msg) {
	select {
	case cc.out <- m:
	default:
		cc.cancel()
	}
}

// prove sends the gate's proof on cc (hold Hub.mu).
func (cc *controlConn) prove(identity ed25519.PrivateKey, gateURL string, r *runner) {
	sig := ed25519.Sign(identity, proto.ProofSigned(cc.purpose, r.key, cc.gateNonce, cc.runnerNonce, "", gateURL))
	cc.send(&proto.Msg{T: proto.TProof, Sig: sig, Ready: true})
	cc.proven = true
}

// kill closes cc with a close code the runner reads as its state.
func (cc *controlConn) kill(h *Hub, code int, reason string) {
	cc.killOnce.Do(func() {
		h.goCloser(func() {
			cc.ws.Close(websocket.StatusCode(code), reason)
			cc.cancel()
		})
	})
}

type streamConn struct {
	net.Conn
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func (sc *streamConn) Close() error {
	var err error
	sc.once.Do(func() {
		err = sc.Conn.Close()
		sc.cancel()
		close(sc.done)
	})
	return err
}

var connSeq struct {
	sync.Mutex
	n uint64
}

func nextSeq() uint64 {
	connSeq.Lock()
	defer connSeq.Unlock()
	connSeq.n++
	return connSeq.n
}

// ServeHTTP serves proto.ControlPath and proto.StreamPath.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var purpose string
	switch r.URL.Path {
	case proto.ControlPath:
		purpose = proto.PurposeControl
	case proto.StreamPath:
		purpose = proto.PurposeStream
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	src, _ := ratelimit.RemoteAddr(r)
	// A source over the limit of failed handshakes is still let through to
	// the hello (bounded by the server's connection caps and the handshake
	// deadline): an approved runner proves itself there and is served, so
	// that junk requests from the same address (a shared NAT, an office)
	// cannot keep it out. Anybody else is refused after the hello.
	n, left := h.failures.Count(ratelimit.SourceKey(src))
	limited := n >= h.lim.MaxFailures
	done, ok := h.enterHandshake(ratelimit.SourceKey(src), limited)
	if !ok {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(proto.HandshakeTimeout))
		w.Header().Set("Retry-After", "5")
		http.Error(w, "too many connections are waiting for their hello", http.StatusServiceUnavailable)
		return
	}
	defer done() // also called as soon as the hello is checked
	// The server's read and write deadlines of the request would stay on the
	// hijacked connection: a runner's connection lives for hours. The
	// handshake has its own deadline (proto.HandshakeTimeout).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{proto.Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		h.failed(src, "upgrade", err.Error())
		return
	}
	defer ws.CloseNow()
	if ws.Subprotocol() != proto.Subprotocol {
		ws.Close(proto.CloseProtocol, "subprotocol "+proto.Subprotocol+" required")
		h.failed(src, "upgrade", "no subprotocol "+proto.Subprotocol)
		return
	}
	ws.SetReadLimit(proto.MaxControlMessage)
	hs, cancel := context.WithTimeout(h.ctx, proto.HandshakeTimeout)
	defer cancel()
	gateNonce := proto.Nonce()
	if err := proto.WriteMsg(hs, ws, &proto.Msg{T: proto.TChallenge, V: proto.Version, Nonce: gateNonce}); err != nil {
		return
	}
	hello, err := proto.ReadMsg(hs, ws, proto.THello)
	if err != nil {
		h.failed(src, purpose, "hello: "+err.Error())
		ws.Close(proto.CloseProtocol, "hello expected")
		return
	}
	key, err := h.checkHello(purpose, gateNonce, hello)
	done()
	if err != nil {
		h.failed(src, purpose, err.Error())
		ws.Close(proto.CloseInvalid, "invalid hello")
		return
	}
	if limited && !h.isApproved(key) {
		ws.Close(proto.CloseRateLimited, proto.RetryAfterReason(max(left, time.Minute)))
		return
	}
	if purpose == proto.PurposeControl {
		h.serveControl(ws, src, gateNonce, hello, key)
	} else {
		h.serveStream(ws, src, gateNonce, hello, key)
	}
}

// checkHello verifies a hello against the connection's purpose and nonce.
func (h *Hub) checkHello(purpose string, gateNonce []byte, m *proto.Msg) (ed25519.PublicKey, error) {
	if m.V != proto.Version {
		return nil, fmt.Errorf("protocol version %d is not supported (want %d)", m.V, proto.Version)
	}
	if m.Purpose != purpose {
		return nil, errors.New("the purpose does not match the endpoint")
	}
	key, err := proto.ParseKey(m.Key)
	if err != nil {
		return nil, fmt.Errorf("key: %v", err)
	}
	if len(m.Nonce) != proto.NonceSize {
		return nil, errors.New("the runner nonce must be 32 bytes")
	}
	if !printableID(m.Instance, 64) || (purpose == proto.PurposeStream && !printableID(m.OpenID, 64)) {
		return nil, errors.New("malformed instance or open id")
	}
	if purpose == proto.PurposeControl && m.Info == nil {
		return nil, errors.New("a control hello carries the runner's description")
	}
	if err := m.Info.Check(); err != nil {
		return nil, err
	}
	if h.opt.GateURL != "" && m.GateURL != h.opt.GateURL {
		return nil, fmt.Errorf("the hello names another gate (%q)", clip(m.GateURL))
	}
	if !ed25519.Verify(key, proto.HelloSigned(purpose, gateNonce, m.Nonce, key, m.Instance, m.OpenID, m.GateURL, m.Info), m.Sig) {
		return nil, fmt.Errorf("the signature of runner %s does not verify", proto.RunnerID(key))
	}
	return key, nil
}

func printableID(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, r := range s {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) || r == ' ' {
			return false
		}
	}
	return true
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

// failed counts a failed handshake of src and records it within the
// unauthenticated budget.
func (h *Hub) failed(src netip.Addr, what, detail string) {
	if src.IsValid() {
		h.failures.Add(ratelimit.SourceKey(src))
	}
	if h.opt.Unauth != nil {
		s := ""
		if src.IsValid() {
			s = src.String()
		}
		if h.opt.Unauth(audit.Event{Type: audit.TypeDenied, Code: "runner_handshake", Source: s, Message: what + ": " + detail}) == ratelimit.Record {
			h.opt.Logf("runner: refused a %s connection from %s: %s", what, s, detail)
		}
	}
}

func (h *Hub) record(e audit.Event) {
	if h.opt.Record != nil {
		e.Type = audit.TypeRunner
		h.opt.Record(e)
	}
}

func srcString(src netip.Addr) string {
	if src.IsValid() {
		return src.String()
	}
	return ""
}

// isApproved reports whether key is an approved runner's (the whole key, not
// only its id).
func (h *Hub) isApproved(key ed25519.PublicKey) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.runners[proto.RunnerID(key)]
	return r != nil && r.key.Equal(key)
}

// serveControl serves an authenticated control connection until it ends.
func (h *Hub) serveControl(ws *websocket.Conn, src netip.Addr, gateNonce []byte, hello *proto.Msg, key ed25519.PublicKey) {
	id := proto.RunnerID(key)
	now := h.opt.Now()
	h.mu.Lock()
	r := h.runners[id]
	if r == nil {
		code, reason, newEntry := h.pendingLocked(id, key, hello, src, now)
		h.mu.Unlock()
		if newEntry {
			h.record(audit.Event{Code: "pending", Source: srcString(src), Message: fmt.Sprintf(
				"unknown runner %s (machine %q, version %q, %d destinations as reported) is waiting for approval on Settings → Runners",
				id, clip(hello.Info.Machine), clip(hello.Info.Version), len(hello.Info.Destinations))})
		}
		ws.Close(websocket.StatusCode(code), reason)
		return
	}
	if !r.key.Equal(key) {
		// the id is a 64-bit prefix of the key's hash: another key with
		// the same id is not this runner
		h.mu.Unlock()
		h.failed(src, proto.PurposeControl, fmt.Sprintf("runner %s: another key with the same id", id))
		ws.Close(proto.CloseInvalid, "invalid key")
		return
	}
	if r.disabled {
		h.mu.Unlock()
		ws.Close(proto.CloseDisabled, "disabled")
		return
	}
	if r.instance != hello.Instance && len(r.controls) > 0 {
		// one key is one runner: the newer connection set wins
		old := r.instance
		r.killAll(h, proto.CloseReplaced, "replaced")
		r.controls, r.streams = map[*controlConn]struct{}{}, map[*streamConn]struct{}{}
		h.mu.Unlock()
		h.record(audit.Event{Code: "replaced", Source: srcString(src), Message: fmt.Sprintf(
			"runner %s (%s): a new connection set (instance %s) replaced the one in use (instance %s) – two processes with the same key, or a restart", r.name, id, clip(hello.Instance), clip(old))})
		h.mu.Lock()
		if h.runners[id] != r || r.disabled {
			h.mu.Unlock()
			ws.Close(proto.CloseRejected, "changed")
			return
		}
	}
	if len(r.controls) >= proto.MaxConnections {
		h.mu.Unlock()
		ws.Close(proto.CloseRejected, "too many connections")
		return
	}
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	cc := &controlConn{ws: ws, ctx: ctx, cancel: cancel, out: make(chan *proto.Msg, 64), gateNonce: gateNonce, runnerNonce: hello.Nonce,
		purpose: proto.PurposeControl, seq: nextSeq()}
	first := len(r.controls) == 0
	r.controls[cc] = struct{}{}
	r.instance, r.info, r.lastSeen = hello.Instance, hello.Info, now
	if first {
		r.since = now
	}
	name := r.name
	cc.send(&proto.Msg{T: proto.TWelcome, RunnerID: id, Name: name, Ready: h.identity != nil})
	if h.identity != nil {
		cc.prove(h.identity, h.opt.GateURL, r)
	}
	h.mu.Unlock()
	if first {
		h.record(audit.Event{Code: "connected", Source: srcString(src), Message: fmt.Sprintf("runner %s (%s) connected: machine %q, version %q, %d destinations as reported",
			name, id, clip(hello.Info.Machine), clip(hello.Info.Version), len(hello.Info.Destinations))})
	}

	var wg sync.WaitGroup
	wg.Go(func() { cc.writer() })
	wg.Go(func() { pinger(ctx, cancel, ws) })
	h.readControl(cc, r)
	cancel()
	wg.Wait()

	h.mu.Lock()
	delete(r.controls, cc)
	last := len(r.controls) == 0 && h.runners[id] == r
	if last {
		for sc := range r.streams {
			sc.cancel()
		}
	}
	h.mu.Unlock()
	if last {
		h.record(audit.Event{Code: "disconnected", Message: fmt.Sprintf("runner %s (%s): its last connection ended", name, id)})
	}
}

// pendingLocked notes an unknown runner and returns the close code for it.
func (h *Hub) pendingLocked(id string, key ed25519.PublicKey, hello *proto.Msg, src netip.Addr, now time.Time) (code int, reason string, newEntry bool) {
	h.prunePendingLocked()
	if _, ok := h.dismissed[id]; ok {
		return proto.CloseRejected, "dismissed", false
	}
	p := h.pending[id]
	if p == nil {
		if n, left := h.newPend.Count(struct{}{}); n >= h.lim.NewPending {
			return proto.CloseRateLimited, proto.RetryAfterReason(max(left, time.Minute)), false
		}
		h.newPend.Add(struct{}{})
		if len(h.pending) >= h.lim.MaxPending {
			var oldest *Pending
			for _, q := range h.pending {
				if oldest == nil || q.LastSeen.Before(oldest.LastSeen) {
					oldest = q
				}
			}
			delete(h.pending, oldest.ID)
		}
		p = &Pending{ID: id, Key: proto.FormatKey(key), FirstSeen: now}
		h.pending[id] = p
		newEntry = true
	}
	if p.Key != proto.FormatKey(key) {
		// another key with the same id: it does not take this entry over
		return proto.CloseInvalid, "invalid key", false
	}
	p.Info = *hello.Info
	p.Source, p.LastSeen = srcString(src), now
	p.Attempts++
	return proto.ClosePending, "pending", newEntry
}

// writer sends cc's queued messages until cc ends.
func (cc *controlConn) writer() {
	for {
		select {
		case m := <-cc.out:
			wctx, cancel := context.WithTimeout(cc.ctx, 10*time.Second)
			err := proto.WriteMsg(wctx, cc.ws, m)
			cancel()
			if err != nil {
				cc.cancel()
				return
			}
		case <-cc.ctx.Done():
			return
		}
	}
}

// pinger pings every proto.KeepAlive; a missing answer ends the connection.
func pinger(ctx context.Context, cancel context.CancelFunc, ws *websocket.Conn) {
	t := time.NewTicker(proto.KeepAlive)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, pcancel := context.WithTimeout(ctx, proto.PingTimeout)
			err := ws.Ping(pctx)
			pcancel()
			if err != nil {
				cancel()
				return
			}
		}
	}
}

// readControl reads the runner's messages: refusals of opens.
func (h *Hub) readControl(cc *controlConn, r *runner) {
	for {
		m, err := proto.ReadMsg(cc.ctx, cc.ws, "")
		if err != nil {
			return
		}
		h.mu.Lock()
		r.lastSeen = h.opt.Now()
		switch m.T {
		case proto.TRefused:
			if op := h.opens[m.ID]; op != nil && op.r == r {
				delete(h.opens, m.ID)
				reason := m.Reason
				if !printableID(reason, 32) {
					reason = "refused"
				}
				op.refused <- reason // buffered, sent once: the open is removed
			}
			h.mu.Unlock()
		default:
			h.mu.Unlock()
			cc.kill(h, proto.CloseProtocol, "unexpected message")
			return
		}
	}
}

// serveStream matches a stream to its open, proves the gate on it and hands
// it to the waiting caller; it returns when the stream ends.
func (h *Hub) serveStream(ws *websocket.Conn, src netip.Addr, gateNonce []byte, hello *proto.Msg, key ed25519.PublicKey) {
	id := proto.RunnerID(key)
	h.mu.Lock()
	op := h.opens[hello.OpenID]
	if op == nil || op.r.id != id || h.runners[id] != op.r || !op.r.key.Equal(key) || op.r.disabled || !h.opt.Now().Before(op.expires) {
		h.mu.Unlock()
		h.failed(src, "stream", fmt.Sprintf("runner %s: unknown, used or expired open id", id))
		ws.Close(proto.CloseInvalid, "unknown open")
		return
	}
	delete(h.opens, op.id) // single use
	op.taken = true
	if h.identity == nil {
		h.mu.Unlock()
		op.ch <- nil
		ws.Close(proto.CloseNoProof, "gate locked")
		return
	}
	r := op.r
	sig := ed25519.Sign(h.identity, proto.ProofSigned(proto.PurposeStream, key, gateNonce, hello.Nonce, op.id, h.opt.GateURL))
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	sc := &streamConn{cancel: cancel, done: make(chan struct{})}
	r.streams[sc] = struct{}{}
	r.lastSeen = h.opt.Now()
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(r.streams, sc)
		h.mu.Unlock()
	}()

	wctx, wcancel := context.WithTimeout(ctx, proto.HandshakeTimeout)
	err := proto.WriteMsg(wctx, ws, &proto.Msg{T: proto.TProof, Sig: sig, Ready: true})
	wcancel()
	if err != nil {
		op.ch <- nil
		return
	}
	sc.Conn = proto.StreamConn(ctx, ws)
	ws.SetReadLimit(proto.MaxFrame) // after NetConn, which lifts the limit
	op.ch <- sc
	select {
	case <-sc.done:
	case <-ctx.Done():
	}
	sc.Close()
}

// String names the hub's state for the server log.
func (h *Hub) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var names []string
	for _, r := range h.runners {
		names = append(names, r.name)
	}
	sort.Strings(names)
	return fmt.Sprintf("%d runners approved (%s), %d pending", len(h.runners), strings.Join(names, ", "), len(h.pending))
}

// enterHandshake counts in a connection of src that has not sent a valid
// hello yet; ok is false when the gate or the source has too many. done
// counts it out and may be called more than once.
func (h *Hub) enterHandshake(src netip.Prefix, limited bool) (done func(), ok bool) {
	per := h.lim.MaxHandshakesPerSource
	if limited {
		per = h.lim.MaxHandshakesLimited
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shakingN >= h.lim.MaxHandshakes || h.shaking[src] >= per {
		return nil, false
	}
	if h.shaking == nil {
		h.shaking = map[netip.Prefix]int{}
	}
	h.shaking[src]++
	h.shakingN++
	return sync.OnceFunc(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.shakingN--
		if h.shaking[src]--; h.shaking[src] <= 0 {
			delete(h.shaking, src)
		}
	}), true
}
