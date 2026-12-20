package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
)

// States of a runner (and of one of its connections).
const (
	StateOff             = "off" // not running (no status file)
	StateStarting        = "starting"
	StateConnecting      = "connecting"
	StateConnected       = "connected"
	StatePendingApproval = "pendingApproval"
	StateWaitingForGate  = "waitingForGate"
	StateDisabled        = "disabled"
	StateRejected        = "rejected"
	StateRateLimited     = "rateLimited"
	StateStopped         = "stopped"
)

// statePriority orders the states of the slots: the runner's state is the
// best of them.
var statePriority = []string{StateConnected, StateWaitingForGate, StatePendingApproval, StateDisabled, StateRateLimited, StateRejected, StateConnecting, StateStarting}

// Options are what a program (or a test) adds to the file.
type Options struct {
	// RootCAs replaces the system roots for the gate's certificate. Nothing
	// in the file or on the command line sets it: tests trust their test CA
	// with it. There is no way to skip the verification.
	RootCAs *x509.CertPool
	// Out receives the local log (nil: os.Stdout); the file's log_file
	// receives it too.
	Out io.Writer
	// DialDest dials a destination (nil: net.Dialer).
	DialDest func(ctx context.Context, network, address string) (net.Conn, error)
	// Rand is the jitter source in [0, 1) (nil: math/rand/v2).
	Rand func() float64
	// DialGate dials the gate's address (nil: net.Dialer); tests send
	// gate.test to their server. The certificate is verified either way.
	DialGate func(ctx context.Context, network, address string) (net.Conn, error)
	// Retry replaces NextRetry (tests shorten the waits).
	Retry func(RetryState, Attempt, float64) Retry
	// Version and Machine describe the runner to the gate (defaults: the
	// build's version, the host name).
	Version, Machine string
}

// Runner is one runner process.
type Runner struct {
	cfg      *Config
	opt      Options
	key      ed25519.PrivateKey
	pub      ed25519.PublicKey
	id       string
	instance string
	httpc    *http.Client
	log      *logger
	sem      chan struct{}
	streams  sync.WaitGroup
	nStreams atomic.Int64
	active   atomic.Int64 // opens being served (dial, stream, pipe)
	stopping atomic.Bool  // Run's ctx ended: drain, open nothing new

	mu        sync.Mutex
	admission bool
	admitted  chan struct{} // closed when admission ends
	ever      bool
	slots     []slotStatus
	state     string
	since     time.Time
	lastErr   string
	statusCh  chan struct{}
}

type slotStatus struct {
	state    string
	failures int // consecutive
}

// New prepares a runner: its key is read, or created at the first start.
func New(cfg *Config, opt Options) (*Runner, error) {
	key, created, err := LoadOrCreateKey(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("runner key: %w", err)
	}
	if opt.Out == nil {
		opt.Out = os.Stdout
	}
	if opt.Rand == nil {
		opt.Rand = rand.Float64
	}
	if opt.DialDest == nil {
		opt.DialDest = (&net.Dialer{}).DialContext
	}
	if opt.Retry == nil {
		opt.Retry = NextRetry
	}
	if opt.Version == "" {
		opt.Version = buildVersion()
	}
	if opt.Machine == "" {
		opt.Machine, _ = os.Hostname()
	}
	lg, err := newLogger(opt.Out, cfg.LogFile)
	if err != nil {
		return nil, err
	}
	r := &Runner{cfg: cfg, opt: opt, key: key, pub: key.Public().(ed25519.PublicKey), instance: randomID(), log: lg,
		sem: make(chan struct{}, cfg.MaxStreams), admission: true, admitted: make(chan struct{}),
		slots: make([]slotStatus, cfg.Connections), state: StateStarting, statusCh: make(chan struct{}, 1)}
	r.id = proto.RunnerID(r.pub)
	for i := range r.slots {
		r.slots[i].state = StateStarting
	}
	r.httpc = &http.Client{
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment, // a site's outbound proxy, if it has one
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: opt.RootCAs},
			TLSHandshakeTimeout: proto.HandshakeTimeout,
			DialContext:         opt.DialGate,
		},
		// a redirect would lead somewhere the file does not name
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if created {
		r.log.printf("created a new key pair in %s", cfg.KeyFile)
	}
	return r, nil
}

func buildVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "dev"
}

func randomID() string { return fmt.Sprintf("%x", proto.Nonce()[:8]) }

// ID is the runner's id (the first 16 hex characters of the SHA-256 of its
// public key): compare it with the pending entry on the gate's Runners page.
func (r *Runner) ID() string { return r.id }

// PublicKey is the runner's public key in text form.
func (r *Runner) PublicKey() string { return proto.FormatKey(r.pub) }

// State is the runner's state now.
func (r *Runner) State() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// Run keeps the connections until ctx ends. Then it drains: new opens are
// refused (proto.ReasonStopping), the connections already open may finish
// for up to DrainTimeout – the control connections stay up meanwhile, as
// the gate closes a runner's streams when its last control connection ends
// – and then every stream is closed and the state is stopped.
func (r *Runner) Run(ctx context.Context) error {
	r.log.printf("runner %s starting: gate %s, %d connections, %d destinations", r.id, r.cfg.gateURL, r.cfg.Connections, len(r.cfg.dests))
	r.writeStatus()
	var wg sync.WaitGroup
	sctx, stopStatus := context.WithCancel(context.Background())
	wg.Go(func() { r.statusLoop(sctx) })
	life, stopLife := context.WithCancel(context.WithoutCancel(ctx))
	defer stopLife()
	wg.Go(func() {
		select {
		case <-ctx.Done():
			r.drain()
			stopLife()
		case <-life.Done():
		}
	})
	var slots sync.WaitGroup
	for i := range r.cfg.Connections {
		slots.Go(func() { r.slot(life, i) })
	}
	slots.Wait()
	r.streams.Wait()
	r.mu.Lock()
	r.state = StateStopped
	r.mu.Unlock()
	stopStatus()
	wg.Wait()
	r.writeStatus()
	r.log.printf("runner %s stopped", r.id)
	r.log.close()
	return nil
}

// drainPoll is how often drain looks whether the open connections are done.
const drainPoll = 50 * time.Millisecond

// drain refuses new opens and waits until no open is being served, at most
// DrainTimeout.
func (r *Runner) drain() {
	r.stopping.Store(true)
	n := r.active.Load()
	if n == 0 {
		r.log.printf("stopping: no open connections")
		return
	}
	limit := r.cfg.DrainTimeout.Duration
	r.log.printf("stopping: waiting up to %s for %d open connection(s) to finish; no new ones are opened", limit, n)
	start := time.Now()
	for r.active.Load() > 0 {
		if time.Since(start) >= limit {
			r.log.printf("stopping: %d connection(s) still open after %s – closing them (a command running on one has an unknown result at the gate)", r.active.Load(), limit)
			return
		}
		time.Sleep(drainPoll)
	}
	r.log.printf("stopping: open connections finished after %s", time.Since(start).Round(time.Millisecond))
}

// ── admission and state ─────────────────────────────────────────────────────

func (r *Runner) startAdmission() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.admission {
		r.admission = true
		r.admitted = make(chan struct{})
	}
}

// accepted notes that the gate accepted a connection: admission ends.
func (r *Runner) accepted() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ever = true
	if r.admission {
		r.admission = false
		close(r.admitted)
	}
}

// waitAdmitted blocks while only slot 0 may try; it reports whether it
// waited.
func (r *Runner) waitAdmitted(ctx context.Context) (waited bool) {
	r.mu.Lock()
	if !r.admission {
		r.mu.Unlock()
		return false
	}
	ch := r.admitted
	r.mu.Unlock()
	select {
	case <-ch:
	case <-ctx.Done():
	}
	return true
}

func (r *Runner) everConnected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ever
}

// setSlot sets the state of slot i (and with it the runner's); a failure
// is logged while it is one of the first few in a row or a change.
func (r *Runner) setSlot(i int, state string, failure error) {
	r.mu.Lock()
	s := &r.slots[i]
	changed := s.state != state
	s.state = state
	logIt := false
	if failure != nil {
		s.failures++
		logIt = s.failures <= 3 || changed
		r.lastErr = failure.Error()
	} else {
		s.failures = 0
	}
	old := r.state
	r.state = r.aggregateLocked()
	if r.state != old {
		r.since = time.Now()
	}
	now := r.state
	r.mu.Unlock()
	if logIt {
		r.log.printf("connection %d: %s: %v", i, state, failure)
	}
	if now != old {
		r.log.printf("state: %s", now)
		select {
		case r.statusCh <- struct{}{}:
		default:
		}
	}
}

func (r *Runner) aggregateLocked() string {
	best := len(statePriority)
	for _, s := range r.slots {
		for p, st := range statePriority {
			if st == s.state && p < best {
				best = p
			}
		}
	}
	if best == len(statePriority) {
		return StateConnecting
	}
	return statePriority[best]
}

// ── one slot ────────────────────────────────────────────────────────────────

func (r *Runner) slot(ctx context.Context, i int) {
	st := RetryState{}
	for ctx.Err() == nil {
		if i > 0 && r.waitAdmitted(ctx) {
			// joined after slot 0 was accepted, 250 ms × index apart
			if !sleep(ctx, time.Duration(i)*Stagger) {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}
		r.setSlot(i, StateConnecting, nil)
		a := r.control(ctx, i)
		if ctx.Err() != nil {
			return
		}
		st.EverConnected = st.EverConnected || r.everConnected()
		dec := r.opt.Retry(st, a, r.opt.Rand())
		st = dec.Next
		if dec.Admission {
			r.startAdmission()
		}
		if !sleep(ctx, dec.Wait) {
			return
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// refusal maps a close of the gate to an outcome and a state.
func refusal(code int, reason string) (Attempt, string, bool) {
	switch code {
	case proto.ClosePending:
		return Attempt{Outcome: Pending}, StatePendingApproval, true
	case proto.CloseInvalid, proto.CloseProtocol:
		return Attempt{Outcome: Invalid}, StateRejected, true
	case proto.CloseDisabled:
		return Attempt{Outcome: Disabled}, StateDisabled, true
	case proto.CloseRejected, proto.CloseReplaced:
		return Attempt{Outcome: Rejected}, StateRejected, true
	case proto.CloseRateLimited:
		return Attempt{Outcome: RateLimited, RetryAfter: proto.ParseRetryAfter(reason)}, StateRateLimited, true
	}
	return Attempt{}, "", false
}

func (r *Runner) wsURL(path string) string {
	return "wss" + strings.TrimPrefix(r.cfg.gateURL, "https") + path
}

// dial opens a WebSocket to path and reads the gate's challenge.
func (r *Runner) dial(ctx context.Context, path string) (*websocket.Conn, []byte, *Attempt, error) {
	ws, resp, err := websocket.Dial(ctx, r.wsURL(path), &websocket.DialOptions{HTTPClient: r.httpc,
		Subprotocols: []string{proto.Subprotocol}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			ra, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
			return nil, nil, &Attempt{Outcome: RateLimited, RetryAfter: time.Duration(ra) * time.Second}, fmt.Errorf("the gate answered 429")
		}
		return nil, nil, &Attempt{Outcome: Unreachable}, err
	}
	ws.SetReadLimit(proto.MaxControlMessage)
	if ws.Subprotocol() != proto.Subprotocol {
		ws.CloseNow()
		return nil, nil, &Attempt{Outcome: Unreachable}, errors.New("the server did not accept the runner protocol")
	}
	ch, err := proto.ReadMsg(ctx, ws, proto.TChallenge)
	if err != nil {
		ws.CloseNow()
		return nil, nil, &Attempt{Outcome: Unreachable}, fmt.Errorf("challenge: %w", err)
	}
	if ch.V != proto.Version || len(ch.Nonce) != proto.NonceSize {
		ws.Close(proto.CloseProtocol, "version")
		return nil, nil, &Attempt{Outcome: Unreachable}, fmt.Errorf("the gate speaks protocol version %d, this runner %d – update the runner", ch.V, proto.Version)
	}
	return ws, ch.Nonce, nil, nil
}

// control runs one control connection until it ends and says how.
func (r *Runner) control(ctx context.Context, i int) Attempt {
	hctx, hcancel := context.WithTimeout(ctx, 2*proto.HandshakeTimeout)
	defer hcancel()
	ws, gateNonce, fa, err := r.dial(hctx, proto.ControlPath)
	if err != nil {
		state := StateConnecting
		if fa.Outcome == RateLimited {
			state = StateRateLimited
		}
		r.setSlot(i, state, err)
		return *fa
	}
	defer ws.CloseNow()
	nonce := proto.Nonce()
	info := &proto.Info{Machine: r.opt.Machine, Version: r.opt.Version, Connections: r.cfg.Connections, Destinations: r.cfg.Destinations}
	hello := &proto.Msg{T: proto.THello, V: proto.Version, Purpose: proto.PurposeControl, Key: proto.FormatKey(r.pub),
		Instance: r.instance, Nonce: nonce, GateURL: r.cfg.gateURL, Info: info}
	hello.Sig = ed25519.Sign(r.key, proto.HelloSigned(proto.PurposeControl, gateNonce, nonce, r.pub, r.instance, "", r.cfg.gateURL, info))
	if err := proto.WriteMsg(hctx, ws, hello); err != nil {
		r.setSlot(i, StateConnecting, err)
		return Attempt{Outcome: Unreachable}
	}
	m, err := proto.ReadMsg(hctx, ws, "")
	if err != nil {
		if a, state, ok := refusal(proto.CloseCode(err)); ok {
			r.setSlot(i, state, fmt.Errorf("the gate refused the connection (%s)", state))
			return a
		}
		r.setSlot(i, StateConnecting, err)
		return Attempt{Outcome: Unreachable}
	}
	if m.T != proto.TWelcome {
		ws.Close(proto.CloseProtocol, "welcome expected")
		r.setSlot(i, StateConnecting, fmt.Errorf("unexpected %q", m.T))
		return Attempt{Outcome: Unreachable}
	}
	hcancel()
	up := time.Now()
	r.accepted()
	c := &ctrl{r: r, ws: ws, gateNonce: gateNonce, nonce: nonce, used: map[string]bool{}}
	r.setSlot(i, StateWaitingForGate, nil)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() { pinger(cctx, cancel, ws) })
	defer wg.Wait()
	defer cancel()
	for {
		m, err := proto.ReadMsg(cctx, ws, "")
		if err != nil {
			if a, state, ok := refusal(proto.CloseCode(err)); ok {
				r.setSlot(i, state, fmt.Errorf("the gate closed the connection (%s)", state))
				return a
			}
			if ctx.Err() == nil {
				r.setSlot(i, StateConnecting, fmt.Errorf("connection lost after %s: %v", time.Since(up).Round(time.Second), err))
			}
			return Attempt{Outcome: Dropped, Up: time.Since(up)}
		}
		switch m.T {
		case proto.TProof:
			if !ed25519.Verify(r.cfg.gateKey, proto.ProofSigned(proto.PurposeControl, r.pub, gateNonce, nonce, "", r.cfg.gateURL), m.Sig) {
				// whoever answers at the gate's address does not hold the
				// gate's identity key: an imposter, or a wrong gate_key
				r.log.printf("SECURITY: the gate failed to prove its identity on connection %d (not the key in gate_key: an imposter, or a wrong gate_key) – nothing is opened, the connection is closed", i)
				ws.CloseNow() // not the gate: no close handshake to wait for
				r.setSlot(i, StateRejected, errors.New("the gate's identity proof does not verify"))
				return Attempt{Outcome: Rejected}
			}
			c.setProven(true)
			r.setSlot(i, StateConnected, nil)
		case proto.TGate:
			c.setReady(m.Ready)
			if c.isProven() && m.Ready {
				r.setSlot(i, StateConnected, nil)
			} else {
				r.setSlot(i, StateWaitingForGate, nil)
			}
		case proto.TOpen:
			r.streams.Go(func() { r.open(ctx, c, m) })
		default:
			ws.Close(proto.CloseProtocol, "unexpected message")
			r.setSlot(i, StateConnecting, fmt.Errorf("unexpected message %q", m.T))
			return Attempt{Outcome: Dropped, Up: time.Since(up)}
		}
	}
}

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

// ctrl is one accepted control connection.
type ctrl struct {
	r         *Runner
	ws        *websocket.Conn
	gateNonce []byte
	nonce     []byte
	mu        sync.Mutex
	proven    bool
	ready     bool
	used      map[string]bool
	usedOrder []string
}

func (c *ctrl) setProven(v bool) { c.mu.Lock(); c.proven, c.ready = v, v; c.mu.Unlock() }
func (c *ctrl) setReady(v bool)  { c.mu.Lock(); c.ready = v; c.mu.Unlock() }
func (c *ctrl) isProven() bool   { c.mu.Lock(); defer c.mu.Unlock(); return c.proven }

// useID marks an open id used on this connection; false if it was.
func (c *ctrl) useID(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.used[id] {
		return false
	}
	c.used[id] = true
	c.usedOrder = append(c.usedOrder, id)
	if len(c.usedOrder) > 4096 {
		delete(c.used, c.usedOrder[0])
		c.usedOrder = c.usedOrder[1:]
	}
	return true
}

func (c *ctrl) refuse(ctx context.Context, id, reason string) {
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	proto.WriteMsg(wctx, c.ws, &proto.Msg{T: proto.TRefused, ID: id, Reason: reason})
}

// open serves one open of the gate.
func (r *Runner) open(ctx context.Context, c *ctrl, m *proto.Msg) {
	r.active.Add(1)
	defer r.active.Add(-1)
	dest := proto.FormatDest(m.Host, m.Port)
	if m.Host == "" || m.Port < 1 || m.Port > 65535 || len(m.ID) == 0 || len(m.ID) > 64 {
		r.log.printf("refused %s: malformed open", clip(dest))
		c.refuse(ctx, clip(m.ID), proto.ReasonBadSignature)
		return
	}
	refuse := func(reason, why string) {
		r.log.printf("refused %s: %s", dest, why)
		c.refuse(ctx, m.ID, reason)
	}
	if !c.isProven() {
		refuse(proto.ReasonNotProven, "the gate has not proven its identity on this connection")
		return
	}
	if !ed25519.Verify(r.cfg.gateKey, proto.OpenSigned(r.pub, c.gateNonce, c.nonce, m.ID, m.Host, m.Port), m.Sig) {
		refuse(proto.ReasonBadSignature, "SECURITY: the open is not signed by the gate's identity key")
		return
	}
	if !c.useID(m.ID) {
		refuse(proto.ReasonBadSignature, "SECURITY: an open id was used twice")
		return
	}
	if !r.cfg.Allowed(m.Host, m.Port) {
		refuse(proto.ReasonNotAllowed, "not on the destination list")
		return
	}
	if r.stopping.Load() {
		refuse(proto.ReasonStopping, "the runner is stopping")
		return
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	default:
		refuse(proto.ReasonBusy, fmt.Sprintf("%d connections are open (max_streams)", r.cfg.MaxStreams))
		return
	}
	dctx, dcancel := context.WithTimeout(ctx, proto.DialTimeout)
	dc, err := r.opt.DialDest(dctx, "tcp", dest)
	dcancel()
	if err != nil {
		reason := proto.ReasonDialFailed
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			reason = proto.ReasonTimeout
		}
		refuse(reason, "dial: "+err.Error())
		return
	}
	sws, err := r.stream(ctx, m.ID)
	if err != nil {
		dc.Close()
		refuse(proto.ReasonStream, "stream to the gate: "+err.Error())
		return
	}
	r.pipe(ctx, dest, dc, sws)
}

// stream opens the stream connection of an open and verifies the gate's
// proof on it.
func (r *Runner) stream(ctx context.Context, openID string) (*websocket.Conn, error) {
	hctx, cancel := context.WithTimeout(ctx, 2*proto.HandshakeTimeout)
	defer cancel()
	ws, gateNonce, _, err := r.dial(hctx, proto.StreamPath)
	if err != nil {
		return nil, err
	}
	nonce := proto.Nonce()
	hello := &proto.Msg{T: proto.THello, V: proto.Version, Purpose: proto.PurposeStream, Key: proto.FormatKey(r.pub),
		Instance: r.instance, Nonce: nonce, GateURL: r.cfg.gateURL, OpenID: openID}
	hello.Sig = ed25519.Sign(r.key, proto.HelloSigned(proto.PurposeStream, gateNonce, nonce, r.pub, r.instance, openID, r.cfg.gateURL, nil))
	if err := proto.WriteMsg(hctx, ws, hello); err != nil {
		ws.CloseNow()
		return nil, err
	}
	m, err := proto.ReadMsg(hctx, ws, proto.TProof)
	if err != nil {
		ws.CloseNow()
		if code, reason := proto.CloseCode(err); code > 0 {
			return nil, fmt.Errorf("the gate refused the stream (%d %s)", code, reason)
		}
		return nil, err
	}
	if !ed25519.Verify(r.cfg.gateKey, proto.ProofSigned(proto.PurposeStream, r.pub, gateNonce, nonce, openID, r.cfg.gateURL), m.Sig) {
		ws.CloseNow() // not the gate: no close handshake to wait for
		return nil, errors.New("SECURITY: the gate's identity proof on the stream does not verify – nothing is passed")
	}
	return ws, nil
}

// pipe copies bytes between the destination and the stream until either
// side ends or nothing moves for the idle timeout; then both are closed and
// the connection is logged.
func (r *Runner) pipe(ctx context.Context, dest string, dc net.Conn, ws *websocket.Conn) {
	start := time.Now()
	r.nStreams.Add(1)
	defer r.nStreams.Add(-1)
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	nc := proto.StreamConn(sctx, ws)
	ws.SetReadLimit(proto.MaxFrame) // after NetConn, which lifts the limit
	r.log.printf("open %s", dest)
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var sent, received atomic.Int64 // to / from the destination
	copyDir := func(dst io.Writer, src io.Reader, n *atomic.Int64) {
		buf := make([]byte, proto.StreamChunk)
		for {
			k, err := src.Read(buf)
			if k > 0 {
				last.Store(time.Now().UnixNano())
				if _, werr := dst.Write(buf[:k]); werr != nil {
					return
				}
				n.Add(int64(k))
			}
			if err != nil {
				return
			}
		}
	}
	done := make(chan struct{}, 2)
	var wg sync.WaitGroup
	wg.Go(func() { copyDir(nc, dc, &received); done <- struct{}{} })
	wg.Go(func() { copyDir(dc, nc, &sent); done <- struct{}{} })
	why := "closed"
	idle := r.cfg.IdleTimeout.Duration
	tick := time.NewTicker(max(idle/4, time.Second))
	defer tick.Stop()
wait:
	for {
		select {
		case <-done:
			break wait
		case <-sctx.Done():
			why = "stopped"
			break wait
		case <-tick.C:
			if time.Since(time.Unix(0, last.Load())) >= idle {
				why = "idle timeout"
				break wait
			}
		}
	}
	dc.Close()
	nc.Close()
	cancel()
	wg.Wait()
	r.log.printf("close %s: %s, %d bytes to the destination, %d bytes from it, %s", dest, why, sent.Load(), received.Load(), time.Since(start).Round(time.Millisecond))
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

// ── status ──────────────────────────────────────────────────────────────────

// Status is the runner's state as the status file keeps it.
type Status struct {
	ID          string    `json:"id"`
	PublicKey   string    `json:"public_key"`
	State       string    `json:"state"`
	Since       time.Time `json:"since"`
	Connected   int       `json:"connected"`
	Connections int       `json:"connections"`
	Streams     int       `json:"streams"`
	GateURL     string    `json:"gate_url"`
	LastError   string    `json:"last_error,omitempty"`
	Version     string    `json:"version"`
	PID         int       `json:"pid"`
	Updated     time.Time `json:"updated"`
}

// Status returns the runner's state now.
func (r *Runner) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := Status{ID: r.id, PublicKey: proto.FormatKey(r.pub), State: r.state, Since: r.since, Connections: r.cfg.Connections,
		Streams: int(r.nStreams.Load()), GateURL: r.cfg.gateURL, LastError: r.lastErr, Version: r.opt.Version, PID: os.Getpid(), Updated: time.Now().UTC()}
	for _, sl := range r.slots {
		if sl.state == StateConnected || sl.state == StateWaitingForGate {
			s.Connected++
		}
	}
	return s
}

func (r *Runner) statusLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.statusCh:
		}
		r.writeStatus()
	}
}

func (r *Runner) writeStatus() {
	b, _ := json.MarshalIndent(r.Status(), "", "  ")
	path := r.cfg.StatusFile
	tmp, err := os.CreateTemp(filepath.Dir(path), ".runner-status-*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(append(b, '\n'))
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), path) != nil {
		os.Remove(tmp.Name())
	}
}

// ReadStatus reads the status file of the configuration at path, for
// `agent-gate runner status`. A missing file is StateOff.
func ReadStatus(cfg *Config) (Status, error) {
	b, err := readFileLimited(cfg.StatusFile, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return Status{State: StateOff, GateURL: cfg.gateURL}, nil
	}
	if err != nil {
		return Status{}, err
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return Status{}, fmt.Errorf("%s: %v", cfg.StatusFile, err)
	}
	return s, nil
}

// ── local log ───────────────────────────────────────────────────────────────

// logger is the runner's own record (H5): every opened and refused
// connection, with time, destination, bytes and duration – on stdout and,
// if configured, in log_file, where the gate cannot erase it.
type logger struct {
	mu   sync.Mutex
	w    io.Writer
	file *os.File
}

func newLogger(out io.Writer, path string) (*logger, error) {
	l := &logger{w: out}
	if path != "" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("log_file: %w", err)
		}
		l.file = f
		l.w = io.MultiWriter(out, f)
	}
	return l, nil
}

func (l *logger) printf(format string, a ...any) {
	line := time.Now().UTC().Format(time.RFC3339) + " " + fmt.Sprintf(format, a...) + "\n"
	l.mu.Lock()
	defer l.mu.Unlock()
	io.WriteString(l.w, line)
}

func (l *logger) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.Close()
		l.file = nil
		l.w = io.Discard
	}
}
