package audit

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ── fake receivers ──────────────────────────────────────────────────────────

// receiver accepts stream connections and collects octet-counted frames, one
// slice per connection.
type receiver struct {
	ln    net.Listener
	mu    sync.Mutex
	conns [][]string
	// perConn, if set, is called with each accepted connection's index; it
	// returns how many frames to read before closing the connection (0 = all).
	limit func(i int) int
	stall bool // accept but never read
	held  []net.Conn
}

func startReceiver(t *testing.T, ln net.Listener) *receiver {
	t.Helper()
	r := &receiver{ln: ln}
	t.Cleanup(func() {
		ln.Close()
		r.mu.Lock()
		for _, c := range r.held {
			c.Close()
		}
		r.mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			i := len(r.conns)
			r.conns = append(r.conns, nil)
			r.held = append(r.held, c)
			stall, limit := r.stall, 0
			if r.limit != nil {
				limit = r.limit(i)
			}
			r.mu.Unlock()
			if stall {
				continue
			}
			go r.read(c, i, limit)
		}
	}()
	return r
}

func tcpReceiver(t *testing.T) *receiver {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return startReceiver(t, ln)
}

// readFrame reads one octet-counted frame ("<len> <msg>").
func readFrame(br *bufio.Reader) (string, error) {
	n, err := br.ReadString(' ')
	if err != nil {
		return "", err
	}
	size, err := strconv.Atoi(strings.TrimSuffix(n, " "))
	if err != nil || size <= 0 {
		return "", fmt.Errorf("bad frame length %q", n)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(br, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func (r *receiver) read(c net.Conn, i, limit int) {
	defer c.Close()
	br := bufio.NewReader(c)
	for n := 0; limit == 0 || n < limit; n++ {
		f, err := readFrame(br)
		if err != nil {
			return
		}
		r.mu.Lock()
		r.conns[i] = append(r.conns[i], f)
		r.mu.Unlock()
	}
}

func (r *receiver) frames() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.conns {
		out = append(out, c...)
	}
	return out
}

func (r *receiver) perConn() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.conns))
	for i, c := range r.conns {
		out[i] = append([]string(nil), c...)
	}
	return out
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ── helpers ─────────────────────────────────────────────────────────────────

// newForwardLog opens a log in a temp dir with a forwarder to url.
func newForwardLog(t *testing.T, url string, mut func(*ForwardOptions)) (*Log, *Forwarder) {
	t.Helper()
	l, err := Open(t.TempDir(), 100000)
	if err != nil {
		t.Fatal(err)
	}
	opt := ForwardOptions{URL: url, Report: l.Record, Hostname: "gatehost", backoff: [2]time.Duration{10 * time.Millisecond, 50 * time.Millisecond}}
	if mut != nil {
		mut(&opt)
	}
	f, err := NewForwarder(opt)
	if err != nil {
		t.Fatal(err)
	}
	l.SetForwarder(f)
	t.Cleanup(func() { f.Close(time.Second); l.Close() })
	return l, f
}

// localLines returns the JSON lines of today's local file.
func localLines(t *testing.T, l *Log) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(l.dir, l.prefix+"-"+l.day+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func msgOf(frame string) string {
	// the MSG starts after "<pri>1 ts host app pid msgid - "
	parts := strings.SplitN(frame, " ", 8)
	if len(parts) < 8 {
		return ""
	}
	return parts[7]
}

func seq(frame string) int {
	var e Event
	if json.Unmarshal([]byte(msgOf(frame)), &e) != nil || !strings.HasPrefix(e.Message, "n=") {
		return -1
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(e.Message, "n="))
	return n
}

func recordN(l *Log, from, to int) {
	for i := from; i <= to; i++ {
		l.Record(Event{Type: TypeRO, Principal: "p", Message: "n=" + strconv.Itoa(i)})
	}
}

// ── tests ───────────────────────────────────────────────────────────────────

func TestParseForward(t *testing.T) {
	for in, want := range map[string]string{
		"syslog+tls://logs.example.com:6514":  "syslog+tls logs.example.com:6514",
		"syslog+tcp://192.0.2.1:514":          "syslog+tcp 192.0.2.1:514",
		"syslog+udp://[2001:db8::1]:514":      "syslog+udp [2001:db8::1]:514",
		"syslog+tls://logs.example.com:6514/": "syslog+tls logs.example.com:6514",
	} {
		s, a, err := ParseForward(in)
		if err != nil || s+" "+a != want {
			t.Errorf("%s: %s %s %v", in, s, a, err)
		}
	}
	for _, in := range []string{"", "logs.example.com:514", "syslog://h:514", "tcp://h:514", "https://h:443", "syslog+tls://h",
		"syslog+tls://h:0", "syslog+tls://h:99999", "syslog+tls://u:p@h:6514", "syslog+tls://h:6514/path", "syslog+tls://h:6514?x=1",
		"syslog+tls://h:6514#f", "syslog+tls://:6514", "syslog+tls:h:6514"} {
		if _, _, err := ParseForward(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// One record, byte for byte: RFC 5424 header, the local JSON line as MSG,
// octet-counting framing.
func TestForwardFormatTCP(t *testing.T) {
	rcv := tcpReceiver(t)
	var raw []byte
	var rawMu sync.Mutex
	l, _ := newForwardLog(t, "syslog+tcp://"+rcv.ln.Addr().String(), func(o *ForwardOptions) {
		o.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &tapConn{Conn: c, tap: func(b []byte) { rawMu.Lock(); raw = append(raw, b...); rawMu.Unlock() }}, nil
		}
	})
	when := time.Date(2026, 12, 5, 10, 11, 12, 345678000, time.UTC)
	l.Record(Event{Time: when, Type: TypeDenied, Principal: "oid-1", Target: "api", Code: "rw_filter", Message: "approve"})
	waitFor(t, "one frame", 5*time.Second, func() bool { return len(rcv.frames()) == 1 })
	line := localLines(t, l)[0]
	want := fmt.Sprintf("<84>1 2026-12-05T10:11:12.345678Z gatehost agent-gate %d denied - %s", os.Getpid(), line)
	if got := rcv.frames()[0]; got != want {
		t.Fatalf("frame\n got %q\nwant %q", got, want)
	}
	rawMu.Lock()
	defer rawMu.Unlock()
	if string(raw) != strconv.Itoa(len(want))+" "+want {
		t.Fatalf("wire bytes %q", raw)
	}
	// severities: error → err (3), warning → warning (4), others info (6); facility authpriv (10)
	for typ, pri := range map[string]string{TypeError: "<83>", TypeWarning: "<84>", TypeDenied: "<84>", TypeRO: "<86>", TypeRWResult: "<86>"} {
		f := &Forwarder{host: "h", pid: "1", scheme: SchemeTCP}
		if got := string(f.Format(Event{Type: typ, Time: when}, []byte("{}"))); !strings.HasPrefix(got, pri+"1 ") {
			t.Errorf("%s: %s", typ, got)
		}
	}
}

type tapConn struct {
	net.Conn
	tap func([]byte)
}

func (c *tapConn) Write(b []byte) (int, error) { c.tap(b); return c.Conn.Write(b) }

func TestForwardOrder(t *testing.T) {
	rcv := tcpReceiver(t)
	l, _ := newForwardLog(t, "syslog+tcp://"+rcv.ln.Addr().String(), nil)
	recordN(l, 1, 2000)
	waitFor(t, "2000 frames", 10*time.Second, func() bool { return len(rcv.frames()) == 2000 })
	for i, f := range rcv.frames() {
		if seq(f) != i+1 {
			t.Fatalf("frame %d is record %d", i, seq(f))
		}
	}
}

// The sink is down when the gate starts and comes up later: everything queued
// arrives, in order.
func TestForwardSinkDownThenUp(t *testing.T) {
	rcv := tcpReceiver(t)
	var up atomic.Bool
	var attempts atomic.Int32
	l, f := newForwardLog(t, "syslog+tcp://"+rcv.ln.Addr().String(), func(o *ForwardOptions) {
		o.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			attempts.Add(1)
			if !up.Load() {
				return nil, errors.New("connection refused (test)")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	})
	recordN(l, 1, 5)
	waitFor(t, "a few attempts", 5*time.Second, func() bool { return attempts.Load() >= 3 })
	if st := f.State(); st.Connected || st.DownSince == nil || st.Queued != 5 || !strings.Contains(st.LastError, "refused") {
		t.Fatalf("state while down: %+v", st)
	}
	up.Store(true)
	waitFor(t, "5 frames", 5*time.Second, func() bool { return len(rcv.frames()) == 5 })
	for i, fr := range rcv.frames() {
		if seq(fr) != i+1 {
			t.Fatalf("order: %d is %d", i, seq(fr))
		}
	}
	waitFor(t, "connected state", time.Second, func() bool { st := f.State(); return st.Connected && st.DownSince == nil && st.Queued == 0 })
}

// The receiver closes the connection mid-stream: the forwarder notices,
// reconnects and continues without loss or duplicates.
func TestForwardReceiverClosesConnection(t *testing.T) {
	rcv := tcpReceiver(t)
	rcv.limit = func(i int) int {
		if i == 0 {
			return 3
		}
		return 0
	}
	l, _ := newForwardLog(t, "syslog+tcp://"+rcv.ln.Addr().String(), nil)
	recordN(l, 1, 3)
	waitFor(t, "3 frames", 5*time.Second, func() bool { return len(rcv.frames()) == 3 })
	time.Sleep(200 * time.Millisecond) // the receiver's close (FIN) reaches the forwarder
	recordN(l, 4, 6)
	waitFor(t, "6 frames", 5*time.Second, func() bool { return len(rcv.frames()) == 6 })
	pc := rcv.perConn()
	if len(pc) != 2 || len(pc[0]) != 3 || len(pc[1]) != 3 || seq(pc[1][0]) != 4 || seq(pc[1][2]) != 6 {
		t.Fatalf("per connection %d: %v", len(pc), pc)
	}
}

// A write that fails is retried on the next connection (at least once): the
// record is not lost.
func TestForwardWriteErrorRetried(t *testing.T) {
	rcv := tcpReceiver(t)
	var conns atomic.Int32
	l, _ := newForwardLog(t, "syslog+tcp://"+rcv.ln.Addr().String(), func(o *ForwardOptions) {
		o.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if conns.Add(1) == 1 {
				return &failingConn{Conn: c, failAt: 3}, nil
			}
			return c, nil
		}
	})
	recordN(l, 1, 6)
	waitFor(t, "6 frames", 5*time.Second, func() bool { return len(rcv.frames()) == 6 })
	for i, f := range rcv.frames() {
		if seq(f) != i+1 {
			t.Fatalf("frame %d is %d", i, seq(f))
		}
	}
	if conns.Load() != 2 {
		t.Errorf("%d connections", conns.Load())
	}
}

// failingConn fails its failAt-th write without writing anything.
type failingConn struct {
	net.Conn
	n, failAt int
}

func (c *failingConn) Write(b []byte) (int, error) {
	c.n++
	if c.n == c.failAt {
		return 0, errors.New("broken pipe (test)")
	}
	return c.Conn.Write(b)
}

// A full queue drops the oldest records, counts them, writes ONE local
// audit_forward_lost record for the incident and one audit_forward_recovered
// with the number lost when the sink has everything queued.
func TestForwardOverflowWarnsOnce(t *testing.T) {
	rcv := tcpReceiver(t)
	var up atomic.Bool
	l, f := newForwardLog(t, "syslog+tcp://"+rcv.ln.Addr().String(), func(o *ForwardOptions) {
		o.QueueRecords = 10
		o.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !up.Load() {
				return nil, errors.New("down (test)")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	})
	recordN(l, 1, 25)
	waitFor(t, "the lost warning", 5*time.Second, func() bool { return strings.Contains(strings.Join(localLines(t, l), "\n"), CodeForwardLost) })
	recordN(l, 26, 30)
	st := f.State()
	if st.Queued > 10 || st.Dropped < 15 {
		t.Fatalf("state %+v", st)
	}
	up.Store(true)
	waitFor(t, "the recovered warning", 5*time.Second, func() bool {
		return strings.Contains(strings.Join(localLines(t, l), "\n"), CodeForwardRecovered)
	})
	waitFor(t, "drained", 5*time.Second, func() bool { return f.State().Queued == 0 })

	var lost, recovered []Event
	lines := localLines(t, l)
	for _, line := range lines {
		var e Event
		json.Unmarshal([]byte(line), &e)
		switch e.Code {
		case CodeForwardLost:
			lost = append(lost, e)
		case CodeForwardRecovered:
			recovered = append(recovered, e)
		}
	}
	if len(lost) != 1 || len(recovered) != 1 || lost[0].Type != TypeWarning || recovered[0].Type != TypeWarning {
		t.Fatalf("lost %d, recovered %d", len(lost), len(recovered))
	}
	dropped := f.State().Dropped
	if !strings.Contains(recovered[0].Message, fmt.Sprintf("%d were dropped", dropped)) {
		t.Errorf("recovered %q, dropped %d", recovered[0].Message, dropped)
	}
	// everything not dropped arrived, in local order, the recovered record last
	waitFor(t, "all frames", 5*time.Second, func() bool { return uint64(len(rcv.frames())) == uint64(len(lines))-dropped })
	frames := rcv.frames()
	last := 0
	for _, fr := range frames {
		if n := seq(fr); n > 0 {
			if n <= last {
				t.Fatalf("order: %d after %d", n, last)
			}
			last = n
		}
	}
	if last != 30 || !strings.Contains(frames[len(frames)-1], CodeForwardRecovered) {
		t.Errorf("last record %d, last frame %q", last, frames[len(frames)-1])
	}
}

// Unreachable for longer than DownWarnAfter without any drop: one warning,
// then the recovery with 0 lost.
func TestForwardDownWarning(t *testing.T) {
	rcv := tcpReceiver(t)
	var up atomic.Bool
	l, _ := newForwardLog(t, "syslog+tcp://"+rcv.ln.Addr().String(), func(o *ForwardOptions) {
		o.downAfter = 100 * time.Millisecond
		o.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !up.Load() {
				return nil, errors.New("no route (test)")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
	})
	recordN(l, 1, 1)
	waitFor(t, "the lost warning", 5*time.Second, func() bool { return strings.Contains(strings.Join(localLines(t, l), "\n"), CodeForwardLost) })
	time.Sleep(300 * time.Millisecond) // still down: no second warning
	up.Store(true)
	waitFor(t, "3 frames", 5*time.Second, func() bool { return len(rcv.frames()) == 3 })
	all := strings.Join(localLines(t, l), "\n")
	if strings.Count(all, CodeForwardLost) != 1 || strings.Count(all, CodeForwardRecovered) != 1 ||
		!strings.Contains(all, "unreachable since") || !strings.Contains(all, "no route (test)") || !strings.Contains(all, "0 were dropped") {
		t.Fatalf("local log:\n%s", all)
	}
	fr := rcv.frames()
	if seq(fr[0]) != 1 || !strings.Contains(fr[1], CodeForwardLost) || !strings.Contains(fr[2], CodeForwardRecovered) {
		t.Errorf("frames %q", fr)
	}
}

// A receiver that accepts but never reads must not slow Record down; the
// queue stays bounded and Close returns within its deadline.
func TestForwardSlowReceiver(t *testing.T) {
	rcv := tcpReceiver(t)
	rcv.stall = true
	l, f := newForwardLog(t, "syslog+tcp://"+rcv.ln.Addr().String(), func(o *ForwardOptions) { o.QueueRecords = 1000 })
	big := strings.Repeat("x", 2000)
	start := time.Now()
	for i := 0; i < 20000; i++ {
		l.Record(Event{Type: TypeRO, Message: "n=" + strconv.Itoa(i), Output: big})
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("20000 records took %s", d)
	}
	st := f.State()
	if st.Queued > 1000 || st.Dropped == 0 {
		t.Fatalf("state %+v", st)
	}
	start = time.Now()
	f.Close(200 * time.Millisecond)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Close took %s", d)
	}
}

// A flood of records while the sink is down neither grows the queue beyond
// its bound nor makes the sender busy-loop (connection attempts back off).
func TestForwardFloodBounded(t *testing.T) {
	var attempts atomic.Int32
	l, f := newForwardLog(t, "syslog+tcp://127.0.0.1:9", func(o *ForwardOptions) {
		o.QueueRecords = 100
		o.backoff = [2]time.Duration{} // the real backoff: 1 s, doubling to 30 s
		o.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			attempts.Add(1)
			return nil, errors.New("down (test)")
		}
	})
	stop := time.Now().Add(1500 * time.Millisecond)
	n := 0
	for time.Now().Before(stop) {
		recordN(l, n, n+99)
		n += 100
		if f.State().Queued > 100 {
			t.Fatalf("queue grew to %d", f.State().Queued)
		}
	}
	if a := attempts.Load(); a > 3 {
		t.Errorf("%d connection attempts in 1.5 s", a)
	}
	if st := f.State(); st.Queued != 100 || st.Dropped < uint64(n-200) {
		t.Errorf("state %+v after %d records", st, n)
	}
}

func TestForwardShutdownFlushAndNoLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	rcv := tcpReceiver(t)
	l, err := Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f, err := NewForwarder(ForwardOptions{URL: "syslog+tcp://" + rcv.ln.Addr().String(), Report: l.Record})
	if err != nil {
		t.Fatal(err)
	}
	l.SetForwarder(f)
	recordN(l, 1, 500)
	f.Close(3 * time.Second)
	waitFor(t, "500 frames", 3*time.Second, func() bool { return len(rcv.frames()) == 500 })
	l.Record(Event{Type: TypeRO, Message: "after close"}) // ignored by the closed forwarder
	if f.State().Queued != 0 {
		t.Error("queued after close")
	}

	// a forwarder whose sink is down stops within the deadline
	g, _ := NewForwarder(ForwardOptions{URL: "syslog+tcp://127.0.0.1:9", dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("down")
	}})
	g.Enqueue(Event{Type: TypeRO}, []byte("{}"))
	start := time.Now()
	g.Close(100 * time.Millisecond)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Close with the sink down took %s", d)
	}
	g.Close(0) // twice is fine

	rcv.ln.Close()
	waitFor(t, "goroutines to end", 5*time.Second, func() bool { return runtime.NumGoroutine() <= before+1 })
}

// ── TLS ─────────────────────────────────────────────────────────────────────

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "logs.test"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func tlsReceiver(t *testing.T, ca *testCA, minVersion uint16) *receiver {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{ca.serverCert(t)}, MinVersion: minVersion})
	if err != nil {
		t.Fatal(err)
	}
	return startReceiver(t, ln)
}

func TestForwardTLS(t *testing.T) {
	ca := newCA(t, "log CA")
	rcv := tlsReceiver(t, ca, tls.VersionTLS12)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, ca.pem, 0o600)
	l, f := newForwardLog(t, "syslog+tls://"+rcv.ln.Addr().String(), func(o *ForwardOptions) { o.CAFile = caFile })
	when := time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC)
	l.Record(Event{Time: when, Type: TypeRWRequest, Principal: "oid", Target: "api"})
	waitFor(t, "one frame", 5*time.Second, func() bool { return len(rcv.frames()) == 1 })
	want := fmt.Sprintf("<86>1 2026-12-05T01:02:03.000000Z gatehost agent-gate %d rw_request - %s", os.Getpid(), localLines(t, l)[0])
	if got := rcv.frames()[0]; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if f.tls.MinVersion != tls.VersionTLS12 || f.tls.InsecureSkipVerify {
		t.Error("TLS settings")
	}
}

// A server certificate from another CA is refused: nothing is sent.
func TestForwardTLSWrongCA(t *testing.T) {
	rcv := tlsReceiver(t, newCA(t, "real CA"), tls.VersionTLS12)
	other := newCA(t, "other CA")
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(caFile, other.pem, 0o600)
	l, f := newForwardLog(t, "syslog+tls://"+rcv.ln.Addr().String(), func(o *ForwardOptions) { o.CAFile = caFile })
	recordN(l, 1, 3)
	waitFor(t, "a refused handshake", 5*time.Second, func() bool { return strings.Contains(f.State().LastError, "certificate") })
	time.Sleep(100 * time.Millisecond)
	if n := len(rcv.frames()); n != 0 || f.State().Connected || f.State().Queued != 3 {
		t.Fatalf("%d frames, state %+v", n, f.State())
	}
	// and with the system roots (no forward_ca) the test CA is unknown as well
	_, g := newForwardLog(t, "syslog+tls://"+rcv.ln.Addr().String(), nil)
	g.Enqueue(Event{Type: TypeRO}, []byte("{}"))
	waitFor(t, "a refused handshake", 5*time.Second, func() bool { return g.State().LastError != "" })
	if len(rcv.frames()) != 0 {
		t.Fatal("sent without a verified certificate")
	}
}

func TestForwardOptionsInvalid(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	os.WriteFile(bad, []byte("not a certificate"), 0o600)
	for name, o := range map[string]ForwardOptions{
		"bad url":           {URL: "tcp://h:1"},
		"ca with tcp":       {URL: "syslog+tcp://h:514", CAFile: bad},
		"missing ca file":   {URL: "syslog+tls://h:6514", CAFile: filepath.Join(dir, "nope.pem")},
		"ca file not a pem": {URL: "syslog+tls://h:6514", CAFile: bad},
	} {
		if f, err := NewForwarder(o); err == nil {
			f.Close(0)
			t.Errorf("%s accepted", name)
		}
	}
}

// ── UDP ─────────────────────────────────────────────────────────────────────

func TestForwardUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var mu sync.Mutex
	var got []string
	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			got = append(got, string(buf[:n]))
			mu.Unlock()
		}
	}()
	l, _ := newForwardLog(t, "syslog+udp://"+pc.LocalAddr().String(), nil)
	when := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	l.Record(Event{Time: when, Type: TypeLock, Principal: "oid"})
	l.Record(Event{Time: when, Type: TypeRO, Principal: "oid", Message: strings.Repeat("m", 3000), Output: strings.Repeat("o", 3000)})
	datagrams := func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), got...) }
	waitFor(t, "2 datagrams", 5*time.Second, func() bool { return len(datagrams()) == 2 })
	d := datagrams()
	lines := localLines(t, l)
	if want := fmt.Sprintf("<86>1 2026-12-05T00:00:00.000000Z gatehost agent-gate %d lock - %s", os.Getpid(), lines[0]); d[0] != want {
		t.Fatalf("datagram (no framing)\n got %q\nwant %q", d[0], want)
	}
	if len(d[1]) > MaxUDPMessage {
		t.Fatalf("datagram of %d bytes", len(d[1]))
	}
	var e Event
	if err := json.Unmarshal([]byte(msgOf(d[1])), &e); err != nil || !e.Truncated || e.Principal != "oid" || len(e.Output) >= 3000 {
		t.Fatalf("truncated record: %v %+v", err, e)
	}
	if !strings.Contains(lines[1], strings.Repeat("o", 3000)) {
		t.Error("the local file must keep the full record")
	}
}
