package listen

import (
	"bufio"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// startTLS serves h with the real server settings behind Limit(max,
// perSource) with idle tracking, as ServeTLS does.
func startTLS(t *testing.T, h http.Handler, max, perSource int) (*httptest.Server, *Listener) {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	ts.Config = NewServer("", h, nil, log.New(io.Discard, "", 0))
	l := Limit(ts.Listener, max, perSource)
	l.Track(ts.Config)
	ts.Listener = l
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, l
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

// dialFrom opens a TCP connection from the local address src.
func dialFrom(t *testing.T, src, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 2 * time.Second}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial from %s: %v", src, err)
	}
	return c
}

// clientFrom is an HTTPS client of ts whose connections come from src.
func clientFrom(ts *httptest.Server, src string) *http.Client {
	tr := ts.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}).DialContext
	return &http.Client{Transport: tr, Timeout: 3 * time.Second}
}

// servedPromptly fails unless a request from src is answered within 2 s.
func servedPromptly(t *testing.T, ts *httptest.Server, src string) {
	t.Helper()
	c := clientFrom(ts, src)
	defer c.CloseIdleConnections()
	start := time.Now()
	resp, err := c.Get(ts.URL)
	if err != nil {
		t.Fatalf("%s not served: %v", src, err)
	}
	resp.Body.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("%s served only after %s", src, d)
	}
}

// waitCounts waits until the listener's counts satisfy ok.
func waitCounts(t *testing.T, l *Listener, what string, ok func(open, sources, idle int) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		o, s, i := l.counts()
		if ok(o, s, i) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: open %d, sources %d, idle %d", what, o, s, i)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func zero(o, s, i int) bool { return o == 0 && s == 0 && i == 0 }

// closedByServer reports whether the server closed c (read returns EOF or an
// error within the timeout rather than timing out).
func closedByServer(c net.Conn, within time.Duration) bool {
	c.SetReadDeadline(time.Now().Add(within))
	_, err := c.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return false
	}
	return err != nil
}

// One source opening more connections than the global cap (bare TCP
// connects, which the server would otherwise keep for the handshake timeout)
// does not keep a second source from being served promptly; everything is
// released afterwards.
func TestOneSourceCannotLockOut(t *testing.T) {
	ts, l := startTLS(t, okHandler, MaxConns, MaxConnsPerSource)
	addr := ts.Listener.Addr().String()
	var flood []net.Conn
	for i := 0; i < MaxConns+100; i++ {
		flood = append(flood, dialFrom(t, "127.0.0.1", addr))
	}
	waitCounts(t, l, "flood admitted", func(o, s, _ int) bool { return o == MaxConnsPerSource && s == 1 })
	servedPromptly(t, ts, "127.0.0.2")
	if o, _, _ := l.counts(); o > MaxConnsPerSource+1 {
		t.Fatalf("%d connections open", o)
	}
	for _, c := range flood {
		c.Close()
	}
	waitCounts(t, l, "after the flood", zero)
}

// At the global cap the longest idle keep-alive connection makes room for a
// new one; the others stay.
func TestGlobalCapEvictsIdle(t *testing.T) {
	const max = 4
	ts, l := startTLS(t, okHandler, max, MaxConnsPerSource)
	addr := ts.Listener.Addr().String()
	var idle []*tls.Conn
	for i := 0; i < max; i++ {
		tc := tls.Client(dialFrom(t, "127.0.0.1", addr), &tls.Config{InsecureSkipVerify: true})
		if _, err := io.WriteString(tc, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		idle = append(idle, tc)
		waitCounts(t, l, "idle", func(_, _, i int) bool { return i == len(idle) })
		time.Sleep(5 * time.Millisecond) // distinct idle times
	}
	servedPromptly(t, ts, "127.0.0.2")
	if !closedByServer(idle[0], 2*time.Second) {
		t.Fatal("the longest idle connection was not evicted")
	}
	for _, c := range idle[1:] {
		if closedByServer(c, 50*time.Millisecond) {
			t.Fatal("a newer idle connection was evicted")
		}
	}
	for _, c := range idle {
		c.Close()
	}
	waitCounts(t, l, "after closing", zero)
}

// At the global cap with nothing idle, a new connection is accepted and
// closed at once – Accept does not block – and capacity returns as soon as a
// connection ends.
func TestGlobalCapFullClosesImmediately(t *testing.T) {
	const max = 3
	ts, l := startTLS(t, okHandler, max, MaxConnsPerSource)
	addr := ts.Listener.Addr().String()
	var busy []net.Conn
	for i := 0; i < max; i++ {
		busy = append(busy, dialFrom(t, "127.0.0.1", addr)) // handshake not started: not idle
	}
	waitCounts(t, l, "full", func(o, _, _ int) bool { return o == max })
	for i := 0; i < 20; i++ {
		c := dialFrom(t, "127.0.0.2", addr)
		if !closedByServer(c, time.Second) {
			t.Fatal("connection over the global cap not closed at once")
		}
		c.Close()
	}
	busy[0].Close()
	waitCounts(t, l, "one released", func(o, _, _ int) bool { return o == max-1 })
	servedPromptly(t, ts, "127.0.0.2")
	for _, c := range busy {
		c.Close()
	}
	waitCounts(t, l, "after closing", zero)
}

// A connection over its source's cap is closed at once; other sources are
// not affected.
func TestPerSourceCap(t *testing.T) {
	const per = 3
	ts, l := startTLS(t, okHandler, 100, per)
	addr := ts.Listener.Addr().String()
	var held []net.Conn
	for i := 0; i < per; i++ {
		held = append(held, dialFrom(t, "127.0.0.1", addr))
	}
	waitCounts(t, l, "held", func(o, s, _ int) bool { return o == per && s == 1 })
	extra := dialFrom(t, "127.0.0.1", addr)
	if !closedByServer(extra, time.Second) {
		t.Fatal("connection over the per-source cap not closed")
	}
	servedPromptly(t, ts, "127.0.0.2")
	for _, c := range held {
		c.Close()
	}
	waitCounts(t, l, "after closing", zero)
}

// The slot is released on every path: a failed TLS handshake, a hijacked
// connection closed by its new owner, and Close called twice.
func TestReleasedOnEveryPath(t *testing.T) {
	hijacked := make(chan net.Conn, 1)
	h := http.NewServeMux()
	h.Handle("/", okHandler)
	h.HandleFunc("/hijack", func(w http.ResponseWriter, r *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		hijacked <- c
	})
	ts, l := startTLS(t, h, 10, 10)
	addr := ts.Listener.Addr().String()

	// handshake failure
	c := dialFrom(t, "127.0.0.1", addr)
	io.WriteString(c, "this is not TLS\r\n\r\n")
	closedByServer(c, 2*time.Second)
	c.Close()
	waitCounts(t, l, "after a failed handshake", zero)

	// hijack: counted while the new owner holds it, released when it closes
	ts.Config.SetKeepAlivesEnabled(true)
	tc := tls.Client(dialFrom(t, "127.0.0.1", addr), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	io.WriteString(tc, "GET /hijack HTTP/1.1\r\nHost: x\r\n\r\n")
	hc := <-hijacked
	if o, _, i := l.counts(); o != 1 || i != 0 {
		t.Fatalf("hijacked: open %d idle %d", o, i)
	}
	hc.Close()
	hc.Close()
	tc.Close()
	waitCounts(t, l, "after the hijacked connection closed", zero)

	// Close twice on our wrapper releases once
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ll := Limit(raw, 2, 2)
	defer ll.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2; i++ {
			c, err := ll.Accept()
			if err != nil {
				return
			}
			c.Close()
			c.Close()
		}
	}()
	a := dialFrom(t, "127.0.0.1", raw.Addr().String())
	b := dialFrom(t, "127.0.0.1", raw.Addr().String())
	defer a.Close()
	defer b.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("not accepted")
	}
	if o, s, i := ll.counts(); !zero(o, s, i) {
		t.Fatalf("after double closes: open %d, sources %d, idle %d", o, s, i)
	}
}
