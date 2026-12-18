// Package listen holds the HTTP server settings of the gate's one server,
// chosen so that a client without a valid sign-in can hold only bounded
// resources and cannot keep others out: header size and timeouts, and caps on
// concurrent connections – globally and per source.
package listen

import (
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
)

// Server limits.
const (
	MaxHeaderBytes    = 16 << 10         // request line + headers (an Entra access token fits)
	ReadHeaderTimeout = 10 * time.Second // also bounds the TLS handshake (net/http uses the smallest timeout set)
	ReadTimeout       = 60 * time.Second // whole request including the body
	IdleTimeout       = 60 * time.Second // keep-alive
	MaxConns          = 1024             // concurrent connections in total
	// MaxConnsPerSource caps the concurrent connections of one source
	// (ratelimit.SourceKey: IPv4 address or IPv6 /64). A browser opens about
	// six, an MCP client a few; filling the global cap takes
	// MaxConns/MaxConnsPerSource = 32 sources.
	MaxConnsPerSource = 32
)

// NewServer returns an http.Server with the limits above. It has no
// server-wide WriteTimeout: the MCP endpoint needs long-lived streaming
// responses, so write deadlines are set per route group (internal/router).
// errorLog receives the server's own messages (see gate.ServerLog).
func NewServer(addr string, h http.Handler, cfg *tls.Config, errorLog *log.Logger) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h, TLSConfig: cfg, ErrorLog: errorLog,
		MaxHeaderBytes:    MaxHeaderBytes,
		ReadHeaderTimeout: ReadHeaderTimeout,
		ReadTimeout:       ReadTimeout,
		IdleTimeout:       IdleTimeout,
	}
}

// ServeTLS listens on s.Addr and serves TLS behind Limit(MaxConns,
// MaxConnsPerSource), tracking idle connections through s.ConnState.
func ServeTLS(s *http.Server) error { return Serve(s, true, MaxConnsPerSource) }

// Serve is ServeTLS with a choice: plain HTTP (behind a platform or reverse
// proxy that ends TLS) instead of TLS, and the per-source connection cap.
// Behind a proxy every connection comes from the proxy, so a per-source cap
// of the connection address would throttle everybody together: the caller
// passes MaxConns there, and the global cap and the per-client limiters
// (client address from X-Forwarded-For) remain.
func Serve(s *http.Server, tls bool, perSource int) error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	l := Limit(ln, MaxConns, perSource)
	l.Track(s)
	if !tls {
		return s.Serve(l)
	}
	return s.ServeTLS(l, "", "")
}

// Listener caps concurrent connections: at most perSource per source and at
// most max in total. Accept never blocks on a cap (a blocked Accept would
// let the kernel backlog fill and refuse everybody):
//
//   - a connection over its source's cap is closed at once;
//   - at the global cap, the connection that has been idle (keep-alive,
//     between requests) the longest is closed to make room – it is the
//     cheapest to lose, the client simply reconnects; if no connection is
//     idle, the new one is closed at once.
//
// Idle connections are known only if Track was called with the server. The
// per-source table holds only sources with an open connection, so it never
// has more than max entries. Every connection is released exactly once,
// however it ends: Close (also twice), a failed TLS handshake, eviction, or
// a hijacked connection being closed by its new owner.
type Listener struct {
	net.Listener
	max, perSource int
	now            func() time.Time

	mu       sync.Mutex
	open     int
	bySource map[netip.Prefix]int
	idle     map[*conn]time.Time // connections in http.StateIdle, since
}

// Limit wraps l (golang.org/x/net/netutil is not a dependency, hence this).
func Limit(l net.Listener, max, perSource int) *Listener {
	if max <= 0 || perSource <= 0 {
		panic("listen: limits must be positive")
	}
	return &Listener{Listener: l, max: max, perSource: perSource, now: time.Now,
		bySource: map[netip.Prefix]int{}, idle: map[*conn]time.Time{}}
}

// Track lets the listener see which connections are idle (chains s.ConnState).
// Call it before serving.
func (l *Listener) Track(s *http.Server) {
	prev := s.ConnState
	s.ConnState = func(nc net.Conn, st http.ConnState) {
		if c := unwrap(nc); c != nil && c.l == l {
			l.setState(c, st)
		}
		if prev != nil {
			prev(nc, st)
		}
	}
}

// unwrap finds our connection under the server's view of it (*tls.Conn).
func unwrap(nc net.Conn) *conn {
	for i := 0; i < 4 && nc != nil; i++ {
		if c, ok := nc.(*conn); ok {
			return c
		}
		u, ok := nc.(interface{ NetConn() net.Conn })
		if !ok {
			return nil
		}
		nc = u.NetConn()
	}
	return nil
}

func (l *Listener) setState(c *conn, st http.ConnState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.released {
		return
	}
	if st == http.StateIdle {
		l.idle[c] = l.now()
	} else {
		delete(l.idle, c)
	}
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		nc, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if c := l.admit(nc); c != nil {
			return c, nil
		}
		nc.Close()
	}
}

// sourceOf is the source key of a connection's remote address.
func sourceOf(a net.Addr) netip.Prefix {
	var ip netip.Addr
	if ta, ok := a.(*net.TCPAddr); ok {
		ip, _ = netip.AddrFromSlice(ta.IP)
	} else if a != nil {
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			ip = ap.Addr()
		}
	}
	return ratelimit.SourceKey(ip.Unmap())
}

// admit counts nc in, evicting the longest idle connection at the global
// cap; nil means nc must be closed.
func (l *Listener) admit(nc net.Conn) *conn {
	key := sourceOf(nc.RemoteAddr())
	l.mu.Lock()
	if l.bySource[key] >= l.perSource {
		l.mu.Unlock()
		return nil
	}
	var victim *conn
	if l.open >= l.max {
		var since time.Time
		for c, t := range l.idle {
			if victim == nil || t.Before(since) {
				victim, since = c, t
			}
		}
		if victim == nil {
			l.mu.Unlock()
			return nil
		}
		l.releaseLocked(victim)
	}
	l.open++
	l.bySource[key]++
	c := &conn{Conn: nc, l: l, key: key}
	l.mu.Unlock()
	if victim != nil {
		victim.Conn.Close() // its slot is already released; the server's Close of it is a no-op here
	}
	return c
}

func (l *Listener) release(c *conn) {
	l.mu.Lock()
	l.releaseLocked(c)
	l.mu.Unlock()
}

func (l *Listener) releaseLocked(c *conn) {
	if c.released {
		return
	}
	c.released = true
	l.open--
	if n := l.bySource[c.key] - 1; n > 0 {
		l.bySource[c.key] = n
	} else {
		delete(l.bySource, c.key)
	}
	delete(l.idle, c)
}

// counts returns the open connections, the sources tracked and the idle
// connections (tests).
func (l *Listener) counts() (open, sources, idle int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open, len(l.bySource), len(l.idle)
}

type conn struct {
	net.Conn
	l        *Listener
	key      netip.Prefix
	released bool // guarded by l.mu
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.l.release(c)
	return err
}
