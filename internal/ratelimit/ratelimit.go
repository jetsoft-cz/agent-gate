// Package ratelimit counts events per key in fixed time windows, in a table
// of bounded size, and derives from that request limits (Counter) and audit
// budgets (Budget). It is shared by the MCP endpoint, the UI, the listener and the gate.
package ratelimit

import (
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Counter counts events per key in fixed windows that start at a key's first
// event. At most track keys are kept: when the table is full, expired windows
// are dropped first; if none has expired, the key with the fewest events (the
// oldest among equals) is dropped – never everybody at once, and never a busy
// key while one-off keys of a distributed flood are tracked.
type Counter[K comparable] struct {
	window time.Duration
	track  int
	now    func() time.Time

	mu   sync.Mutex
	seen map[K]*entry
}

type entry struct {
	start time.Time
	n     int
}

// NewCounter returns a counter; now nil means time.Now.
func NewCounter[K comparable](window time.Duration, track int, now func() time.Time) *Counter[K] {
	if window <= 0 || track <= 0 {
		panic("ratelimit: window and track must be positive")
	}
	if now == nil {
		now = time.Now
	}
	return &Counter[K]{window: window, track: track, now: now, seen: map[K]*entry{}}
}

// Add counts one event of key and returns the number of events of key in its
// current window, this one included.
func (c *Counter[K]) Add(key K) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	e := c.seen[key]
	if e == nil || now.Sub(e.start) >= c.window {
		if e == nil && len(c.seen) >= c.track {
			c.evictLocked(now)
		}
		e = &entry{start: now}
		c.seen[key] = e
	}
	e.n++
	return e.n
}

// Count returns the number of events of key in its current window and the
// time left in that window (0, 0 when there is none).
func (c *Counter[K]) Count(key K) (int, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.seen[key]
	if e == nil {
		return 0, 0
	}
	left := c.window - c.now().Sub(e.start)
	if left <= 0 {
		delete(c.seen, key)
		return 0, 0
	}
	return e.n, left
}

// Len is the number of keys tracked.
func (c *Counter[K]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

func (c *Counter[K]) evictLocked(now time.Time) {
	var victim K
	var ve *entry
	for k, e := range c.seen {
		if now.Sub(e.start) >= c.window {
			delete(c.seen, k)
			continue
		}
		if ve == nil || e.n < ve.n || (e.n == ve.n && e.start.Before(ve.start)) {
			victim, ve = k, e
		}
	}
	if len(c.seen) >= c.track {
		delete(c.seen, victim)
	}
}

// Decision says what to do with one audit record under a Budget.
type Decision int

const (
	Skip     Decision = iota // over budget: write nothing
	Record                   // within budget: write the record
	Suppress                 // the first one over budget: write one "audit_suppressed" record instead
)

// Budget allows max records per key and window, then one Suppress, then Skip
// until the key's window ends.
type Budget[K comparable] struct {
	c   *Counter[K]
	max int
}

// NewBudget returns a budget; now nil means time.Now.
func NewBudget[K comparable](max int, window time.Duration, track int, now func() time.Time) *Budget[K] {
	return &Budget[K]{c: NewCounter[K](window, track, now), max: max}
}

// Take counts one record of key and decides about it.
func (b *Budget[K]) Take(key K) Decision {
	switch n := b.c.Add(key); {
	case n <= b.max:
		return Record
	case n == b.max+1:
		return Suppress
	}
	return Skip
}

// SourceKey is the key of a client address: an IPv4 address or an IPv6 /64
// (one customer network; rotating addresses inside it does not evade a
// limit). An invalid address is one shared bucket.
func SourceKey(ip netip.Addr) netip.Prefix {
	bits := 64
	if ip.Is4() || !ip.IsValid() {
		bits = ip.BitLen() // 32, or -1 for an invalid address
	}
	p, _ := ip.Prefix(bits)
	return p
}

// RemoteAddr is the client address of the request: the address resolved by
// the router's proxy middleware (WithClient) when trusted_proxy_hops is set,
// otherwise the address of the connection. Forwarded headers are read only in
// ClientAddr, never here.
func RemoteAddr(r *http.Request) (netip.Addr, bool) {
	if ip, ok := r.Context().Value(clientKey{}).(netip.Addr); ok {
		return ip, true
	}
	return connAddr(r)
}

// connAddr is the address of the connection.
func connAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}
