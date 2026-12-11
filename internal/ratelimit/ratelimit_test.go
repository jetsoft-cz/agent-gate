package ratelimit

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestCounterWindowAndEviction(t *testing.T) {
	now := time.Now()
	c := NewCounter[string](time.Minute, 3, func() time.Time { return now })
	for i := 1; i <= 5; i++ {
		if n := c.Add("busy"); n != i {
			t.Fatalf("count %d, want %d", n, i)
		}
	}
	c.Add("a")
	c.Add("b")
	c.Add("c") // evicts the least active of a, b – never "busy"
	if n, _ := c.Count("busy"); n != 5 {
		t.Fatalf("busy key evicted: %d", n)
	}
	if c.Len() > 3 {
		t.Fatalf("%d keys tracked", c.Len())
	}
	now = now.Add(time.Minute)
	if n, left := c.Count("busy"); n != 0 || left != 0 {
		t.Fatalf("after the window: %d %v", n, left)
	}
	if n := c.Add("busy"); n != 1 {
		t.Fatalf("new window starts at %d", n)
	}
}

func TestBudget(t *testing.T) {
	now := time.Now()
	b := NewBudget[string](2, time.Minute, 10, func() time.Time { return now })
	want := []Decision{Record, Record, Suppress, Skip, Skip}
	for i, w := range want {
		if d := b.Take("k"); d != w {
			t.Fatalf("take %d: %v, want %v", i, d, w)
		}
	}
	if d := b.Take("other"); d != Record {
		t.Fatal("budgets are per key")
	}
	now = now.Add(time.Minute)
	if d := b.Take("k"); d != Record {
		t.Fatal("budget not renewed")
	}
}

func TestSourceKey(t *testing.T) {
	a := SourceKey(netip.MustParseAddr("2001:db8:1:2::1"))
	b := SourceKey(netip.MustParseAddr("2001:db8:1:2:ffff::9"))
	if a != b || a.Bits() != 64 {
		t.Fatalf("IPv6 not keyed by /64: %v %v", a, b)
	}
	if k := SourceKey(netip.MustParseAddr("192.0.2.1")); k.Bits() != 32 {
		t.Fatalf("IPv4 key %v", k)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[::ffff:192.0.2.7]:443"
	if ip, ok := RemoteAddr(r); !ok || ip.String() != "192.0.2.7" {
		t.Fatalf("remote %v %v", ip, ok)
	}
}
