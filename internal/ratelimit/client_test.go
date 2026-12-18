package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientAddr(t *testing.T) {
	for _, c := range []struct {
		name   string
		hops   int
		remote string
		xff    []string // header lines
		want   string   // "" = refused
	}{
		{"hops 0 ignores the header", 0, "192.0.2.1:1000", []string{"203.0.113.9"}, "192.0.2.1"},
		{"hops 0 without header", 0, "[2001:db8::1]:1000", nil, "2001:db8::1"},
		{"hops 1", 1, "10.0.0.1:1", []string{"203.0.113.9"}, "203.0.113.9"},
		{"hops 1 with port", 1, "10.0.0.1:1", []string{"203.0.113.9:5678"}, "203.0.113.9"},
		{"hops 1 ipv6 with port", 1, "10.0.0.1:1", []string{"[2001:db8::7]:80"}, "2001:db8::7"},
		{"hops 1 ipv6 bare", 1, "10.0.0.1:1", []string{"2001:db8::7"}, "2001:db8::7"},
		{"hops 1 ipv6 bracketed without port", 1, "10.0.0.1:1", []string{"[2001:db8::7]"}, "2001:db8::7"},
		{"hops 1 mapped", 1, "10.0.0.1:1", []string{"::ffff:203.0.113.9"}, "203.0.113.9"},
		{"hops 1 spoofed left entries ignored", 1, "10.0.0.1:1", []string{"1.1.1.1, 10.0.0.5, 203.0.113.9"}, "203.0.113.9"},
		{"hops 1 spoof in an earlier line", 1, "10.0.0.1:1", []string{"1.1.1.1", "203.0.113.9:44"}, "203.0.113.9"},
		{"hops 2", 2, "10.0.0.1:1", []string{"1.1.1.1, 203.0.113.9, 10.0.0.2"}, "203.0.113.9"},
		{"hops 2 over two lines", 2, "10.0.0.1:1", []string{"203.0.113.9", "10.0.0.2"}, "203.0.113.9"},
		{"hops 2 too short", 2, "10.0.0.1:1", []string{"203.0.113.9"}, ""},
		{"missing header", 1, "10.0.0.1:1", nil, ""},
		{"empty header", 1, "10.0.0.1:1", []string{""}, ""},
		{"garbage", 1, "10.0.0.1:1", []string{"1.1.1.1, not-an-ip"}, ""},
		{"garbage left of the trusted entry is harmless", 1, "10.0.0.1:1", []string{"garbage, 203.0.113.9"}, "203.0.113.9"},
		{"trailing comma", 1, "10.0.0.1:1", []string{"203.0.113.9,"}, ""},
		{"hostname", 1, "10.0.0.1:1", []string{"example.com"}, ""},
		{"port only garbage", 1, "10.0.0.1:1", []string{"203.0.113.9:notaport"}, ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		for _, l := range c.xff {
			r.Header.Add("X-Forwarded-For", l)
		}
		ip, ok := ClientAddr(r, c.hops)
		switch {
		case c.want == "" && ok:
			t.Errorf("%s: want refusal, got %s", c.name, ip)
		case c.want != "" && (!ok || ip.String() != c.want):
			t.Errorf("%s: got %s %v, want %s", c.name, ip, ok, c.want)
		}
	}
}

// RemoteAddr reports what WithClient recorded, and the connection otherwise;
// the header alone never matters to it.
func TestRemoteAddrUsesResolvedClient(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if ip, _ := RemoteAddr(r); ip.String() != "10.0.0.1" {
		t.Errorf("header trusted without the middleware: %s", ip)
	}
	ip, _ := ClientAddr(r, 1)
	var r2 *http.Request = WithClient(r, ip)
	if got, _ := RemoteAddr(r2); got.String() != "203.0.113.9" {
		t.Errorf("resolved client: %s", got)
	}
}
