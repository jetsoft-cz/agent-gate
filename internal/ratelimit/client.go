package ratelimit

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
)

type clientKey struct{}

// WithClient returns r with ip recorded as the client address that RemoteAddr
// reports. Only the router's proxy middleware calls it, after ClientAddr.
func WithClient(r *http.Request, ip netip.Addr) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), clientKey{}, ip))
}

// ClientAddr is the one place that decides which address a request counts
// as coming from, behind trusted reverse proxies.
//
// hops == 0: the connection's remote address; forwarded headers are ignored.
//
// hops == N >= 1: the entry N places from the right of X-Forwarded-For – the
// address the N-th trusted proxy appended for the connection it received.
// Entries to its left were supplied by the client (or by proxies before the
// trusted ones) and are never looked at, so a client cannot choose its address
// by sending its own header. Several header lines count as one list in order;
// an entry may carry a port ("1.2.3.4:5678", "[::1]:80") as App Service
// appends it.
//
// Fails closed: with fewer than N entries, or an unparsable one at that
// place, ok is false and the caller must refuse the request. Falling back to
// the connection's address would be wrong in both cases: it is the proxy's
// own (internal) address, which a source restriction written for internal
// ranges could admit, and one shared bucket for the limiter. A request that
// does not carry the header the proxy always adds did not come through the
// proxy as configured.
func ClientAddr(r *http.Request, hops int) (netip.Addr, bool) {
	if hops <= 0 {
		return connAddr(r)
	}
	var entries []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		entries = append(entries, strings.Split(v, ",")...)
	}
	if len(entries) < hops {
		return netip.Addr{}, false
	}
	return parseForwarded(entries[len(entries)-hops])
}

// parseForwarded parses one X-Forwarded-For entry: an IP address, with an
// optional port, IPv6 in brackets or not.
func parseForwarded(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		if ip, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil {
			return ip.Unmap(), true
		}
	}
	return netip.Addr{}, false
}
