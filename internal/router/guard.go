package router

import (
	"net/http"
	"net/url"
	"strings"
)

// browserGuard keeps web pages out of a single-user gate (0008).
//
// There /mcp takes no token and the first-setup route of the UI is open on
// a virgin gate, so a malicious page opened in a browser inside the network
// must not be able to drive either:
//
//   - DNS rebinding: the page's own name, re-pointed at the gate's address,
//     would make the browser treat the gate as same-origin with the page.
//     Such a request carries the page's name in Host. /mcp, its metadata
//     paths and /admin answer only requests whose Host is the host[:port] of
//     server.url (421 Misdirected Request otherwise). Behind a reverse proxy
//     (tls = "off", trusted_proxy_hops) the proxy must pass the public Host
//     on: a proxy that rewrites it to the backend's address makes every
//     request 421 – fail closed.
//   - Cross-origin requests to /mcp: a page may send a "simple" POST to any
//     address without CORS. Browsers send Origin on every POST (and on
//     every cross-origin request); /mcp refuses any Origin other than the
//     gate's own (403), as the MCP specification requires of servers. An MCP
//     client that is not a browser sends no Origin and is not affected. No
//     CORS header is ever sent, so a page cannot read an answer either.
//
// The UI keeps its own Origin check (same origin on every POST, CSRF token
// on every action) and applies it to its unauthenticated routes as well.
// What this does not cover: a browser on the gate's own origin (a page served
// by the gate itself – the UI is the only one, under a strict CSP), and
// non-browser clients in the network, which are what /mcp serves.
type browserGuard struct {
	public string // host[:port] of server.url, lower case, without :443
	origin string // https://host[:port] of server.url
}

func newBrowserGuard(publicURL string) *browserGuard {
	u, err := url.Parse(publicURL)
	if err != nil || u.Host == "" {
		// config.Validate refuses such a URL; never guard against nothing
		panic("router: PublicURL must be the gate's absolute URL")
	}
	h := normalHost(u.Host)
	return &browserGuard{public: h, origin: "https://" + h}
}

// normalHost lower-cases host[:port] and drops the default port of https.
func normalHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ":443")
}

// host refuses a request for any other host than the gate's.
func (g *browserGuard) host(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if normalHost(r.Host) != g.public {
			http.Error(w, "misdirected request: this gate answers only as "+g.public, http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// mcp is host and, in addition, refuses any foreign Origin (also "null")
// and any request a browser marks as coming from another site
// (Sec-Fetch-Site other than same-origin or none: a browser sends it with
// every request, also those that carry no Origin).
func (g *browserGuard) mcp(next http.Handler) http.Handler {
	return g.host(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if vs := r.Header.Values("Origin"); len(vs) > 0 && (len(vs) > 1 || normalHost(vs[0]) != g.origin) {
			http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
			return
		}
		if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" && s != "none" {
			http.Error(w, "forbidden: cross-site request", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	}))
}
