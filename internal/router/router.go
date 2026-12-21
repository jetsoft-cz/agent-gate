// Package router puts everything the gate serves on one address and port:
//
//	/mcp                                          MCP endpoint (agents, Entra bearer tokens)
//	/.well-known/oauth-protected-resource[/mcp]   RFC 9728 metadata of the MCP endpoint
//	/admin/...                                    the UI for people (Entra sign-in)
//	/healthz                                      200 "ok", unauthenticated, for the platform's probe
//	/runner/control, /runner/stream               runners (WebSocket, signed handshake; 0006 §7)
//	/                                             302 to /admin/
//	anything else                                 404
//
// Per route group it applies the source restrictions (mcp_allowed_sources to
// the MCP endpoint and the metadata, ui_allowed_sources to /admin) and the
// write deadline: UIWriteTimeout on the UI, OtherWriteTimeout on the rest,
// /mcp included – the MCP handler clears it only once a request is
// authenticated (long-lived streaming responses of signed-in agents), so no
// answer to a client without a valid sign-in can stall without bound. The
// server itself has no WriteTimeout (internal/listen); because a write
// deadline set on an HTTP/1.1 connection outlives the request, every route
// sets its own.
//
// The MCP side never sees a cookie: the Cookie header is removed before a
// request reaches it, so the UI's session cookie (Path=/, required by the
// __Host- prefix) cannot influence it. No UI route is reachable outside
// /admin.
//
// A single-user gate (Options.PublicURL, 0008) adds a Host check on both
// sides and an Origin check on the MCP side (guard.go): its /mcp takes no
// token, so web pages must not be able to reach it.
package router

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
)

// Write deadlines per route group.
const (
	// UIWriteTimeout bounds a UI response from the start of the request. It
	// must cover an activation: a Passbolt login takes up to ~30 s per call,
	// and activations of several people queue.
	UIWriteTimeout = 3 * time.Minute
	// OtherWriteTimeout bounds the metadata, the root redirect, 404s and
	// every /mcp answer until the MCP handler has authenticated the request
	// and cleared it (longer than a token verification can take, so it
	// never expires before that point).
	OtherWriteTimeout = time.Minute
)

// Options configures the router.
type Options struct {
	// MCP serves config.MCPPath and the protected-resource metadata paths
	// (mcpserver.Handler).
	MCP http.Handler
	// UI serves everything under config.UIPrefix; it receives the full path
	// (ui.Server.Handler).
	UI http.Handler
	// Runner serves proto.PathPrefix (the gate's runner hub); nil: not
	// served. Not under either source restriction (a runner connects from
	// its own network; the hub has its own limits), no cookies, no write
	// deadline (the hub clears it: a runner's connection lives for hours).
	Runner http.Handler
	// MCPAllowedSources / UIAllowedSources: if not empty, only connections
	// from these ranges reach the MCP side / the UI (the client address: the connection's, or with
	// TrustedProxyHops the one from X-Forwarded-For; other forwarded headers
	// are never trusted). Others get 403.
	MCPAllowedSources []netip.Prefix
	UIAllowedSources  []netip.Prefix
	// SourceLimits, if set, is asked on every request instead of the two
	// lists above: the restrictions are policy and change without a restart
	// (gate.Gate.SourceLimits).
	SourceLimits func() (mcp, ui []netip.Prefix)
	// TrustedProxyHops: see config.Server.TrustedProxyHops. With N >= 1 the
	// client address every user of ratelimit.RemoteAddr sees (limiters, source
	// restrictions, audit) is the N-th entry from the right of X-Forwarded-For
	// (ratelimit.ClientAddr); a request without it gets 400. 0: the
	// connection's address.
	TrustedProxyHops int
	// UIWriteTimeout overrides the UI write deadline (0 = UIWriteTimeout;
	// tests shorten it).
	UIWriteTimeout time.Duration
	// PublicURL is set on a single-user gate only (0008): the gate's public
	// URL (server.url). Then /mcp, its metadata paths and /admin answer only
	// requests whose Host is that URL's host[:port] (421 otherwise: DNS
	// rebinding), and /mcp refuses a request whose Origin is any other origin
	// (403; no CORS headers are ever sent). See guard.go.
	PublicURL string
}

// New returns the handler of the gate's one server.
func New(o Options) http.Handler {
	if o.MCP == nil || o.UI == nil {
		panic("router: MCP and UI handlers are required")
	}
	uiWrite := o.UIWriteTimeout
	if uiWrite <= 0 {
		uiWrite = UIWriteTimeout
	}
	mcpSide := sourceFilter(o.limits(true), withoutCookies(o.MCP))
	ui := sourceFilter(o.limits(false), o.UI)
	if o.PublicURL != "" {
		g := newBrowserGuard(o.PublicURL)
		mcpSide, ui = g.mcp(mcpSide), g.host(ui)
	}

	mux := http.NewServeMux()
	// Health probe of the platform: exempt from the proxy middleware and the
	// source restrictions (the probe may carry no X-Forwarded-For); a constant
	// answer, nothing about the gate.
	mux.Handle(HealthPath, writeDeadline(OtherWriteTimeout, http.HandlerFunc(health)))
	// The MCP handler clears the deadline of an authenticated request only;
	// the source filter's 403 and every unauthenticated answer keep it.
	mcpBounded := writeDeadline(OtherWriteTimeout, mcpSide)
	mux.Handle(config.MCPPath, mcpBounded)
	mux.Handle(entra.WellKnownPath, mcpBounded)
	mux.Handle(entra.WellKnownPath+config.MCPPath, mcpBounded)
	if o.Runner != nil {
		mux.Handle(proto.PathPrefix, withoutCookies(o.Runner))
	}
	mux.Handle(config.UIPrefix+"/", writeDeadline(uiWrite, ui))
	mux.Handle("/", writeDeadline(OtherWriteTimeout, http.HandlerFunc(root)))
	return trustedProxy(o.TrustedProxyHops, mux)
}

// HealthPath is the unauthenticated liveness endpoint.
const HealthPath = "/healthz"

func health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Write([]byte("ok\n"))
}

// trustedProxy resolves the client address once per request (hops >= 1) and
// refuses a request for which it cannot be resolved; /healthz is exempt. With
// hops == 0 it does nothing.
func trustedProxy(hops int, next http.Handler) http.Handler {
	if hops <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == HealthPath {
			next.ServeHTTP(w, r)
			return
		}
		ip, ok := ratelimit.ClientAddr(r, hops)
		if !ok {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, ratelimit.WithClient(r, ip))
	})
}

// root redirects the bare host to the UI; everything else unknown is 404.
func root(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		http.Redirect(w, r, config.UIPrefix+"/", http.StatusFound)
		return
	}
	http.NotFound(w, r)
}

// writeDeadline sets the connection's write deadline for this response: d
// from now, or none for d == 0. Errors (a ResponseWriter without deadline
// support, e.g. in tests) are ignored.
func writeDeadline(d time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var t time.Time
		if d > 0 {
			t = time.Now().Add(d)
		}
		_ = http.NewResponseController(w).SetWriteDeadline(t)
		next.ServeHTTP(w, r)
	})
}

// withoutCookies removes the Cookie header: identity on the MCP side comes
// from the bearer token only.
func withoutCookies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("Cookie")
		next.ServeHTTP(w, r)
	})
}

// limits returns the source restriction of the MCP side (mcp) or the UI.
func (o Options) limits(mcp bool) func() []netip.Prefix {
	if o.SourceLimits != nil {
		f := o.SourceLimits
		return func() []netip.Prefix {
			m, u := f()
			if mcp {
				return m
			}
			return u
		}
	}
	fixed := o.UIAllowedSources
	if mcp {
		fixed = o.MCPAllowedSources
	}
	return func() []netip.Prefix { return fixed }
}

// sourceFilter lets only connections from allowed ranges through; an empty
// list allows every source. allowed is asked on every request.
func sourceFilter(allowed func() []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		list := allowed()
		if len(list) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		if ip, ok := ratelimit.RemoteAddr(r); ok {
			for _, p := range list {
				if p.Contains(ip) {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	})
}
