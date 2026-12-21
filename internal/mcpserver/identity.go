package mcpserver

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// identity is how the MCP endpoint learns who a request acts as. Everything
// behind it – the tools, the gate's decisions, the session cap – is the same
// for both:
//
//   - entraIdentity (Entra mode): the Entra access token of every request,
//     verified statelessly; the person of the token; RFC 9728 metadata and
//     a WWW-Authenticate challenge so that clients start OAuth.
//   - ownerIdentity (single-user gate, 0008): no token, no metadata, no
//     challenge – every request acts as the owner, and its client address
//     is the only attribution (in every audit record of the call, and as the
//     key of the session cap).
type identity interface {
	// path is the path of the MCP endpoint.
	path() string
	// register adds the routes served next to the endpoint (metadata).
	register(mux *http.ServeMux)
	// authenticate decides who r acts as, refuses it if nobody, and hands
	// the result on to next.
	authenticate(next http.Handler) http.Handler
	// sessionKey is whose sessions r's counts against (after authenticate).
	sessionKey(r *http.Request) string
	// caller is who a tool call acts as, and the Caller of its records.
	caller(req *mcp.CallToolRequest) (access.Principal, gate.Caller, error)
}

func newIdentity(o Options) identity {
	if o.SingleUser {
		return ownerIdentity{}
	}
	return &entraIdentity{o: o, lim: newLimiter(o.Now)}
}

// defaultMCPPath is the endpoint's path when the configuration names none
// (config.MCPPath).
const defaultMCPPath = "/mcp"

// ── Entra ───────────────────────────────────────────────────────────────────

type entraIdentity struct {
	o   Options
	lim *limiter
}

func (e *entraIdentity) path() string {
	if u, err := url.Parse(e.o.Verifier.Config().MCPURL); err == nil && u.Path != "" {
		return u.Path
	}
	return defaultMCPPath
}

func (e *entraIdentity) register(mux *http.ServeMux) { e.o.Verifier.RegisterMetadata(mux) }

func (e *entraIdentity) authenticate(next http.Handler) http.Handler {
	// The SDK binds a session to TokenInfo.UserID when it is created and
	// refuses the session to any other user (403). The token was verified by
	// authenticate just before; this only hands the result to the SDK.
	bindUser := auth.RequireBearerToken(func(ctx context.Context, _ string, r *http.Request) (*auth.TokenInfo, error) {
		ep, ok := entra.FromContext(r.Context())
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{
			UserID: ep.OID,
			// Already checked by the verifier; the SDK insists on a value.
			Expiration: time.Now().Add(time.Minute),
			Extra:      map[string]any{principalKey: gate.Principal(ep)},
		}, nil
	}, nil)
	return authenticate(e.o, e.lim, bindUser(next))
}

func (e *entraIdentity) sessionKey(r *http.Request) string {
	ep, _ := entra.FromContext(r.Context()) // set by authenticate
	return ep.OID
}

func (e *entraIdentity) caller(req *mcp.CallToolRequest) (access.Principal, gate.Caller, error) {
	p, err := tokenPrincipal(req)
	return p, gate.Caller{Session: req.Session.ID()}, err
}

// ── single-user gate (0008) ─────────────────────────────────────────────────

// sourceHeader carries the client address the gate resolved for an MCP
// request (ratelimit.RemoteAddr: the connection's, or with trusted proxy
// hops the one from X-Forwarded-For) to the tool handlers: the SDK hands
// them the request's headers, not its context. A value the client sent
// itself is removed before the gate sets its own, so it is never the
// client's word.
const sourceHeader = "X-Agent-Gate-Source"

type ownerIdentity struct{}

func (ownerIdentity) path() string { return defaultMCPPath }

// register adds nothing: without protected-resource metadata (404) and
// without a challenge, an MCP client does not start OAuth.
func (ownerIdentity) register(*http.ServeMux) {}

// authenticate takes no token – an Authorization header is ignored, never
// answered with a challenge. What protects /mcp is the network
// (mcp_allowed_sources) and the router's Host and Origin checks; what a
// request can do is what the owner's activation allows (a locked gate does
// nothing).
func (ownerIdentity) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := remoteAddr(r)
		r.Header.Del(sourceHeader)
		r.Header.Set(sourceHeader, ip.String())
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		// As for an authenticated request in Entra mode: the response may
		// stream as long as the session needs.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		next.ServeHTTP(w, r)
	})
}

// sessionKey is the client's exact address (IPv4 address, IPv6 /128 – not
// the /64 of the rate limits): all clients are the owner, so the per-person
// cap is a per-address cap here – a client opening many sessions closes only
// the oldest of its own address. Clients sharing one address (NAT, a proxy
// without trusted_proxy_hops) share the cap and can close each other's.
func (ownerIdentity) sessionKey(r *http.Request) string {
	ip, _ := remoteAddr(r)
	return ip.String()
}

func (ownerIdentity) caller(req *mcp.CallToolRequest) (access.Principal, gate.Caller, error) {
	c := gate.Caller{Session: req.Session.ID(), Source: "unknown"}
	if req.Extra != nil {
		if s := req.Extra.Header.Get(sourceHeader); s != "" {
			c.Source = s
		}
	}
	return access.Owner(), c, nil
}
