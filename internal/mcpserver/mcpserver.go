// Package mcpserver exposes the gate to agents as an MCP server (Streamable
// HTTP) protected by Microsoft Entra ID – or, on a single-user gate (0008,
// Options.SingleUser), without any authentication: every request acts as
// the owner, identified to the audit by its source address (identity.go).
//
// The gate is only an OAuth resource server: every request carries an Entra
// access token for the gate's application (Bearer), validated statelessly by
// entra.Verifier. Identity comes from the verified token only – never from
// other headers or tool arguments. Every tool call acts as the person of the
// token on that HTTP request (so a refreshed token with changed roles takes
// effect at once), and an MCP session can only be used by the person (oid)
// who created it.
//
// Responses: no or a rejected token → 401 with a WWW-Authenticate challenge
// pointing to the protected-resource metadata; a valid token of a person who
// may not use the gate → 403 without detail; too many rejected requests from
// one address → 429. (Source restrictions, mcp_allowed_sources, are applied
// by internal/router in front of this handler.) The router bounds every
// answer with a write deadline; only an authenticated request has it
// cleared, just before the MCP handler serves it.
//
// Cookies are never read here: identity comes from the bearer token only (the
// router also strips the Cookie header before a request reaches this
// handler, so the UI's session cookie, which has Path=/, cannot matter).
package mcpserver

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshexec"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
)

// Rejected-request limit per source (IPv4 address or IPv6 /64), so a flood of
// bad tokens is cut off early. (Key downloads caused by bad tokens are bounded
// separately and process-wide by the verifier.)
const (
	rejectWindow = time.Minute
	rejectMax    = 30
	rejectTrack  = 10000 // sources tracked at most; beyond, the least active is evicted
)

// Options configures the MCP handler. Exactly one of Verifier and
// SingleUser says who a request acts as (identity.go).
type Options struct {
	Gate *gate.Gate
	// Verifier: Entra mode – every request carries an Entra access token for
	// the gate.
	Verifier *entra.Verifier
	// SingleUser: a single-user gate (0008) – no token; every request acts as
	// the owner (access.Owner) and is attributed by its client address.
	SingleUser bool
	// OnReject receives the detailed reason of every rejected token, for the
	// server log (never sent to the client).
	OnReject func(r *http.Request, err error)
	// Now is the clock of the reject limiter (nil = time.Now).
	Now func() time.Time
}

const principalKey = "agent-gate/principal"

// Handler returns the handler of the MCP side: the MCP endpoint at the path
// of the configured MCP URL (/mcp) and, in Entra mode, the RFC 9728
// metadata. internal/router sends exactly these paths here.
func Handler(o Options) http.Handler {
	if o.Gate == nil || (o.Verifier == nil) == !o.SingleUser {
		panic("mcpserver: Gate and either Verifier or SingleUser are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	id := newIdentity(o)
	server := newServer(o.Gate, id.caller)
	streamable := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{SessionTimeout: sessionIdle})
	sessions := &sessionCap{server: server, byKey: map[string][]capEntry{}}
	mux := http.NewServeMux()
	id.register(mux)
	mux.Handle(id.path(), id.authenticate(sessions.wrap(id.sessionKey, streamable)))
	return mux
}

// MCP sessions: an idle session is closed after sessionIdle (clients
// re-initialize transparently), and a person has at most
// maxSessionsPerPerson sessions – opening another closes their oldest, so a
// leaking client (or a stolen sign-in) cannot pile up sessions, and nobody
// else's sessions are affected. On a single-user gate (0008) every client is
// the owner: there the cap is per exact client address (identity.sessionKey),
// so a client cannot close the sessions of another address (clients behind
// one shared address can).
const (
	sessionIdle          = time.Hour
	maxSessionsPerPerson = 20
)

// sessionCap tracks which person created which session, using only the
// SDK's public surface: the session ID the handler returns in the
// Mcp-Session-Id response header, Server.Sessions for the live ones and
// ServerSession.Close. The cap is enforced when a session has actually been
// created – a request that creates none closes nothing – and all bookkeeping
// of one creation happens under one lock, so concurrent initializes cannot
// leave a person above the cap.
type sessionCap struct {
	server *mcp.Server
	mu     sync.Mutex
	seq    uint64                // registration counter
	byKey  map[string][]capEntry // per person (single-user: per source); oldest first
}

type capEntry struct {
	id  string
	seq uint64 // registered as the seq-th session
}

const sessionIDHeader = "Mcp-Session-Id"

// wrap counts every session next creates under key(r): the person's oid, or
// on a single-user gate the client's source (the identity decides; its
// authenticate ran before).
func (c *sessionCap) wrap(key func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := key(r)
		create := r.Method == http.MethodPost && r.Header.Get(sessionIDHeader) == ""
		next.ServeHTTP(w, r)
		if id := w.Header().Get(sessionIDHeader); create && id != "" {
			c.add(k, id)
		}
	})
}

// add registers a new session of oid (the cap's key), forgets ended sessions
// (of everybody) and closes the oldest sessions of oid above the cap.
func (c *sessionCap) add(oid, id string) {
	c.mu.Lock()
	before := c.seq
	c.mu.Unlock()
	// Sessions registered after this point may be missing from the snapshot;
	// only entries registered before it are forgotten when not live.
	live := map[string]bool{}
	for ss := range c.server.Sessions() {
		live[ss.ID()] = true
	}
	var victims []string
	c.mu.Lock()
	c.seq++
	for who, list := range c.byKey {
		list = slices.DeleteFunc(list, func(e capEntry) bool { return e.seq <= before && !live[e.id] })
		if len(list) == 0 {
			delete(c.byKey, who)
		} else {
			c.byKey[who] = list
		}
	}
	list := append(c.byKey[oid], capEntry{id: id, seq: c.seq})
	for len(list) > maxSessionsPerPerson {
		victims = append(victims, list[0].id)
		list = list[1:]
	}
	c.byKey[oid] = list
	c.mu.Unlock()
	if len(victims) == 0 {
		return
	}
	for ss := range c.server.Sessions() {
		if slices.Contains(victims, ss.ID()) {
			ss.Close()
		}
	}
}

var remoteAddr = ratelimit.RemoteAddr

// maxBody bounds the body of an authenticated MCP request (an rw_request of
// 20 steps with 256 KiB bodies, JSON-escaped, fits). An unauthenticated
// request is answered from its headers alone; its body is never read by the
// gate.
const maxBody = 16 << 20

// authenticate verifies the bearer token, refuses people who may not use the
// gate and stores the verified identity in the request context. Every
// rejection counts in the per-source limiter and is audited within the
// process-wide budget for unauthenticated requests, which also bounds the
// server log lines (OnReject) they cause: a 403 with the verified person
// (gate.RecordNotAllowed), a 401 with the source address only
// (gate.RecordUnauthenticated).
func authenticate(o Options, lim *limiter, next http.Handler) http.Handler {
	v := o.Verifier
	// logged writes the server log line of a rejection the budget recorded.
	logged := func(r *http.Request, d ratelimit.Decision, err error) {
		switch d {
		case ratelimit.Record:
			if o.OnReject != nil {
				o.OnReject(r, err)
			}
		case ratelimit.Suppress:
			if o.OnReject != nil {
				o.OnReject(r, errors.New("too many rejected requests – further ones are not logged until the window ends"))
			}
		}
	}
	unauthorized := func(r *http.Request, ip netip.Addr, code string, err error) {
		lim.reject(ip)
		logged(r, o.Gate.RecordUnauthenticated(audit.Event{Type: audit.TypeDenied, Message: "mcp", Code: code, Source: ip.String()}), err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _ := remoteAddr(r)
		if retry, limited := lim.limited(ip); limited {
			w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
			http.Error(w, "too many rejected requests", http.StatusTooManyRequests)
			return
		}
		raw, ok := entra.BearerToken(r)
		if !ok {
			// A malformed Authorization header counts as a presented token.
			presented := len(r.Header.Values("Authorization")) > 0
			code := "no_token"
			if presented {
				code = "invalid_token"
			}
			unauthorized(r, ip, code, errors.New(code))
			v.Challenge(w, presented)
			return
		}
		ep, err := v.VerifyAccessToken(r.Context(), raw)
		if err != nil {
			unauthorized(r, ip, "invalid_token", err)
			v.Challenge(w, !errors.Is(err, entra.ErrNoToken))
			return
		}
		if p := gate.Principal(ep); !access.MaySignIn(p) {
			lim.reject(ip)
			logged(r, o.Gate.RecordNotAllowed(p, audit.Event{Type: audit.TypeDenied, Message: "mcp", Code: "not_allowed", Source: ip.String()}),
				errors.New("valid token without agent-gate-member / agent-gate-admin role"))
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		// Authenticated: lift the router's write deadline, which every
		// answer above keeps (an unauthenticated client must not be able to
		// stall one without bound), so the response may stream as long as
		// the session needs. Errors (a ResponseWriter without deadline
		// support, e.g. in tests) are ignored, as in the router.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		next.ServeHTTP(w, r.WithContext(entra.NewContext(r.Context(), ep)))
	})
}

// limiter counts rejected requests per source (ratelimit.SourceKey: IPv4
// address or IPv6 /64) in a table of at most rejectTrack sources.
type limiter struct {
	rejects *ratelimit.Counter[netip.Prefix]
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{rejects: ratelimit.NewCounter[netip.Prefix](rejectWindow, rejectTrack, now)}
}

func (l *limiter) limited(ip netip.Addr) (time.Duration, bool) {
	n, left := l.rejects.Count(ratelimit.SourceKey(ip))
	return left, n >= rejectMax
}

// reject counts a rejected request of ip.
func (l *limiter) reject(ip netip.Addr) { l.rejects.Add(ratelimit.SourceKey(ip)) }

// Input types. The schema descriptions carry no numbers: limits are in the
// tool descriptions, generated from the gate's constants (help.go).
type execIn struct {
	Target  string `json:"target" jsonschema:"an ssh target from list_targets"`
	Command string `json:"command" jsonschema:"one read-only command line; on ssh-allowlist targets one allowlisted program with literal arguments, no shell syntax (see the target sheet: gate_help with target)"`
}

type httpIn struct {
	Target  string            `json:"target" jsonschema:"an http target from list_targets"`
	Method  string            `json:"method" jsonschema:"GET or HEAD; other methods only where the target allows them (see the target sheet)"`
	Path    string            `json:"path" jsonschema:"path relative to the target, starting with one '/', may include a query string"`
	Body    string            `json:"body,omitempty" jsonschema:"optional request body as text, for read routes that take one"`
	Headers map[string]string `json:"headers,omitempty" jsonschema:"optional extra request headers; never credentials – the gate adds them"`
}

type stepIn struct {
	Exec    string            `json:"exec,omitempty" jsonschema:"ssh targets: the command or script, sent to the target's shell exactly as written (under rw filters: one program with literal arguments)"`
	Method  string            `json:"method,omitempty" jsonschema:"http targets: the method, e.g. POST, PUT, PATCH or DELETE"`
	Path    string            `json:"path,omitempty" jsonschema:"http targets: path relative to the target, starting with one '/', may include a query string"`
	Body    string            `json:"body,omitempty" jsonschema:"http targets: request body as text (printable characters, tabs, newlines; binary bodies are not supported)"`
	Headers map[string]string `json:"headers,omitempty" jsonschema:"http targets: extra headers (e.g. Content-Type); never credentials – the gate adds them"`
	PutFile *putIn            `json:"put_file,omitempty" jsonschema:"ssh targets that allow it: deploy one file – from a source repository at an exact commit (the gate fetches it itself) or, where the target sheet allows it, with the content inline; your human approves the difference against the file on the target"`
}

type putIn struct {
	Source  string  `json:"source,omitempty" jsonschema:"from git: a source listed on the target sheet"`
	Commit  string  `json:"commit,omitempty" jsonschema:"from git: the full commit SHA (lowercase hex) – never a branch, tag or abbreviation"`
	Path    string  `json:"path,omitempty" jsonschema:"from git: the file's path in the repository, relative to its root, with forward slashes"`
	Content *string `json:"content,omitempty" jsonschema:"inline, where the target sheet allows it: the whole new content of the file as text (UTF-8, LF line endings) – instead of source, commit and path"`
	Dest    string  `json:"dest" jsonschema:"the absolute path of the file on the target, inside the roots listed on the target sheet"`
}

type rwIn struct {
	Target string   `json:"target" jsonschema:"a target from list_targets with rw_available true"`
	Steps  []stepIn `json:"steps" jsonschema:"the steps of one change, run in order after approval, stopping at the first failure"`
	Reason string   `json:"reason" jsonschema:"for your human, who approves it: what the change does and why"`
}

type statusIn struct {
	ID          string `json:"id" jsonschema:"request id from rw_request"`
	WaitSeconds int    `json:"wait_seconds,omitempty" jsonschema:"optional: wait up to this many seconds while the request is pending or running (capped, see the tool description)"`
}

// rwOut is a request as the agent sees it, with a link for the human and,
// while it waits for approval, what the agent must do next.
type rwOut struct {
	*approval.Request
	URL  string `json:"url,omitempty"`
	Next string `json:"next,omitempty"`
}

// agentRequest is r as an agent may see it: a copy whose steps carry no
// fixed prefix of an rw filter (an agent never gets the prefix content). r
// itself – stored, hashed with its prefixes, shown on the approval page – is
// not changed.
func agentRequest(r *approval.Request) *approval.Request {
	rc := *r
	rc.Steps = slices.Clone(r.Steps)
	for i := range rc.Steps {
		rc.Steps[i].Prefix = ""
	}
	return &rc
}

// nextPending tells the agent to tell its human – a tool call alone shows them
// nothing, and an agent that only polls rw_status leaves them guessing.
func nextPending(url string, first bool) string {
	link := "in the agent-gate UI"
	if url != "" {
		link = "at " + url
	}
	if first {
		return "Before calling rw_status, write your human a message now: this request waits for their approval " + link + ", with one sentence on what it changes. Then follow it with rw_status and wait_seconds."
	}
	return "Still waiting for your human's approval " + link + ". If you have not told them in a message yet, do it now; then keep waiting with wait_seconds."
}

// tokenPrincipal returns the person of the verified token of the HTTP
// request carrying this tool call (Entra mode).
func tokenPrincipal(req *mcp.CallToolRequest) (access.Principal, error) {
	if req.Extra != nil && req.Extra.TokenInfo != nil {
		if p, ok := req.Extra.TokenInfo.Extra[principalKey].(access.Principal); ok && p.OID != "" {
			return p, nil
		}
	}
	return access.Principal{}, &gate.Error{Code: gate.CodeForbidden, Msg: "not authenticated"}
}

// callerFunc says who a tool call acts as and how the audit records of the
// call name it (identity.go).
type callerFunc func(*mcp.CallToolRequest) (access.Principal, gate.Caller, error)

func newServer(g *gate.Gate, who callerFunc) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "agent-gate", Version: "0.4.0"}, &mcp.ServerOptions{Instructions: instructions})
	h := &helpSource{g: g, who: who}
	out := func(r *approval.Request) *rwOut {
		if r == nil {
			return nil
		}
		o := &rwOut{Request: agentRequest(r)}
		if g.UIURL != "" {
			o.URL = strings.TrimSuffix(g.UIURL, "/") + "/rw/" + r.ID
		}
		return o
	}

	mcp.AddTool(s, h.tool("list_targets"), func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, *gate.Status, error) {
		p, _, err := who(req)
		if err != nil {
			return nil, nil, err
		}
		if g.OwnerLocked() { // single-user (0008): a locked gate shows nothing of the policy
			return nil, nil, toolErr(gate.ErrOwnerLocked())
		}
		st, err := g.Status(p)
		return nil, st, toolErr(err)
	})

	mcp.AddTool(s, h.tool("ro_exec"), func(ctx context.Context, req *mcp.CallToolRequest, in execIn) (*mcp.CallToolResult, *sshexec.Result, error) {
		p, c, err := who(req)
		if err != nil {
			return nil, nil, err
		}
		if g.OwnerLocked() { // single-user (0008): a locked gate shows nothing of the policy
			return nil, nil, toolErr(gate.ErrOwnerLocked())
		}
		res, err := g.ROExec(gate.WithCaller(ctx, c), p, in.Target, in.Command)
		return nil, res, toolErr(err)
	})

	mcp.AddTool(s, h.tool("ro_http"), func(ctx context.Context, req *mcp.CallToolRequest, in httpIn) (*mcp.CallToolResult, *httpexec.Response, error) {
		p, c, err := who(req)
		if err != nil {
			return nil, nil, err
		}
		if g.OwnerLocked() { // single-user (0008): a locked gate shows nothing of the policy
			return nil, nil, toolErr(gate.ErrOwnerLocked())
		}
		res, err := g.ROHTTP(gate.WithCaller(ctx, c), p, in.Target, httpexec.Request{Method: in.Method, Path: in.Path, Body: in.Body, Headers: in.Headers})
		return nil, res, toolErr(err)
	})

	mcp.AddTool(s, h.tool("rw_request"), func(ctx context.Context, req *mcp.CallToolRequest, in rwIn) (*mcp.CallToolResult, *rwOut, error) {
		p, c, err := who(req)
		if err != nil {
			return nil, nil, err
		}
		if g.OwnerLocked() { // single-user (0008): a locked gate shows nothing of the policy
			return nil, nil, toolErr(gate.ErrOwnerLocked())
		}
		steps := make([]approval.Step, len(in.Steps))
		for i, st := range in.Steps {
			if st.Method != "" || st.Path != "" || st.Body != "" || len(st.Headers) > 0 {
				steps[i].HTTP = &httpexec.Request{Method: st.Method, Path: st.Path, Body: st.Body, Headers: st.Headers}
			}
			steps[i].Exec = st.Exec
			if st.PutFile != nil {
				pf := &approval.PutFile{Source: st.PutFile.Source, Commit: st.PutFile.Commit, Path: st.PutFile.Path, Dest: st.PutFile.Dest}
				if content := st.PutFile.Content; content != nil {
					pf.Inline, pf.Content = true, append(make([]byte, 0, len(*content)), *content...)
				}
				steps[i].Put = pf
			}
		}
		r, err := g.RWRequest(gate.WithCaller(ctx, c), p, in.Target, steps, in.Reason)
		o := out(r)
		if o != nil && o.State == approval.Pending {
			o.Next = nextPending(o.URL, true)
			if note := g.ReadOnlyNote(p); note != "" { // 0007: approving needs an unlock for writing first
				o.Next += " " + note
			}
		}
		return nil, o, toolErr(err)
	})

	mcp.AddTool(s, h.tool("rw_status"), func(ctx context.Context, req *mcp.CallToolRequest, in statusIn) (*mcp.CallToolResult, *rwOut, error) {
		p, c, err := who(req)
		if err != nil {
			return nil, nil, err
		}
		if g.OwnerLocked() { // single-user (0008): a locked gate shows nothing of the policy
			return nil, nil, toolErr(gate.ErrOwnerLocked())
		}
		if c.Source != "" { // single-user (0008): every record of a call names its source
			ctx = gate.WithCaller(ctx, c)
		}
		r, err := g.RWStatus(ctx, p, in.ID, time.Duration(in.WaitSeconds)*time.Second)
		o := out(r)
		if o != nil && o.State == approval.Pending {
			o.Next = nextPending(o.URL, false)
			if note := g.ReadOnlyNote(p); note != "" {
				o.Next += " " + note
			}
		}
		return nil, o, toolErr(err)
	})
	h.addHelp(s)
	return s
}

// toolErr turns gate errors into tool errors the model can read ("code: message").
func toolErr(err error) error {
	if err == nil {
		return nil
	}
	var ge *gate.Error
	if errors.As(err, &ge) {
		return ge
	}
	return err
}
