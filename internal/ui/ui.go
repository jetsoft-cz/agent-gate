// Package ui is the web UI for people: Entra sign-in, activation of the
// signed-in person's access with their passkey (and an OTP where Passbolt is
// used), their write requests (approve / reject) and recent events on the
// dashboard, and for administrators – with the dashboard's "View all"
// switch – everybody's requests (reject only) and events, other people's
// passkeys on the passkey page, and the editor of role → target assignments
// (targets themselves are read-only facts from the configuration).
//
// The UI lives under Prefix (/admin) on the gate's one address, next to the
// MCP endpoint (internal/router); every route, link, form action and redirect
// is built with path(). An exposed deployment restricts /admin to the
// people's networks with ui_allowed_sources.
//
// Every action goes through the gate with the signed-in person's principal;
// the UI itself decides nothing about targets.
//
// Server-rendered HTML with a strict CSP: styles and scripts only from static
// same-origin files (assets.go) – one stylesheet, the theme script, two
// files for passkey ceremonies (passkeys.go) and the live-update script
// (live.go: notifications over Server-Sent Events, regions fetched again as
// fragments of the same pages); no inline script or style.
package ui

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

const (
	sessionCookie = "__Host-agate"
	loginCookie   = "__Host-agate-login"
	// sessionTTL is the absolute lifetime of a UI session. The roles in a
	// session are those of the sign-in, so a role removed in Entra takes
	// effect in the UI at the latest after this time (or at the next
	// sign-in). The value of the pre-Entra UI is kept.
	sessionTTL = 12 * time.Hour
	// ownerSessionTTL is the absolute lifetime of a UI session on a
	// single-user gate (0008): the owner signs in with a passkey, there are
	// no roles that could change, and the session is in effect a binding of
	// this browser to the owner. Sessions live in this process's memory only
	// – a restart ends them. A stolen session cookie is UI access for up to
	// this long, but nothing that needs a passkey: no unlock, no approval of
	// a write, no policy or secret change, no new passkey (the step-up asks
	// for a passkey whatever the session's age).
	ownerSessionTTL = 30 * 24 * time.Hour
	// loginTTL is how long a started sign-in (the sealed login cookie) stays
	// valid.
	loginTTL = 10 * time.Minute

	// Per source (IPv4 address or IPv6 /64), at most loginPerSource sign-ins
	// started (GET /login) and, separately, at most loginPerSource calls to
	// Entra's token endpoint (GET /callback with a valid sealed state) per
	// loginWindow; beyond, 429 for that source only. At most loginTrack
	// sources are tracked per counter (the least active evicted first).
	// There is no global cap: a global cap is something a few anonymous
	// sources could fill to keep everybody else out. The server keeps no
	// state per started sign-in (see sealLogin), so starting sign-ins cannot
	// crowd out anybody else's; the /login limit is only a courtesy.
	loginPerSource = 20
	loginWindow    = time.Minute
	loginTrack     = 10000

	// maxForm bounds the body of a UI action (read only after the session is
	// verified).
	maxForm = 64 << 10
)

// Authenticator runs the Entra sign-in (*entra.Authenticator).
type Authenticator interface {
	AuthCodeURL(state, nonce, verifier string, opts ...entra.AuthOption) string
	Exchange(ctx context.Context, code, nonce, verifier string) (entra.Principal, error)
}

// Gate is what the UI needs from the gate (*gate.Gate).
type Gate interface {
	Status(p access.Principal) (*gate.Status, error)
	MaxTTL() time.Duration
	SetTargetOpen(ctx context.Context, p access.Principal, target string, open bool) error
	Lock(ctx context.Context, p access.Principal) error
	// Downgrade drops the person's activation to read-only (0007): no gesture.
	Downgrade(ctx context.Context, p access.Principal) error
	LockAll(ctx context.Context, p access.Principal) error

	RWList(p access.Principal) []*approval.Request
	RWListAll(p access.Principal) ([]*approval.Request, error)
	RWGet(p access.Principal, id string) (*approval.Request, error)
	MayApprove(p access.Principal, r *approval.Request) error
	ApproveWithPasskey(ctx context.Context, p access.Principal, id, hash string, proof *gate.PasskeyProof) (<-chan struct{}, error)
	BeginPasskeyApproval(ctx context.Context, p access.Principal, id string) (options, pending []byte, err error)
	PasskeyNeeded(p access.Principal, r *approval.Request) (bool, error)
	// WriteLevel: the person's activation is read + write; ApprovalNeedsOTP:
	// approving r also takes an OTP of the gate's Passbolt account (0007).
	WriteLevel(p access.Principal) bool
	ApprovalNeedsOTP(p access.Principal, r *approval.Request) bool
	Reject(ctx context.Context, p access.Principal, id, note string) error

	Catalogue(p access.Principal) ([]gate.TargetDef, *gate.Assignments, error)
	AuditForwardState(p access.Principal) (*audit.ForwardState, error)

	// The policy (gate/policy.go): every change is prepared, reviewed and
	// confirmed with the administrator's passkey.
	Policy(p access.Principal) (*gate.PolicyView, error)
	ExportPolicy(ctx context.Context, p access.Principal) (string, error)
	SealReview(p access.Principal) (*gate.SealReview, error)
	PreparePolicyItem(ctx context.Context, p access.Principal, src netip.Addr, kind, name, body, expect string, remove bool) (*gate.PolicyChange, error)
	PrepareAssignment(ctx context.Context, p access.Principal, src netip.Addr, role, target string, gr, expect access.Grant) (*gate.PolicyChange, error)
	PrepareImport(ctx context.Context, p access.Principal, src netip.Addr, data []byte) (*gate.PolicyChange, error)
	PrepareReseal(ctx context.Context, p access.Principal, src netip.Addr) (*gate.PolicyChange, error)
	PrepareRestore(ctx context.Context, p access.Principal, src netip.Addr) (*gate.PolicyChange, error)
	PolicyChangeGet(p access.Principal, id string) (*gate.PolicyChange, error)
	CancelPolicyChange(p access.Principal, id string)
	BeginPolicyChange(ctx context.Context, p access.Principal, id string) (options, pending []byte, err error)
	ApplyPolicyChange(ctx context.Context, p access.Principal, src netip.Addr, id, hash string, proof *gate.PasskeyProof) error
	Mask(s string) string

	PasskeysAvailable() error
	Passkeys(p access.Principal) ([]passkey.Credential, error)
	BeginPasskeyRegistration(ctx context.Context, p access.Principal) (options, pending []byte, err error)
	FinishPasskeyRegistration(ctx context.Context, p access.Principal, pending, response []byte, label string) (passkey.Credential, error)
	RemovePasskey(ctx context.Context, p access.Principal, credentialID string, proof *gate.PasskeyProof) error
	PasskeyRemovalNeedsGesture(p access.Principal, credentialID string) bool
	BeginRemovePasskey(ctx context.Context, p access.Principal, credentialID string) (options, pending []byte, err error)
	// The gate's own secret store, unlocked with a passkey (vault.go).
	VaultAccess(p access.Principal) gate.VaultAccess
	BeginVaultUnlock(ctx context.Context, p access.Principal, level gate.Level, storeOnly bool) (options, pending []byte, err error)
	ActivateWithPasskey(ctx context.Context, p access.Principal, proof *gate.VaultProof, otp string, ttl time.Duration, opening gate.Opening, level gate.Level, storeOnly bool) (int, error)
	BeginVaultEnroll(ctx context.Context, p access.Principal) (options, pending []byte, err error)
	FinishVaultEnroll(ctx context.Context, p access.Principal, proof *gate.VaultProof) (gate.VaultEnrolled, error)
	RecoveryKeyStored(ctx context.Context, p access.Principal)
	BeginVaultGrant(ctx context.Context, p access.Principal, toOID string) (options, pending []byte, err error)
	FinishVaultGrant(ctx context.Context, p access.Principal, toOID string, proof *gate.VaultProof) (int, error)
	VaultPeople(p access.Principal) ([]gate.VaultPerson, error)
	BeginRemoveVaultPerson(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool) (options, pending []byte, err error)
	RemoveVaultPerson(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool, proof *gate.PasskeyProof) (int, error)

	// The secrets of the gate's own store (gate/secrets.go): entered here,
	// every change confirmed with a passkey that holds the store.
	Secrets(p access.Principal) (*gate.SecretsView, error)
	SecretPublic(p access.Principal, name string) (string, error)
	PrepareSecret(ctx context.Context, p access.Principal, form gate.SecretForm) (*gate.SecretChange, error)
	PrepareSecretRemove(ctx context.Context, p access.Principal, name string) (*gate.SecretChange, error)
	SecretChangeGet(p access.Principal, id string) (*gate.SecretChange, error)
	CancelSecretChange(p access.Principal, id string)
	BeginSecretChange(ctx context.Context, p access.Principal, id string) (options, pending []byte, err error)
	ApplySecretChange(ctx context.Context, p access.Principal, id, hash string, proof *gate.PasskeyProof) (*gate.SecretChange, error)

	// Runners (gate/runners.go): the page, and the policy changes that
	// approve, disable, enable and remove one.
	Runners(p access.Principal) (*gate.RunnersView, error)
	PrepareRunnerApproval(ctx context.Context, p access.Principal, src netip.Addr, id, name, description string) (*gate.PolicyChange, error)
	PrepareRunnerState(ctx context.Context, p access.Principal, src netip.Addr, name string, disabled bool) (*gate.PolicyChange, error)
	PrepareRunnerRemoval(ctx context.Context, p access.Principal, src netip.Addr, name string) (*gate.PolicyChange, error)
	DismissRunner(ctx context.Context, p access.Principal, id string) error

	PasskeyHolders(p access.Principal) ([]gate.PasskeyHolder, error)
	BeginRemovePersonPasskeys(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool) (options, pending []byte, err error)
	RemovePersonPasskeys(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool, proof *gate.PasskeyProof) (int, error)

	// RecordUnauthenticated audits a request refused before sign-in within the
	// process-wide budget for unauthenticated requests.
	RecordUnauthenticated(e audit.Event) ratelimit.Decision

	// WatchRequests calls f after every change of a request (live updates;
	// f never blocks); ExpireRequests expires overdue requests now.
	WatchRequests(f func(approval.Change)) (stop func())
	ExpireRequests()
}

// Events is the audit log as seen by the UI.
type Events interface {
	audit.Recorder
	Recent(n int) []audit.Event
	// Observe calls f with every record written from now on (live updates;
	// f never blocks).
	Observe(f func(audit.Event)) (stop func())
}

type Server struct {
	gate   Gate
	events Events
	auth   Authenticator
	now    func() time.Time

	loginRate *ratelimit.Counter[netip.Prefix] // sign-ins started, per source
	exchanges *ratelimit.Counter[netip.Prefix] // token endpoint calls, per source
	loginAEAD cipher.AEAD                      // seals the login cookie; key random per process

	// sessionTTL is the lifetime of a session of this mode: sessionTTL with
	// Entra, ownerSessionTTL on a single-user gate.
	sessionTTL time.Duration

	// A single-user gate (0008, singleuser.go): the owner signs in with a
	// passkey; owner is the gate's side of that. signIns are the passkey
	// sign-ins in flight and setups the first-setup sessions – both apart
	// from sessions, so neither can ever reach a page or an action.
	singleUser bool
	owner      OwnerGate
	signIns    map[string]*pendingSignIn
	setups     map[string]*setupSession
	own        ownerState // rate limits, device key, page cache (singleuser.go)

	mu       sync.Mutex
	sessions map[string]*session
	// activating marks persons with an activation in flight (by oid).
	activating map[string]bool
	// progress is how far each person's activation in flight is (by oid),
	// for the UNLOCK dialog (GET /activate/progress).
	progress map[string]*actProgress

	// live updates (live.go)
	live      *hub
	stopWatch []func()
	closeOnce sync.Once
}

type session struct {
	p       access.Principal // as of sign-in
	csrf    string
	expires time.Time
	flash   string
	// flashTone is the alert tone of flash
	flashTone string

	// viewAll is an administrator's "View all" switch of the dashboard (the
	// requests of everybody), kept only here for the session's lifetime.
	viewAll bool

	// Passkey ceremony state – only here, in the server-side session, never
	// in anything sent to the browser (passkeys.go).
	approval *ceremony      // the one approval ceremony in flight (a new begin replaces it)
	vault    *vaultCeremony // the one vault ceremony in flight (vault.go)
	// recoveryShown: this session was shown the recovery key of the secret
	// store it created and has not confirmed storing it (vault.go). The key
	// itself is never kept here.
	recoveryShown bool
	registration  []byte // pending blob of the registration ceremony in flight
	stepUp        string // token of a started step-up sign-in (in the sealed login cookie)
	stepUpPending []byte // single-user (0008): the pending blob of the step-up passkey ceremony
	stepUpExpires time.Time
	mayRegister   time.Time // until when one registration may begin (after a fresh sign-in)
}

// ceremony is an approval ceremony in flight: the request it was begun for
// and the pending blob.
type ceremony struct {
	requestID string
	pending   []byte
}

// clearCeremonies drops every passkey ceremony state of the session (caller
// holds s.mu).
func (ss *session) clearCeremonies() {
	ss.approval, ss.registration, ss.stepUp, ss.stepUpPending = nil, nil, "", nil
	ss.stepUpExpires, ss.mayRegister = time.Time{}, time.Time{}
}

func New(g Gate, events Events, auth Authenticator) *Server {
	s := &Server{
		gate: g, events: events, auth: auth, now: time.Now, sessionTTL: sessionTTL,
		sessions: map[string]*session{}, activating: map[string]bool{}, progress: map[string]*actProgress{},
	}
	s.loginRate = ratelimit.NewCounter[netip.Prefix](loginWindow, loginTrack, func() time.Time { return s.now() })
	s.exchanges = ratelimit.NewCounter[netip.Prefix](loginWindow, loginTrack, func() time.Time { return s.now() })
	// A random key per process: a restart invalidates sign-ins in flight
	// (the person simply starts again), which is accepted.
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	if s.loginAEAD, err = cipher.NewGCM(block); err != nil {
		panic(err)
	}
	s.live = newHub(defaultLiveTiming)
	s.stopWatch = []func(){g.WatchRequests(s.live.requestChanged), events.Observe(s.live.eventRecorded)}
	return s
}

// Close ends every live stream (each is told "shutdown") and waits for their
// handlers to return, and stops watching the gate and the audit log. Call it
// when the HTTP server shuts down (http.Server.RegisterOnShutdown): an open
// stream never becomes idle on its own.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		for _, stop := range s.stopWatch {
			stop()
		}
		s.live.shutdown()
	})
}

// Prefix is the path under which the whole UI lives (config.UIPrefix). Every
// route, link, form action and redirect is built with path().
const Prefix = config.UIPrefix

// path returns the absolute path of a UI route: Prefix + p (p starts with
// "/"). It is also the template function "path".
func path(p string) string { return Prefix + p }

type route struct {
	pattern string
	h       http.HandlerFunc
}

// routes lists every route of the UI (method and path pattern), all under
// Prefix. Handler registers exactly these.
func (s *Server) routes() []route {
	rs := []route{
		{"GET " + path("/{$}"), s.withPage(s.index)},
		{"GET " + path("/activate/progress"), s.activateProgress},
		{"POST " + path("/target-access"), s.withSession(s.targetAccess)},
		{"POST " + path("/lock"), s.withSession(s.lock)},
		{"POST " + path("/read-only"), s.withSession(s.downgrade)},
		{"POST " + path("/lock-all"), s.withSession(s.lockAll)},
		{"POST " + path("/logout"), s.withSession(s.logout)},
		{"GET " + path("/history"), s.withPage(s.historyPage)},
		{"GET " + path("/rw/{id}"), s.withPage(s.rwDetail)},
		{"POST " + path("/rw/{id}/approve/begin"), s.withSession(s.rwApproveBegin)},
		{"POST " + path("/rw/{id}/approve"), s.withSession(s.rwApprove)},
		{"POST " + path("/rw/{id}/reject"), s.withSession(s.rwReject)},
		{"POST " + path("/view-all"), s.withSession(s.viewAllToggle)},
		{"GET " + path("/live"), s.liveStream},
		{"GET " + path("/settings"), s.withPage(s.adminSettings)},
		{"GET " + path("/targets"), adminTargetsMoved},
		{"POST " + path("/assignments/set"), s.withSession(s.assignmentSet)},
		{"POST " + path("/assignments/remove"), s.withSession(s.assignmentRemove)},
		{"GET " + path("/settings/edit"), s.withPage(s.itemEdit)},
		{"POST " + path("/settings/prepare"), s.withSession(s.itemPrepare)},
		{"GET " + path("/settings/import"), s.withPage(s.importPage)},
		{"POST " + path("/settings/import"), s.withSessionLimit(importForm, s.importPrepare)},
		{"GET " + path("/settings/export"), s.withPage(s.exportPolicy)},
		{"GET " + path("/settings/seal"), s.withPage(s.sealPage)},
		{"POST " + path("/settings/seal/reseal"), s.withSession(s.sealReseal)},
		{"POST " + path("/settings/seal/restore"), s.withSession(s.sealRestore)},
		{"GET " + path("/settings/change/{id}"), s.withPage(s.policyChange)},
		{"POST " + path("/settings/change/{id}/begin"), s.withSession(s.policyChangeBegin)},
		{"POST " + path("/settings/change/{id}/apply"), s.withSession(s.policyChangeApply)},
		{"POST " + path("/settings/change/{id}/cancel"), s.withSession(s.policyChangeCancel)},
		{"GET " + path("/passkeys"), s.withPage(s.passkeysPage)},
		{"POST " + path("/passkeys/register/begin"), s.withSession(s.passkeyRegisterBegin)},
		{"POST " + path("/passkeys/register"), s.withSession(s.passkeyRegister)},
		{"POST " + path("/passkeys/remove/begin"), s.withSession(s.passkeyRemoveBegin)},
		{"POST " + path("/passkeys/remove"), s.withSession(s.passkeyRemove)},
		{"POST " + path("/passkeys/people/remove/begin"), s.withSession(s.passkeyPeopleRemoveBegin)},
		{"POST " + path("/passkeys/people/remove"), s.withSession(s.passkeyPeopleRemove)},
	}
	if s.singleUser {
		// passkey sign-in, first setup, step-up by passkey (singleuser.go);
		// no Entra routes at all
		rs = append(rs, s.singleUserRoutes()...)
	} else {
		rs = append(rs,
			route{"GET " + path("/login"), s.login},
			route{"GET " + config.CallbackPath, s.callback},
			route{"POST " + path("/passkeys/step-up"), s.withSession(s.passkeyStepUp)})
	}
	rs = append(rs, s.vaultRoutes()...)
	rs = append(rs, s.secretRoutes()...)
	rs = append(rs, s.runnerRoutes()...)
	for _, f := range staticFiles {
		rs = append(rs, route{"GET " + f.path, serveStatic(f.contentType, f.content)})
	}
	return rs
}

// Handler serves the UI. It expects full paths (Prefix included); anything
// outside Prefix is 404.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, r := range s.routes() {
		mux.HandleFunc(r.pattern, r.h)
	}
	if s.singleUser {
		return securityHeadersCSP(cspSingleUser, mux)
	}
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler { return securityHeadersCSP(csp, h) }

// securityHeadersCSP is securityHeaders with the given Content-Security-Policy.
func securityHeadersCSP(policy string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		// Scripts only from our own static files (no inline script, no eval);
		// fetch only to ourselves (the passkey begin routes).
		hd.Set("Content-Security-Policy", policy)
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on
		// same-origin form POSTs (Fetch spec), which the Origin check in withSession
		// would refuse. Nothing is sent to other origins either way.
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		hd.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ── sign-in ─────────────────────────────────────────────────────────────────

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip, _ := ratelimit.RemoteAddr(r)
	if s.loginRate.Add(ratelimit.SourceKey(ip)) > loginPerSource {
		_, left := s.loginRate.Count(ratelimit.SourceKey(ip))
		w.Header().Set("Retry-After", strconv.Itoa(int(left.Seconds())+1))
		errorPage(w, http.StatusTooManyRequests, "too many sign-ins started – wait a minute")
		return
	}
	pl := pendingLogin{State: randomToken(), Nonce: randomToken(), Verifier: oauth2.GenerateVerifier(),
		Expires: s.now().Add(loginTTL).Unix()}
	// Lax: the cookie must come back on the top-level redirect from Entra.
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: s.sealLogin(pl), Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(loginTTL.Seconds())})
	http.Redirect(w, r, s.auth.AuthCodeURL(pl.State, pl.Nonce, pl.Verifier), http.StatusFound)
}

// pendingLogin is a started sign-in. It is not stored on the server: it
// travels sealed (AES-256-GCM under the process's random key) in the
// __Host- login cookie, so starting sign-ins – from however many sources –
// allocates nothing and cannot push anybody else's sign-in out.
type pendingLogin struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"` // Unix seconds
	// StepUp is set for a step-up sign-in (before registering a passkey):
	// the token stored in the signed-in session that started it.
	StepUp string `json:"u,omitempty"`
	// StepUpStarted is when the step-up began (Unix seconds): the sign-in
	// it returns must not be older.
	StepUpStarted int64 `json:"t,omitempty"`
}

// loginAAD binds a sealed value to its purpose.
var loginAAD = []byte(loginCookie)

func (s *Server) sealLogin(pl pendingLogin) string {
	plain, _ := json.Marshal(pl)
	nonce := make([]byte, s.loginAEAD.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(s.loginAEAD.Seal(nonce, nonce, plain, loginAAD))
}

// openLogin returns the sign-in sealed in v, or false if v was not sealed by
// this process (tampered, truncated, or from before a restart).
func (s *Server) openLogin(v string) (pendingLogin, bool) {
	var pl pendingLogin
	raw, err := base64.RawURLEncoding.DecodeString(v)
	ns := s.loginAEAD.NonceSize()
	if err != nil || len(raw) < ns+s.loginAEAD.Overhead() {
		return pl, false
	}
	plain, err := s.loginAEAD.Open(nil, raw[:ns], raw[ns:], loginAAD)
	if err != nil || json.Unmarshal(plain, &pl) != nil {
		return pl, false
	}
	return pl, true
}

// callback completes a sign-in. Everything before a verified identity is
// unauthenticated: refusals are audited within the gate's process-wide budget
// for unauthenticated requests. Entra's token endpoint is called only with an
// unexpired login cookie sealed by this process whose state matches the
// state parameter, and at most loginPerSource times per minute per source
// (429 beyond, for that source only). The login cookie is cleared on every
// callback. A replayed callback (same cookie and code) reaches the token
// endpoint again within the per-source limit and is refused there: Entra's
// authorization codes are single-use. No server-side "used state" set is kept
// for that reason.
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	ip, _ := ratelimit.RemoteAddr(r)
	refuse := func(status int, code, msg string, detail error) {
		e := audit.Event{Type: audit.TypeLogin, Code: code, Source: ip.String()}
		if detail != nil {
			e.Message = detail.Error()
		}
		s.gate.RecordUnauthenticated(e)
		errorPage(w, status, msg)
	}
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Path: "/", Secure: true, HttpOnly: true, MaxAge: -1})
	state := r.URL.Query().Get("state")
	c, err := r.Cookie(loginCookie)
	if err != nil || state == "" {
		refuse(http.StatusBadRequest, "state_mismatch", "sign-in state mismatch – start again at "+path("/login"), nil)
		return
	}
	pl, ok := s.openLogin(c.Value)
	if !ok || subtle.ConstantTimeCompare([]byte(pl.State), []byte(state)) != 1 {
		refuse(http.StatusBadRequest, "state_mismatch", "sign-in state mismatch – start again at "+path("/login"), nil)
		return
	}
	if !s.now().Before(time.Unix(pl.Expires, 0)) {
		refuse(http.StatusBadRequest, "state_expired", "sign-in expired – start again at "+path("/login"), nil)
		return
	}
	code := r.URL.Query().Get("code")
	if e := r.URL.Query().Get("error"); e != "" || code == "" {
		refuse(http.StatusForbidden, "cancelled", "sign-in cancelled", nil)
		return
	}
	if n := s.exchanges.Add(ratelimit.SourceKey(ip)); n > loginPerSource {
		_, left := s.exchanges.Count(ratelimit.SourceKey(ip))
		w.Header().Set("Retry-After", strconv.Itoa(int(left.Seconds())+1))
		refuse(http.StatusTooManyRequests, "exchange_limited", "too many sign-in attempts from your address – wait a minute", nil)
		return
	}
	ep, err := s.auth.Exchange(r.Context(), code, pl.Nonce, pl.Verifier)
	if err != nil {
		refuse(http.StatusForbidden, "failed", "sign-in failed", err)
		return
	}
	if pl.StepUp != "" {
		s.finishStepUp(w, pl.StepUp, time.Unix(pl.StepUpStarted, 0), ep)
		return
	}
	p := gate.Principal(ep)
	if !access.MaySignIn(p) {
		s.events.Record(audit.Event{Type: audit.TypeLogin, Principal: p.OID, PrincipalName: p.Name, Code: "not_allowed"})
		renderMessage(w, http.StatusForbidden, refusedMessage)
		return
	}
	s.startSession(w, p)
	s.events.Record(audit.Event{Type: audit.TypeLogin, Principal: p.OID, PrincipalName: p.Name})

	// A Strict cookie is not sent on a redirect chain that started at Entra,
	// so continue with a same-site navigation.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(`<!doctype html><meta http-equiv="refresh" content="0;url=` + path("/") + `"><a href="` + path("/") + `">continue</a>`))
}

// startSession creates a session of p for this mode's lifetime
// (s.sessionTTL), forgets expired ones and sets the session cookie: __Host-,
// Secure, HttpOnly, SameSite=Strict, kept for as long as the session lasts.
func (s *Server) startSession(w http.ResponseWriter, p access.Principal) *session {
	id := randomToken()
	s.mu.Lock()
	now := s.now()
	for k, ss := range s.sessions {
		if now.After(ss.expires) {
			delete(s.sessions, k)
		}
	}
	ss := &session{p: p, csrf: randomToken(), expires: now.Add(s.sessionTTL)}
	s.sessions[id] = ss
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(s.sessionTTL.Seconds())})
	return ss
}

func (s *Server) currentSession(r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.sessions[c.Value]
	if ss == nil || !s.now().Before(ss.expires) {
		delete(s.sessions, c.Value)
		return nil
	}
	return ss
}

// withPage renders the sign-in page for anybody without a session.
func (s *Server) withPage(h func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		ss := s.currentSession(r)
		if ss == nil {
			if isFragment(r) {
				// the live script learns that the session is gone
				errorPage(w, http.StatusUnauthorized, "not signed in")
				return
			}
			s.signInPage(w)
			return
		}
		h(w, r, ss)
	}
}

// withSession requires a signed-in person, a matching CSRF token and, when
// the browser sends one, a same-origin Origin header.
func (s *Server) withSession(h func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return s.withSessionLimit(maxForm, h)
}

// importForm bounds the body of an import (a whole agent-gate.toml, pasted
// or uploaded, with the form's encoding).
const importForm = 3 * config.MaxImport

// withSessionLimit is withSession with another bound of the body.
func (s *Server) withSessionLimit(limit int64, h func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ss := s.currentSession(r)
		if ss == nil {
			errorPage(w, http.StatusUnauthorized, "not signed in")
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "https://"+r.Host {
			errorPage(w, http.StatusForbidden, "cross-origin request")
			return
		}
		// the body is read only now, for a signed-in person, and bounded
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(ss.csrf)) != 1 {
			errorPage(w, http.StatusForbidden, "invalid form token – reload the page")
			return
		}
		h(w, r, ss)
	}
}

// setFlash keeps a message for the next page of the session; tone is one of
// the alert tones (success, danger, info, …).
func (s *Server) setFlash(ss *session, tone, msg string) {
	s.mu.Lock()
	ss.flash, ss.flashTone = msg, tone
	s.mu.Unlock()
}

func (s *Server) takeFlash(ss *session) (msg, tone string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msg, tone = ss.flash, ss.flashTone
	ss.flash, ss.flashTone = "", ""
	return msg, tone
}

func (s *Server) back(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, path("/"), http.StatusSeeOther)
}

func errMsg(err error) string {
	var ge *gate.Error
	if errors.As(err, &ge) {
		return ge.Msg
	}
	return err.Error()
}

// ── actions ─────────────────────────────────────────────────────────────────

var ttlChoices = []time.Duration{30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 12 * time.Hour, 24 * time.Hour}

// activationForm reads the form of an UNLOCK: the time asked for and what it
// opens.
// activationForm reads the unlock form: the time, which targets open (the
// "open" field, or the "closed" checkbox: start with every target closed)
// and the level ("ro" | "rw" – 0007). The form always sends the level (its
// buttons set it); a post without one unlocks read-only – the narrower.
func activationForm(r *http.Request) (ttl time.Duration, opening gate.Opening, level gate.Level, err error) {
	if v := r.PostFormValue("ttl"); v != "" {
		if ttl, err = time.ParseDuration(v); err != nil {
			return 0, 0, 0, err
		}
	}
	opening = gate.OpenAll
	switch r.PostFormValue("open") {
	case "none":
		opening = gate.OpenNone
	case "keep":
		opening = gate.OpenKeep
	}
	if r.PostFormValue("closed") == "1" {
		opening = gate.OpenNone
	}
	if level, err = formLevel(r); err != nil {
		return 0, 0, 0, err
	}
	return ttl, opening, level, nil
}

// formLevel reads the level of an UNLOCK form ("ro" | "rw" – 0007): a post
// without one is read-only (the narrower), an unknown value is refused. The
// begin route and the finish route read it alike; the gate binds the
// ceremony to the level it was begun for.
func formLevel(r *http.Request) (gate.Level, error) {
	switch r.PostFormValue("level") {
	case "rw":
		return gate.LevelRW, nil
	case "", "ro":
		return gate.LevelRO, nil
	}
	return 0, errors.New("choose read-only or read + write")
}

// formStoreOnly reads the "unlock without Passbolt" checkbox of an UNLOCK
// form. Like the level, it is read at the begin and at the finish, and the
// gate binds the ceremony to it.
func formStoreOnly(r *http.Request) bool { return r.PostFormValue("store_only") == "1" }

// levelField is the form value of level.
func levelField(l gate.Level) string {
	if l == gate.LevelRW {
		return "rw"
	}
	return "ro"
}

// runActivation runs activate as p's one activation in flight, with its
// progress for the UNLOCK dialog, and sets the outcome as the flash message.
// The OTP limits live in the gate; the UI only keeps one activation per
// person in flight. The marker is cleared by defer, so a panic cannot leave
// the person "in progress" for good.
func (s *Server) runActivation(ctx context.Context, ss *session, opening gate.Opening, level gate.Level, storeOnly bool, activate func(context.Context) (int, error)) {
	p := ss.p
	s.mu.Lock()
	if s.activating[p.OID] {
		s.mu.Unlock()
		s.setFlash(ss, toneDanger, "an activation is already in progress – wait for it to finish")
		return
	}
	s.activating[p.OID] = true
	prog := &actProgress{Running: true, Stage: "start"}
	s.progress[p.OID] = prog
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.activating, p.OID)
		delete(s.progress, p.OID)
		s.mu.Unlock()
	}()

	ctx = vault.WithProgress(ctx, func(stage string, done, total int) {
		s.mu.Lock()
		prog.Stage, prog.Done, prog.Total = stage, done, total
		s.mu.Unlock()
	})
	n, err := activate(ctx)
	loaded := strconv.Itoa(n) + " credentials loaded, " + level.String()
	if storeOnly {
		loaded += ", without Passbolt"
	}
	if err == nil {
		loaded += s.notOpened(p)
	}
	switch {
	case err != nil:
		s.setFlash(ss, toneDanger, activationMessage(err))
	case opening == gate.OpenNone:
		s.setFlash(ss, toneSuccess, "unlocked ("+loaded+") – every target is closed: open the ones the agent may use")
	default:
		s.setFlash(ss, toneSuccess, "activated ("+loaded+")")
	}
}

// notOpened says after an unlock how many targets have no usable key ("" if
// none); the target list says why.
func (s *Server) notOpened(p access.Principal) string {
	st, err := s.gate.Status(p)
	if err != nil {
		return ""
	}
	n := 0
	for _, t := range st.Targets {
		if t.NoKey {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return "; " + strconv.Itoa(n) + " of " + strconv.Itoa(len(st.Targets)) + " targets not opened: no usable key, see Targets"
}

// actProgress is how far an activation in flight is: the vault's stage
// (vault.Stage…) and, while loading the keys, how many of how many.
type actProgress struct {
	Running bool   `json:"running"`
	Stage   string `json:"stage"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
}

// activateProgress answers the UNLOCK dialog's polling with the person's own
// activation in flight (running false when there is none). Read-only and
// about the caller only, so no form token; same origin only.
func (s *Server) activateProgress(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	ss := s.currentSession(r)
	if ss == nil || !sameOrigin(r) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"running":false}`))
		return
	}
	s.mu.Lock()
	var cur actProgress
	if p := s.progress[ss.p.OID]; p != nil {
		cur = *p
	}
	s.mu.Unlock()
	json.NewEncoder(w).Encode(cur)
}

// targetAccess opens or closes one target within the person's activation.
func (s *Server) targetAccess(w http.ResponseWriter, r *http.Request, ss *session) {
	name := r.PostFormValue("target")
	open := r.PostFormValue("open") == "1"
	if err := s.gate.SetTargetOpen(r.Context(), ss.p, name, open); err != nil {
		s.setFlash(ss, toneDanger, "not changed: "+errMsg(err))
	} else if open {
		s.setFlash(ss, toneSuccess, "target "+name+" is open")
	} else {
		s.setFlash(ss, toneSuccess, "target "+name+" is closed")
	}
	s.back(w, r)
}

// activationMessage maps the gate's error codes to what the person reads.
func activationMessage(err error) string {
	var ge *gate.Error
	if !errors.As(err, &ge) {
		return "activation failed: " + err.Error()
	}
	switch ge.Code {
	case gate.CodeOTPRejected:
		return "wrong OTP – Passbolt rejected it"
	case gate.CodeRateLimited:
		return "activation refused: " + ge.Msg
	case gate.CodeBadRequest:
		return "activation refused: " + ge.Msg + " (not counted)"
	}
	return "activation failed: " + ge.Msg
}

func (s *Server) lock(w http.ResponseWriter, r *http.Request, ss *session) {
	if err := s.gate.Lock(r.Context(), ss.p); err != nil {
		s.setFlash(ss, toneDanger, "not locked: "+errMsg(err))
	} else {
		s.setFlash(ss, toneSuccess, "your access is locked")
	}
	s.back(w, r)
}

// downgrade drops the person's activation to read-only (0007 §3.1): the
// write keys go at once; no gesture – dropping needs no secret.
func (s *Server) downgrade(w http.ResponseWriter, r *http.Request, ss *session) {
	if err := s.gate.Downgrade(r.Context(), ss.p); err != nil {
		s.setFlash(ss, toneDanger, "not changed: "+errMsg(err))
	} else {
		s.setFlash(ss, toneSuccess, "your access is read-only now – the write keys were dropped")
	}
	s.back(w, r)
}

func (s *Server) lockAll(w http.ResponseWriter, r *http.Request, ss *session) {
	if err := s.gate.LockAll(r.Context(), ss.p); err != nil {
		errorPage(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.setFlash(ss, toneSuccess, "everybody's access is locked")
	s.back(w, r)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, ss *session) {
	s.mu.Lock()
	ss.clearCeremonies()
	ss.viewAll = false
	for k, v := range s.sessions {
		if v == ss {
			delete(s.sessions, k)
		}
	}
	s.mu.Unlock()
	s.live.endSession(ss, endSignedOut) // its open pages are told "signed out"
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", Secure: true, HttpOnly: true, MaxAge: -1})
	s.back(w, r)
}
