package ui

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
)

// A single-user gate (0008): no identity provider. The owner
// (access.Owner) signs in with a passkey; afterwards the UI is the same as
// with Entra – the same session (for ownerSessionTTL), CSRF token, Origin
// check, pages and actions.
//
// Sign-in: "Sign in with passkey" → POST /login/begin (same origin, rate
// limited) → the gate starts an assertion of the owner of the sign-in kind
// (passkey.BeginLogin: it never finishes as an approval, a vault ceremony,
// a gesture or the step-up, nor they as a sign-in); the pending blob stays
// HERE, in a bounded table (signIns) keyed by a random token that goes to
// the browser in the __Host- login cookie – nothing of the ceremony state
// reaches the browser → the browser's assertion → POST /login/finish (same
// origin, rate limited): the entry is taken out of the table whatever
// happens, the gate verifies it once (gate.useCeremony) and the session
// starts. Failures before that are audited within the gate's budget for
// unauthenticated requests.
//
// First setup: while the gate is virgin, or a host permit waits, the
// sign-in page offers the setup path → POST /setup (same origin, rate
// limited; under a permit with its one-time code, gate.OpenSetup) creates a
// SETUP session – its own cookie, its own table, short-lived – holding the
// gate's grant; it can do one thing: register a passkey for the owner (GET
// /setup, POST /setup/register/begin, POST /setup/register). No other route
// knows setup sessions (currentSession looks only at sessions), so a setup
// session reaches no page and no action. The gate checks the grant again on
// every step and, under one lock, at the finish – of two setups in flight
// only the first wins. On success the setup session ends and an owner
// session starts; a permit's registration ends every other session.
//
// Step-up before registering another passkey: a fresh assertion of the
// owner of the step-up purpose, in the signed-in session (POST
// /passkeys/step-up/begin, POST /passkeys/step-up) – whatever the session's
// age – which sets the same one-time "may register" marker as Entra's.
//
// Rate limits (ownerLimited). Nothing is authenticated before the sign-in,
// so every limit is a key somebody else may share. They are chosen so that
// a neighbour cannot hold the owner out cheaply:
//   - a browser that signed in before carries a device cookie (HMAC under a
//     key of this process): its starts count against that device only, and
//     nobody else can spend them;
//   - otherwise per exact address (IPv4 address, IPv6 /128) – and, for IPv6,
//     a much higher ceiling per /64, so that one host of a /64 does not lock
//     out the others while a whole /64 still cannot flood;
//   - what remains: behind one shared IPv4 address (NAT), after a restart
//     (the device key is new), a neighbour who keeps above the per-address
//     limit keeps a browser without a valid device cookie at 429.
// A sign-in in flight is never evicted by another source until the global
// bound of the table is reached; one address cannot hold more than
// maxSignInsPerAddress of them (further starts are refused, not evicting).

// OwnerGate is what a single-user UI needs from the gate (*gate.Gate).
type OwnerGate interface {
	SetupState() gate.SetupState
	OpenSetup(ctx context.Context, code, source string) (gate.SetupGrant, error)
	BeginOwnerLogin(purpose gate.LoginPurpose) (options, pending []byte, err error)
	FinishOwnerLogin(ctx context.Context, purpose gate.LoginPurpose, pending, response []byte) (passkey.CredentialUse, error)
	BeginSetupRegistration(ctx context.Context, grant gate.SetupGrant) (options, pending []byte, err error)
	FinishSetupRegistration(ctx context.Context, grant gate.SetupGrant, pending, response []byte, label, source string) (passkey.Credential, error)
}

const (
	setupCookie  = "__Host-agate-setup"
	deviceCookie = "__Host-agate-device"
	// setupTTL is the lifetime of a setup session: enough to register one
	// passkey, never more.
	setupTTL = 10 * time.Minute
	// deviceTTL is the lifetime of the device cookie (it only buys its own
	// rate budget; it signs nobody in).
	deviceTTL = 365 * 24 * time.Hour

	// Tables of sign-ins and setups in flight: at most max in all (a new one
	// then replaces the oldest) and at most perAddress per exact address (a
	// further start from it is refused – never evicting).
	maxSignIns           = 4096
	maxSignInsPerAddress = 64
	maxSetups            = 64
	maxSetupsPerAddress  = 4

	// Starts (sign-in begin and finish, setup) per loginWindow: per device
	// cookie, per exact address, per IPv6 /64.
	ownerPerDevice  = 20
	ownerPerAddress = 30
	ownerPerNet64   = 300

	// setupViewTTL is how long the sign-in page reuses the setup state (the
	// anonymous page reads the disk at most this often).
	setupViewTTL = 2 * time.Second
)

// ownerState is the single-user part of a Server.
type ownerState struct {
	addrRate  *ratelimit.Counter[netip.Prefix]
	netRate   *ratelimit.Counter[netip.Prefix]
	devRate   *ratelimit.Counter[string]
	deviceKey []byte
	// the sign-in page's cached setup state (under Server.mu)
	viewAt time.Time
	view   gate.SetupState
}

// NewSingleUser returns the UI of a single-user gate: owner is the gate's
// side of the passkey sign-in and the first setup.
func NewSingleUser(g Gate, events Events, owner OwnerGate) *Server {
	s := New(g, events, nil)
	s.singleUser, s.owner, s.sessionTTL = true, owner, ownerSessionTTL
	s.signIns, s.setups = map[string]*pendingSignIn{}, map[string]*setupSession{}
	now := func() time.Time { return s.now() }
	s.own.addrRate = ratelimit.NewCounter[netip.Prefix](loginWindow, loginTrack, now)
	s.own.netRate = ratelimit.NewCounter[netip.Prefix](loginWindow, loginTrack, now)
	s.own.devRate = ratelimit.NewCounter[string](loginWindow, loginTrack, now)
	s.own.deviceKey = make([]byte, 32)
	if _, err := rand.Read(s.own.deviceKey); err != nil {
		panic("ui: no randomness: " + err.Error())
	}
	return s
}

func (s *Server) singleUserRoutes() []route {
	return []route{
		{"POST " + path("/login/begin"), s.loginBegin},
		{"POST " + path("/login/finish"), s.loginFinish},
		{"POST " + path("/setup"), s.setupStart},
		{"GET " + path("/setup"), s.setupPage},
		{"POST " + path("/setup/register/begin"), s.withSetup(s.setupRegisterBegin)},
		{"POST " + path("/setup/register"), s.withSetup(s.setupRegister)},
		{"POST " + path("/passkeys/step-up/begin"), s.withSession(s.ownerStepUpBegin)},
		{"POST " + path("/passkeys/step-up"), s.withSession(s.ownerStepUpFinish)},
	}
}

// signInPage is the page of anybody without a session. On a single-user
// gate it shows what anybody may know: whether the gate is set up, whether
// a permit waits – never its expiry, never a problem's detail (those go to
// the server log, gate.Logf).
func (s *Server) signInPage(w http.ResponseWriter) {
	if !s.singleUser {
		loginPage.Execute(w, nil)
		return
	}
	st := s.setupView()
	ownerLoginPage.Execute(w, struct {
		Open, Virgin, Permit, Problem bool
	}{st.Open, st.Virgin, st.Permit, st.Problem != ""})
}

// setupView is the setup state for the anonymous page, read at most every
// setupViewTTL.
func (s *Server) setupView() gate.SetupState {
	now := s.now()
	s.mu.Lock()
	if !s.own.viewAt.IsZero() && now.Sub(s.own.viewAt) < setupViewTTL && !now.Before(s.own.viewAt) {
		st := s.own.view
		s.mu.Unlock()
		return st
	}
	s.mu.Unlock()
	st := s.owner.SetupState()
	s.mu.Lock()
	s.own.view, s.own.viewAt = st, now
	s.mu.Unlock()
	return st
}

// forgetSetupView drops the cached state (after the state changed here).
func (s *Server) forgetSetupView() {
	s.mu.Lock()
	s.own.viewAt = time.Time{}
	s.mu.Unlock()
}

// ── device cookie and rate limits ───────────────────────────────────────────

func (s *Server) deviceMAC(id string) string {
	m := hmac.New(sha256.New, s.own.deviceKey)
	m.Write([]byte("agent-gate device v1\x00" + id))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// deviceID returns the id of the request's device cookie if it is one this
// process issued, else "".
func (s *Server) deviceID(r *http.Request) string {
	c, err := r.Cookie(deviceCookie)
	if err != nil {
		return ""
	}
	id, mac, ok := strings.Cut(c.Value, ".")
	if !ok || len(id) != 22 || subtle.ConstantTimeCompare([]byte(mac), []byte(s.deviceMAC(id))) != 1 {
		return ""
	}
	return id
}

// setDevice gives the browser a device cookie (after a sign-in), keeping a
// valid one.
func (s *Server) setDevice(w http.ResponseWriter, r *http.Request) {
	if s.deviceID(r) != "" {
		return
	}
	raw := make([]byte, 16)
	rand.Read(raw)
	id := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{Name: deviceCookie, Value: id + "." + s.deviceMAC(id), Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(deviceTTL.Seconds())})
}

// addrKey is the exact address as a prefix (/32 or /128).
func addrKey(ip netip.Addr) netip.Prefix {
	p, _ := ip.Prefix(ip.BitLen())
	return p
}

// ownerLimited counts a start of an unauthenticated owner route and
// answers 429 beyond the limits (JSON for the begin routes, a page
// otherwise).
func (s *Server) ownerLimited(w http.ResponseWriter, r *http.Request, ip netip.Addr, asJSON bool, msg string) bool {
	var over bool
	var left time.Duration
	if id := s.deviceID(r); id != "" {
		over = s.own.devRate.Add(id) > ownerPerDevice
		_, left = s.own.devRate.Count(id)
	} else {
		a := addrKey(ip)
		over = s.own.addrRate.Add(a) > ownerPerAddress
		_, left = s.own.addrRate.Count(a)
		if ip.Is6() && !ip.Is4In6() {
			n := ratelimit.SourceKey(ip)
			if s.own.netRate.Add(n) > ownerPerNet64 {
				over = true
				if _, l := s.own.netRate.Count(n); l > left {
					left = l
				}
			}
		}
	}
	if !over {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(left.Seconds())+1))
	if asJSON {
		jsonError(w, http.StatusTooManyRequests, msg)
	} else {
		errorPage(w, http.StatusTooManyRequests, msg)
	}
	return true
}

// refuseUnauthenticated audits a refusal before sign-in within the gate's
// budget for unauthenticated requests.
func (s *Server) refuseUnauthenticated(ip netip.Addr, code string, detail error) {
	e := audit.Event{Type: audit.TypeLogin, Code: code, Source: ip.String()}
	if detail != nil {
		e.Message = detail.Error()
	}
	s.gate.RecordUnauthenticated(e)
}

// ── bounded tables ──────────────────────────────────────────────────────────

// bounded is what the tables of entries in flight keep about each.
type bounded struct {
	addr    netip.Addr // the exact client address
	at      time.Time
	expires time.Time
}

func (b *bounded) entry() *bounded { return b }

type boundedEntry interface{ entry() *bounded }

// admit forgets expired entries of m and decides whether one more from addr
// may be added: false if addr already has perAddress entries in flight (the
// caller refuses; nothing of anybody else is evicted). At the global bound
// the oldest entry is evicted. The caller holds s.mu.
func admit[E boundedEntry](m map[string]E, addr netip.Addr, now time.Time, perAddress, total int) bool {
	mine := 0
	for k, e := range m {
		b := e.entry()
		switch {
		case !now.Before(b.expires):
			delete(m, k)
		case b.addr == addr:
			mine++
		}
	}
	if mine >= perAddress {
		return false
	}
	for len(m) >= total {
		oldest, at := "", time.Time{}
		for k, e := range m {
			if b := e.entry(); oldest == "" || b.at.Before(at) {
				oldest, at = k, b.at
			}
		}
		delete(m, oldest)
	}
	return true
}

// ── sign-in ─────────────────────────────────────────────────────────────────

// pendingSignIn is a passkey sign-in in flight: the gate's pending blob,
// kept here only.
type pendingSignIn struct {
	bounded
	pending []byte
}

func (s *Server) loginBegin(w http.ResponseWriter, r *http.Request) {
	ip, _ := ratelimit.RemoteAddr(r)
	if !sameOrigin(r) {
		s.refuseUnauthenticated(ip, "cross_origin", nil)
		jsonError(w, http.StatusForbidden, "cross-origin request")
		return
	}
	if s.ownerLimited(w, r, ip, true, "too many sign-ins started – wait a minute") {
		return
	}
	options, pending, err := s.owner.BeginOwnerLogin(gate.PurposeSignIn)
	if err != nil {
		s.refuseUnauthenticated(ip, "begin_failed", err)
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	token := randomToken()
	now := s.now()
	s.mu.Lock()
	ok := admit(s.signIns, ip, now, maxSignInsPerAddress, maxSignIns)
	if ok {
		s.signIns[token] = &pendingSignIn{bounded: bounded{addr: ip, at: now, expires: now.Add(passkey.Timeout)}, pending: pending}
	}
	s.mu.Unlock()
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(passkey.Timeout.Seconds())))
		jsonError(w, http.StatusTooManyRequests, "too many sign-ins in progress from your address – wait a minute")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(passkey.Timeout.Seconds())})
	jsonOptions(w, options)
}

// takeSignIn removes and returns the sign-in of the request's login cookie
// (nil if there is none, or it expired).
func (s *Server) takeSignIn(r *http.Request) *pendingSignIn {
	c, err := r.Cookie(loginCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.signIns[c.Value]
	delete(s.signIns, c.Value)
	if p == nil || !s.now().Before(p.expires) {
		return nil
	}
	return p
}

func (s *Server) loginFinish(w http.ResponseWriter, r *http.Request) {
	ip, _ := ratelimit.RemoteAddr(r)
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Path: "/", Secure: true, HttpOnly: true, MaxAge: -1})
	refuse := func(status int, code, msg string, detail error) {
		s.refuseUnauthenticated(ip, code, detail)
		renderMessage(w, status, messageData{Title: "Not signed in", Icon: "lock", Tone: toneWarning,
			Message: msg, Back: "/", BackLabel: "Back to the sign-in page"})
	}
	if !sameOrigin(r) {
		refuse(http.StatusForbidden, "cross_origin", "cross-origin request", nil)
		return
	}
	// one use: taken out of the table before anything else can fail
	p := s.takeSignIn(r)
	if s.ownerLimited(w, r, ip, false, "too many sign-in attempts from your address – wait a minute") {
		return
	}
	if p == nil {
		refuse(http.StatusBadRequest, "state_expired", "The sign-in expired or was already used – start again.", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	use, err := s.owner.FinishOwnerLogin(r.Context(), gate.PurposeSignIn, p.pending, []byte(r.PostFormValue("response")))
	if err != nil {
		refuse(http.StatusForbidden, "failed", "The passkey was not accepted – try again.", err)
		return
	}
	owner := access.Owner()
	s.startSession(w, owner)
	s.setDevice(w, r)
	s.events.Record(audit.Event{Type: audit.TypeLogin, Principal: owner.OID, PrincipalName: owner.Name, Source: ip.String(),
		Message: fmt.Sprintf("signed in with passkey %q (%s)", use.Label, shortCredential(use.CredentialID))})
	http.Redirect(w, r, path("/"), http.StatusSeeOther)
}

func shortCredential(id string) string {
	if len(id) > 12 {
		return id[:12] + "…"
	}
	return id
}

// endOtherSessions ends every session but keep (nil: every session) – after
// a passkey was registered with the host's permit or removed: whoever held
// a session before must sign in again.
func (s *Server) endOtherSessions(keep *session) int {
	s.mu.Lock()
	var ended []*session
	for k, v := range s.sessions {
		if v != keep {
			v.clearCeremonies()
			delete(s.sessions, k)
			ended = append(ended, v)
		}
	}
	s.mu.Unlock()
	for _, v := range ended {
		s.live.endSession(v, endSignedOut)
	}
	return len(ended)
}

// ── step-up before registering another passkey ──────────────────────────────

// ownerStepUpBegin needs no rate limit: it is signed in, and each begin
// replaces the session's one pending step-up.
func (s *Server) ownerStepUpBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	options, pending, err := s.owner.BeginOwnerLogin(gate.PurposeStepUp)
	if err != nil {
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.mu.Lock()
	ss.stepUpPending, ss.stepUpExpires = pending, s.now().Add(passkey.Timeout)
	s.mu.Unlock()
	jsonOptions(w, options)
}

func (s *Server) ownerStepUpFinish(w http.ResponseWriter, r *http.Request, ss *session) {
	now := s.now()
	s.mu.Lock()
	pending, valid := ss.stepUpPending, now.Before(ss.stepUpExpires)
	ss.stepUpPending, ss.stepUpExpires = nil, time.Time{} // one use
	s.mu.Unlock()
	refuse := func(code, msg string, detail error) {
		e := audit.Event{Type: audit.TypeLogin, Principal: ss.p.OID, PrincipalName: ss.p.Name, Code: code}
		if detail != nil {
			e.Message = detail.Error()
		}
		s.events.Record(e)
		s.setFlash(ss, toneDanger, msg)
		http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
	}
	if pending == nil || !valid {
		refuse("step_up_no_session", "no confirmation in progress (or it took too long) – use “Add a passkey” again", nil)
		return
	}
	use, err := s.owner.FinishOwnerLogin(r.Context(), gate.PurposeStepUp, pending, []byte(r.PostFormValue("response")))
	if err != nil {
		refuse("step_up_failed", "your passkey was not confirmed – use “Add a passkey” again", err)
		return
	}
	s.mu.Lock()
	ss.mayRegister = now.Add(stepUpMaxAge)
	s.mu.Unlock()
	s.events.Record(audit.Event{Type: audit.TypeLogin, Principal: ss.p.OID, PrincipalName: ss.p.Name, Code: "step_up",
		Message: fmt.Sprintf("confirmed with passkey %q (%s) for registering a passkey", use.Label, shortCredential(use.CredentialID))})
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}

// ── first setup ─────────────────────────────────────────────────────────────

// setupSession is a first-setup session: it can register one passkey for
// the owner, nothing else, as long as the gate's grant holds.
type setupSession struct {
	bounded
	csrf         string
	grant        gate.SetupGrant
	registration []byte // the pending blob of the registration in flight
}

// setupStart opens a setup session if the gate grants the path: on a
// virgin gate to anybody, under a permit with its code (form field "code").
func (s *Server) setupStart(w http.ResponseWriter, r *http.Request) {
	ip, _ := ratelimit.RemoteAddr(r)
	if !sameOrigin(r) {
		s.refuseUnauthenticated(ip, "setup_cross_origin", nil)
		errorPage(w, http.StatusForbidden, "cross-origin request")
		return
	}
	if s.ownerLimited(w, r, ip, false, "too many attempts – wait a minute") {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	grant, err := s.owner.OpenSetup(r.Context(), gate.Clip(r.PostFormValue("code")), ip.String())
	s.forgetSetupView()
	if err != nil {
		renderMessage(w, http.StatusForbidden, messageData{Title: "Setup refused", Icon: "lock", Tone: toneWarning,
			Message: errMsg(err), Back: "/", BackLabel: "Back to the sign-in page"})
		return
	}
	token, now := randomToken(), s.now()
	s.mu.Lock()
	ok := admit(s.setups, ip, now, maxSetupsPerAddress, maxSetups)
	if ok {
		s.setups[token] = &setupSession{bounded: bounded{addr: ip, at: now, expires: now.Add(setupTTL)}, csrf: randomToken(), grant: grant}
	}
	s.mu.Unlock()
	if !ok {
		errorPage(w, http.StatusTooManyRequests, "too many setups in progress from your address – wait a few minutes")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: setupCookie, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(setupTTL.Seconds())})
	http.Redirect(w, r, path("/setup"), http.StatusSeeOther)
}

// currentSetup returns the request's setup session (nil if none or expired).
func (s *Server) currentSetup(r *http.Request) (string, *setupSession) {
	c, err := r.Cookie(setupCookie)
	if err != nil {
		return "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.setups[c.Value]
	if st == nil || !s.now().Before(st.expires) {
		delete(s.setups, c.Value)
		return "", nil
	}
	return c.Value, st
}

// endSetup forgets a setup session and clears its cookie.
func (s *Server) endSetup(w http.ResponseWriter, token string) {
	s.mu.Lock()
	delete(s.setups, token)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: setupCookie, Path: "/", Secure: true, HttpOnly: true, MaxAge: -1})
}

// withSetup requires a setup session, a same-origin request and its form
// token; the gate checks the grant itself.
func (s *Server) withSetup(h func(http.ResponseWriter, *http.Request, string, *setupSession)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, st := s.currentSetup(r)
		if st == nil {
			jsonError(w, http.StatusUnauthorized, "no setup in progress – start again on the sign-in page")
			return
		}
		if !sameOrigin(r) {
			jsonError(w, http.StatusForbidden, "cross-origin request")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(st.csrf)) != 1 {
			jsonError(w, http.StatusForbidden, "invalid form token – reload the page")
			return
		}
		h(w, r, token, st)
	}
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) {
	_, st := s.currentSetup(r)
	if st == nil {
		http.Redirect(w, r, path("/"), http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	setupTmpl.Execute(w, struct {
		CSRF   string
		Permit bool
		Max    int
	}{st.csrf, st.grant.ByPermit(), passkey.MaxPerPerson})
}

func (s *Server) setupRegisterBegin(w http.ResponseWriter, r *http.Request, token string, st *setupSession) {
	options, pending, err := s.owner.BeginSetupRegistration(r.Context(), st.grant)
	if err != nil {
		s.endSetup(w, token)
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.mu.Lock()
	st.registration = pending
	s.mu.Unlock()
	jsonOptions(w, options)
}

func (s *Server) setupRegister(w http.ResponseWriter, r *http.Request, token string, st *setupSession) {
	ip, _ := ratelimit.RemoteAddr(r)
	s.mu.Lock()
	pending := st.registration
	st.registration = nil // one finish attempt per ceremony
	s.mu.Unlock()
	if pending == nil {
		renderMessage(w, http.StatusBadRequest, messageData{Title: "Passkey not registered", Icon: "key", Tone: toneDanger,
			Message: "No registration in progress – use “Register” again.", Back: "/setup", BackLabel: "Back to the setup"})
		return
	}
	c, err := s.owner.FinishSetupRegistration(r.Context(), st.grant, pending, []byte(r.PostFormValue("response")), r.PostFormValue("label"), ip.String())
	s.forgetSetupView()
	if err != nil {
		renderMessage(w, http.StatusForbidden, messageData{Title: "Passkey not registered", Icon: "key", Tone: toneDanger,
			Message: errMsg(err), Back: "/", BackLabel: "Back to agent-gate"})
		return
	}
	// the setup session ends; the owner's session starts – alone, after a
	// permit: whoever held a session before signs in again
	s.endSetup(w, token)
	ended := 0
	if st.grant.ByPermit() {
		ended = s.endOtherSessions(nil)
	}
	owner := access.Owner()
	ss := s.startSession(w, owner)
	s.setDevice(w, r)
	msg := fmt.Sprintf("signed in by registering passkey %q (%s) on the setup path", c.Label, shortCredential(c.IDString()))
	if st.grant.ByPermit() {
		msg += fmt.Sprintf(" with the host's permit; %d other session(s) ended", ended)
	}
	s.events.Record(audit.Event{Type: audit.TypeLogin, Principal: owner.OID, PrincipalName: owner.Name, Code: "setup", Source: ip.String(), Message: msg})
	s.setFlash(ss, toneSuccess, "passkey “"+c.Label+"” registered – you are the owner of this gate")
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}

// ── pages ───────────────────────────────────────────────────────────────────

var ownerLoginPage = parse("owner-login", `{{template "bare" "Sign in"}}
<section class="card center-card" aria-labelledby="signin-h">
<h1 id="signin-h">{{icon "logo"}}agent-gate</h1>
<p>The gate between AI agents and your infrastructure: agents never hold a secret, and a write runs only after the person who asked for it has approved exactly what will run.</p>
{{if .Problem}}<div class="alert alert-danger" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>Setup is not available</strong><p>The gate could not decide its setup state; the operator finds the reason in the gate's log.</p></div></div>{{end}}
{{if .Virgin}}<div class="alert alert-warning" role="status">{{icon "alert-triangle"}}<div class="alert-body"><strong>This gate is not set up yet</strong><p>Nobody has a passkey here. Whoever registers the first passkey becomes the gate's owner – if that is not you, stop and tell the operator.</p></div></div>
<form method="post" action="{{path "/setup"}}"><button class="btn btn-primary btn-block">{{icon "key"}}Set up this gate: register the first passkey</button></form>{{end}}
{{if .Permit}}<form class="form-row" method="post" action="{{path "/setup"}}">
<div class="field"><label for="permit-code">Code from <code>agent-gate allow-passkey</code></label><input id="permit-code" name="code" size="16" maxlength="32" autocomplete="off" spellcheck="false" required></div>
<button class="btn-primary">{{icon "key"}}Register a new passkey</button></form>
<p class="help">The host allowed one new passkey for the owner; the command printed its code.</p>{{end}}
{{if not .Virgin}}<form id="signin" method="post" action="{{path "/login/finish"}}"><input type="hidden" name="response" value="">
<p><button type="button" class="btn btn-primary btn-block" data-passkey-approve data-form="signin" data-begin="{{path "/login/begin"}}" data-field="response">{{icon "log-in"}}Sign in with passkey</button></p>
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Signing in with a passkey needs JavaScript – enable it for this page.</span></noscript></form>
<p class="help">This is a single-user gate: its owner signs in with a passkey registered on it.</p>{{end}}
</section>
{{scripts}}{{template "end"}}`)

var setupTmpl = parse("setup", `{{template "bare" "Set up"}}
<section class="card center-card" aria-labelledby="setup-h">
<h1 id="setup-h">{{icon "logo"}}{{if .Permit}}Register a new passkey{{else}}Set up agent-gate{{end}}</h1>
{{if .Permit}}<p>The host allowed one new passkey for the owner. It stays registered: it signs in to this gate from now on, and every other session ends. If the secret store exists and none of your passkeys holds it, enrol this one on <b>My passkeys</b> and give it the store with the recovery key (agent-gate recover on a copy of secrets.json, see the documentation).</p>
{{else}}<p>Nobody has set up this gate yet. The passkey you register now makes you its owner: from then on the gate is signed in to with it, and nobody can set it up again.</p>
<p>Next, on <b>My passkeys</b>, you enrol it to create the gate's secret store (keep a safe place ready for its recovery key).</p>{{end}}
<form id="setup-register" class="form-row" method="post" action="{{path "/setup/register"}}">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="response" value="">
<div class="field"><label for="pk-label">Label</label><input id="pk-label" name="label" placeholder="e.g. Work laptop" size="28" maxlength="64" autocomplete="off"></div>
<button type="button" class="btn-primary" data-passkey-register data-form="setup-register" data-begin="{{path "/setup/register/begin"}}" data-field="response">{{icon "key"}}Register passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Registering a passkey needs JavaScript – enable it for this page.</span></noscript></form>
<p class="help">A passkey of your device (Windows Hello, Touch ID, Android, iCloud/Google password manager) or a security key with a PIN or fingerprint; it must support the WebAuthn PRF extension to unlock the gate. At most {{.Max}} passkeys.</p>
</section>
{{scripts}}{{template "end"}}`)
