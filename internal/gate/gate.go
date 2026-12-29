// Package gate ties configuration, authorization, vault and executors
// together. Every agent call and every UI action goes through here; the MCP
// server and the UI are thin layers on top.
//
// Every operation takes the calling person (access.Principal) and passes, in
// this order: sign-in allowed → authorization (access.Decider) → the person's
// activation for the target (vault) → policy / allowlist → execution. A target
// the person has no right on answers exactly like a target that does not
// exist (not_found), so a person without rights never learns whether a target
// exists or whether it is "locked".
//
// Credentials are reachable only through a lease, and a lease only through
// admit, which performs all three checks; the vault is called in exactly one
// place (lease.getWithMeta) and itself re-checks the person's activation.
package gate

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshexec"
	"github.com/jetsoft-cz/agent-gate/internal/mint"
	"github.com/jetsoft-cz/agent-gate/internal/policy"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// The error codes returned to the agent and the UI, with their meaning, are
// one table in codes.go.

// Limits on guessing the OTP. Only an OTP that the Passbolt server actually
// rejected counts (vault.ErrOTP); a malformed OTP is refused before anything
// is counted, and Passbolt being unavailable counts nowhere.
//
// Everybody who may activate reads the same TOTP of the gate's one Passbolt
// account, so guesses of all persons add up. A 6-digit TOTP has 10^6 values
// and Passbolt accepts the current code plus about one step of clock skew
// either side, so roughly 3 codes are valid at any moment and one guess
// succeeds with p ≈ 3·10⁻⁶.
//
//   - Per person: at most otpPersonMax rejected OTPs in any sliding otpWindow,
//     then that person is refused for otpBlock. The block starts at the 5th
//     failure, which is the newest one, so when it ends the window is empty
//     again: at most 5 guesses per 15 minutes = 480 a day, p ≈ 0.14 % a day for
//     one account guessing without pause.
//   - Gate-wide: at most otpGlobalMax rejected OTPs of all persons in any
//     otpWindow, then every activation is refused for otpBlock: at most 30
//     guesses per 15 minutes = 2 880 a day, p ≈ 0.86 % a day. Reaching it
//     takes 30/5 = six member accounts guessing together (or six stolen
//     sign-ins); fewer accounts cannot lock everybody out. Sustained guessing
//     leaves otp_lockout / otp_lockout_global records every 15 minutes long
//     before it pays off – rotate the TOTP when that happens.
//
// A refused attempt never reaches Passbolt.
const (
	otpPersonMax = 5
	otpGlobalMax = 30
	otpWindow    = 15 * time.Minute
	otpBlock     = 15 * time.Minute
)

// Error is an error for the caller: a code from the table in codes.go and a
// message (what happened, what to do next). See optionally points an agent
// to the help: a topic of gate_help, or `target="<name>"` for a target sheet
// (set only for a target the caller can see). The UI shows Msg only; Error()
// – what an agent reads – appends the pointer.
type Error struct {
	Code string `json:"code"`
	Msg  string `json:"message"`
	See  string `json:"see,omitempty"`
	err  error  // cause, for errors.Is (never shown)
}

func (e *Error) Error() string {
	s := e.Code + ": " + e.Msg
	if e.See != "" {
		s += " (see: " + HelpCall(e.See) + ")"
	}
	return s
}

// HelpCall renders a help pointer (a topic, or `target="<name>"`) as the
// gate_help call an agent makes.
func HelpCall(see string) string {
	if strings.HasPrefix(see, "target=") {
		return "gate_help(" + see + ")"
	}
	return `gate_help("` + see + `")`
}

// see sets the help pointer of e to a topic.
func (e *Error) see(topic string) *Error { e.See = topic; return e }

// seeTarget points e to the sheet of target (the caller can see it).
func (e *Error) seeTarget(target string) *Error { e.See = `target="` + target + `"`; return e }

func (e *Error) Unwrap() error { return e.err }

// errf builds an error for the caller. The message is bounded (clipText), so
// caller input echoed in it – a path, a header name, a policy error quoting
// an argument – can never make it large.
func errf(code, format string, a ...any) *Error {
	return &Error{Code: code, Msg: clipText(fmt.Sprintf(format, a...), maxAuditText)}
}

// errNotFound is the answer for a target that does not exist for the person.
// The name is echoed only if it is a valid target name (≤ 63 safe
// characters); anything else is not repeated back.
func errNotFound(target string) *Error {
	if access.ValidateTarget(target) != nil {
		return errf(CodeNotFound, "target not found (see list_targets)")
	}
	return errf(CodeNotFound, "target %q not found (see list_targets)", target)
}

func errSignIn() *Error {
	return errf(CodeForbidden, "you are not allowed to use agent-gate; an administrator has to give you access")
}

// errReadOnly: a write on a target the person can only read.
func errReadOnly(target string) *Error {
	return errf(CodeForbidden, "you have only read access to target %q. A write needs rw there; tell the user if the change is required – do not look for another way to make it", target).see("writing")
}

// errNoCredential: the target's credential is missing or unusable on the
// gate (the resource name goes to the audit log only).
func errNoCredential() *Error {
	return errf(CodeTarget, "credential for this target is not available; tell the operator – retrying will not help")
}

// errLocked: the person's activation is not live for target (which they can
// see – it is only reached after authorization).
func (g *Gate) errLocked(target string) *Error {
	where := "the agent-gate UI"
	if g.UIURL != "" {
		where += " (" + g.UIURL + ")"
	}
	return errf(CodeLocked, "access to target %q is not active. Ask the user to activate their access in %s and to tell you when it is done, then try again; never ask for the OTP", target, where).seeTarget(target)
}

// Masked replaces secret values in output.
const Masked = "«masked:secret»"

type Gate struct {
	// cfg is the configuration in effect: the file's (base) plus the targets
	// defined in the UI (targets.go). It is replaced as a whole when a UI
	// target changes; read it only through conf().
	cfg        atomic.Pointer[config.Config]
	base       *config.Config // the configuration file, as loaded
	pol        policyState    // the policy kept in the state directory (policy.go)
	policyHook PolicyHook
	mintHC     *http.Client // minters' HTTP client (tests)
	passboltHC *http.Client // the Passbolt source's HTTP client (tests)
	// defMu orders target changes against writes: submitting and approving a
	// write and running each approved step hold it for reading, a change of a
	// UI target holds it for writing (targets.go). targetRev counts the
	// changes per target name, so that a step approved for one definition
	// never runs against another.
	defMu     sync.RWMutex
	targetRev map[string]uint64
	revSeq    uint64
	vault     *vault.Vault
	sel       targetSel // each person's choice of open targets (targetsel.go)
	access    *access.Decider
	Audit     audit.Recorder // nil = no audit (tests only)
	Timeout   time.Duration  // per call; 0 = 30 s
	MaxOutput int            // per stream / body; 0 = 256 KiB
	RWTimeout time.Duration  // per approved rw step; 0 = 2 min
	Queue     *approval.Queue
	UIURL     string // base URL of the UI, for links to rw requests
	// AuditForward reports the state of the audit forwarder (nil: forwarding
	// is off); shown read-only to administrators.
	AuditForward interface{ State() audit.ForwardState }

	now    func() time.Time // clock of the activation guard and the unauthenticated audit budget (tests replace it)
	guard  otpGuard
	unauth *ratelimit.Budget[struct{}] // records of requests rejected before authentication

	flagMu  sync.Mutex
	flagged map[string]bool // request IDs audited as secret_in_request

	// hub is the gate's side of its runners (runners.go, internal/tunnel).
	hub *tunnel.Hub

	// lv is the gate's own secret store with the optional Passbolt source
	// (localvault.go); nil only in tests that activate through a vault Source.
	lv *localVault
	// sec holds the prepared changes of secrets (secrets.go).
	sec secretState

	// single: a single-user gate (0008, singleuser.go); setupMu serialises
	// the setup path and removals of the owner's passkeys.
	single  bool
	setupMu sync.Mutex
	permits permitState // guarded by setupMu
	// Logf receives operator-facing problems that must not reach anonymous
	// visitors (single-user setup state); nil = dropped (tests).
	Logf func(format string, a ...any)

	// Passkeys at approval (passkeys.go).
	pk passkeys
	// sshLogins are the ssh passwords targets did not accept (sshlogin.go).
	sshLogins sshLogins
	namesMu   sync.Mutex
	names     map[string]string // oid → display name last seen (administrators' views)

	// hold are the write keys loaded by approval gestures for running
	// requests (scope.go, 0007 §3.3).
	hold holders

	// Minted credentials (minted.go): one process-wide token cache, wiped
	// with the vault.
	mint       *mint.Cache
	mintMu     sync.Mutex
	minters    map[string]mint.Minter // "<target>/ro" | "<target>/rw"
	certExpiry map[string]time.Time   // minter key → certificate expiry (cleared with the vault)
	certWarned map[string]bool        // expiry warnings already audited (process lifetime)
}

// New returns a gate. The decider's target and rw filter catalogues are set from cfg, so
// authorization and configuration always agree on what exists. The gate
// registers itself with v to wipe minted tokens whenever v wipes its secrets.
func New(cfg *config.Config, v *vault.Vault, d *access.Decider) *Gate {
	d.SetTargets(cfg.AccessTargets())
	d.SetFilters(cfg.AccessFilters())
	g := &Gate{base: cfg, vault: v, access: d, Queue: approval.NewQueue(), now: time.Now,
		mint: mint.NewCache(mint.CacheOptions{}), certExpiry: map[string]time.Time{}, certWarned: map[string]bool{}}
	g.cfg.Store(cfg)
	g.pk.dir = cfg.Server.StateDir
	g.minters, _ = buildMinters(cfg, nil) // cfg is validated; a failing access has no minter (target_error)
	v.OnWipe(g.mintWiped)
	v.OnShrink(g.reachShrunk)
	g.hub = g.newHub(cfg)
	g.hub.SetRunners(cfg.Runners)
	// the last activation ended: no open can be signed, every stream closes,
	// and the policy seal key goes (it is held while anybody is unlocked; a
	// partial wipe – somebody else's lock – must not take it, 0007 D6)
	v.OnEnd(func() { g.hub.Lock(); g.pol.dropKey() })
	g.unauth = ratelimit.NewBudget[struct{}](unauthBudget, unauthWindow, 1, func() time.Time { return g.now() })
	d.Store().OnReload(g.assignmentsReloaded)
	g.Queue.Watch(g.requestExpired)
	return g
}

// conf is the configuration in effect (the file's targets and the UI's).
func (g *Gate) conf() *config.Config { return g.cfg.Load() }

// Config is the configuration in effect: the bootstrap and the policy (0006).
func (g *Gate) Config() *config.Config { return g.conf() }

// otpGuard enforces the OTP limits (see otpPersonMax). An attempt reserves a
// slot – per person and gate-wide – before Passbolt is asked, so parallel
// attempts cannot all pass the check; the slot is released when the attempt
// ends, and stays counted as a failure only if Passbolt rejected the OTP.
type otpGuard struct {
	mu      sync.Mutex
	global  otpCounter
	persons map[string]*otpCounter // by oid; dropped when empty
}

// otpCounter is one sliding window of rejected OTPs.
type otpCounter struct {
	failures []time.Time // rejected OTPs within otpWindow, oldest first
	pending  int         // attempts in flight
	blocked  time.Time   // refused until then
}

func (c *otpCounter) prune(now time.Time) {
	i := 0
	for i < len(c.failures) && !now.Before(c.failures[i].Add(otpWindow)) {
		i++
	}
	c.failures = c.failures[i:]
}

func (c *otpCounter) empty(now time.Time) bool {
	return len(c.failures) == 0 && c.pending == 0 && !now.Before(c.blocked)
}

// fail counts a rejected OTP and reports whether it starts a lockout.
func (c *otpCounter) fail(now time.Time, max int) bool {
	c.failures = append(c.failures, now)
	c.prune(now)
	if len(c.failures) >= max && !now.Before(c.blocked) {
		c.blocked = now.Add(otpBlock)
		return true
	}
	return false
}

type otpRefusal int

const (
	otpReserved     otpRefusal = iota
	otpLockedGlobal            // every activation is blocked
	otpLockedPerson            // this person is blocked
	otpBusy                    // the remaining attempts are in flight; try again in a moment
)

// reserve takes a slot for one attempt of oid at now.
func (o *otpGuard) reserve(oid string, now time.Time) otpRefusal {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.persons == nil {
		o.persons = map[string]*otpCounter{}
	}
	o.global.prune(now)
	pc := o.persons[oid]
	if pc == nil {
		pc = &otpCounter{}
	}
	pc.prune(now)
	switch {
	case now.Before(o.global.blocked):
		return otpLockedGlobal
	case now.Before(pc.blocked):
		return otpLockedPerson
	case len(o.global.failures)+o.global.pending >= otpGlobalMax, len(pc.failures)+pc.pending >= otpPersonMax:
		return otpBusy
	}
	o.global.pending++
	pc.pending++
	o.persons[oid] = pc
	return otpReserved
}

// release returns the slot of an attempt reserved by reserve; a rejected OTP
// stays counted. It reports which lockouts this failure started.
func (o *otpGuard) release(oid string, now time.Time, rejected bool) (personLock, globalLock bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.global.pending--
	pc := o.persons[oid]
	pc.pending--
	if rejected {
		personLock = pc.fail(now, otpPersonMax)
		globalLock = o.global.fail(now, otpGlobalMax)
	}
	for k, c := range o.persons {
		c.prune(now)
		if c.empty(now) {
			delete(o.persons, k)
		}
	}
	return personLock, globalLock
}

// Principal converts a verified Entra identity into the gate's principal.
// It is the one place where the edge (MCP, UI) hands an identity inward.
func Principal(p entra.Principal) access.Principal {
	name := p.Name
	if name == "" {
		name = p.Username
	}
	return access.Principal{OID: p.OID, Name: name, Roles: slices.Clone(p.Roles)}
}

// Caller carries the MCP session for the audit log and, on a single-user
// gate (0008), the client address of the MCP request: there every caller is
// the owner, and the source is the only attribution of a call. Empty in Entra
// mode, where the person is the attribution (the records stay as they were).
type Caller struct {
	Session string
	Source  string
}

type callerKey struct{}

func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

// CallerFrom returns the caller stored by WithCaller.
func CallerFrom(ctx context.Context) Caller {
	c, _ := ctx.Value(callerKey{}).(Caller)
	return c
}

// record is the one way the gate writes an audit record of a signed-in
// person. Every field that can carry caller input is bounded here, so no call
// site can forget it (clipEvent). Records of signed-in people are not
// budgeted: they are authenticated, and their call rate is their agent's.
func (g *Gate) record(ctx context.Context, p access.Principal, e audit.Event) {
	g.noteName(p.OID, p.Name)
	if g.Audit == nil {
		return
	}
	e.Principal, e.PrincipalName = p.OID, p.Name
	c := CallerFrom(ctx)
	e.Session = c.Session
	if e.Source == "" {
		e.Source = c.Source
	}
	if e.Via == "" && e.Target != "" && callType(e.Type) {
		e.Via = g.viaOf(e.Target) // which runner a call went through (never shown to agents)
	}
	g.Audit.Record(clipEvent(e))
}

// clipEvent bounds every field that can carry caller input: identifiers
// (principal, session, target, request, method, code, source) to maxAuditID
// bytes, the display name to maxAuditName, texts (command, path, message) to
// maxAuditText bytes with a truncation marker; the message of a "target"
// record, which carries a whole definition, to maxTargetAuditText.
func clipEvent(e audit.Event) audit.Event {
	e.Principal, e.PrincipalName = Clip(e.Principal), clipText(e.PrincipalName, maxAuditName)
	e.Session, e.Source = Clip(e.Session), Clip(e.Source)
	e.Target, e.Request, e.Method, e.Code = Clip(e.Target), Clip(e.Request), Clip(e.Method), Clip(e.Code)
	e.Via = Clip(e.Via)
	msgMax := maxAuditText
	switch e.Type {
	case audit.TypePolicy:
		msgMax = maxPolicyAuditText
	case audit.TypeTarget:
		msgMax = maxTargetAuditText
	}
	e.Command, e.Path, e.Message = clipText(e.Command, maxAuditText), clipText(e.Path, maxAuditText), clipText(e.Message, msgMax)
	e.Rule, e.Match = clipText(e.Rule, maxAuditText), clipText(e.Match, maxAuditText)
	return e
}

// Requests rejected before authentication (no valid token on the MCP
// endpoint, no session in the UI) share one process-wide budget, for
// the MCP side and the UI together: at most unauthBudget audit records – and server
// log lines – per unauthWindow; the first one beyond writes one
// audit_suppressed record (and one log line), then nothing until the window
// ends. The requests are still rejected. Somebody without a valid sign-in
// can therefore add at most unauthBudget+1 records per window to the audit
// log and the server log, from however many addresses.
const (
	unauthBudget = 5
	unauthWindow = 30 * time.Second
)

// RecordUnauthenticated audits a request rejected before authentication
// within the process-wide budget and returns the decision: the caller writes
// its server log line only for ratelimit.Record, and a "further rejections
// are not logged" line for ratelimit.Suppress. e carries no person.
func (g *Gate) RecordUnauthenticated(e audit.Event) ratelimit.Decision {
	return g.recordBudgeted(access.Principal{}, e)
}

// RecordNotAllowed is RecordUnauthenticated for a verified person who may not
// use the gate (a valid token without the sign-in role): the record names p,
// but it counts against the same budget – p is not signed in, and anybody of
// the tenant who can get a token could otherwise fill the audit log.
func (g *Gate) RecordNotAllowed(p access.Principal, e audit.Event) ratelimit.Decision {
	return g.recordBudgeted(p, e)
}

func (g *Gate) recordBudgeted(p access.Principal, e audit.Event) ratelimit.Decision {
	d := g.unauth.Take(struct{}{})
	switch d {
	case ratelimit.Skip:
		return d
	case ratelimit.Suppress:
		p = access.Principal{}
		e = audit.Event{Type: audit.TypeDenied, Code: "audit_suppressed",
			Message: fmt.Sprintf("more than %d rejected unauthenticated requests in %s; further ones are neither audited nor logged until the window ends", unauthBudget, unauthWindow)}
	}
	if g.Audit != nil {
		e.Principal, e.PrincipalName, e.Session = p.OID, p.Name, ""
		g.Audit.Record(clipEvent(e))
	}
	return d
}

// ServerLog returns a logger for http.Server.ErrorLog that classifies the
// server's own messages (ServerNoise): noise that any client without a
// sign-in can cause – TLS handshake errors, malformed requests, EOFs,
// timeouts – is written to w only within the unauthenticated budget and
// audited as such; everything else (notably "http: panic serving" and
// "http: Accept error") is always written to w, outside the budget, so a
// flood of noise can never hide it. Those lines are not audit records (the
// server log, i.e. the journal, is where an operator looks for them).
func (g *Gate) ServerLog(w io.Writer) *log.Logger {
	return log.New(serverLogWriter{g: g, w: w}, "", log.LstdFlags)
}

type serverLogWriter struct {
	g *Gate
	w io.Writer
}

// ServerNoise reports whether a line of net/http's error log is noise a
// client can cause without a sign-in. Unknown lines are not noise. The lines
// that are always logged are recognised only at the start of the message
// (after the logger's date and time), where net/http writes them, so text a
// client controls – e.g. a bogus HTTP/2 preface quoted in a noise line –
// cannot make a line escape the budget.
func ServerNoise(line string) bool {
	msg := serverLogStamp.ReplaceAllLiteralString(line, "")
	for _, s := range serverAlways {
		if strings.HasPrefix(msg, s) {
			return false
		}
	}
	for _, s := range serverNoise {
		if strings.Contains(line, s) {
			return true
		}
	}
	return false
}

// serverLogStamp is the prefix log.LstdFlags puts before each message.
var serverLogStamp = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} `)

// serverAlways are the starts of net/http's messages that are always logged.
var serverAlways = []string{
	"http: panic serving ",
	"http2: panic serving ",
	"http: Accept error: ",
}

var serverNoise = []string{
	"http: TLS handshake error",
	"http2: server: error reading preface",
	"timeout waiting for SETTINGS frames from ",
	"http2: server connection error",
	"http2: received GOAWAY",
	"http: URL query contains semicolon",
	"malformed HTTP",
	"unexpected EOF",
	": EOF",
	"i/o timeout",
	"connection reset by peer",
	"broken pipe",
}

func (b serverLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	if !ServerNoise(line) {
		return b.w.Write(p)
	}
	switch b.g.RecordUnauthenticated(audit.Event{Type: audit.TypeError, Code: "server", Message: line}) {
	case ratelimit.Record:
		return b.w.Write(p)
	case ratelimit.Suppress:
		fmt.Fprintln(b.w, "server: further unauthenticated rejections are not logged until the window ends")
	}
	return len(p), nil
}

// Bounds of caller-supplied text in audit records and error messages:
// identifiers (request ids, target names) maxAuditID bytes, display names
// maxAuditName, commands / paths / messages maxAuditText.
const (
	maxAuditID   = 64
	maxAuditName = 256
	maxAuditText = 4 << 10
	// maxTargetAuditText bounds the message of a "target" record: the
	// operation and both definition hashes (under 64 bytes), then the new
	// definition in full (config.MaxTargetText). Serialized, such a record
	// stays well under audit.MaxRecord unless the definition is mostly
	// characters JSON escapes into six bytes ('<', '>', '&').
	maxTargetAuditText = config.MaxTargetText + 64
)

// clipText bounds a longer text to max bytes (cut at a rune boundary) and
// marks the cut with "…(truncated, N bytes)", N being the original length.
func clipText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("…(truncated, %d bytes)", len(s))
}

// Clip bounds caller-supplied text for an audit record: at most maxAuditID
// bytes (cut at a rune boundary), non-printable runes replaced by '?'.
func Clip(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > maxAuditID {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// denied records a refused authorization: op names the operation, target and
// request are as the caller gave them (clipped), reason is a fixed code.
// Nothing else supplied by the caller goes into the record.
func (g *Gate) denied(ctx context.Context, p access.Principal, op, target, request, reason string) {
	g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: reason, Message: op, Target: Clip(target), Request: Clip(request)})
}

// ── the single entry to targets ─────────────────────────────────────────────

// authorize checks sign-in and the person's right on target. A missing right
// and a missing target give the same error.
func (g *Gate) authorize(p access.Principal, target string, need access.Right) (config.Target, error) {
	if !access.MaySignIn(p) {
		return config.Target{}, errSignIn()
	}
	if err := g.policyRefusal(); err != nil {
		return config.Target{}, err
	}
	if access.ValidateTarget(target) != nil { // not a possible name: not echoed (errNotFound)
		return config.Target{}, errNotFound(target)
	}
	switch err := g.access.Check(p, target, need); {
	case err == nil:
	case errors.Is(err, access.ErrSignInDenied):
		return config.Target{}, errSignIn()
	case errors.Is(err, access.ErrReadOnly):
		return config.Target{}, errReadOnly(target)
	default:
		return config.Target{}, errNotFound(target)
	}
	t, ok := g.conf().Targets[target]
	if !ok { // the catalogue comes from cfg; this is defence in depth
		return config.Target{}, errNotFound(target)
	}
	return t, nil
}

// lease is what an authorized, activated call on one target may use.
type lease struct {
	g      *Gate
	p      access.Principal
	name   string
	target config.Target
	ttl    time.Duration
	// jit is the running request's holder of write keys loaded by its
	// approval gesture (scope.go); nil elsewhere.
	jit *reqHolder
}

// admit is the only constructor of a lease: sign-in → authorization →
// activation of this person for this target → for a write, the read + write
// level of that activation (0007 §3.1) and usable keys (keycheck.go).
func (g *Gate) admit(p access.Principal, target string, need access.Right) (*lease, error) {
	t, err := g.authorize(p, target, need)
	if err != nil {
		return nil, err
	}
	ttl := g.conf().TargetTTL(target)
	if _, live := g.liveFor(p, target); !live {
		return nil, g.errNotOpen(p, target)
	}
	if need == access.RW && g.vault.Level(p.OID) != LevelRW {
		return nil, g.errWriteLevel(target)
	}
	if need == access.RW {
		// A read finds out when it takes its key; a write must not be approved,
		// or its content collected, for a target that is not open.
		c := g.keyCheck(p)
		k := c.reading(target, t)
		if k == nil && (g.lv == nil || !jitWrite(t)) {
			k = c.writing(target, t)
		}
		if k != nil {
			return nil, g.errKey(target, k)
		}
	}
	return &lease{g: g, p: p, name: target, target: t, ttl: ttl}, nil
}

// secret returns a copy of a credential (wipe it after use). The vault
// re-checks that the person's activation is still live for the target. A
// missing credential is reported to the caller generically; the Passbolt
// resource name goes only to the audit log.
//
// The credential's record must also allow this use (config.CheckBinding:
// its URI names the target's address, its username the access's user);
// otherwise the credential is not handed out, the
// refusal is audited (credential_binding) and the caller gets the same
// generic error as for a missing credential.
func (l *lease) secret(ctx context.Context, kind vault.Kind, name string) ([]byte, error) {
	b, _, err := l.secretWithMeta(ctx, kind, name)
	return b, err
}

// secretWithMeta is secret that also returns the metadata of the
// credential's Passbolt resource (e.g. its username for basic and digest).
func (l *lease) secretWithMeta(ctx context.Context, kind vault.Kind, name string) ([]byte, vault.Meta, error) {
	b, meta, err := l.getWithMeta(kind, name)
	switch {
	case errors.Is(err, vault.ErrLocked):
		return nil, vault.Meta{}, l.g.errNotOpen(l.p, l.name)
	case errors.Is(err, vault.ErrNotLoaded):
		// not in the person's own need set: rights or the policy changed
		// since the unlock (0007 §3.2) – distinct from a missing record
		l.g.record(ctx, l.p, audit.Event{Type: audit.TypeError, Target: l.name, Code: "credential_not_loaded", Message: err.Error()})
		return nil, vault.Meta{}, l.g.errNotLoaded(l.name)
	case err != nil:
		l.g.record(ctx, l.p, audit.Event{Type: audit.TypeError, Target: l.name, Code: "credential_missing", Message: err.Error()})
		return nil, vault.Meta{}, errNoCredential()
	}
	if err := checkBound(l.target, kind, name, meta); err != nil {
		vault.Wipe(b)
		l.g.record(ctx, l.p, audit.Event{Type: audit.TypeError, Target: l.name, Code: "credential_binding",
			Message: fmt.Sprintf("resource %q of the secret store may not be used by this target: %v", string(kind)+":"+name, err)})
		return nil, vault.Meta{}, errNoCredential()
	}
	return b, meta, nil
}

// checkBound checks the binding of a credential for every access of target t
// that uses it (record kind and name): since 0006 every target is defined in the UI, so the record
// must name what it may be used for (config.CheckBinding).
func checkBound(t config.Target, kind vault.Kind, name string, meta vault.Meta) error {
	used := false
	for _, a := range []*config.Access{t.RO, t.RW} {
		if a == nil {
			continue
		}
		if k, n := credentialName(t, a); k != kind || n != name {
			continue
		}
		used = true
		if err := config.CheckBinding(t, a, meta.Binding()); err != nil {
			return err
		}
	}
	if !used {
		return errors.New("the credential is not one of the target's")
	}
	return nil
}

// get is a credential without its metadata (lease.secret checks the
// binding; the own-credential check only compares values).
func (l *lease) get(kind vault.Kind, name string) ([]byte, error) {
	b, _, err := l.getWithMeta(kind, name)
	return b, err
}

// getWithMeta is the one place that calls the vault for a credential. A
// write key that the request's approval gesture loaded (jit) comes from the
// request's holder instead – with the same checks: the target open, the
// person's activation live for it, at read + write.
func (l *lease) getWithMeta(kind vault.Kind, name string) ([]byte, vault.Meta, error) {
	if !l.g.sel.open(l.p.OID, l.name) { // closed by the person since admit
		return nil, vault.Meta{}, vault.ErrLocked
	}
	if l.jit.has(l.name, fullName(kind, name)) {
		if _, live := l.g.vault.Until(l.p.OID, l.ttl); !live || l.g.vault.Level(l.p.OID) != LevelRW {
			return nil, vault.Meta{}, vault.ErrLocked
		}
		b, meta, _, err := l.jit.get(l.name, fullName(kind, name))
		return b, meta, err
	}
	return l.g.vault.GetWithMeta(l.p.OID, l.name, l.ttl, kind, name)
}

// ownSecretIn reports whether any of texts contains a credential of the
// lease's own target: the value of its ro or rw credential (for a minted
// access the PEM key, and the target's tokens currently cached), or the
// password part of a "user:password" value, if at least minSecretMatch bytes
// long (see errSecretInRequest). Missing credentials are skipped.
//
// It reads the credentials without the binding check of secret (a UI
// target's credential is compared even where its Passbolt resource would
// not let it be sent): the value only ever stays in the gate, and a
// request quoting it must be refused either way.
func (l *lease) ownSecretIn(texts ...string) bool {
	type cred struct {
		kind vault.Kind
		name string
	}
	var creds []cred
	for _, a := range []*config.Access{l.target.RO, l.target.RW} {
		if a == nil {
			continue
		}
		var c cred
		c.kind, c.name = credentialName(l.target, a)
		if !slices.Contains(creds, c) {
			creds = append(creds, c)
		}
	}
	var values []string
	for _, c := range creds {
		b, err := l.get(c.kind, c.name)
		if err != nil {
			continue
		}
		values = append(values, string(b))
		vault.Wipe(b)
	}
	if len(values) > 0 { // tokens only while the person's activation is live (values came from the vault)
		toks := l.g.mint.Values(l.g.mintedKeys(l.name)...)
		if l.jit != nil {
			toks = append(toks, l.jit.values()...)
		}
		for _, b := range toks {
			values = append(values, string(b))
			vault.Wipe(b)
		}
	}
	for _, val := range values {
		needles := []string{val}
		if _, pass, ok := strings.Cut(val, ":"); ok {
			needles = append(needles, pass)
		}
		for _, n := range needles {
			if len(n) < minSecretMatch {
				continue
			}
			for _, s := range texts {
				if strings.Contains(s, n) {
					return true
				}
			}
		}
	}
	return false
}

// ── status, activation ──────────────────────────────────────────────────────

// TargetInfo describes a target to the person (no credentials, no hosts).
type TargetInfo struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Description string `json:"description,omitempty"`
	ROMode      string `json:"ro_mode"`
	RW          bool   `json:"rw_available"` // the person may submit writes
	// RWScope says how the person's writes are narrowed (only with
	// rw_available): "unrestricted", or "filtered" – then only what one of
	// RWFilters allows may be submitted (still after approval).
	RWScope   string       `json:"rw,omitempty"`
	RWFilters []FilterDesc `json:"rw_filters,omitempty"`
	Active    bool         `json:"active"` // the person's activation is live for this target
	Until     *time.Time   `json:"active_until,omitempty"`
	// Closed: the activation would be live, but the person switched this
	// target off in the UI (it is locked for them until they open it).
	Closed bool `json:"closed,omitempty"`
	// NoKey: the activation is live, but the target did not open, because its
	// key is not loaded or not usable (keycheck.go). KeyProblem says why and
	// WriteProblem why only writes do not work – both for the person in the
	// UI: they name records.
	NoKey        bool   `json:"not_opened,omitempty"`
	KeyProblem   string `json:"-"`
	WriteProblem string `json:"-"`
	// The compact form of the target sheet (help.go): one line each on what
	// may be read and written, and the call that returns the full sheet.
	ReadSummary  string `json:"read"`
	WriteSummary string `json:"write"`
	Help         string `json:"help"`
}

// Values of TargetInfo.RWScope.
const (
	RWUnrestricted = "unrestricted"
	RWFiltered     = "filtered"
)

type Status struct {
	Active bool `json:"active"` // the person has a live activation
	// Level of the live activation: "read-only" (reads only; no write can be
	// approved) or "read + write" (0007); "" without one.
	Level   string       `json:"level,omitempty"`
	Until   *time.Time   `json:"until,omitempty"` // when it ends (targets may close earlier)
	Targets []TargetInfo `json:"targets"`
}

// Status lists the targets visible to p with p's activation state.
func (g *Gate) Status(p access.Principal) (*Status, error) {
	if !access.MaySignIn(p) {
		return nil, errSignIn()
	}
	st := &Status{Targets: []TargetInfo{}}
	keys := g.keyCheck(p)
	if ok, _, until := g.vault.Status(p.OID); ok {
		st.Active, st.Until, st.Level = true, &until, g.vault.Level(p.OID).String()
	}
	for _, name := range g.access.VisibleTargets(p) {
		t, ok := g.conf().Targets[name]
		if !ok {
			continue
		}
		ti := TargetInfo{Name: name, Kind: t.Kind, Description: g.operatorText(t.Description), ROMode: t.RO.Mode}
		if sc, err := g.access.WriteScope(p, name); err == nil {
			ti.RW, ti.RWScope = true, RWUnrestricted
			if !sc.Unrestricted {
				ti.RWScope, ti.RWFilters = RWFiltered, g.filterInfos(sc)
			}
		}
		sh := g.sheet(p, name, t, keys)
		if ti.Active, ti.Closed = sh.Active, sh.Closed; ti.Active {
			ti.Until = &sh.Until
		}
		ti.NoKey, ti.KeyProblem, ti.WriteProblem = sh.KeyProblem != "", sh.KeyProblem, sh.WriteProblem
		ti.ReadSummary, ti.WriteSummary, ti.Help = sh.ReadSummary(), sh.WriteSummary(), targetHelp(name)
		st.Targets = append(st.Targets, ti)
	}
	return st, nil
}

// MaxTTL is the longest activation the configuration allows.
func (g *Gate) MaxTTL() time.Duration { return g.conf().Unlock.MaxTTL.Duration }

// Activate activates p from the vault's own OTP Source, without a passkey:
// a test seam. No gate is built with such a source, and a gate with its
// store set (SetLocalVault – every gate that serves) refuses it: people
// unlock with ActivateWithPasskey (0006 §5.5). ttl 0 means "every target for
// its own time"; otherwise it must be between 1m and max_ttl. The activation
// is never longer than the longest target time among p's visible targets, so
// secrets do not stay in memory longer than anybody can use them. The
// level is read + write (ActivateLevel names it), and only p's need set is
// loaded, as with a passkey (0007).
func (g *Gate) Activate(ctx context.Context, p access.Principal, otp string, ttl time.Duration) (int, error) {
	return g.ActivateWith(ctx, p, otp, ttl, OpenAll)
}

// ActivateWith is Activate that says which targets the activation opens
// (Opening). The choice changes only when the activation succeeds.
func (g *Gate) ActivateWith(ctx context.Context, p access.Principal, otp string, ttl time.Duration, opening Opening) (int, error) {
	return g.ActivateLevel(ctx, p, otp, ttl, opening, LevelRW)
}

// ActivateLevel is ActivateWith at level (a test seam, as Activate).
func (g *Gate) ActivateLevel(ctx context.Context, p access.Principal, otp string, ttl time.Duration, opening Opening, level Level) (int, error) {
	if g.lv != nil {
		return 0, errf(CodeBadRequest, "this gate is unlocked with a passkey")
	}
	ttl, err := g.activationTTL(p, ttl)
	if err != nil {
		return 0, err
	}
	done, err := g.otpAttempt(ctx, p, otp)
	if err != nil {
		return 0, err
	}
	var fetchErr error
	defer func() { done(fetchErr) }()
	wasActive, _, _ := g.vault.Status(p.OID)
	start := time.Now()
	n, fetchErr := g.vault.Activate(ctx, p.OID, otp, ttl, level, g.needSet(p, level))
	g.activated(ctx, p, opening, level, wasActive, n, ttl, time.Since(start), fetchErr, "")
	if fetchErr != nil {
		return 0, otpError(fetchErr)
	}
	return n, nil
}

// otpAttempt admits an activation attempt with an OTP of the gate's Passbolt
// account under the OTP limits (see otpPersonMax): a malformed OTP is
// refused before anything is counted (it is not a guess), a person or a gate
// locked out is refused, and otherwise a slot is reserved. The caller must
// call done with the attempt's error however the attempt ends (defer it, so
// a panic releases the slot too); it counts a guess only if Passbolt rejected
// the OTP, and audits a lockout that guess starts, once.
func (g *Gate) otpAttempt(ctx context.Context, p access.Principal, otp string) (done func(error), err error) {
	if vault.CheckOTP(otp) != nil {
		return nil, &Error{Code: CodeBadRequest, Msg: "the OTP must be 6 to 8 digits", err: vault.ErrOTPFormat}
	}
	switch g.guard.reserve(p.OID, g.now()) {
	case otpLockedGlobal:
		return nil, errf(CodeRateLimited, "too many wrong OTPs at this gate – activation is blocked for everybody for up to 15 minutes")
	case otpLockedPerson:
		return nil, errf(CodeRateLimited, "too many wrong OTPs – your activation is blocked for up to 15 minutes")
	case otpBusy:
		return nil, errf(CodeRateLimited, "other activation attempts are in progress – try again in a moment")
	}
	return func(err error) {
		personLock, globalLock := g.guard.release(p.OID, g.now(), errors.Is(err, vault.ErrOTP))
		if personLock {
			g.denied(ctx, p, "activate", "", "", "otp_lockout")
		}
		if globalLock {
			g.denied(ctx, p, "activate", "", "", "otp_lockout_global")
		}
	}, nil
}

// otpError maps the OTP outcomes of a Passbolt login to gate errors; any
// other error is returned as it is.
func otpError(err error) error {
	switch {
	case errors.Is(err, vault.ErrOTP):
		return &Error{Code: CodeOTPRejected, Msg: "the OTP was rejected by Passbolt", err: err}
	case errors.Is(err, vault.ErrUnavailable):
		return &Error{Code: CodeUnavailable, Msg: "Passbolt is unavailable – try again later (this attempt was not counted)", err: err}
	case errors.Is(err, vault.ErrOTPFormat):
		return &Error{Code: CodeBadRequest, Msg: "the OTP must be 6 to 8 digits", err: err}
	}
	return err
}

// activationTTL is the time an activation of p lasts: the ttl asked for (0:
// every target for its own time; otherwise between 1m and max_ttl), never
// longer than the longest target time among p's visible targets (an
// administrator without targets on a gate with a stored policy: default_ttl).
func (g *Gate) activationTTL(p access.Principal, ttl time.Duration) (time.Duration, error) {
	if !access.MaySignIn(p) {
		return 0, errSignIn()
	}
	maxTTL := g.conf().Unlock.MaxTTL.Duration
	if ttl != 0 && (ttl < time.Minute || ttl > maxTTL) {
		return 0, errf(CodeBadRequest, "ttl must be between 1m and %s", maxTTL)
	}
	var longest time.Duration
	for _, name := range g.access.VisibleTargets(p) {
		longest = max(longest, g.conf().TargetTTL(name))
	}
	if longest == 0 && access.IsAdmin(p) && g.pol.stored() {
		// an administrator without targets still activates where the policy
		// is stored: changing it needs a live activation (0006), and on a new
		// gate nothing is assigned to anybody yet
		longest = max(g.conf().Unlock.DefaultTTL.Duration, time.Minute)
	}
	if longest == 0 {
		return 0, errf(CodeForbidden, "no targets are assigned to you – ask an administrator")
	}
	if ttl == 0 || ttl > longest {
		ttl = longest
	}
	return ttl, nil
}

// activated finishes an activation attempt, however the secrets were
// obtained: on success the person's choice of open targets is set as opening
// says, and the attempt is audited (detail is appended to a success record,
// e.g. which passkey was used).
func (g *Gate) activated(ctx context.Context, p access.Principal, opening Opening, level Level, wasActive bool, n int, ttl, took time.Duration, err error, detail string) {
	e := audit.Event{Type: audit.TypeActivate, DurationMS: took.Milliseconds(),
		Message: fmt.Sprintf("%s, ttl %s, %d credentials, took %.1fs", level, ttl, n, took.Seconds())}
	if err == nil {
		g.sshLogins.reset()
		switch {
		case opening == OpenNone:
			g.sel.reset(p.OID, true)
			// every target closed: so are the running requests' write keys
			g.wipeHolders(func(h *reqHolder) bool { return h.oid == p.OID })
			e.Message += ", every target closed"
		case opening == OpenKeep && wasActive:
			// the person's choice of open targets stays
		default:
			g.sel.reset(p.OID, false)
		}
		e.Message += detail
	}
	if err != nil {
		e.Type, e.Code, e.Message = audit.TypeError, "activate_failed", err.Error()
	}
	g.record(ctx, p, e)
	if err == nil {
		g.auditNotOpened(ctx, p)
	}
}

// Lock ends p's own activation; other people's activations stay.
func (g *Gate) Lock(ctx context.Context, p access.Principal) error {
	if p.OID == "" {
		g.denied(ctx, p, "lock", "", "", CodeForbidden)
		return errSignIn()
	}
	g.vault.Lock(p.OID)
	g.sel.clear(p.OID)
	g.wipeHolders(func(h *reqHolder) bool { return h.oid == p.OID })
	g.record(ctx, p, audit.Event{Type: audit.TypeLock})
	return nil
}

// LockAll ends every activation (administrators only).
func (g *Gate) LockAll(ctx context.Context, p access.Principal) error {
	if !access.IsAdmin(p) {
		g.denied(ctx, p, "lock_all", "", "", CodeForbidden)
		return errf(CodeForbidden, "only an administrator can lock everybody")
	}
	g.vault.LockAll()
	g.sel.clearAll()
	g.wipeHolders(func(*reqHolder) bool { return true })
	g.record(ctx, p, audit.Event{Type: audit.TypeLock, Message: "all activations"})
	return nil
}

// Shutdown wipes everything (process exit): the vault, the minted tokens, and
// ends the mints in flight (waiting for their goroutines).
func (g *Gate) Shutdown() {
	g.vault.LockAll()
	g.wipeHolders(func(*reqHolder) bool { return true })
	g.mint.Close()
	g.hub.Close()
}

// Administration of assignments (Catalogue, SetAssignment, RemoveAssignment)
// is in admin.go.

// ── ro ──────────────────────────────────────────────────────────────────────

// auditResult records the outcome of an ro call.
func (g *Gate) auditResult(ctx context.Context, p access.Principal, e audit.Event, start time.Time, err error) {
	e.DurationMS = time.Since(start).Milliseconds()
	var ge *Error
	switch {
	case err == nil:
		e.Type = audit.TypeRO
	case errors.As(err, &ge) && refusal(ge.Code):
		e.Type, e.Code, e.Message = audit.TypeDenied, ge.Code, ge.Msg
	case errors.As(err, &ge):
		e.Type, e.Code, e.Message = audit.TypeError, ge.Code, ge.Msg
	default:
		e.Type, e.Message = audit.TypeError, err.Error()
	}
	g.record(ctx, p, e)
}

// ROExec runs a read-only command on an SSH target.
func (g *Gate) ROExec(ctx context.Context, p access.Principal, targetName, command string) (*sshexec.Result, error) {
	start := time.Now()
	res, err := g.roExec(ctx, p, targetName, command)
	e := audit.Event{Target: targetName, Command: command}
	if res != nil {
		code := res.ExitCode
		e.ExitCode, e.Output, e.Truncated = &code, res.Stdout+res.Stderr, res.Truncated
	}
	g.auditResult(ctx, p, e, start, err)
	return res, err
}

func (g *Gate) roExec(ctx context.Context, p access.Principal, targetName, command string) (*sshexec.Result, error) {
	l, err := g.admit(p, targetName, access.RO)
	if err != nil {
		return nil, err
	}
	t := l.target
	// Policy before the credential: a denied command never touches the vault
	// or the network.
	remote, err := g.roExecPolicy(targetName, t, command)
	if err != nil {
		return nil, err
	}

	key, err := l.sshSecret(ctx, t.RO)
	if err != nil {
		return nil, err
	}
	defer vault.Wipe(key)

	m := g.outMask()
	spec := l.sshSpec(ctx, t.RO, key)
	spec.Timeout, spec.MaxOutput = g.Timeout, g.MaxOutput
	spec.Idempotent = true // a read: sent again if its connection broke
	res, err := sshexec.Run(ctx, spec, remote)
	if err != nil {
		return nil, targetError(err, m)
	}
	res.Stdout, res.Stderr = m.mask(res.Stdout), m.mask(res.Stderr)
	return res, nil
}

// ROHTTP performs a read-only HTTP request on an HTTP target.
func (g *Gate) ROHTTP(ctx context.Context, p access.Principal, targetName string, req httpexec.Request) (*httpexec.Response, error) {
	start := time.Now()
	res, match, err := g.roHTTP(ctx, p, targetName, req)
	e := audit.Event{Target: targetName, Method: strings.ToUpper(req.Method), Path: req.Path, Rule: match.Route, Match: match.Match}
	if res != nil {
		if match.Route != "" {
			e.Message = res.Note // http-rules: an error answered with HTTP 200
		}
		e.Status, e.Output, e.Truncated = res.Status, res.Body, res.Truncated
	}
	g.auditResult(ctx, p, e, start, err)
	return res, err
}

func (g *Gate) roHTTP(ctx context.Context, p access.Principal, targetName string, req httpexec.Request) (res *httpexec.Response, match policy.ReadMatch, err error) {
	l, err := g.admit(p, targetName, access.RO)
	if err != nil {
		return nil, match, err
	}
	t := l.target
	if req, match, err = g.roHTTPPolicy(targetName, t, req); err != nil {
		return nil, match, err
	}

	// The whole call – minting included – runs within the per-call timeout:
	// a slow token endpoint cannot hold the request longer.
	ctx, cancel := context.WithTimeout(ctx, g.callTimeout())
	defer cancel()
	secret, auth, mintKey, err := l.httpCredential(ctx, t.RO, sideRO)
	if err != nil {
		return nil, match, err
	}
	defer vault.Wipe(secret)

	m := g.outMask(secret)
	res, err = httpexec.Do(ctx, httpexec.Spec{
		BaseURL: t.BaseURL, Auth: auth, Secret: secret, TLSFingerprint: t.TLSFingerprint, TLSServerName: t.TLSServerName, TLSLegacyRSA: t.TLSLegacyRSA,
		Timeout: g.Timeout, MaxBody: g.MaxOutput, Dial: l.dialer(ctx),
		// GET and HEAD may be sent again if the connection broke (a read
		// route with another method only once: its result is then unknown)
		Idempotent: strings.EqualFold(req.Method, "GET") || strings.EqualFold(req.Method, "HEAD"),
	}, req)
	if err != nil {
		return nil, match, targetError(err, m)
	}
	res.Body = m.mask(res.Body)
	for k, v := range res.Headers {
		res.Headers[k] = m.mask(v)
	}
	if g.dropRejected(ctx, l, mintKey, res.Status) {
		res.Note = tokenRejectedNote
	}
	if byRules(t) && res.Note == "" { // a rejected token is an HTTP 401, never both
		res.Note = rpcErrorNote(res)
	}
	return res, match, nil
}

// roExecPolicy is the ro policy of ro_exec on target t (named name): it
// returns the remote command to send, or the refusal. It needs no credential
// and touches nothing; the examples of the target sheets are checked with it.
func (g *Gate) roExecPolicy(name string, t config.Target, command string) (string, error) {
	if len(command) > MaxCommandLen {
		return "", errf(CodeBadRequest, "command is longer than %d bytes; shorten it", MaxCommandLen).see("limits")
	}
	if t.Kind != "ssh" {
		return "", errf(CodeBadRequest, "target %q is an %s target – use ro_http", name, t.Kind).seeTarget(name)
	}
	switch t.RO.Mode {
	case config.ModeSSHAllowlist:
		argv, err := policy.Split(command)
		if err != nil {
			return "", errf(CodeDenied, "%v. A read here is one allowlisted program with literal arguments – no pipes, redirects or other shell syntax; filter the output yourself", err).seeTarget(name)
		}
		if err := g.conf().Allowlist(t.RO.Allowlist).Check(argv); err != nil {
			reason := err.Error()
			var de *policy.DeniedError
			if errors.As(err, &de) {
				reason = de.Reason
			}
			return "", errf(CodeDenied, "%s", reason).seeTarget(name)
		}
		return policy.RemoteCommand(t.RO.Prefix, argv), nil
	case config.ModeSSHTrusted:
		// The target account cannot write; pass the command through, but keep
		// it a single printable line so the audit log shows what ran.
		if strings.TrimSpace(command) == "" || strings.IndexFunc(command, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return "", errf(CodeBadRequest, "command must be a single line of printable characters").seeTarget(name)
		}
		return command, nil
	}
	return "", errf(CodeDenied, "target %q has no ssh ro mode", name)
}

// roHTTPPolicy is the ro policy of ro_http on target t (named name): nil if
// the request may be sent. Like roExecPolicy it needs no credential. It
// returns the request to send (on an http-rules target its body may be
// written by the gate) and there also what decided, for the audit.
func (g *Gate) roHTTPPolicy(name string, t config.Target, req httpexec.Request) (httpexec.Request, policy.ReadMatch, error) {
	var match policy.ReadMatch
	if err := checkHTTPSizes(req.Method, req.Path, req.Body, req.Headers); err != nil {
		return req, match, errf(CodeBadRequest, "%v", err).see("limits")
	}
	if t.Kind != "http" {
		return req, match, errf(CodeBadRequest, "target %q is an %s target – use ro_exec", name, t.Kind).seeTarget(name)
	}
	if err := httpexec.CheckMethod(req.Method); err != nil {
		return req, match, errf(CodeBadRequest, "%v (the gate sends %s)", err, strings.Join(httpexec.Methods(), ", ")).see("reading")
	}
	switch t.RO.Mode {
	case config.ModeHTTPGet, config.ModeHTTPRules:
		if len(t.RO.DenyRoutes) > 0 {
			// matched on the decoded path the target receives, so that
			// percent-encoding cannot make a denied path look different
			rel, err := httpexec.ResolvePath(filterBase, req.Path)
			if err != nil {
				return req, match, errf(CodeBadRequest, "%v (the path is relative to the target and starts with one '/')", err).see("reading")
			}
			if r, denied := policy.RouteDenied(t.RO.DenyRoutes, req.Method, rel.Path); denied {
				return req, match, errf(CodeDenied, "%s %s is refused on this target (deny route `%s`); it is not offered as a read – submit it with rw_request if it is needed", strings.ToUpper(req.Method), req.Path, r).seeTarget(name)
			}
		}
		if byRules(t) {
			// below: after the checks of the headers as the agent sent them
			break
		}
		if !policy.HTTPReadAllowed(req.Method, req.Path, t.RO.ExtraRoutes) {
			return req, match, errf(CodeDenied, "%s %s is not a read on this target (it allows GET, HEAD and its listed read routes); use a listed read route, or submit the change with rw_request", strings.ToUpper(req.Method), req.Path).seeTarget(name)
		}
	case config.ModeHTTPTrusted:
	default:
		return req, match, errf(CodeDenied, "target %q has no http ro mode", name)
	}
	if h, ok := policy.OverrideHeader(req.Headers); ok {
		return req, match, errf(CodeDenied, "header %q can change the method or route on the target, so it is not a read; leave it out, or use an rw request", h).see("reading")
	}
	if err := httpexec.CheckHeaders(req.Headers); err != nil {
		return req, match, errf(CodeBadRequest, "%v – credentials are added by the gate; leave the header out", err).see("reading")
	}
	if byRules(t) {
		var err error
		if req, match, err = checkReadRules(name, t, req); err != nil {
			return req, match, err
		}
	}
	u, err := httpexec.ResolvePath(t.BaseURL, req.Path)
	if err != nil {
		return req, match, errf(CodeBadRequest, "%v (the path is relative to the target and starts with one '/')", err).see("reading")
	}
	if t.RO.Auth == config.AuthGitHubApp && isGraphQL(u.Path) {
		return req, match, errf(CodeDenied, "GitHub GraphQL is not offered for reads: a query and a mutation cannot be told apart by the method – use the REST API, or submit an rw request (the human sees the body)").see("cloud")
	}
	return req, match, nil
}

// isGraphQL reports whether path (already resolved against the base URL) is
// a GraphQL endpoint: "/graphql" on GitHub.com, "/api/graphql" on GitHub
// Enterprise – any path ending in "/graphql", whatever the case or a
// trailing slash (no REST route ends like that).
func isGraphQL(path string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimRight(path, "/")), "/graphql")
}

// callTimeout is the deadline of one ro call (minting and the request).
func (g *Gate) callTimeout() time.Duration {
	if g.Timeout > 0 {
		return g.Timeout
	}
	return 30 * time.Second
}

// mask replaces every loaded secret (and the password part of
// "user:password" values) and every minted token currently cached that
// appears literally in s. All of them are masked for everybody: masking more
// never hurts. Pattern-based masking of secrets stored on targets comes in M3.
func (g *Gate) mask(s string) string { return g.maskWith(s) }

// maskWith is mask that also hides extra values (the credential of the
// current call, even if it was dropped from the cache meanwhile).
func (g *Gate) maskWith(s string, extra ...[]byte) string {
	return maskNeedles(s, g.secretNeedles(extra...))
}

func maskNeedles(s string, needles []string) string {
	for _, n := range needles {
		s = strings.ReplaceAll(s, n, Masked)
	}
	return s
}

// outMask masks the output of one call to an executor. Its needles are
// taken before the executor runs and read again each time it masks, and the
// union is masked: an activation that ends while the call runs (its secrets
// wiped from the vault) does not unmask the output, and a token minted during
// the call is still covered. Take it right before the executor runs.
type outMask struct {
	g      *Gate
	before []string
}

func (g *Gate) outMask(extra ...[]byte) outMask { return outMask{g, g.secretNeedles(extra...)} }

// mask is maskWith(s, extra...) that also hides the needles taken before.
func (m outMask) mask(s string, extra ...[]byte) string {
	needles := append(slices.Clone(m.before), m.g.secretNeedles(extra...)...)
	slices.SortFunc(needles, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return maskNeedles(s, slices.Compact(needles))
}

// secretNeedles returns what mask hides: every loaded secret value, every
// cached minted token, extra, and the password part and the base64 form
// (basic auth) of "user:password" values, at least 4 bytes long, longest first (so a password inside a
// longer value does not break it up).
func (g *Gate) secretNeedles(extra ...[]byte) []string {
	values := g.vault.Values()
	values = append(values, g.holderValues()...) // the write keys of running requests (0007 §3.3)
	g.mintMu.Lock()
	keys := make([]string, 0, len(g.minters))
	for _, m := range g.minters {
		keys = append(keys, m.Key())
	}
	g.mintMu.Unlock()
	values = append(values, g.mint.Values(keys...)...)
	for _, e := range extra {
		values = append(values, slices.Clone(e))
	}
	defer func() {
		for _, v := range values {
			vault.Wipe(v)
		}
	}()
	var needles []string
	for _, v := range values {
		val := string(v)
		needles = append(needles, val)
		if _, pass, ok := strings.Cut(val, ":"); ok {
			// and the value as basic auth sends it (Authorization: Basic …),
			// should a target echo the request's headers
			needles = append(needles, pass, base64.StdEncoding.EncodeToString(v))
		}
	}
	needles = slices.DeleteFunc(needles, func(n string) bool { return len(n) < 4 })
	slices.SortFunc(needles, func(a, b string) int { return len(b) - len(a) })
	return needles
}

// Mask hides the loaded secrets in s (for the UI).
func (g *Gate) Mask(s string) string { return g.mask(s) }
