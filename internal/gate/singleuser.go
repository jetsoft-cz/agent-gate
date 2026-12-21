package gate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// ── single-user gate (0008) ─────────────────────────────────────────────────
//
// With [server] auth = "single-user" there is no identity provider: one
// owner (access.Owner) signs in to the UI with a passkey, and /mcp acts as
// the owner without a token. The gate itself decides the same as ever; what
// is here is what only that mode has:
//
//   - the owner's passkey sign-in (a ceremony of its own kind, passkey
//     BeginLogin, bound to its purpose: the sign-in or the step-up before
//     registering another passkey – neither finishes as the other, nor as an
//     approval, a vault ceremony or any gesture);
//   - first setup: while the gate is VIRGIN – no passkey of anybody in
//     passkeys.json AND no secrets.json – whoever reaches the UI may register
//     the first passkey (trust on first use); afterwards nobody can without
//     a passkey;
//   - the host's way back when every passkey is lost: a permit file written
//     by `agent-gate allow-passkey` on the host opens the same path once,
//     for a short time;
//   - the owner's last passkey cannot be removed (it would leave a gate
//     nobody can sign in to, or – before the store exists – a virgin gate
//     whose setup is open to anybody).
//
// Every decision here fails closed: an error reading either file is "not
// virgin", an unreadable or implausible permit is "no permit".

// SetSingleUser marks the gate as a single-user gate (serve, before use).
// Only then do the owner's sign-in, the setup and the permit work.
func (g *Gate) SetSingleUser(on bool) { g.single = on }

// SingleUser reports whether the gate is a single-user gate.
func (g *Gate) SingleUser() bool { return g.single }

// Purposes of the owner's sign-in ceremony: the binding of its challenge.
var (
	loginBinding  = passkey.Binding{RequestID: "login", ContentHash: "sign-in"}
	stepUpBinding = passkey.Binding{RequestID: "login", ContentHash: "step-up"}
)

// LoginPurpose is what an owner's sign-in ceremony is for.
type LoginPurpose int

const (
	// PurposeSignIn creates a UI session.
	PurposeSignIn LoginPurpose = iota
	// PurposeStepUp lets a signed-in session register one more passkey.
	PurposeStepUp
)

func (p LoginPurpose) binding() passkey.Binding {
	if p == PurposeStepUp {
		return stepUpBinding
	}
	return loginBinding
}

func errNotSingleUser() *Error {
	return errf(CodeForbidden, "this gate signs people in with its identity provider")
}

// BeginOwnerLogin starts the owner's sign-in ceremony for purpose: every
// passkey of the owner is offered, user verification required. The caller
// keeps the pending blob out of the browser and passes it to
// FinishOwnerLogin once.
func (g *Gate) BeginOwnerLogin(purpose LoginPurpose) (options, pending []byte, err error) {
	if !g.single {
		return nil, nil, errNotSingleUser()
	}
	svc, err := g.passkeyService()
	if err != nil {
		return nil, nil, errPasskeyUnavailable(err)
	}
	options, pending, err = svc.BeginLogin(access.OwnerOID, purpose.binding())
	switch {
	case errors.Is(err, passkey.ErrNoCredentials):
		return nil, nil, &Error{Code: CodePasskeyRequired, err: err, Msg: "no passkey is registered on this gate"}
	case errors.Is(err, passkey.ErrFileProblem):
		return nil, nil, errPasskeyUnavailable(err)
	case err != nil:
		return nil, nil, errPasskeyFailed(err)
	}
	return options, pending, nil
}

// FinishOwnerLogin verifies the owner's sign-in ceremony for purpose: one
// use per ceremony (the gate's used-set, whatever the caller does), the
// assertion bound to the purpose. It returns which passkey answered.
func (g *Gate) FinishOwnerLogin(ctx context.Context, purpose LoginPurpose, pending, response []byte) (passkey.CredentialUse, error) {
	if !g.single {
		return passkey.CredentialUse{}, errNotSingleUser()
	}
	svc, err := g.passkeyService()
	if err != nil {
		return passkey.CredentialUse{}, errPasskeyUnavailable(err)
	}
	if len(pending) == 0 || len(response) == 0 {
		return passkey.CredentialUse{}, errf(CodeBadRequest, "no sign-in in progress – start again")
	}
	cid, err := svc.CeremonyID(pending)
	if err != nil {
		return passkey.CredentialUse{}, errPasskeyFailed(err)
	}
	if !g.useCeremony(cid) {
		return passkey.CredentialUse{}, errPasskeyFailed(fmt.Errorf("ceremony %s was already used", cid))
	}
	use, err := svc.FinishLogin(access.OwnerOID, purpose.binding(), pending, response, g.now())
	if errors.Is(err, passkey.ErrCloneSuspected) {
		g.record(ctx, access.Owner(), audit.Event{Type: audit.TypeError, Code: "passkey_clone_suspected",
			Message: err.Error() + " – two copies of this passkey may exist; remove it and register a new one"})
	}
	if err != nil {
		return passkey.CredentialUse{}, g.passkeyError(err)
	}
	return use, nil
}

// ── first setup and the permit ──────────────────────────────────────────────

// PermitFileName is the permit `agent-gate allow-passkey` writes into
// state_dir: while it is valid, whoever has its one-time code can register
// one passkey for the owner on the sign-in page.
const PermitFileName = "passkey-permit.json"

// PermitTTL is how long a permit is valid by default; MaxPermitTTL is the
// longest the command writes and the longest ahead an expiry the gate
// believes (a permit "valid for a year" is refused, not honoured).
const (
	PermitTTL    = 15 * time.Minute
	MaxPermitTTL = time.Hour
)

// MaxPermitAttempts wrong codes void a permit: it is removed (or, if it
// cannot be, ignored for the life of the process) and the host must write a
// new one. Guessing is also rate limited per source by the UI; with 60 bits
// of code five guesses are nothing, and a sixth never comes.
const MaxPermitAttempts = 5

// removePermitFile removes a permit (tests make it fail).
var removePermitFile = os.Remove

// maxPermitSize bounds the permit file.
const maxPermitSize = 4 << 10

// The permit code: 12 characters of Crockford's base32 (60 bits), shown as
// XXXX-XXXX-XXXX. Read back case-insensitively, without dashes or spaces,
// O as 0 and I, L as 1.
const (
	permitAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	permitCodeLen  = 12
)

type permitDoc struct {
	Version  int       `json:"version"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	Salt     string    `json:"salt"`      // hex, 16 bytes
	CodeHash string    `json:"code_hash"` // hex SHA-256 over salt and the normalised code
}

// normalPermitCode is the code as compared.
func normalPermitCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		switch {
		case r == '-' || r == ' ' || r == '\t':
		case r == 'O':
			b.WriteByte('0')
		case r == 'I' || r == 'L':
			b.WriteByte('1')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func permitCodeHash(salt []byte, code string) string {
	h := sha256.New()
	h.Write([]byte("agent-gate permit v1\x00"))
	h.Write(salt)
	h.Write([]byte(normalPermitCode(code)))
	return hex.EncodeToString(h.Sum(nil))
}

// newPermitCode returns a fresh random code in its display form.
func newPermitCode() (string, error) {
	raw := make([]byte, permitCodeLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(permitAlphabet[c&31]) // 256 is a multiple of 32: uniform
	}
	return b.String(), nil
}

// WritePermit writes a permit valid for ttl (at most MaxPermitTTL) into
// stateDir, replacing any earlier one, and returns its expiry and its
// one-time code – the only copy; the file keeps a salted hash. prepare, if
// not nil, is called with the open temporary file before it is moved into
// place (allow-passkey gives it to the owner of state_dir through the open
// file: nothing is done by path once the permit is in a directory the
// service account controls).
func WritePermit(stateDir string, now time.Time, ttl time.Duration, prepare func(*os.File) error) (expires time.Time, code string, err error) {
	if ttl <= 0 || ttl > MaxPermitTTL {
		return time.Time{}, "", fmt.Errorf("the permit's lifetime must be between 1s and %s, got %s", MaxPermitTTL, ttl)
	}
	if st, err := os.Stat(stateDir); err != nil {
		return time.Time{}, "", fmt.Errorf("state directory: %w", err)
	} else if !st.IsDir() {
		return time.Time{}, "", fmt.Errorf("%s is not a directory", stateDir)
	}
	code, err = newPermitCode()
	if err != nil {
		return time.Time{}, "", err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return time.Time{}, "", err
	}
	d := permitDoc{Version: 1, Created: now.UTC(), Expires: now.Add(ttl).UTC(), Salt: hex.EncodeToString(salt), CodeHash: permitCodeHash(salt, code)}
	b, _ := json.Marshal(d)
	// CreateTemp creates the file 0600 with a random name, exclusively (on
	// Windows: the directory's ACL, which state_dir restricts to the service
	// account).
	tmp, err := os.CreateTemp(stateDir, ".permit-*")
	if err != nil {
		return time.Time{}, "", err
	}
	done := false
	defer func() {
		if !done { // nothing left behind on failure; never after the rename
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		return time.Time{}, "", err
	}
	if prepare != nil {
		if err := prepare(tmp); err != nil {
			return time.Time{}, "", err
		}
	}
	if err := tmp.Sync(); err != nil {
		return time.Time{}, "", err
	}
	if err := tmp.Close(); err != nil {
		return time.Time{}, "", err
	}
	// rename replaces the name, never follows it
	if err := os.Rename(tmp.Name(), filepath.Join(stateDir, PermitFileName)); err != nil {
		return time.Time{}, "", err
	}
	done = true
	return d.Expires, code, nil
}

// permitState is what the process remembers about permits (under setupMu):
// wrong codes per permit, and permits it must ignore – used or voided ones
// whose file could not be removed.
type permitState struct {
	fails map[string]int  // code hash → wrong codes
	void  map[string]bool // code hash → never honoured again
}

func (g *Gate) permitPath() string {
	g.pk.mu.Lock()
	defer g.pk.mu.Unlock()
	if g.pk.dir == "" {
		return "" // no state directory: never a permit (readPermit refuses "")
	}
	return filepath.Join(g.pk.dir, PermitFileName)
}

// readPermit returns the valid permit waiting, or nil. An expired permit is
// removed. Anything unexpected – not a regular file (a symlink included),
// readable by others (Unix), unreadable, malformed, an expiry further ahead
// than MaxPermitTTL – is no permit, and an error for the operator. A permit
// this process voided is no permit. The caller holds setupMu.
func (g *Gate) readPermit() (*permitDoc, error) {
	path := g.permitPath()
	if path == "" {
		return nil, errors.New("the gate has no state directory for a permit")
	}
	lfi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("permit %s: %v", path, err)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("permit %s is not a regular file (a symlink or other) – not honoured; remove it", path)
	}
	if runtime.GOOS != "windows" && lfi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("permit %s has mode %v, readable or writable by others – not honoured; remove it and run agent-gate allow-passkey again", path, lfi.Mode().Perm())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("permit %s: %v", path, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("permit %s changed while it was read – not honoured", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPermitSize+1))
	if err != nil || len(b) > maxPermitSize {
		return nil, fmt.Errorf("permit %s cannot be read", path)
	}
	var d permitDoc
	err = json.Unmarshal(b, &d)
	salt, serr := hex.DecodeString(d.Salt)
	if err != nil || d.Version != 1 || d.Expires.IsZero() || serr != nil || len(salt) != 16 || len(d.CodeHash) != sha256.Size*2 {
		return nil, fmt.Errorf("permit %s is malformed – remove it and run agent-gate allow-passkey again", path)
	}
	if g.permits.void[d.CodeHash] {
		return nil, nil
	}
	now := g.now()
	switch {
	case !now.Before(d.Expires):
		f.Close()
		if err := removePermitFile(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			g.voidPermit(d.CodeHash, "it expired and cannot be removed: "+err.Error())
		}
		return nil, nil
	case d.Expires.Sub(now) > MaxPermitTTL:
		return nil, fmt.Errorf("permit %s expires at %s, further ahead than %s – not honoured; remove it and run agent-gate allow-passkey again",
			path, d.Expires.Format(time.RFC3339), MaxPermitTTL)
	}
	return &d, nil
}

// voidPermit removes the permit with hash and remembers it as void for the
// life of the process (if the file cannot be removed it is still never
// honoured again). The caller holds setupMu.
func (g *Gate) voidPermit(hash, why string) {
	if g.permits.void == nil {
		g.permits.void = map[string]bool{}
	}
	g.permits.void[hash] = true
	delete(g.permits.fails, hash)
	if path := g.permitPath(); path != "" {
		if err := removePermitFile(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			g.logf("warning: the passkey permit is void (%s) but %s cannot be removed: %v – it is ignored until the gate restarts; remove it", why, path, err)
			return
		}
	}
	g.logf("agent-gate: the passkey permit is void: %s", why)
}

func (g *Gate) logf(format string, a ...any) {
	if g.Logf != nil {
		g.Logf(format, a...)
	}
}

// virgin reports whether nobody has ever set the gate up: no passkey of
// anybody and no secret store. Any error reading either is "not virgin".
func (g *Gate) virgin() (bool, error) {
	svc, err := g.passkeyService()
	if err != nil {
		return false, err
	}
	people, err := svc.Store().People()
	if err != nil {
		return false, err
	}
	if len(people) > 0 {
		return false, nil
	}
	if g.lv == nil {
		return false, errors.New("the gate has no secret store")
	}
	_, err = g.lv.store.Info()
	switch {
	case errors.Is(err, local.ErrNoStore):
		return true, nil
	case err != nil:
		return false, err
	}
	return false, nil
}

// SetupState is whether the first-passkey path is open, and why.
type SetupState struct {
	Open   bool
	Virgin bool // nobody has set the gate up: open without a code
	Permit bool // a host permit is waiting (not virgin): open with its code
	// PermitExpires is the permit's expiry – for the operator and signed-in
	// pages, never for anonymous visitors.
	PermitExpires time.Time
	// Problem is an operator-facing reason the state could not be decided
	// (then Open is false). It is logged (Logf); never show it to anonymous
	// visitors – it names paths and system errors.
	Problem string
}

// SetupState decides, now, whether the first-passkey path is open: only on
// a single-user gate, while it is virgin or a valid permit waits.
func (g *Gate) SetupState() SetupState {
	g.setupMu.Lock()
	defer g.setupMu.Unlock()
	st, _ := g.setupStateLocked()
	return st
}

func (g *Gate) setupStateLocked() (SetupState, *permitDoc) {
	if !g.single {
		return SetupState{}, nil
	}
	v, err := g.virgin()
	if err != nil {
		return g.setupProblem("cannot tell whether the gate was set up: " + err.Error()), nil
	}
	if v {
		return SetupState{Open: true, Virgin: true}, nil
	}
	d, err := g.readPermit()
	if err != nil {
		return g.setupProblem(err.Error()), nil
	}
	if d == nil {
		return SetupState{}, nil
	}
	return SetupState{Open: true, Permit: true, PermitExpires: d.Expires}, d
}

// setupProblem logs p once while it lasts and returns the closed state.
func (g *Gate) setupProblem(p string) SetupState {
	g.pk.mu.Lock()
	seen := g.pk.lastSetupProblem == p
	g.pk.lastSetupProblem = p
	g.pk.mu.Unlock()
	if !seen {
		g.logf("warning: single-user setup stays closed: %s", p)
	}
	return SetupState{Problem: p}
}

func errSetupClosed() *Error {
	return errf(CodeForbidden, "this gate is already set up – sign in with your passkey (a lost passkey is replaced with agent-gate allow-passkey on the host)")
}

// SetupGrant is the right to take the setup path, from OpenSetup: on a
// virgin gate, or with the code of one permit. Every step checks that it
// still holds – the gate still virgin, that very permit still valid.
type SetupGrant struct {
	virgin bool
	permit string // the permit's code hash
}

// Valid reports whether the grant was issued (the zero grant is none).
func (s SetupGrant) Valid() bool { return s.virgin || s.permit != "" }

// ByPermit reports whether the grant came from a host permit.
func (s SetupGrant) ByPermit() bool { return s.permit != "" }

// OpenSetup decides whether whoever asks (from source) may take the setup
// path: on a virgin gate always (trust on first use), under a permit only
// with its code – compared in constant time; MaxPermitAttempts wrong codes
// void the permit. Every refusal is audited within the budget for
// unauthenticated requests.
func (g *Gate) OpenSetup(ctx context.Context, code, source string) (SetupGrant, error) {
	g.setupMu.Lock()
	defer g.setupMu.Unlock()
	st, d := g.setupStateLocked()
	switch {
	case !st.Open:
		g.RecordUnauthenticated(audit.Event{Type: audit.TypeDenied, Code: CodeForbidden, Source: source, Message: "passkey_setup: the setup path is closed"})
		return SetupGrant{}, errSetupClosed()
	case st.Virgin:
		return SetupGrant{virgin: true}, nil
	}
	salt, _ := hex.DecodeString(d.Salt)
	if subtle.ConstantTimeCompare([]byte(permitCodeHash(salt, code)), []byte(d.CodeHash)) == 1 {
		return SetupGrant{permit: d.CodeHash}, nil
	}
	if g.permits.fails == nil {
		g.permits.fails = map[string]int{}
	}
	g.permits.fails[d.CodeHash]++
	n := g.permits.fails[d.CodeHash]
	msg := fmt.Sprintf("passkey_setup: wrong permit code (%d of %d)", n, MaxPermitAttempts)
	if n >= MaxPermitAttempts {
		g.voidPermit(d.CodeHash, fmt.Sprintf("%d wrong codes", n))
		msg += " – the permit is void"
		// always recorded, outside the budget: the operator must learn why
		g.record(ctx, access.Owner(), audit.Event{Type: audit.TypeDenied, Code: "permit_void", Source: source, Message: msg})
	} else {
		g.RecordUnauthenticated(audit.Event{Type: audit.TypeDenied, Code: "permit_code", Source: source, Message: msg})
	}
	return SetupGrant{}, errf(CodeForbidden, "wrong code – the code is printed by agent-gate allow-passkey on the gate's host")
}

// grantHolds reports whether grant still opens the path (caller holds
// setupMu).
func (g *Gate) grantHolds(grant SetupGrant) bool {
	st, d := g.setupStateLocked()
	switch {
	case !st.Open || !grant.Valid():
		return false
	case grant.virgin:
		return st.Virgin
	}
	return d != nil && subtle.ConstantTimeCompare([]byte(d.CodeHash), []byte(grant.permit)) == 1
}

// BeginSetupRegistration starts registering a passkey for the owner on the
// setup path, with a grant from OpenSetup.
func (g *Gate) BeginSetupRegistration(ctx context.Context, grant SetupGrant) (options, pending []byte, err error) {
	g.setupMu.Lock()
	ok := g.grantHolds(grant)
	g.setupMu.Unlock()
	if !ok {
		return nil, nil, errSetupClosed()
	}
	return g.BeginPasskeyRegistration(ctx, access.Owner())
}

// FinishSetupRegistration completes the setup path: under one lock it
// decides again whether grant still opens it (of two setups in flight only
// the first wins), registers the passkey for the owner and, if a permit
// opened the path, consumes it – the permit is void for this process even
// if its file cannot be removed. source is the client address, for the
// record.
func (g *Gate) FinishSetupRegistration(ctx context.Context, grant SetupGrant, pending, response []byte, label, source string) (passkey.Credential, error) {
	owner := access.Owner()
	g.setupMu.Lock()
	defer g.setupMu.Unlock()
	if !g.grantHolds(grant) {
		g.record(ctx, owner, audit.Event{Type: audit.TypeDenied, Code: CodeForbidden, Source: source, Message: "passkey_setup: the setup path is closed"})
		return passkey.Credential{}, errSetupClosed()
	}
	c, err := g.finishRegistration(owner, pending, response, label)
	if err != nil {
		msg := "passkey_setup"
		if d := passkeyDetail(err); d != "" {
			msg += ": " + d
		}
		g.record(ctx, owner, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Source: source, Message: msg})
		return c, err
	}
	how := "the first passkey of this gate (first setup: whoever reached the UI first)"
	if grant.ByPermit() {
		how = "a passkey registered with the host's permit and its code (agent-gate allow-passkey); every other UI session ends"
		g.voidPermit(grant.permit, "used: a passkey was registered with it")
		if _, err := os.Lstat(g.permitPath()); err == nil {
			g.record(ctx, owner, audit.Event{Type: audit.TypeError, Code: "passkey_permit", Source: source,
				Message: "the permit could not be removed after use – it is ignored until the gate restarts; remove " + PermitFileName + " from the state directory"})
		}
	}
	g.record(ctx, owner, audit.Event{Type: audit.TypePasskeyRegistered, Source: source, Message: fmt.Sprintf(
		"passkey %q (credential %s) registered: %s; synced/backup eligible %t, backed up %t",
		c.Label, shortID(c.IDString()), how, c.BackupEligible, c.BackupState)})
	return c, nil
}

// OwnerLocked reports, on a single-user gate, whether the owner has no live
// activation: then the MCP side shows nothing of the policy (0008 §3).
func (g *Gate) OwnerLocked() bool {
	if !g.single {
		return false
	}
	ok, _, _ := g.vault.Status(access.OwnerOID)
	return !ok
}

// ErrOwnerLocked is the MCP side's answer while a single-user gate is
// locked: nothing about targets or requests, whatever was asked.
func ErrOwnerLocked() *Error {
	return errf(CodeLocked, "the gate is locked: nothing is shown or done until your human unlocks it in the agent-gate UI (UNLOCK). Ask them to, and to tell you when it is done; never ask for a passkey, an OTP or any other secret")
}

// ownerKeepsAPasskey refuses, on a single-user gate, to remove the owner's
// last passkey(s): without one nobody can sign in again (only the host's
// permit helps), and before the secret store exists the gate would be
// virgin again – its setup open to whoever reaches the UI first. remove is
// how many of oid's passkeys the action takes. The caller holds setupMu, so
// two removals cannot both see "one more left".
func (g *Gate) ownerKeepsAPasskey(oid string, remove int) error {
	if !g.single || oid != access.OwnerOID {
		return nil
	}
	svc, err := g.passkeyService()
	if err != nil {
		return errPasskeyUnavailable(err)
	}
	cs, err := svc.Store().List(oid)
	if err != nil {
		return g.passkeyError(err)
	}
	if len(cs)-remove < 1 {
		return errf(CodeBadRequest, "this would remove your last passkey, and nobody could sign in to this gate any more – register another passkey first")
	}
	return nil
}
