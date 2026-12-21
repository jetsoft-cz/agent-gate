package gate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// ── passkey at approval ─────────────────────────────────────────────────────
//
// Where a target of the request requires it (approval_passkey = "required";
// config.Target.PasskeyAtApproval), approving a write request needs
// a user-verified WebAuthn assertion bound to that request's id and content
// hash (internal/passkey). The check lives here, in Approve, not in the UI:
// every entry point that approves goes through approve(), which decides from
// the configuration whether a passkey is needed and, if so, itself verifies
// the ceremony material against the STORED request (its id and hash) and the
// approving person, before the pending → running transition. A caller can
// only hand over the material (the pending blob from BeginPasskeyApproval and
// the browser's response); it can never assert "passkey ok".
//
// Order in approve(): sign-in → the request is the person's own (not_found
// otherwise; forbidden for an administrator) → rights, activation, rw
// filters and the own-credential check (MayApprove) → passkey → the
// approve-once transition (approval.Queue.Approve, which checks the hash the
// person saw). A failed passkey check leaves the request pending.
//
// One-time use: the UI keeps the pending blob only in the server-side
// session and deletes it on every finish attempt; in addition the gate keeps
// the ids of finished ceremonies (success or failure) until they would have
// expired anyway and refuses a second use.
//
// The store file (passkeys.json in state_dir) is opened on first use; a file
// that cannot be read fails closed: where a passkey is required, approval is
// refused with an operator-facing message (never "nobody has a passkey, so
// none is needed").

// The error codes of passkey checks (also the audit reasons) are in codes.go.

// PasskeyProof is the material of one approval ceremony: the pending blob
// returned by BeginPasskeyApproval (kept server-side by the caller) and the
// browser's response JSON.
type PasskeyProof struct {
	Pending  []byte
	Response []byte
	// PRF is the passkey's PRF output (base64url) where the ceremony asked for
	// it: every gesture made with a passkey that holds the store (holder.go).
	PRF string
	// OTP is a one-time code of the gate's Passbolt account, where approving
	// loads a write key from Passbolt (0007 §3.3, ApprovalNeedsOTP); "" elsewhere.
	OTP string
}

// passkeys is the gate's passkey state.
type passkeys struct {
	mu   sync.Mutex
	dir  string           // state directory of passkeys.json
	svc  *passkey.Service // nil until opened successfully
	used map[string]time.Time
	// lastSetupProblem is the last single-user setup problem logged (0008)
	lastSetupProblem string
}

// maxUsedCeremonies bounds the used-ceremony set; beyond it new ceremonies
// are refused (fail closed) until old entries expire.
const maxUsedCeremonies = 100000

// SetPasskeyStateDir makes the gate keep passkeys.json in dir instead of
// [server] state_dir (tests). The store is reopened on next use.
func (g *Gate) SetPasskeyStateDir(dir string) {
	g.pk.mu.Lock()
	g.pk.dir, g.pk.svc = dir, nil
	g.pk.mu.Unlock()
}

// SetPasskeyAtApproval sets a target's approval_passkey in the
// configuration in effect, bypassing the sealed policy. Tests only; call
// before use.
func (g *Gate) SetPasskeyAtApproval(target string, required bool) {
	t := g.conf().Targets[target]
	t.ApprovalPasskey = ""
	if required {
		t.ApprovalPasskey = config.PasskeyRequired
	}
	g.conf().Targets[target] = t
}

// TargetNames lists the targets of the configuration in effect. Tests only.
func (g *Gate) TargetNames() []string { return slices.Sorted(maps.Keys(g.conf().Targets)) }

// SetClock replaces the gate's clock (activation guard, audit budget,
// passkey ceremonies). Tests only; call before use.
func (g *Gate) SetClock(now func() time.Time) { g.now = now }

// passkeyService returns the passkey service, opening the store on first
// use. Errors wrap passkey.ErrInvalid (the relying party cannot be built
// from [server] url) or passkey.ErrFileProblem.
func (g *Gate) passkeyService() (*passkey.Service, error) {
	g.pk.mu.Lock()
	defer g.pk.mu.Unlock()
	if g.pk.svc != nil {
		return g.pk.svc, nil
	}
	svc, err := g.openPasskeys(g.pk.dir)
	if err != nil {
		return nil, err
	}
	g.pk.svc = svc
	return svc, nil
}

func (g *Gate) openPasskeys(dir string) (*passkey.Service, error) {
	cfg := g.conf().PasskeyConfig()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	st, err := passkey.OpenStore(dir)
	if err != nil {
		return nil, err
	}
	svc, err := passkey.New(cfg, st)
	if err != nil {
		return nil, err
	}
	svc.SetClock(func() time.Time { return g.now() })
	svc.SetPRF(g.lv != nil) // a passkey that unlocks the store needs the PRF extension
	return svc, nil
}

// PasskeysAvailable reports whether passkeys can be used (relying party and
// store); the error is operator-facing.
func (g *Gate) PasskeysAvailable() error {
	_, err := g.passkeyService()
	if err != nil {
		return errPasskeyUnavailable(err)
	}
	return nil
}

// useCeremony records a ceremony id as used; false if it was used before.
func (g *Gate) useCeremony(id string) bool {
	now := g.now()
	g.pk.mu.Lock()
	defer g.pk.mu.Unlock()
	if g.pk.used == nil {
		g.pk.used = map[string]time.Time{}
	}
	for k, until := range g.pk.used {
		if now.After(until) {
			delete(g.pk.used, k)
		}
	}
	if _, seen := g.pk.used[id]; seen || len(g.pk.used) >= maxUsedCeremonies {
		return false
	}
	// a ceremony expires passkey.Timeout after it began, which is before now
	g.pk.used[id] = now.Add(passkey.Timeout + time.Minute)
	return true
}

func errPasskeyUnavailable(err error) *Error {
	return &Error{Code: CodePasskeyUnavailable, err: err, Msg: clipText("passkeys cannot be used: "+err.Error()+
		" – the operator must fix this (approvals that need a passkey are refused until then)", maxAuditText)}
}

func (g *Gate) passkeyPage() string {
	if g.UIURL == "" {
		return "the passkeys page"
	}
	return strings.TrimSuffix(g.UIURL, "/") + "/passkeys"
}

func (g *Gate) errNoPasskey(cause error) *Error {
	return &Error{Code: CodePasskeyRequired, err: cause,
		Msg: "approving this request needs a passkey and you have none registered – add one on " + g.passkeyPage()}
}

func errPasskeyMissing() *Error {
	return &Error{Code: CodePasskeyRequired, Msg: "approving this request needs a passkey – use “Approve with passkey”"}
}

func errPasskeyFailed(cause error) *Error {
	return &Error{Code: CodePasskeyFailed, err: cause,
		Msg: "the passkey check failed – the request is still pending; start the approval again"}
}

// passkeyError maps an error of internal/passkey to a gate error.
func (g *Gate) passkeyError(err error) *Error {
	switch {
	case errors.Is(err, passkey.ErrNoCredentials):
		return g.errNoPasskey(err)
	case errors.Is(err, passkey.ErrFileProblem):
		return errPasskeyUnavailable(err)
	}
	return errPasskeyFailed(err)
}

// passkeyDetail is the detail of a passkey refusal for the audit record
// (never shown to the person; never the response or the pending blob).
func passkeyDetail(err error) string {
	var ge *Error
	if errors.As(err, &ge) && ge.err != nil &&
		(ge.Code == CodePasskeyFailed || ge.Code == CodePasskeyRequired || ge.Code == CodePasskeyUnavailable) {
		return ge.err.Error()
	}
	return ""
}

// passkeyAtApproval reports whether approving r needs the approver's passkey:
// when any target of r sets approval_passkey = "required" – or is no longer
// defined (fail closed; such a request cannot be approved anyway). Callers
// that decide hold defMu or accept a display answer.
func (g *Gate) passkeyAtApproval(r *approval.Request) bool {
	c := g.conf()
	for _, name := range r.Targets() {
		t, ok := c.Targets[name]
		if !ok || t.PasskeyAtApproval() {
			return true
		}
	}
	return false
}

// PasskeyNeeded reports, for display, whether approving r needs a passkey
// (the targets' approval_passkey) and, if so, whether p can give one: a
// CodePasskeyRequired error if p has none registered, CodePasskeyUnavailable
// if the store cannot be used. ApproveWithPasskey decides again by itself.
func (g *Gate) PasskeyNeeded(p access.Principal, r *approval.Request) (bool, error) {
	if !g.passkeyAtApproval(r) {
		return false, nil
	}
	svc, err := g.passkeyService()
	if err != nil {
		return true, errPasskeyUnavailable(err)
	}
	has, err := svc.Store().Has(p.OID)
	switch {
	case err != nil:
		return true, g.passkeyError(err)
	case !has:
		return true, g.errNoPasskey(nil)
	}
	return true, nil
}

// ownRequest returns p's own request id for approval: not_found for anybody
// else's (forbidden for an administrator, who may only reject).
func (g *Gate) ownRequest(p access.Principal, id string) (*approval.Request, string, error) {
	if !access.MaySignIn(p) {
		return nil, "", errSignIn()
	}
	r, err := g.Queue.Get(p.OID, id)
	if err != nil {
		if access.IsAdmin(p) {
			if other, aerr := g.Queue.GetAny(id); aerr == nil {
				return nil, other.Target, errf(CodeForbidden, "only the person who submitted a request can approve it; an administrator can reject it")
			}
		}
		return nil, "", errNoRequest(id)
	}
	return r, r.Target, nil
}

// BeginPasskeyApproval starts the passkey ceremony for approving p's request
// id: the same checks as Approve up to the passkey (own request, rights,
// activation, rw filters, own credential), then the WebAuthn options for the
// browser and the pending blob, bound to the stored request's id and hash.
// The caller keeps the blob server-side and passes it to ApproveWithPasskey.
func (g *Gate) BeginPasskeyApproval(ctx context.Context, p access.Principal, id string) (options, pending []byte, err error) {
	options, pending, target, err := g.beginPasskeyApproval(p, id)
	if err != nil && err != errSecretInRequest { // that one is audited once per request by MayApprove
		g.denied(ctx, p, "approve_begin", target, id, denialCode(err))
	}
	return options, pending, err
}

func (g *Gate) beginPasskeyApproval(p access.Principal, id string) (options, pending []byte, target string, err error) {
	r, target, err := g.ownRequest(p, id)
	if err != nil {
		return nil, nil, target, err
	}
	if err := g.MayApprove(p, r); err != nil {
		return nil, nil, target, err
	}
	if r.State != approval.Pending {
		return nil, nil, target, errf(CodeNotPending, "request %s is no longer pending", Clip(id))
	}
	// with a passkey that holds the store (holder.go)
	options, pending, err = g.beginHolder(p, passkey.Binding{RequestID: r.ID, ContentHash: r.Hash})
	if err != nil {
		return nil, nil, target, err
	}
	return options, pending, target, nil
}

// verifyPasskey checks the ceremony material for approving r as p. It runs
// only where the configuration requires a passkey, after every other check
// and before the transition.
func (g *Gate) verifyPasskey(ctx context.Context, p access.Principal, r *approval.Request, proof *PasskeyProof) (passkey.CredentialUse, error) {
	use, _, err := g.verifyHolder(ctx, p, passkey.Binding{RequestID: r.ID, ContentHash: r.Hash}, r.Target, r.ID, proof)
	return use, err
}

// verifyCeremony checks the ceremony material for what b binds (a write
// request, or a target change – targets.go) as p: the passkey store, one use
// per ceremony, the assertion bound to b. target and request only label the
// audit record of a suspected clone.
func (g *Gate) verifyCeremony(ctx context.Context, p access.Principal, b passkey.Binding, target, request string, proof *PasskeyProof) (passkey.CredentialUse, error) {
	svc, err := g.passkeyService()
	if err != nil {
		return passkey.CredentialUse{}, errPasskeyUnavailable(err)
	}
	if proof == nil || len(proof.Pending) == 0 || len(proof.Response) == 0 {
		has, herr := svc.Store().Has(p.OID)
		switch {
		case herr != nil:
			return passkey.CredentialUse{}, g.passkeyError(herr)
		case !has:
			return passkey.CredentialUse{}, g.errNoPasskey(nil)
		}
		return passkey.CredentialUse{}, errPasskeyMissing()
	}
	cid, err := svc.CeremonyID(proof.Pending)
	if err != nil {
		return passkey.CredentialUse{}, errPasskeyFailed(err)
	}
	if !g.useCeremony(cid) {
		return passkey.CredentialUse{}, errPasskeyFailed(fmt.Errorf("ceremony %s was already used", cid))
	}
	use, err := svc.FinishApproval(p.OID, b, proof.Pending, proof.Response, g.now())
	if errors.Is(err, passkey.ErrCloneSuspected) {
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "passkey_clone_suspected", Target: target, Request: request,
			Message: err.Error() + " – two copies of this passkey may exist; remove it and register a new one"})
	}
	if err != nil {
		return passkey.CredentialUse{}, g.passkeyError(err)
	}
	return use, nil
}

// shortID is the short form of a credential id for records and pages.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12] + "…"
	}
	return id
}

// ── registration and management ─────────────────────────────────────────────
//
// Registering a passkey is the ability to approve as that person. The UI
// requires a fresh interactive Entra sign-in (step-up) before it calls
// BeginPasskeyRegistration; the gate audits every registration and removal.

// BeginPasskeyRegistration starts registering a passkey for p.
func (g *Gate) BeginPasskeyRegistration(ctx context.Context, p access.Principal) (options, pending []byte, err error) {
	if !access.MaySignIn(p) {
		return nil, nil, errSignIn()
	}
	svc, err := g.passkeyService()
	if err != nil {
		return nil, nil, errPasskeyUnavailable(err)
	}
	options, pending, err = svc.BeginRegistration(p.OID, p.Name)
	switch {
	case errors.Is(err, passkey.ErrLimit):
		err = errf(CodeBadRequest, "you already have %d passkeys – remove one first", passkey.MaxPerPerson)
	case errors.Is(err, passkey.ErrFileProblem):
		err = errPasskeyUnavailable(err)
	case err != nil:
		err = errPasskeyFailed(err)
	}
	if err != nil {
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: "passkey_register_begin"})
	}
	return options, pending, err
}

// FinishPasskeyRegistration verifies the browser's response and stores the
// passkey under label.
func (g *Gate) FinishPasskeyRegistration(ctx context.Context, p access.Principal, pending, response []byte, label string) (passkey.Credential, error) {
	c, err := g.finishRegistration(p, pending, response, label)
	if err != nil {
		msg := "passkey_register"
		if d := passkeyDetail(err); d != "" {
			msg += ": " + d
		}
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: msg})
		return c, err
	}
	g.record(ctx, p, audit.Event{Type: audit.TypePasskeyRegistered, Message: fmt.Sprintf(
		"passkey %q (credential %s) registered; synced/backup eligible %t, backed up %t",
		c.Label, shortID(c.IDString()), c.BackupEligible, c.BackupState)})
	return c, nil
}

func (g *Gate) finishRegistration(p access.Principal, pending, response []byte, label string) (passkey.Credential, error) {
	if !access.MaySignIn(p) {
		return passkey.Credential{}, errSignIn()
	}
	svc, err := g.passkeyService()
	if err != nil {
		return passkey.Credential{}, errPasskeyUnavailable(err)
	}
	if len(pending) == 0 || len(response) == 0 {
		return passkey.Credential{}, errf(CodeBadRequest, "no passkey registration in progress – start again")
	}
	cid, err := svc.CeremonyID(pending)
	if err != nil {
		return passkey.Credential{}, errPasskeyFailed(err)
	}
	if !g.useCeremony(cid) {
		return passkey.Credential{}, errPasskeyFailed(fmt.Errorf("ceremony %s was already used", cid))
	}
	c, err := svc.FinishRegistration(p.OID, pending, response, label, g.now())
	switch {
	case err == nil:
		return c, nil
	case errors.Is(err, passkey.ErrDuplicateCredential):
		return c, &Error{Code: CodeBadRequest, err: err, Msg: "this passkey is already registered"}
	case errors.Is(err, passkey.ErrLimit):
		return c, &Error{Code: CodeBadRequest, err: err, Msg: fmt.Sprintf("you already have %d passkeys – remove one first", passkey.MaxPerPerson)}
	}
	return c, g.passkeyError(err)
}

// Passkeys returns p's own passkeys.
func (g *Gate) Passkeys(p access.Principal) ([]passkey.Credential, error) {
	if !access.MaySignIn(p) {
		return nil, errSignIn()
	}
	svc, err := g.passkeyService()
	if err != nil {
		return nil, errPasskeyUnavailable(err)
	}
	cs, err := svc.Store().List(p.OID)
	if err != nil {
		return nil, g.passkeyError(err)
	}
	return cs, nil
}

// RemovePasskey removes one of p's own passkeys (credentialID in the
// IDString form). No step-up: removing only takes ability away. A passkey
// that holds the secret store is removed only with a gesture of a passkey
// of p's that holds it (BeginRemovePasskey; it may be the one removed) –
// an agent driving p's browser must not take the store from p – and never
// when it is the last passkey that holds the store at all.
func (g *Gate) RemovePasskey(ctx context.Context, p access.Principal, credentialID string, proof *PasskeyProof) error {
	err := g.removePasskey(ctx, p, credentialID, proof)
	if err != nil {
		msg := "passkey_remove"
		if d := passkeyDetail(err); d != "" {
			msg += ": " + d
		}
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: msg})
	}
	return err
}

// PasskeyRemovalNeedsGesture reports whether removing p's passkey
// credentialID needs the gesture (it holds the secret store).
func (g *Gate) PasskeyRemovalNeedsGesture(p access.Principal, credentialID string) bool {
	if g.single {
		return true // 0008: every removal, with one of the owner's passkeys
	}
	id, err := passkey.ParseCredentialID(credentialID)
	return err == nil && g.holdsStore(p.OID, id)
}

func (g *Gate) holdsStore(oid string, credentialID []byte) bool {
	if g.lv == nil {
		return false
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(info.Person(oid).Passkeys, func(e local.Enrollment) bool {
		return e.Granted && bytes.Equal(e.CredentialID, credentialID)
	})
}

func removePasskeyBinding(oid, credentialID string) passkey.Binding {
	return actionBinding("passkey-remove", oid, credentialID)
}

// BeginRemovePasskey starts the gesture of removing p's own passkey that
// holds the secret store.
func (g *Gate) BeginRemovePasskey(ctx context.Context, p access.Principal, credentialID string) (options, pending []byte, err error) {
	id, err := passkey.ParseCredentialID(credentialID)
	plain := g.single && err == nil && !g.holdsStore(p.OID, id)
	switch {
	case !access.MaySignIn(p):
		err = errSignIn()
	case plain:
		// single-user gate (0008): a passkey that does not hold the store is
		// removed with an assertion of any passkey of the owner's
		err = nil
	case err != nil || !g.holdsStore(p.OID, id):
		err = errf(CodeBadRequest, "this passkey does not hold the secret store – remove it without a gesture")
	default:
		err = g.lastHolderCheck(p.OID, id, false)
	}
	if err == nil {
		err = g.ownerKeepsAPasskey(p.OID, 1) // single-user gate (0008); decided again at the removal
	}
	switch {
	case err == nil && plain:
		var svc *passkey.Service
		if svc, err = g.passkeyService(); err != nil {
			err = errPasskeyUnavailable(err)
		} else if options, pending, err = svc.BeginApproval(p.OID, removePasskeyBinding(p.OID, credentialID)); err != nil {
			err = g.passkeyError(err)
		}
	case err == nil:
		options, pending, err = g.beginHolder(p, removePasskeyBinding(p.OID, credentialID))
	}
	if err != nil {
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: "passkey_remove_begin"})
	}
	return options, pending, err
}

func (g *Gate) removePasskey(ctx context.Context, p access.Principal, credentialID string, proof *PasskeyProof) error {
	if !access.MaySignIn(p) {
		return errSignIn()
	}
	if g.single {
		// the check and the removal under one lock: two removals in flight
		// cannot both find one more passkey left
		g.setupMu.Lock()
		defer g.setupMu.Unlock()
		if err := g.ownerKeepsAPasskey(p.OID, 1); err != nil {
			return err
		}
	}
	svc, err := g.passkeyService()
	if err != nil {
		return errPasskeyUnavailable(err)
	}
	id, err := passkey.ParseCredentialID(credentialID)
	if err != nil {
		return errf(CodeNotFound, "no such passkey")
	}
	how := ""
	if g.holdsStore(p.OID, id) {
		if err := g.lastHolderCheck(p.OID, id, false); err != nil {
			return err
		}
		use, _, err := g.verifyHolder(ctx, p, removePasskeyBinding(p.OID, credentialID), "", "", proof)
		if err != nil {
			return err
		}
		how = fmt.Sprintf(", confirmed with passkey %q (%s)", use.Label, shortID(use.CredentialID))
	} else if g.single {
		// single-user gate (0008): no removal on the strength of a session
		// alone (it lasts 30 days)
		use, err := g.verifyCeremony(ctx, p, removePasskeyBinding(p.OID, credentialID), "", "", proof)
		if err != nil {
			return err
		}
		how = fmt.Sprintf(", confirmed with passkey %q (%s)", use.Label, shortID(use.CredentialID))
	}
	c, err := svc.Store().Remove(p.OID, id)
	switch {
	case errors.Is(err, passkey.ErrNotFound):
		return errf(CodeNotFound, "no such passkey")
	case err != nil:
		return g.passkeyError(err)
	}
	g.record(ctx, p, audit.Event{Type: audit.TypePasskeyRemoved, Message: fmt.Sprintf(
		"own passkey %q (credential %s) removed by its owner%s", c.Label, shortID(c.IDString()), how)})
	g.vaultForget(ctx, p, p.OID, id)
	return nil
}

// PasskeyHolder is a person with registered passkeys (administrators' view).
type PasskeyHolder struct {
	OID   string
	Name  string // the name last seen for the oid in this process ("" if unknown)
	Count int
}

// PasskeyHolders lists every person with passkeys (administrators only).
func (g *Gate) PasskeyHolders(p access.Principal) ([]PasskeyHolder, error) {
	if !access.IsAdmin(p) {
		g.denied(context.Background(), p, "passkey_holders", "", "", CodeForbidden)
		return nil, errf(CodeForbidden, "administrators only")
	}
	svc, err := g.passkeyService()
	if err != nil {
		return nil, errPasskeyUnavailable(err)
	}
	people, err := svc.Store().People()
	if err != nil {
		return nil, g.passkeyError(err)
	}
	out := make([]PasskeyHolder, 0, len(people))
	for oid, n := range people {
		out = append(out, PasskeyHolder{OID: oid, Name: g.seenName(oid), Count: n})
	}
	slices.SortFunc(out, func(a, b PasskeyHolder) int { return strings.Compare(a.OID, b.OID) })
	return out, nil
}

// RemovePersonPasskeys removes every passkey of the person oid
// (administrators only; e.g. a lost device), and with them the person's
// entries in the secret store. It returns how many were removed. It is a
// gesture with the administrator's own passkey that holds the store, bound
// to the person and the recovery confirmation (BeginRemovePersonPasskeys),
// and refused for the last person who holds the store unless the recovery
// key is at hand – as RemoveVaultPerson.
func (g *Gate) RemovePersonPasskeys(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool, proof *PasskeyProof) (int, error) {
	if err := g.mayRemovePersonPasskeys(ctx, p, oid, recoveryAtHand); err != nil {
		return 0, err
	}
	svc, err := g.passkeyService()
	if err != nil {
		return 0, errPasskeyUnavailable(err)
	}
	use, _, err := g.verifyHolder(ctx, p, removePersonBinding(oid, recoveryAtHand), "", "", proof)
	if err != nil {
		msg := "passkey_remove_person"
		if d := passkeyDetail(err); d != "" {
			msg += ": " + d
		}
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: msg})
		return 0, err
	}
	if err := g.mayRemovePersonPasskeys(ctx, p, oid, recoveryAtHand); err != nil {
		return 0, err
	}
	removed, err := svc.Store().RemoveAll(oid)
	if err != nil {
		var ge *Error = g.passkeyError(err)
		if errors.Is(err, passkey.ErrInvalid) {
			ge = errf(CodeNotFound, "no such person")
		}
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: ge.Code, Message: "passkey_remove_person"})
		return 0, ge
	}
	if len(removed) > 0 {
		g.vaultForget(ctx, p, oid, nil)
		g.vault.Lock(oid)
		g.wipeHolders(func(h *reqHolder) bool { return h.oid == oid }) // also with no activation left (0007 §3.3)
		var parts []string
		for _, c := range removed {
			parts = append(parts, fmt.Sprintf("%q (%s)", c.Label, shortID(c.IDString())))
		}
		name := g.seenName(oid)
		if name != "" {
			name = " (" + name + ")"
		}
		g.record(ctx, p, audit.Event{Type: audit.TypePasskeyRemoved, Message: clipText(fmt.Sprintf(
			"all %d passkeys of %s%s removed by an administrator, with passkey %q (%s)%s: %s", len(removed), oid, name,
			use.Label, shortID(use.CredentialID), recoveryNote(recoveryAtHand), strings.Join(parts, ", ")), maxAuditText)})
	}
	return len(removed), nil
}

func removePersonBinding(oid string, recoveryAtHand bool) passkey.Binding {
	return actionBinding("passkeys-remove", oid, recoveryNote(recoveryAtHand))
}

// BeginRemovePersonPasskeys starts the gesture of RemovePersonPasskeys.
func (g *Gate) BeginRemovePersonPasskeys(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool) (options, pending []byte, err error) {
	if err := g.mayRemovePersonPasskeys(ctx, p, oid, recoveryAtHand); err != nil {
		return nil, nil, err
	}
	options, pending, err = g.beginHolder(p, removePersonBinding(oid, recoveryAtHand))
	if err != nil {
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: "passkey_remove_person_begin"})
	}
	return options, pending, err
}

func (g *Gate) mayRemovePersonPasskeys(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool) error {
	if !access.IsAdmin(p) {
		g.denied(ctx, p, "passkey_remove_person", "", "", CodeForbidden)
		return errf(CodeForbidden, "administrators only")
	}
	if g.single && oid == access.OwnerOID {
		// single-user gate (0008): the owner keeps a passkey – they remove
		// theirs one by one, never the last (ownerKeepsAPasskey)
		err := errf(CodeBadRequest, "this would remove every passkey of the owner, and nobody could sign in to this gate any more – remove passkeys one by one on My passkeys")
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: err.Code, Message: "passkey_remove_person: the owner's passkeys"})
		return err
	}
	if err := g.lastHolderCheck(oid, nil, recoveryAtHand); err != nil {
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: "passkey_remove_person: the last holder of the secret store"})
		return err
	}
	return nil
}

// noteName remembers the display name last seen for an oid (bounded), for
// administrators' views of people known only by oid.
func (g *Gate) noteName(oid, name string) {
	if oid == "" || name == "" {
		return
	}
	g.namesMu.Lock()
	if g.names == nil || len(g.names) > 10000 {
		g.names = map[string]string{}
	}
	g.names[oid] = clipText(name, maxAuditName)
	g.namesMu.Unlock()
}

func (g *Gate) seenName(oid string) string {
	g.namesMu.Lock()
	defer g.namesMu.Unlock()
	return g.names[oid]
}
