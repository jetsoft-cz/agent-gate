package gate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// ── the gate's own secret store ─────────────────────────────────────────────
//
// The secrets are in secrets.json in state_dir (internal/vault/local) and a
// person opens them with a passkey – the only way to unlock (0006 §5.5).
// Every operation that needs the store's key is a WebAuthn ceremony of its
// own kind (passkey.BeginVault): an assertion with user verification, bound
// to the person and to what it is for, that also makes the authenticator
// evaluate its PRF. The gate verifies the assertion and only then uses the
// PRF output as the key to that passkey's entry in the store (nothing on the
// server takes part, 0006 §5.1). The check and the key are two separate
// things on purpose: a mistake in the check does not open the store, because
// without the right PRF output the key does not exist.
//
// Passbolt (0006 §5.5) is an optional additional source of credentials
// behind the passkey: the Passbolt account's key is one record of the store
// (vault.PassboltRecord), and an unlock then carries an OTP of that account
// as well. The browser asks for the OTP after the passkey gesture and sends
// both in one request, so the gate holds nothing between the two steps: one
// activation opens the store, takes the account key out of it, logs in to
// Passbolt, loads the folder and puts the credentials of both sources into
// the vault together (vault.Passbolt.Merge) – or, on any failure, wipes all
// of it and changes nothing. The OTP limits apply as they always did, and a
// guess at the OTP now needs a passkey gesture of a person who holds the
// store.
//
// Three ceremonies:
//
//   - unlock: the person's activation. Offered are only the passkeys that
//     can open the store. The records go into the vault.Vault; everything
//     after that (personal, time-limited, per target, wiped at the end) is
//     unchanged.
//   - enroll: makes one of the person's registered passkeys able to hold the
//     store key. It opens nothing yet; anybody who may sign in can do it
//     once the store exists.
//   - grant: gives the store to the enrolled passkeys of a person, with the
//     granter's own passkey. Administrators grant to anybody; everybody may
//     grant to themselves (a second passkey of a person who already has the
//     store).
//
// Creation (0006 §5.2). There is no store until an administrator enrols the
// first passkey: that enrolment creates it (local.Store.Create) – the store
// key, the PRF salt the ceremony was begun with and a recovery key pair –
// and gives the store to the passkey that just answered. The recovery
// private key goes back to that administrator once, in the result of the
// enrolment (VaultEnrolled.RecoveryKey), and is not kept anywhere by the
// gate. Members cannot enrol before the store exists. Everybody after the
// first administrator is granted by a person; the recovery key (agent-gate
// recover, offline on a copy of secrets.json) is the way back when no
// passkey opens the store.
//
// One-time use of a ceremony and the pending state are handled as for
// approvals (verifyVault, the UI's server-side session). The PRF output is a
// long-lived key: it is never logged, never put into an audit record or an
// error, and wiped after use.

// localVault is the gate's own secret store, with the optional Passbolt
// source behind it.
type localVault struct {
	store *local.Store
	// passbolt is the Passbolt folder loaded with every activation after the
	// store (0006 §5.5); nil: the store alone.
	passbolt *vault.Passbolt

	mu sync.Mutex
	// salt is the PRF salt of the enrolment that creates the store, chosen
	// when the first such enrolment begins (not secret). Every enrolment
	// before the store exists uses it, so that the store is created with the
	// salt its creator's passkey answered to, whoever finishes first.
	salt []byte

	// What the unlocks in this process found (secrets.go): records that did
	// not open (name → reason), when each record was last opened, the
	// records Passbolt lists, and when the last unlock was.
	broken       map[string]string
	openedAt     map[string]time.Time
	fromPassbolt []SecretRecord
	lastUnlock   time.Time
	// identityProblemMsg is what the last unlock found wrong with the gate's
	// identity record (runners.go); "" when it was fine.
	identityProblemMsg string

	// confirmed are the waiting entries whose public key an enrolment in
	// this process proved (local.Store.EnrollKey): oid NUL credential →
	// public key, both base64url as in the file. A grant encrypts the store
	// key only to these – never to a public key secrets.json merely names,
	// which whoever can write the file could have put there. Not kept across
	// a restart: a person whose passkey waits enrols it again.
	confirmed map[string]string

	// storeOnly are the people whose last unlock left Passbolt out (to say
	// why a key is not loaded).
	storeOnly map[string]bool
}

func (lv *localVault) setWithoutPassbolt(oid string, on bool) {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	if !on {
		delete(lv.storeOnly, oid)
		return
	}
	if lv.storeOnly == nil {
		lv.storeOnly = map[string]bool{}
	}
	lv.storeOnly[oid] = true
}

func (lv *localVault) withoutPassbolt(oid string) bool {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	return lv.storeOnly[oid]
}

func confirmKey(oid, credential string) string { return oid + "\x00" + credential }

func (lv *localVault) confirm(oid string, credentialID []byte, publicKey string) {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	if lv.confirmed == nil || len(lv.confirmed) >= 10000 {
		lv.confirmed = map[string]string{}
	}
	lv.confirmed[confirmKey(oid, base64.RawURLEncoding.EncodeToString(credentialID))] = publicKey
}

// trusted is the trust filter of a grant to oid (local.Store.GrantTrusted).
func (lv *localVault) trusted(oid string) func(credential, publicKey string) bool {
	return func(credential, publicKey string) bool {
		lv.mu.Lock()
		defer lv.mu.Unlock()
		k, ok := lv.confirmed[confirmKey(oid, credential)]
		return ok && k == publicKey
	}
}

// pb is the Passbolt source in effect (nil: the store alone).
func (lv *localVault) pb() *vault.Passbolt {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	return lv.passbolt
}

func (lv *localVault) setPassbolt(p *vault.Passbolt) {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	lv.passbolt = p
}

// creationSalt returns the PRF salt the store will be created with.
func (lv *localVault) creationSalt() []byte {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	if lv.salt == nil {
		lv.salt = make([]byte, local.KeySize)
		if _, err := rand.Read(lv.salt); err != nil {
			panic(err) // crypto/rand does not fail on supported systems
		}
	}
	return slices.Clone(lv.salt)
}

// SetLocalVault makes the gate keep its secrets in store. Every gate that
// serves calls it once, before the gate is used.
func (g *Gate) SetLocalVault(store *local.Store) {
	g.lv = &localVault{store: store}
	g.pk.mu.Lock()
	g.pk.svc = nil // reopened with PRF at registration
	g.pk.mu.Unlock()
}

// SetPassbolt makes every activation load the Passbolt folder of p as well,
// with the account key from the store and an OTP ([passbolt] is set). Call
// it after SetLocalVault, before the gate is used.
func (g *Gate) SetPassbolt(p *vault.Passbolt) {
	if g.lv == nil {
		panic("gate: SetPassbolt before SetLocalVault")
	}
	g.lv.setPassbolt(p)
}

// VaultProof is the material of one vault ceremony: the pending blob (kept
// server-side by the caller), the browser's response JSON and the PRF output
// the authenticator returned with it (base64url, 32 bytes).
type VaultProof struct {
	Pending  []byte
	Response []byte
	PRF      string
	// target and request label the audit record of a suspected clone
	// (a gesture for a write request – holder.go).
	target, request string
}

// What a vault ceremony is for, as its binding.
const (
	vaultUnlock = "vault-unlock"
	vaultEnroll = "vault-enroll"
	vaultGrant  = "vault-grant"
)

// unlockBinding is the binding of an unlock ceremony at level: the level is
// its subject ("ro" | "rw"), so a ceremony begun for read-only cannot finish
// as read + write (0007 §3.1). An unlock without Passbolt (storeOnly) has
// subjects of its own: a ceremony begun with Passbolt does not finish without
// its OTP.
func unlockBinding(level Level, storeOnly bool) (passkey.Binding, error) {
	subject := ""
	switch level {
	case LevelRO:
		subject = "ro"
	case LevelRW:
		subject = "rw"
	default:
		return passkey.Binding{}, errf(CodeBadRequest, "unlock read-only or read + write")
	}
	if storeOnly {
		subject += "-store-only"
	}
	return vaultBinding(vaultUnlock, subject), nil
}

func vaultBinding(purpose, subject string) passkey.Binding {
	if subject == "" {
		subject = "-"
	}
	return passkey.Binding{RequestID: purpose, ContentHash: subject}
}

// errNotLocal: the gate was built without its store (tests only – every
// gate that serves has one).
func errNotLocal() *Error {
	return errf(CodeUnavailable, "the gate's secret store is not set up")
}

// errPassboltKey: Passbolt is configured but the store does not hold the
// account key (vault.PassboltRecord), or it is unusable.
func errPassboltKey(err error) *Error {
	return &Error{Code: CodeUnavailable, err: err, Msg: "this gate also loads credentials from Passbolt, but the Passbolt account key in the secret store is missing or unusable – an administrator adds it on the settings page (Settings → Secrets → Passbolt account key); until then unlock without Passbolt"}
}

// vaultError maps an error of the store, or of the Passbolt source behind
// it, to a gate error. The messages are for the person; err keeps the
// detail for the audit record.
func (g *Gate) vaultError(err error) *Error {
	var ge *Error
	if errors.As(otpError(err), &ge) {
		return ge // the OTP's outcomes of a Passbolt login
	}
	switch {
	case errors.Is(err, local.ErrNotEnrolled):
		return &Error{Code: CodeForbidden, err: err, Msg: "this passkey is not enrolled for unlocking – enrol it on " + g.passkeyPage()}
	case errors.Is(err, local.ErrNotGranted):
		return &Error{Code: CodeForbidden, err: err, Msg: "this passkey is enrolled but was not granted the secret store yet – ask an administrator to grant it"}
	case errors.Is(err, local.ErrWrongKey):
		return &Error{Code: CodePasskeyFailed, err: err, Msg: "this passkey does not open its entry in the secret store (the browser returned other key material than at the enrolment, or the entry was changed) – enrol it again on " + g.passkeyPage()}
	case errors.Is(err, local.ErrNothingToGrant):
		return &Error{Code: CodeBadRequest, err: err, Msg: "that person has no enrolled passkey waiting for a grant"}
	case errors.Is(err, local.ErrUnconfirmed):
		return &Error{Code: CodeConflict, err: err, Msg: "the waiting passkey was not enrolled since the gate last started (or its entry was changed) – the person enrols it again on " + g.passkeyPage() + ", then grant"}

	case errors.Is(err, local.ErrLimit):
		return &Error{Code: CodeBadRequest, err: err, Msg: "the secret store's limit is reached: " + err.Error()}
	case errors.Is(err, local.ErrNoStore):
		return &Error{Code: CodeUnavailable, err: err, Msg: "the secret store does not exist yet – the first administrator creates it by enrolling a passkey on " + g.passkeyPage()}
	case errors.Is(err, local.ErrNotFound):
		return &Error{Code: CodeNotFound, err: err, Msg: "no such person in the secret store"}
	case errors.Is(err, vault.ErrLockedWhileActivating):
		return &Error{Code: CodeUnavailable, err: err, Msg: "your access was locked while it was being unlocked – unlock again"}
	case errors.Is(err, vault.ErrAccountKey):
		return errPassboltKey(err)
	case errors.Is(err, vault.ErrClash):
		// The names are not secret; the person needs them to have it fixed.
		return &Error{Code: CodeUnavailable, err: err, Msg: "nothing was unlocked: " + err.Error() + " – an administrator must remove one of each (Settings → Secrets, or the resource in Passbolt)"}
	case errors.Is(err, local.ErrCorrupt), errors.Is(err, local.ErrFileProblem), errors.Is(err, local.ErrInvalid):
		return &Error{Code: CodeUnavailable, err: err, Msg: "the secret store cannot be used – the operator must look at it (the audit log has the detail)"}
	}
	return &Error{Code: CodeUnavailable, err: err, Msg: "the credentials cannot be loaded – the operator must look at it (the audit log has the detail)"}
}

// vaultDetail is the detail of a refusal for the audit record.
func vaultDetail(err error) string {
	var ge *Error
	if errors.As(err, &ge) && ge.err != nil {
		return ge.err.Error()
	}
	return ""
}

func (g *Gate) vaultDenied(ctx context.Context, p access.Principal, action string, err error) {
	msg := action
	if d := vaultDetail(err); d != "" {
		msg += ": " + d
	}
	g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: clipText(msg, maxAuditText)})
}

// beginVault starts a vault ceremony for p's passkeys (only: those offered;
// nil = all).
func (g *Gate) beginVault(p access.Principal, b passkey.Binding, salt []byte, only [][]byte) (options, pending []byte, err error) {
	svc, err := g.passkeyService()
	if err != nil {
		return nil, nil, errPasskeyUnavailable(err)
	}
	options, pending, err = svc.BeginVault(p.OID, b, salt, only)
	switch {
	case errors.Is(err, passkey.ErrNoCredentials):
		return nil, nil, &Error{Code: CodePasskeyRequired, err: err, Msg: "you have no passkey that can be used here – add one on " + g.passkeyPage()}
	case errors.Is(err, passkey.ErrFileProblem):
		return nil, nil, errPasskeyUnavailable(err)
	case err != nil:
		return nil, nil, errPasskeyFailed(err)
	}
	return options, pending, nil
}

// verifyVault checks the material of a vault ceremony begun for b as p: one
// use per ceremony, the assertion (person, binding, signature, user
// verification), and the form of the PRF output. It returns the credential
// that answered and its PRF output, which the caller wipes.
func (g *Gate) verifyVault(ctx context.Context, p access.Principal, b passkey.Binding, proof *VaultProof) (use passkey.CredentialUse, credentialID, prf []byte, err error) {
	svc, err := g.passkeyService()
	if err != nil {
		return use, nil, nil, errPasskeyUnavailable(err)
	}
	if proof == nil || len(proof.Pending) == 0 || len(proof.Response) == 0 {
		return use, nil, nil, errf(CodeBadRequest, "no passkey ceremony in progress – start again")
	}
	cid, err := svc.CeremonyID(proof.Pending)
	if err != nil {
		return use, nil, nil, errPasskeyFailed(err)
	}
	if !g.useCeremony(cid) {
		return use, nil, nil, errPasskeyFailed(fmt.Errorf("ceremony %s was already used", cid))
	}
	use, err = svc.FinishVault(p.OID, b, proof.Pending, proof.Response, g.now())
	if errors.Is(err, passkey.ErrCloneSuspected) {
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "passkey_clone_suspected", Target: proof.target, Request: proof.request,
			Message: err.Error() + " – two copies of this passkey may exist; remove it and register a new one"})
	}
	switch {
	case errors.Is(err, passkey.ErrNoCredentials), errors.Is(err, passkey.ErrFileProblem):
		return use, nil, nil, g.passkeyError(err)

	case err != nil:
		return use, nil, nil, &Error{Code: CodePasskeyFailed, err: err, Msg: "the passkey check failed – start again"}
	}
	credentialID, err = passkey.ParseCredentialID(use.CredentialID)
	if err != nil {
		return use, nil, nil, errPasskeyFailed(err)
	}
	prf, err = base64.RawURLEncoding.Strict().DecodeString(proof.PRF)
	if err != nil || len(prf) != local.KeySize {
		vault.Wipe(prf)
		return use, nil, nil, &Error{Code: CodePasskeyFailed, err: errors.New("no usable PRF output came with the response"),
			Msg: "this passkey or browser did not return the key material unlocking needs (the WebAuthn PRF extension) – use another passkey or browser"}
	}
	return use, credentialID, prf, nil
}

// ── unlocking ───────────────────────────────────────────────────────────────

// BeginVaultUnlock starts p's activation with a passkey at level: the
// WebAuthn options for the browser and the pending blob the caller keeps
// server-side and passes to ActivateWithPasskey. Only passkeys that can open
// the store are offered. The level is part of the ceremony's binding
// (unlockBinding): the ceremony finishes only for the level it was begun
// for, so a level changed after the person's gesture (an agent driving the
// signed-in browser) is refused, not raised.
func (g *Gate) BeginVaultUnlock(ctx context.Context, p access.Principal, level Level, storeOnly bool) (options, pending []byte, err error) {
	options, pending, err = g.beginVaultUnlock(p, level, storeOnly)
	if err != nil {
		g.vaultDenied(ctx, p, "unlock_begin", err)
	}
	return options, pending, err
}

func (g *Gate) beginVaultUnlock(p access.Principal, level Level, storeOnly bool) (options, pending []byte, err error) {
	if g.lv == nil {
		return nil, nil, errNotLocal()
	}
	b, err := unlockBinding(level, storeOnly)
	if err != nil {
		return nil, nil, err
	}
	if !access.MaySignIn(p) {
		return nil, nil, errSignIn()
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return nil, nil, g.vaultError(err)
	}
	me := info.Person(p.OID)
	var only [][]byte
	for _, e := range me.Passkeys {
		if e.Granted {
			only = append(only, e.CredentialID)
		}
	}
	switch {
	case len(me.Passkeys) == 0:
		return nil, nil, errf(CodeForbidden, "none of your passkeys is enrolled for unlocking – enrol one on %s", g.passkeyPage())
	case len(only) == 0:
		return nil, nil, errf(CodeForbidden, "your passkey is enrolled and waits for an administrator to grant it the secret store")
	case !storeOnly && g.lv.pb() != nil && !hasRecord(info, vault.PassboltRecord):
		// Said before the gesture, not after it and an OTP.
		return nil, nil, errPassboltKey(fmt.Errorf("%w: there is no record %s", vault.ErrAccountKey, vault.PassboltRecord))
	}
	return g.beginVault(p, b, info.PRFSalt, only)
}

func hasRecord(info *local.Info, name string) bool {
	return slices.ContainsFunc(info.Records, func(r local.Record) bool { return r.Name == name })
}

// ActivateWithPasskey opens p's access with the passkey ceremony begun by
// BeginVaultUnlock: the assertion is verified, the store is opened with the
// PRF output that came with it and p is activated for ttl at level, which
// ActivateWith documents (ttl and opening mean the same). Where Passbolt is
// configured, otp is an OTP of the gate's Passbolt account: under the OTP
// limits, the Passbolt folder is listed with the account key from the store,
// and the credentials of both sources are activated together
// (vault.Passbolt.Merge); otherwise otp is ignored. Nothing changes on any
// error. It returns the number of credentials loaded for p.
//
// Only p's need set at level is opened (0007 §3.2): the store key is opened,
// the policy is verified with the seal key derived from it, the need set is
// computed from the verified policy, and only then are the wanted records
// decrypted – in the store and in Passbolt. A policy that does not verify
// loads no credential (and Passbolt is not contacted).
//
// storeOnly unlocks without Passbolt although it is configured: the person's
// choice for when Passbolt cannot be reached (it may be the very thing to
// repair). Passbolt is not contacted, otp is ignored and only the records of
// the gate's own store are opened; a credential that is not one of them is
// not in the activation's need set, so its targets answer "not loaded". It
// is never a fallback the gate takes by itself.
//
// level and storeOnly must be those the ceremony was begun for
// (BeginVaultUnlock): otherwise the assertion does not verify and nothing is
// opened.
func (g *Gate) ActivateWithPasskey(ctx context.Context, p access.Principal, proof *VaultProof, otp string, ttl time.Duration, opening Opening, level Level, storeOnly bool) (int, error) {
	if g.lv == nil {
		return 0, errNotLocal()
	}
	binding, err := unlockBinding(level, storeOnly)
	if err != nil {
		return 0, err
	}
	ttl, err = g.activationTTL(p, ttl)
	if err != nil {
		return 0, err
	}
	pb := g.lv.pb()
	skipped := storeOnly && pb != nil
	if storeOnly {
		pb = nil
	}
	var fetchErr error
	if pb != nil {
		// The OTP's form and the limits first: a refused attempt opens
		// nothing and reaches neither the store nor Passbolt.
		done, err := g.otpAttempt(ctx, p, otp)
		if err != nil {
			g.vaultDenied(ctx, p, "unlock", err)
			return 0, err
		}
		defer func() { done(fetchErr) }()
	}
	use, credentialID, prf, err := g.verifyVault(ctx, p, binding, proof) // the level it was begun for, or nothing
	if err != nil {
		g.vaultDenied(ctx, p, "unlock", err)
		return 0, err
	}
	defer vault.Wipe(prf)
	wasActive, _, _ := g.vault.Status(p.OID)
	start := time.Now()
	var sealKey []byte
	var broken []local.BrokenRecord
	var opened []string
	var fromPassbolt []SecretRecord
	var identity ed25519.PrivateKey
	var identityEvent *audit.Event
	n, fetchErr := g.vault.ActivateWith(ctx, p.OID, ttl, func(ctx context.Context) (*vault.Grant, error) {
		vault.Report(ctx, vault.StageOpen, 0, 0)
		// The policy is verified with the store's key before the activation
		// takes effect (policy.go), and before any credential is decrypted:
		// what is opened is the need set of the verified policy. On a
		// mismatch nothing but the gate's identity is opened and Passbolt is
		// not contacted.
		var need vault.Need
		var pbNow *vault.Passbolt // the verified policy's connection (nil: none)
		records, key, brk, err := g.lv.store.UnlockScoped(ctx, p.OID, credentialID, prf, func(key []byte) (func(string) bool, error) {
			verified := g.pol.dir == "" || g.verifyPolicy(ctx, key)
			need = vault.Need{}
			if verified {
				need = g.needSet(p, level)
				pbNow = pb
				if g.pol.dir != "" && !storeOnly {
					pbNow = g.lv.pb()
				}
				if storeOnly && g.lv.pb() != nil {
					info, err := g.lv.store.Info()
					if err != nil {
						return nil, err
					}
					maps.DeleteFunc(need, func(name string, _ map[string]time.Duration) bool { return !hasRecord(info, name) })
				}
			}
			return func(name string) bool {
				switch name {
				case vault.GateIdentityRecord:
					return true // the gate's own, for the unlock (runners.go)
				case vault.PassboltRecord:
					return pbNow != nil
				}
				return need.Wants(name)
			}, nil
		})
		if err != nil {
			return nil, err
		}
		vault.Wipe(sealKey)
		sealKey, broken = key, brk
		opened = slices.Sorted(maps.Keys(records))
		// the gate's identity key is not a credential: taken out first
		clear(identity)
		identity, identityEvent = g.takeIdentity(records, key)
		if pbNow == nil {
			vault.DropAccountKey(records)
			return &vault.Grant{Level: level, Need: need, Records: records}, nil
		}
		var inStore []string
		if info, err := g.lv.store.Info(); err == nil {
			for _, r := range info.Records {
				inStore = append(inStore, r.Name)
			}
		}
		merged, listed, err := pbNow.Merge(ctx, records, inStore, otp, need.Wants) // consumes records, wipes them on an error
		if err != nil {
			return nil, err
		}
		fromPassbolt = passboltListed(listed, inStore)
		for name := range merged {
			if !slices.Contains(opened, name) {
				opened = append(opened, name) // read from Passbolt
			}
		}
		return &vault.Grant{Level: level, Need: need, Records: merged}, nil
	})
	if fetchErr == nil && sealKey != nil {
		g.pol.setKey(sealKey) // held while anybody is activated (dropped with the last activation)
		g.setIdentity(ctx, p, identity, identityEvent)
		// The keys are handed over after the activation took effect, outside
		// the vault's lock: a lock or expiry in between already ran OnEnd and
		// found nothing to drop. Checked after setting them, so a lock that
		// comes later drops them itself.
		if !g.vault.Loaded() {
			g.pol.dropKey()
			g.hub.Lock()
		}
		g.lv.opened(broken, opened, fromPassbolt, g.now())
		g.lv.setWithoutPassbolt(p.OID, skipped)
		g.auditBroken(ctx, p, broken)
	} else {
		vault.Wipe(sealKey)
	}
	clear(identity)
	if fetchErr == nil && level == LevelRO {
		// a read-only unlock ends the write keys of p's running requests too
		g.wipeHolders(func(h *reqHolder) bool { return h.oid == p.OID })
	}
	detail := fmt.Sprintf(", with passkey %q (%s)", use.Label, shortID(use.CredentialID))
	if pb != nil {
		detail += " and an OTP of the Passbolt account"
	}
	if skipped {
		detail += ", WITHOUT Passbolt (no OTP): only the gate's own secret store"
	}
	g.activated(ctx, p, opening, level, wasActive, n, ttl, time.Since(start), fetchErr, detail)
	if errors.Is(fetchErr, vault.ErrUnavailable) {
		return 0, &Error{Code: CodeUnavailable, err: fetchErr, Msg: "Passbolt is unavailable – try again later (this attempt was not counted), or tick “unlock without Passbolt” to load only the keys in the gate's own store"}
	}
	if fetchErr != nil {
		return 0, g.vaultError(fetchErr)
	}
	return n, nil
}

// ── enrolling and granting ──────────────────────────────────────────────────

// BeginVaultEnroll starts enrolling one of p's passkeys for unlocking; the
// person picks the passkey in the authenticator's dialog.
func (g *Gate) BeginVaultEnroll(ctx context.Context, p access.Principal) (options, pending []byte, err error) {
	options, pending, err = g.beginVaultEnroll(p)
	if err != nil {
		g.vaultDenied(ctx, p, "vault_enroll_begin", err)
	}
	return options, pending, err
}

func (g *Gate) beginVaultEnroll(p access.Principal) (options, pending []byte, err error) {
	if g.lv == nil {
		return nil, nil, errNotLocal()
	}
	if !access.MaySignIn(p) {
		return nil, nil, errSignIn()
	}
	salt, exists, err := g.enrolSalt()
	if err != nil {
		return nil, nil, g.vaultError(err)
	}
	if !exists && !access.IsAdmin(p) {
		return nil, nil, errNoStoreYet()
	}
	return g.beginVault(p, enrolBinding(salt), salt, nil)
}

// enrolSalt is the PRF salt of an enrolment: the store's, or – while there
// is no store – the one the first administrator's enrolment creates it with.
func (g *Gate) enrolSalt() (salt []byte, exists bool, err error) {
	info, err := g.lv.store.Info()
	switch {
	case err == nil:
		return info.PRFSalt, true, nil
	case errors.Is(err, local.ErrNoStore):
		return g.lv.creationSalt(), false, nil
	}
	return nil, false, err
}

// enrolBinding binds an enrolment to the PRF salt it was begun with: a
// ceremony begun for one salt does not finish against a store with another.
func enrolBinding(salt []byte) passkey.Binding {
	return vaultBinding(vaultEnroll, base64.RawURLEncoding.EncodeToString(salt))
}

func errNoStoreYet() *Error {
	return errf(CodeForbidden, "the secret store does not exist yet – an administrator creates it by enrolling the first passkey; enrol yours after that")
}

// VaultEnrolled is the outcome of an enrolment.
type VaultEnrolled struct {
	Already bool // the passkey was enrolled before (the enrolment changed nothing)
	// Created: this enrolment created the secret store (the first
	// administrator's), and the passkey holds it.
	Created bool
	// RecoveryKey is the store's recovery private key in its text form, set
	// only when Created. It exists nowhere else: the caller shows it to the
	// person once and does not keep, log or store it.
	RecoveryKey string
	// StoreKey and Recovery are the fingerprints of the store's public key
	// and of the recovery public key (when Created), for the person to note.
	StoreKey, Recovery string
}

// FinishVaultEnroll verifies the ceremony and enrols the passkey that
// answered. If there is no store yet and p is an administrator, this
// enrolment creates it: the passkey holds the store at once and the result
// carries the recovery key, once.
func (g *Gate) FinishVaultEnroll(ctx context.Context, p access.Principal, proof *VaultProof) (VaultEnrolled, error) {
	out, err := g.finishVaultEnroll(ctx, p, proof)
	if err != nil {
		g.vaultDenied(ctx, p, "vault_enroll", err)
	}
	return out, err
}

func (g *Gate) finishVaultEnroll(ctx context.Context, p access.Principal, proof *VaultProof) (VaultEnrolled, error) {
	if g.lv == nil {
		return VaultEnrolled{}, errNotLocal()
	}
	if !access.MaySignIn(p) {
		return VaultEnrolled{}, errSignIn()
	}
	salt, exists, err := g.enrolSalt()
	if err != nil {
		return VaultEnrolled{}, g.vaultError(err)
	}
	if !exists && !access.IsAdmin(p) {
		return VaultEnrolled{}, errNoStoreYet()
	}
	use, credentialID, prf, err := g.verifyVault(ctx, p, enrolBinding(salt), proof)
	if err != nil {
		return VaultEnrolled{}, err
	}
	defer vault.Wipe(prf)
	var out VaultEnrolled
	if !exists {
		rec, sealKey, err := g.lv.store.CreateSealed(p.OID, credentialID, prf, salt, g.now())
		defer vault.Wipe(sealKey)
		switch {
		case err == nil:
			defer vault.Wipe(rec)
			out.Created, out.RecoveryKey = true, local.FormatRecoveryKey(rec)
			if err := g.sealNewStore(sealKey); err != nil {
				g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "policy_seal", Message: "sealing the empty policy of the new store failed: " + err.Error()})
			}
			if pub, err := g.createIdentity(sealKey); err != nil {
				g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "gate_identity", Message: "generating the gate's identity key for runners failed (it is generated at the next unlock): " + err.Error()})
			} else {
				g.record(ctx, p, audit.Event{Type: audit.TypeVault, Code: "gate_identity", Message: "the gate's identity key for runners was generated: " + pub})
			}
			if info, err := g.lv.store.Info(); err == nil {
				out.StoreKey = local.Fingerprint(info.StoreKey)
				out.Recovery = strings.Join(info.Recovery, ", ")
			}
			g.record(ctx, p, audit.Event{Type: audit.TypeVault, Code: "created", Message: fmt.Sprintf(
				"secret store created by the first administrator's enrolment: passkey %q (credential %s) holds it; store key fingerprint %s, recovery key fingerprint %s – the recovery key was shown to this administrator once and is not kept by the gate",
				use.Label, shortID(use.CredentialID), out.StoreKey, out.Recovery)})
			return out, nil
		case errors.Is(err, local.ErrExists):
			// Another administrator's enrolment was faster. It used the same
			// salt unless the file came from elsewhere; then this ceremony's
			// key material does not fit the store.
			info, ierr := g.lv.store.Info()
			if ierr != nil {
				return VaultEnrolled{}, g.vaultError(ierr)
			}
			if !bytes.Equal(info.PRFSalt, salt) {
				return VaultEnrolled{}, errf(CodeConflict, "the secret store was created meanwhile – enrol again")
			}
		default:
			return VaultEnrolled{}, g.vaultError(err)
		}
	}
	var pub string
	out.Already, pub, err = g.lv.store.EnrollKey(p.OID, credentialID, prf, g.now())
	if err != nil {
		return VaultEnrolled{}, g.vaultError(err)
	}
	g.lv.confirm(p.OID, credentialID, pub)
	if !out.Already {
		g.record(ctx, p, audit.Event{Type: audit.TypeVault, Code: "enrolled", Message: fmt.Sprintf(
			"passkey %q (credential %s) enrolled for unlocking the secret store; it opens nothing until it is granted",
			use.Label, shortID(use.CredentialID))})
	}
	return out, nil
}

// mayGrant: administrators grant the store to anybody; everybody may grant
// it to their own further passkeys (the ceremony itself then proves that
// they already hold it).
func mayGrant(p access.Principal, toOID string) bool {
	return access.MaySignIn(p) && (access.IsAdmin(p) || toOID == p.OID)
}

// BeginVaultGrant starts granting the secret store to the enrolled passkeys
// of the person toOID, with one of p's own passkeys that can open it.
func (g *Gate) BeginVaultGrant(ctx context.Context, p access.Principal, toOID string) (options, pending []byte, err error) {
	options, pending, err = g.beginVaultGrant(p, toOID)
	if err != nil {
		g.vaultDenied(ctx, p, "vault_grant_begin", err)
	}
	return options, pending, err
}

func (g *Gate) beginVaultGrant(p access.Principal, toOID string) (options, pending []byte, err error) {
	if g.lv == nil {
		return nil, nil, errNotLocal()
	}
	if !mayGrant(p, toOID) {
		return nil, nil, errf(CodeForbidden, "only an administrator can grant the secret store to another person")
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return nil, nil, g.vaultError(err)
	}
	to := info.Person(toOID)
	if !slices.ContainsFunc(to.Passkeys, func(e local.Enrollment) bool { return !e.Granted }) {
		return nil, nil, g.vaultError(fmt.Errorf("%w: %s", local.ErrNothingToGrant, toOID))
	}
	// said before the gesture; FinishVaultGrant checks it on the file again
	trust := g.lv.trusted(toOID)
	if !slices.ContainsFunc(to.Passkeys, func(e local.Enrollment) bool {
		return !e.Granted && trust(base64.RawURLEncoding.EncodeToString(e.CredentialID), e.PublicKey)
	}) {
		return nil, nil, g.vaultError(fmt.Errorf("%w: %s", local.ErrUnconfirmed, toOID))
	}

	var only [][]byte
	for _, e := range info.Person(p.OID).Passkeys {
		if e.Granted {
			only = append(only, e.CredentialID)
		}
	}
	if len(only) == 0 {
		return nil, nil, errf(CodeForbidden, "you can grant the secret store only with a passkey of your own that opens it – enrol one and have it granted first")
	}
	return g.beginVault(p, vaultBinding(vaultGrant, toOID), info.PRFSalt, only)
}

// FinishVaultGrant verifies the ceremony begun for toOID and grants the
// store to every enrolled passkey of that person that does not hold it yet.
// It returns how many were granted.
func (g *Gate) FinishVaultGrant(ctx context.Context, p access.Principal, toOID string, proof *VaultProof) (int, error) {
	n, err := g.finishVaultGrant(ctx, p, toOID, proof)
	if err != nil {
		g.vaultDenied(ctx, p, "vault_grant", err)
		return 0, err
	}
	g.record(ctx, p, audit.Event{Type: audit.TypeVault, Code: "granted", Message: fmt.Sprintf(
		"secret store granted to %d passkey(s) of %s", n, g.personLabel(toOID))})
	return n, nil
}

func (g *Gate) finishVaultGrant(ctx context.Context, p access.Principal, toOID string, proof *VaultProof) (int, error) {
	if g.lv == nil {
		return 0, errNotLocal()
	}
	if !mayGrant(p, toOID) {
		return 0, errf(CodeForbidden, "only an administrator can grant the secret store to another person")
	}
	_, credentialID, prf, err := g.verifyVault(ctx, p, vaultBinding(vaultGrant, toOID), proof)
	if err != nil {
		return 0, err
	}
	defer vault.Wipe(prf)
	n, err := g.lv.store.GrantTrusted(p.OID, credentialID, prf, toOID, g.now(), g.lv.trusted(toOID))
	if err != nil {
		return 0, g.vaultError(err)
	}
	return n, nil
}

func (g *Gate) personLabel(oid string) string {
	if name := g.seenName(oid); name != "" {
		return oid + " (" + name + ")"
	}
	return oid
}

// ── views and removal ───────────────────────────────────────────────────────

// Passkey states in the secret store.
const (
	VaultPasskeyGranted = "granted" // it opens the store
	VaultPasskeyWaiting = "waiting" // enrolled, waiting for a grant
)

// VaultAccess is what p can do with the gate's own secret store.
type VaultAccess struct {
	// Local: the gate has its store set up (every gate that serves; a test
	// gate without one leaves everything below zero).
	Local bool
	// Passbolt: unlocking also takes an OTP of the gate's Passbolt account
	// (0006 §5.5). PassboltKeyMissing: Passbolt is configured but the store
	// does not hold the account key, so until an administrator adds it
	// (Settings → Secrets) one can unlock only without Passbolt.
	Passbolt, PassboltKeyMissing bool
	// Problem is set when the store cannot be used at all (unreadable,
	// damaged); it is meant for the operator.
	Problem string
	// Passkeys maps the IDString of p's enrolled passkeys to their state
	// (VaultPasskey…). A registered passkey that is not in it is not enrolled.
	Passkeys  map[string]string
	CanUnlock bool // at least one passkey of p opens the store
	Waiting   bool // p has an enrolled passkey waiting for a grant
	// NoStore: the store does not exist yet – the first administrator who
	// enrols a passkey creates it. MayCreate: p is an administrator and would.
	NoStore   bool
	MayCreate bool
}

// VaultAccess reports p's own state in the secret store.
func (g *Gate) VaultAccess(p access.Principal) VaultAccess {
	if g.lv == nil {
		return VaultAccess{}
	}
	va := VaultAccess{Local: true, Passbolt: g.lv.pb() != nil, Passkeys: map[string]string{}}
	if !access.MaySignIn(p) {
		return va
	}
	info, err := g.lv.store.Info()
	if errors.Is(err, local.ErrNoStore) {
		va.NoStore, va.MayCreate = true, access.IsAdmin(p)
		return va
	}
	if err != nil {
		va.Problem = g.vaultError(err).Msg
		return va
	}
	va.PassboltKeyMissing = va.Passbolt && !hasRecord(info, vault.PassboltRecord)
	for _, e := range info.Person(p.OID).Passkeys {
		id := base64.RawURLEncoding.EncodeToString(e.CredentialID)
		if e.Granted {
			va.Passkeys[id], va.CanUnlock = VaultPasskeyGranted, true
		} else {
			va.Passkeys[id], va.Waiting = VaultPasskeyWaiting, true
		}
	}
	return va
}

// VaultPerson is a person with passkeys enrolled in the secret store
// (administrators' view).
type VaultPerson struct {
	OID     string
	Name    string // the name last seen for the oid in this process ("" if unknown)
	Granted int    // passkeys that open the store
	Waiting int    // enrolled passkeys waiting for a grant
	// LastHolder: nobody else holds the store (removing them needs the
	// confirmation that the recovery key is at hand).
	LastHolder bool
}

// VaultPeople lists everybody enrolled in the secret store (administrators
// only).
func (g *Gate) VaultPeople(p access.Principal) ([]VaultPerson, error) {
	if !access.IsAdmin(p) {
		g.denied(context.Background(), p, "vault_people", "", "", CodeForbidden)
		return nil, errf(CodeForbidden, "administrators only")
	}
	if g.lv == nil {
		return nil, errNotLocal()
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return nil, g.vaultError(err)
	}
	out := make([]VaultPerson, 0, len(info.People))
	for _, person := range info.People {
		vp := VaultPerson{OID: person.OID, Name: g.seenName(person.OID)}
		for _, e := range person.Passkeys {
			if e.Granted {
				vp.Granted++
			} else {
				vp.Waiting++
			}
		}
		out = append(out, vp)
	}
	holders := 0
	for _, vp := range out {
		if vp.Granted > 0 {
			holders++
		}
	}
	for i := range out {
		out[i].LastHolder = holders == 1 && out[i].Granted > 0
	}
	slices.SortFunc(out, func(a, b VaultPerson) int { return strings.Compare(a.OID, b.OID) })
	return out, nil
}

// RemoveVaultPerson takes the secret store away from the person oid: every
// enrolled passkey of theirs is removed and their activation ends
// (administrators only). Their registered passkeys stay (approvals).
//
// Removing the last person who holds the store leaves nobody who can unlock
// or grant: only the offline recovery (agent-gate recover, with the
// recovery key) gives it back. That removal is refused unless
// recoveryAtHand says the administrator has made sure the recovery key is
// available (the form's explicit confirmation).
//
// It is a gesture with the administrator's own passkey that holds the store
// (holder.go), bound to the person and the recovery confirmation
// (BeginRemoveVaultPerson): an agent driving a signed-in administrator's
// browser could otherwise take the store from everybody – ticking the
// confirmation as well – and leave it to the offline recovery.
func (g *Gate) RemoveVaultPerson(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool, proof *PasskeyProof) (int, error) {
	if err := g.mayRemoveVaultPerson(ctx, p, oid, recoveryAtHand); err != nil {
		return 0, err
	}
	use, _, err := g.verifyHolder(ctx, p, removeVaultBinding(oid, recoveryAtHand), "", "", proof)
	if err != nil {
		g.vaultDenied(ctx, p, "vault_remove_person", err)
		return 0, err
	}
	// again after the gesture: the store may have changed meanwhile
	if err := g.mayRemoveVaultPerson(ctx, p, oid, recoveryAtHand); err != nil {
		return 0, err
	}
	n, err := g.lv.store.RemovePerson(oid)
	if err != nil {
		ge := g.vaultError(err)
		g.vaultDenied(ctx, p, "vault_remove_person", ge)
		return 0, ge
	}
	g.vault.Lock(oid)
	g.wipeHolders(func(h *reqHolder) bool { return h.oid == oid }) // also with no activation left (0007 §3.3)
	g.record(ctx, p, audit.Event{Type: audit.TypeVault, Code: "removed", Message: fmt.Sprintf(
		"%d passkey(s) of %s removed from the secret store by an administrator, with passkey %q (%s)%s; their activation ended",
		n, g.personLabel(oid), use.Label, shortID(use.CredentialID), recoveryNote(recoveryAtHand))})
	return n, nil
}

func recoveryNote(recoveryAtHand bool) string {
	if recoveryAtHand {
		return ", confirming that the recovery key is at hand"
	}
	return ""
}

func removeVaultBinding(oid string, recoveryAtHand bool) passkey.Binding {
	return actionBinding("vault-remove", oid, recoveryNote(recoveryAtHand))
}

// BeginRemoveVaultPerson starts the gesture of RemoveVaultPerson; the
// refusals that need no gesture come first.
func (g *Gate) BeginRemoveVaultPerson(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool) (options, pending []byte, err error) {
	if err := g.mayRemoveVaultPerson(ctx, p, oid, recoveryAtHand); err != nil {
		return nil, nil, err
	}
	options, pending, err = g.beginHolder(p, removeVaultBinding(oid, recoveryAtHand))
	if err != nil {
		g.vaultDenied(ctx, p, "vault_remove_person_begin", err)
	}
	return options, pending, err
}

func (g *Gate) mayRemoveVaultPerson(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool) error {
	if !access.IsAdmin(p) {
		g.denied(ctx, p, "vault_remove_person", "", "", CodeForbidden)
		return errf(CodeForbidden, "administrators only")
	}
	if g.lv == nil {
		return errNotLocal()
	}
	if err := g.lastHolderCheck(oid, nil, recoveryAtHand); err != nil {
		g.vaultDenied(ctx, p, "vault_remove_person", err)
		return err
	}
	return nil
}

// lastHolderCheck refuses a removal (the person oid from the store, or only
// their passkey credentialID) that would leave nobody who holds the store,
// unless recoveryAtHand: only the offline recovery would then give it back.
func (g *Gate) lastHolderCheck(oid string, credentialID []byte, recoveryAtHand bool) error {
	if g.lv == nil || recoveryAtHand {
		return nil
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return nil // no store, nothing to lose; a broken one is reported where it is used
	}
	left := false
	for _, x := range info.People {
		for _, e := range x.Passkeys {
			if e.Granted && !(x.OID == oid && (credentialID == nil || bytes.Equal(e.CredentialID, credentialID))) {
				left = true
			}
		}
	}
	if left || !info.Person(oid).Granted() {
		return nil
	}
	return errf(CodeConflict, "%s holds the secret store as the last person: after the removal nobody can unlock or grant it, and only the offline recovery with the recovery key gives it back – confirm that the recovery key is at hand, or grant the store to somebody else first", g.personLabel(oid))
}

// vaultForget drops a removed passkey from the secret store too (its entry
// would be unusable anyway: the passkey no longer verifies). Problems are
// audited, not returned: the passkey itself is already gone.
func (g *Gate) vaultForget(ctx context.Context, p access.Principal, oid string, credentialID []byte) {
	if g.lv == nil {
		return
	}
	var err error
	if credentialID == nil {
		_, err = g.lv.store.RemovePerson(oid)
	} else {
		_, err = g.lv.store.RemovePasskey(oid, credentialID)
	}
	if err != nil && !errors.Is(err, local.ErrNotFound) && !errors.Is(err, local.ErrNoStore) {
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "vault_forget", Message: clipText(err.Error(), maxAuditText)})
	}
}

// RecoveryKeyStored records that p confirmed having stored the recovery key
// that the creation of the secret store showed them (the UI's confirmation
// step). It is the person's statement, nothing the gate can check.
func (g *Gate) RecoveryKeyStored(ctx context.Context, p access.Principal) {
	if g.lv == nil || !access.IsAdmin(p) {
		return
	}
	g.record(ctx, p, audit.Event{Type: audit.TypeVault, Code: "recovery_stored", Message: "the administrator who created the secret store confirmed storing its recovery key offline"})
}
