package passkey

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Timeout is the lifetime of a ceremony: sent to the browser as the WebAuthn
// timeout and enforced by Finish* on the pending state.
const Timeout = 2 * time.Minute

// MaxResponseSize bounds the browser's response JSON passed to Finish*.
const MaxResponseSize = 64 << 10

const maxBindingLen = 128

// Binding names the write request an approval ceremony is for: its id and
// its content hash (approval.Request.ID and .Hash).
type Binding struct {
	RequestID   string
	ContentHash string
}

func (b Binding) validate() error {
	for _, v := range []string{b.RequestID, b.ContentHash} {
		if v == "" || len(v) > maxBindingLen {
			return fmt.Errorf("%w: request id and content hash must be 1-%d characters", ErrInvalid, maxBindingLen)
		}
		for _, r := range v {
			if r > unicode.MaxASCII || !unicode.IsPrint(r) || r == ' ' {
				return fmt.Errorf("%w: request id and content hash must be printable ASCII", ErrInvalid)
			}
		}
	}
	return nil
}

// CredentialUse tells which credential approved a request, for the audit
// record.
type CredentialUse struct {
	CredentialID string // base64url (Credential.IDString)
	Label        string
	SignCount    uint32 // the counter after this use (0: the authenticator does not count)
	BackupState  bool   // BS flag reported by this assertion
	CeremonyID   string // the pending ceremony's unique id (see CeremonyID)
}

// Service runs the registration and approval ceremonies against a Store.
// Safe for concurrent use.
type Service struct {
	cfg   Config
	store *Store
	wa    *webauthn.WebAuthn
	key   []byte           // MAC key of pending blobs, random per Service
	now   func() time.Time // Begin* clock; tests replace it
	prf   bool             // registration asks for the PRF extension (SetPRF)
}

// New validates cfg and returns a Service using store.
func New(cfg Config, store *Store) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalid)
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPName,
		RPOrigins:     []string{cfg.RPOrigin},
		// Expiry is enforced on the pending state with the caller's clock,
		// not by the library (Enforce false).
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Timeout: Timeout, TimeoutUVD: Timeout},
			Registration: webauthn.TimeoutConfig{Timeout: Timeout, TimeoutUVD: Timeout},
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: webauthn: %v", ErrInvalid, err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, store: store, wa: wa, key: key, now: time.Now}, nil
}

// SetClock replaces the clock Begin* uses for the ceremony expiry (default
// time.Now). A caller that passes its own clock to Finish* sets the same one
// here, so both sides of a ceremony agree. Call it before the Service is
// used concurrently.
func (s *Service) SetClock(now func() time.Time) {
	if now != nil {
		s.now = now
	}
}

// SetPRF makes registrations ask the authenticator for the PRF extension
// (WebAuthn Level 3 §10.1.4; CTAP hmac-secret), which a hardware security
// key enables only when the credential is created. A gate whose secret store
// is opened with a passkey (BeginVault) sets it; the stored credentials are
// the same either way. Call it before the Service is used concurrently.
func (s *Service) SetPRF(on bool) { s.prf = on }

// Store returns the credential store.
func (s *Service) Store() *Store { return s.store }

// user adapts a person to the library's User interface. The user handle is
// the oid itself (stable, at most 64 bytes, reveals nothing the browser's
// signed-in user does not already know).
type user struct {
	oid   string
	name  string
	creds []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return []byte(u.oid) }
func (u *user) WebAuthnName() string                       { return u.name }
func (u *user) WebAuthnDisplayName() string                { return u.name }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func newUser(oid, name string, cs []Credential) *user {
	u := &user{oid: oid, name: name, creds: make([]webauthn.Credential, len(cs))}
	for i, c := range cs {
		u.creds[i] = toLibrary(c)
	}
	return u
}

func toLibrary(c Credential) webauthn.Credential {
	// Registration required UP and UV, so both are set on every record.
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	if c.BackupEligible {
		flags |= protocol.FlagBackupEligible
	}
	if c.BackupState {
		flags |= protocol.FlagBackupState
	}
	tr := make([]protocol.AuthenticatorTransport, len(c.Transports))
	for i, t := range c.Transports {
		tr[i] = protocol.AuthenticatorTransport(t)
	}
	return webauthn.Credential{
		ID:            slices.Clone(c.ID),
		PublicKey:     slices.Clone(c.PublicKey),
		Transport:     tr,
		Flags:         webauthn.NewCredentialFlags(flags),
		Authenticator: webauthn.Authenticator{AAGUID: slices.Clone(c.AAGUID), SignCount: c.SignCount},
	}
}

// BeginRegistration starts registering a new passkey for the person.
// displayName is shown by the authenticator (sanitised; the oid if empty).
// It returns the options for the browser (JSON {"publicKey": ...}, for
// Script's register function) and the pending state to keep in the
// server-side session. The caller MUST have required a fresh sign-in first
// (see the package doc).
//
// Options: discoverable credential preferred, user verification required,
// attestation "none", the person's existing credentials excluded, ES256 /
// EdDSA / RS256, timeout Timeout.
func (s *Service) BeginRegistration(oid, displayName string) (optionsJSON, pending []byte, err error) {
	if err := validateOID(oid); err != nil {
		return nil, nil, err
	}
	existing, err := s.store.List(oid)
	if err != nil {
		return nil, nil, err
	}
	if len(existing) >= MaxPerPerson {
		return nil, nil, fmt.Errorf("%w: at most %d passkeys per person", ErrLimit, MaxPerPerson)
	}
	name := sanitizeText(displayName, 64)
	if name == "" {
		name = oid
	}
	u := newUser(oid, name, existing)
	excl := make([]protocol.CredentialDescriptor, len(u.creds))
	for i := range u.creds {
		excl[i] = u.creds[i].Descriptor()
	}
	notRequired := false
	opts := []webauthn.RegistrationOption{
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: &notRequired,
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(excl),
		webauthn.WithCredentialParameters(credentialParameters()),
	}
	if s.prf {
		opts = append(opts, webauthn.WithExtensions(webauthn.WithExtensionPRFSupport()))
	}
	creation, session, err := s.wa.BeginRegistration(u, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: begin registration: %v", ErrVerification, err)
	}
	return s.finishBegin(creation, &pendingData{Kind: kindRegister, OID: oid, Session: *session})
}

func credentialParameters() []protocol.CredentialParameter {
	// The WebAuthn Level 3 recommended set (EdDSA, ES256, RS256), ES256 first:
	// the one every authenticator supports.
	ps := webauthn.CredentialParametersRecommendedL3()
	slices.SortStableFunc(ps, func(a, b protocol.CredentialParameter) int {
		if a.Algorithm == -7 { // ES256
			return -1
		}
		if b.Algorithm == -7 {
			return 1
		}
		return 0
	})
	return ps
}

// finishBegin completes a Begin*: ceremony id, expiry, seal, options JSON.
func (s *Service) finishBegin(options any, p *pendingData) (optionsJSON, pending []byte, err error) {
	if p.ID, err = newCeremonyID(); err != nil {
		return nil, nil, err
	}
	p.Expires = s.now().Add(Timeout).UTC()
	if pending, err = sealPending(s.key, p); err != nil {
		return nil, nil, err
	}
	if optionsJSON, err = json.Marshal(options); err != nil {
		return nil, nil, err
	}
	return optionsJSON, pending, nil
}

// checkPending opens the blob and checks expiry and the person.
func (s *Service) checkPending(blob []byte, kind, oid string, now time.Time) (*pendingData, error) {
	p, err := openPending(s.key, blob, kind)
	if err != nil {
		return nil, err
	}
	if !now.Before(p.Expires) || p.Expires.Sub(now) > Timeout {
		return nil, fmt.Errorf("%w: ceremony %s expired at %s", ErrExpired, p.ID, p.Expires.Format(time.RFC3339))
	}
	if !equalString(p.OID, oid) {
		return nil, fmt.Errorf("%w: ceremony %s was started by another person", ErrBindingMismatch, p.ID)
	}
	return p, nil
}

// FinishRegistration verifies the browser's response to BeginRegistration
// and stores the new credential with the given label (sanitised). The
// library checks the challenge, origin, RP ID hash, attestation ("none"
// accepted) and algorithm; this function additionally requires the user
// present AND user verified flags, rejects a credential id registered to
// anybody (ErrDuplicateCredential) and enforces MaxPerPerson. It returns the
// stored credential, for the audit record. The caller deletes the pending
// state from the session whatever the outcome.
func (s *Service) FinishRegistration(oid string, pending, responseJSON []byte, label string, now time.Time) (Credential, error) {
	if err := validateOID(oid); err != nil {
		return Credential{}, err
	}
	p, err := s.checkPending(pending, kindRegister, oid, now)
	if err != nil {
		return Credential{}, err
	}
	if len(responseJSON) > MaxResponseSize {
		return Credential{}, fmt.Errorf("%w: response larger than %d bytes", ErrVerification, MaxResponseSize)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(responseJSON)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: %v", ErrVerification, libraryDetail(err))
	}
	var stored Credential
	err = s.store.mutate(func(st *state) (*state, error) {
		existing := st.creds(oid)
		u := newUser(oid, oid, existing)
		lc, err := s.wa.CreateCredential(u, p.Session, parsed)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrVerification, libraryDetail(err))
		}
		flags := parsed.Response.AttestationObject.AuthData.Flags
		if !flags.HasUserPresent() || !flags.HasUserVerified() {
			return nil, fmt.Errorf("%w: the authenticator did not verify the user (UP=%t UV=%t)", ErrVerification, flags.HasUserPresent(), flags.HasUserVerified())
		}
		if len(lc.ID) == 0 || len(lc.ID) > maxCredentialIDLen || len(lc.PublicKey) == 0 || len(lc.PublicKey) > maxPublicKeyLen {
			return nil, fmt.Errorf("%w: credential id or public key out of bounds", ErrVerification)
		}
		if owner, dup := st.owner(lc.ID); dup {
			if owner == oid {
				return nil, fmt.Errorf("%w: this passkey is already registered for you", ErrDuplicateCredential)
			}
			return nil, fmt.Errorf("%w: credential is registered to another person", ErrDuplicateCredential)
		}
		if len(existing) >= MaxPerPerson {
			return nil, fmt.Errorf("%w: at most %d passkeys per person", ErrLimit, MaxPerPerson)
		}
		c := Credential{
			ID:             slices.Clone(lc.ID),
			PublicKey:      slices.Clone(lc.PublicKey),
			SignCount:      lc.Authenticator.SignCount,
			BackupEligible: lc.Flags.BackupEligible,
			BackupState:    lc.Flags.BackupState,
			Label:          SanitizeLabel(label),
			CreatedAt:      now.UTC(),
		}
		if len(lc.Authenticator.AAGUID) == 16 {
			c.AAGUID = slices.Clone(lc.Authenticator.AAGUID)
		}
		seen := map[string]bool{}
		for _, t := range lc.Transport {
			if ts := string(t); knownTransports[ts] && !seen[ts] && len(c.Transports) < maxTransports {
				seen[ts] = true
				c.Transports = append(c.Transports, ts)
			}
		}
		stored = c
		next := append(slices.Clone(existing), c)
		return st.with(oid, next), nil
	})
	if err != nil {
		return Credential{}, err
	}
	return stored.clone(), nil
}

// BeginApproval starts an approval ceremony for one write request of the
// person: allowCredentials = the person's credentials, user verification
// required, timeout Timeout, challenge derived from a fresh nonce and the
// binding (see approvalChallenge). ErrNoCredentials if the person has none –
// the caller decides whether that blocks the approval (passkey required) and
// tells the user to register one.
func (s *Service) BeginApproval(oid string, binding Binding) (optionsJSON, pending []byte, err error) {
	return s.beginAssertion(kindApprove, oid, binding, nil, nil)
}

// BeginApprovalOnly is BeginApproval offering only the passkeys only names
// (credential ids; ErrNoCredentials if none of the person's is left) – e.g.
// those that hold the gate's secret store. FinishApproval finishes it.
func (s *Service) BeginApprovalOnly(oid string, binding Binding, only [][]byte) (optionsJSON, pending []byte, err error) {
	if only == nil {
		only = [][]byte{}
	}
	return s.beginAssertion(kindApprove, oid, binding, nil, only)
}

// BeginVault starts a ceremony that opens the gate's own secret store
// (internal/vault/local) with one of the person's passkeys: an assertion like
// an approval's – user verification required, the challenge derived from a
// fresh nonce, the person and the binding – that also asks the authenticator
// to evaluate its PRF for prfSalt (32 bytes, the store's). The PRF output
// reaches the caller from the browser next to the response (Script's unlock
// function); it is not part of what the authenticator signs, so the caller
// must use it only after FinishVault succeeded, and only as key material
// that proves itself by opening the passkey's entry.
//
// binding says what the ceremony is for (unlocking, enrolling a passkey,
// granting the store to a person) in the caller's own terms; a ceremony begun
// for one purpose does not finish for another, and never as an approval.
// only, if not nil, restricts the passkeys offered to these credential ids
// (e.g. those that can open the store); ErrNoCredentials if none is left.
func (s *Service) BeginVault(oid string, binding Binding, prfSalt []byte, only [][]byte) (optionsJSON, pending []byte, err error) {
	if len(prfSalt) != 32 {
		return nil, nil, fmt.Errorf("%w: the PRF salt must be 32 bytes", ErrInvalid)
	}
	return s.beginAssertion(kindVault, oid, binding, prfSalt, only)
}

// BeginLogin starts a sign-in ceremony of the person (a single-user gate's
// owner, 0008): an assertion like an approval's – every passkey of the
// person offered, user verification required, the challenge derived from a
// fresh nonce, the person and the binding – of its own kind, with its own
// challenge label. binding names the purpose in the caller's terms (the
// sign-in, a step-up before registering a passkey); a sign-in ceremony never
// finishes as an approval or a vault ceremony, nor they as a sign-in.
func (s *Service) BeginLogin(oid string, binding Binding) (optionsJSON, pending []byte, err error) {
	return s.beginAssertion(kindLogin, oid, binding, nil, nil)
}

// FinishLogin verifies the browser's response to BeginLogin exactly as
// FinishApproval verifies an approval's, for the same person and binding.
// One-time use is the caller's job, as for an approval.
func (s *Service) FinishLogin(oid string, binding Binding, pending, responseJSON []byte, now time.Time) (CredentialUse, error) {
	return s.finishAssertion(kindLogin, oid, binding, pending, responseJSON, now)
}

// beginAssertion starts an assertion ceremony of the given kind. prfSalt nil:
// no PRF. only nil: every passkey of the person.
func (s *Service) beginAssertion(kind, oid string, binding Binding, prfSalt []byte, only [][]byte) (optionsJSON, pending []byte, err error) {
	if err := validateOID(oid); err != nil {
		return nil, nil, err
	}
	if err := binding.validate(); err != nil {
		return nil, nil, err
	}
	creds, err := s.store.List(oid)
	if err != nil {
		return nil, nil, err
	}
	if only != nil {
		creds = slices.DeleteFunc(creds, func(c Credential) bool {
			return !slices.ContainsFunc(only, func(id []byte) bool { return bytes.Equal(id, c.ID) })
		})
	}
	if len(creds) == 0 {
		return nil, nil, fmt.Errorf("%w: person %s", ErrNoCredentials, oid)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	u := newUser(oid, oid, creds)
	opts := []webauthn.LoginOption{
		webauthn.WithChallenge(ceremonyChallenge(kind, nonce, oid, binding)),
		webauthn.WithUserVerification(protocol.VerificationRequired),
	}
	if prfSalt != nil {
		opts = append(opts, webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: slices.Clone(prfSalt)})))
	}
	assertion, session, err := s.wa.BeginLogin(u, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: begin %s: %v", ErrVerification, kind, err)
	}
	return s.finishBegin(assertion, &pendingData{
		Kind: kind, OID: oid,
		RequestID: binding.RequestID, ContentHash: binding.ContentHash,
		Nonce: nonce, Session: *session,
	})
}

// FinishApproval verifies the browser's response to BeginApproval for the
// person signed in now (oid) and the request being approved (binding, from
// the approval form). It checks, in order: the pending state's MAC and kind,
// expiry, person and binding (constant time; ErrExpired /
// ErrBindingMismatch), that the challenge is the one derived from the
// binding, then with the library the signature, challenge, origin, RP ID
// hash and that the credential is one of the person's, and itself the user
// present and user verified flags. A signature counter that the
// authenticator reports and that did not increase is refused with
// ErrCloneSuspected and nothing is updated (0 → 0, an authenticator that does
// not count, is accepted). On success the counter, the backup state and the
// last-used time are stored.
//
// FinishApproval is stateless: calling it twice with the same pending state
// and response would succeed twice for authenticators that do not count.
// One-time use is the caller's job: delete the pending state from the session
// before or right after calling (success or failure); CredentialUse.CeremonyID
// (or CeremonyID before the call) can feed a used-set as a second line.
func (s *Service) FinishApproval(oid string, binding Binding, pending, responseJSON []byte, now time.Time) (CredentialUse, error) {
	return s.finishAssertion(kindApprove, oid, binding, pending, responseJSON, now)
}

// FinishVault verifies the browser's response to BeginVault exactly as
// FinishApproval verifies an approval's (person, binding, challenge,
// signature, origin, user presence and verification, counter), for the same
// person and binding the ceremony was begun with. CredentialUse.CredentialID
// names the passkey that answered: the PRF output that came with the response
// belongs to that credential. One-time use is the caller's job, as for an
// approval.
func (s *Service) FinishVault(oid string, binding Binding, pending, responseJSON []byte, now time.Time) (CredentialUse, error) {
	return s.finishAssertion(kindVault, oid, binding, pending, responseJSON, now)
}

func (s *Service) finishAssertion(kind, oid string, binding Binding, pending, responseJSON []byte, now time.Time) (CredentialUse, error) {
	if err := validateOID(oid); err != nil {
		return CredentialUse{}, err
	}
	if err := binding.validate(); err != nil {
		return CredentialUse{}, err
	}
	p, err := s.checkPending(pending, kind, oid, now)
	if err != nil {
		return CredentialUse{}, err
	}
	// Evaluate both comparisons before branching (no early exit on the first).
	idOK := equalString(p.RequestID, binding.RequestID)
	hashOK := equalString(p.ContentHash, binding.ContentHash)
	if !idOK || !hashOK {
		return CredentialUse{}, fmt.Errorf("%w: ceremony %s was started for another request", ErrBindingMismatch, p.ID)
	}
	want := base64.RawURLEncoding.EncodeToString(ceremonyChallenge(kind, p.Nonce, oid, binding))
	if len(p.Nonce) != 32 || !equalString(p.Session.Challenge, want) {
		return CredentialUse{}, fmt.Errorf("%w: ceremony %s: challenge does not match the binding", ErrBindingMismatch, p.ID)
	}
	if len(responseJSON) > MaxResponseSize {
		return CredentialUse{}, fmt.Errorf("%w: response larger than %d bytes", ErrVerification, MaxResponseSize)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(responseJSON)
	if err != nil {
		return CredentialUse{}, fmt.Errorf("%w: %v", ErrVerification, libraryDetail(err))
	}
	var use CredentialUse
	err = s.store.mutate(func(st *state) (*state, error) {
		cs := st.creds(oid)
		if len(cs) == 0 {
			return nil, fmt.Errorf("%w: person %s", ErrNoCredentials, oid)
		}
		i := slices.IndexFunc(cs, func(c Credential) bool { return bytes.Equal(c.ID, parsed.RawID) })
		if i < 0 {
			return nil, fmt.Errorf("%w: the credential is not registered to this person", ErrVerification)
		}
		lc, err := s.wa.ValidateLogin(newUser(oid, oid, cs), p.Session, parsed)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrVerification, libraryDetail(err))
		}
		flags := parsed.Response.AuthenticatorData.Flags
		if !flags.HasUserPresent() || !flags.HasUserVerified() {
			return nil, fmt.Errorf("%w: the authenticator did not verify the user (UP=%t UV=%t)", ErrVerification, flags.HasUserPresent(), flags.HasUserVerified())
		}
		if lc.Authenticator.CloneWarning {
			return nil, fmt.Errorf("%w: credential %s: counter %d, stored %d", ErrCloneSuspected,
				cs[i].IDString(), parsed.Response.AuthenticatorData.Counter, cs[i].SignCount)
		}
		c := cs[i].clone()
		c.SignCount = lc.Authenticator.SignCount
		c.BackupState = flags.HasBackupState()
		c.LastUsedAt = now.UTC()
		next := slices.Clone(cs)
		next[i] = c
		use = CredentialUse{CredentialID: c.IDString(), Label: c.Label, SignCount: c.SignCount, BackupState: c.BackupState, CeremonyID: p.ID}
		return st.with(oid, next), nil
	})
	if err != nil {
		return CredentialUse{}, err
	}
	return use, nil
}

// CeremonyID returns the unique id of a pending state issued by this Service
// (verifying its MAC), for a caller that keeps a used-set of finished
// ceremonies.
func (s *Service) CeremonyID(pending []byte) (string, error) {
	for _, kind := range []string{kindApprove, kindRegister, kindVault, kindLogin} {
		if p, err := openPending(s.key, pending, kind); err == nil {
			return p.ID, nil
		}
	}
	return "", fmt.Errorf("%w: not a pending ceremony state of this process", ErrVerification)
}

// libraryDetail renders a library error for the log, including the
// developer info the library's protocol errors carry.
func libraryDetail(err error) string {
	if pe, ok := err.(*protocol.Error); ok {
		if pe.DevInfo != "" {
			return fmt.Sprintf("%s: %s (%s)", pe.Type, pe.Details, pe.DevInfo)
		}
		return fmt.Sprintf("%s: %s", pe.Type, pe.Details)
	}
	return err.Error()
}
