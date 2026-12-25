package gate

// Secrets entered and managed in the UI (0006 §5.3). Administrators only.
//
// A record is its secret and its binding – name (kind:name), username, URI,
// description with the agent-gate:read-only and agent-gate:tls-fingerprint
// lines, the public half of a key the gate generated, who added it and when.
// The binding is the associated data of the secret's encryption in the store
// (internal/vault/local), so a binding changed in the file makes the record
// unusable, and a binding is changed here only by entering the secret again.
//
// A change – add or replace a typed secret, generate an SSH key or a service
// principal's certificate in the gate, put the Passbolt account key, remove
// a record – is prepared and then confirmed with a passkey, like a policy
// change (policy.go):
//
//   - prepare: the form is checked, the secret is sealed to the store's
//     public key at once and wiped (or the key pair is generated in the gate
//     and its private half sealed and wiped). The prepared change holds the
//     binding and the ciphertext only – nothing anybody can open without the
//     store's key – for 15 minutes, for the administrator who prepared it.
//   - confirm: a user-verified passkey assertion bound to "secret:<id>" and
//     the change's hash (secretHash: the operation, the name and kind, every
//     field of the binding and the SHA-256 of the record as it will be
//     written – binding and ciphertext). The ciphertext names exactly the
//     secret that was entered, and – being randomized – reveals nothing
//     about it, so the hash can be shown on the page. One use per ceremony
//     and per prepared change. The passkey must be one that holds the store
//     (it is granted the store key): only administrators who hold the store
//     change its records.
//   - apply: the record is written if the store still holds what the change
//     was prepared against (otherwise conflict), and audited – name, kind,
//     binding, the fingerprint of the public half; never the secret.
//
// A live activation is not required (unlike a policy change, which needs the
// store's key for the policy seal): a record is sealed to the store's public
// key and is bound by its own encryption, so nothing here needs the store
// open; the threat of a browser-driving agent in an administrator's session
// is met by the gesture bound to the exact change, which an activation would
// only repeat; and requiring it would lock out the one change that makes
// unlocking possible where Passbolt is configured – the Passbolt account key.
//
// The secret never leaves this file's functions except into the store:
// not into a change, a response, an audit record, a log or an error.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/mint"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/pemtext"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// Operations of a secret change.
const (
	SecretPut          = "put"           // add or replace a typed or pasted secret
	SecretGenerateSSH  = "generate-ssh"  // an Ed25519 key pair generated in the gate
	SecretGenerateCert = "generate-cert" // an RSA key and self-signed certificate generated in the gate (Entra)
	SecretPassbolt     = "passbolt-key"  // the Passbolt account key (vault.PassboltRecord)
	SecretRemove       = "remove"
)

const (
	secretChangeTTL  = 15 * time.Minute
	maxSecretChanges = 10
	// DefaultCertYears is the validity of a certificate generated in the
	// gate when the form names none. The gate warns before a certificate
	// expires (minted.go).
	DefaultCertYears = 1
	certRSABits      = 3072
	// maxNoteLen bounds the free description (the marker lines come on top).
	maxNoteLen = 1024
)

var rePin = regexp.MustCompile(`^[0-9a-f]{64}$`)

// CertYears are the validities, in years, a certificate generated in the gate
// may have. A longer one keeps a leaked key usable longer; an Entra
// app-management policy may also refuse a long-lived credential.
var CertYears = []int{1, 2, 3, 5, 10}

// SecretRecord is a record as administrators see it: its binding and what
// it means; never the secret.
type SecretRecord struct {
	local.Record
	Kind     string
	ReadOnly bool     // the description carries agent-gate:read-only (a label)
	Pins     []string // agent-gate:tls-fingerprint lines (labels)
	Note     string   // the description without the marker lines
	// PublicFingerprint is the SHA-256 fingerprint of the public half (an SSH
	// key: SHA256:…; a certificate: the hex SHA-256 of its DER).
	PublicFingerprint string
	CertExpires       time.Time // a certificate in the public half: its expiry
	UsedBy            []string  // what refers to the record ("" none: unused)
	// Broken: the record did not open at the last unlock in this process (its
	// binding or secret was changed in the file): unusable until it is
	// entered again or removed.
	Broken string
	// Passbolt: the record comes from the Passbolt folder (read-only here).
	Passbolt bool
	// OpenedAt is when an unlock or approval in this process last opened the
	// record and so verified its binding (zero: not opened since the gate
	// started – the binding shown is what the file says).
	OpenedAt time.Time
}

// SecretsView is the Secrets page.
type SecretsView struct {
	NoStore bool   // the store does not exist yet
	Problem string // the store cannot be read
	Records []SecretRecord
	// Passbolt lists the records loaded from the Passbolt folder at the last
	// unlock in this process (names and bindings only).
	Passbolt           []SecretRecord
	PassboltConfigured bool
	PassboltKeyMissing bool
	// LastUnlock is the last unlock in this process (zero: none since the
	// start). Since 0007 an unlock opens – and so verifies – only the records
	// the person needs: each record says when it was last opened
	// (SecretRecord.OpenedAt).
	LastUnlock time.Time
	// CanChange: p has a passkey that holds the store (needed to confirm a
	// change).
	CanChange bool
}

// Record returns the record name (nil if there is none).
func (v *SecretsView) Record(name string) *SecretRecord {
	for i := range v.Records {
		if v.Records[i].Name == name {
			return &v.Records[i]
		}
	}
	return nil
}

// SecretForm is an administrator's form. Secret and Passphrase are wiped by
// PrepareSecret, whatever happens.
type SecretForm struct {
	Op          string // SecretPut, SecretGenerateSSH, SecretGenerateCert, SecretPassbolt
	Name        string // kind:name (ignored for SecretPassbolt)
	Username    string
	URI         string
	Description string // free text; the marker lines come from ReadOnly and Pin
	ReadOnly    bool
	Pin         string // a certificate's SHA-256 (hex, colons allowed)
	Secret      []byte // SecretPut: the secret; SecretPassbolt: the armored private key
	Passphrase  []byte // SecretPassbolt
	// CertYears is the validity of a generated certificate (SecretGenerateCert),
	// one of CertYears; 0: DefaultCertYears.
	CertYears int
}

// SecretChange is a prepared change of a record, waiting for the
// administrator's passkey. It holds no plaintext.
type SecretChange struct {
	ID       string
	Op       string
	Name     string
	Replaces bool         // an existing record is replaced (or removed)
	Record   SecretRecord // the record as it will be written, or (remove) as it is
	// OpenPGP is the fingerprint of a Passbolt account key.
	OpenPGP string
	// CertYears is the validity of a generated certificate, in years.
	CertYears int
	Hash      string
	Created   time.Time
	Expires   time.Time

	oid    string
	sealed *local.Sealed // nil for a removal
	prev   string        // the Digest of the record replaced or removed ("" none)
}

// secretState holds the prepared secret changes.
type secretState struct {
	mu      sync.Mutex
	pending map[string]*SecretChange
}

func errNoStoreForSecrets() *Error {
	return errf(CodeUnavailable, "the secret store does not exist yet – the first administrator creates it by enrolling a passkey")
}

// ── what the store holds ────────────────────────────────────────────────────

// recordName is the store record an access of t uses.
func recordName(t config.Target, a *config.Access) string {
	kind, name := credentialName(t, a)
	return string(kind) + ":" + name
}

// secretUses lists what refers to the record name in cfg.
func secretUses(cfg *config.Config, name string) []string {
	var out []string
	if name == vault.PassboltRecord {
		if cfg.PassboltEnabled() {
			out = append(out, "the Passbolt connection")
		}
		return out
	}
	for _, tn := range sortedKeys(cfg.Targets) {
		t := cfg.Targets[tn]
		for _, side := range []struct {
			s string
			a *config.Access
		}{{"ro", t.RO}, {"rw", t.RW}} {
			if side.a != nil && recordName(t, side.a) == name {
				out = append(out, "target "+tn+" ("+side.s+")")
			}
		}
	}
	return out
}

// secretRecordOf is the view of a record.
func secretRecordOf(r local.Record, cfg *config.Config) SecretRecord {
	m := vault.MetaOf(vault.Resource{URI: r.URI, Username: r.Username, Description: r.Description})
	v := SecretRecord{Record: r, Kind: r.Kind(), ReadOnly: m.ReadOnly, Pins: m.Pins, Note: noteOf(r.Description)}
	if cfg != nil {
		v.UsedBy = secretUses(cfg, r.Name)
	}
	switch {
	case r.Public == "":
	case strings.HasPrefix(r.Public, "-----BEGIN CERTIFICATE-----"):
		if b, _ := pem.Decode([]byte(r.Public)); b != nil {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				sum := sha256.Sum256(c.Raw)
				v.PublicFingerprint, v.CertExpires = hex.EncodeToString(sum[:]), c.NotAfter
			}
		}
	default:
		if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Public)); err == nil {
			v.PublicFingerprint = ssh.FingerprintSHA256(pk)
		}
	}
	return v
}

var reMarker = regexp.MustCompile(`(?i)^[ \t]*agent-gate:`)

// noteOf is a description without its marker lines.
func noteOf(desc string) string {
	var keep []string
	for _, l := range strings.Split(desc, "\n") {
		if !reMarker.MatchString(l) {
			keep = append(keep, l)
		}
	}
	return strings.TrimSpace(strings.Join(keep, "\n"))
}

// Secrets returns the Secrets page (administrators only).
func (g *Gate) Secrets(p access.Principal) (*SecretsView, error) {
	if err := g.adminOnly(context.Background(), p, "secrets", ""); err != nil {
		return nil, err
	}
	if g.lv == nil {
		return nil, errNotLocal()
	}
	cfg := g.conf()
	v := &SecretsView{PassboltConfigured: g.lv.pb() != nil}
	info, err := g.lv.store.Info()
	switch {
	case errors.Is(err, local.ErrNoStore):
		v.NoStore = true
		return v, nil
	case err != nil:
		v.Problem = g.vaultError(err).Msg
		return v, nil
	}
	broken, openedAt, fromPB, at := g.lv.lastOpened()
	v.LastUnlock = at
	for _, r := range info.Records {
		if r.Name == vault.GateIdentityRecord {
			continue // the gate's own key: never shown, never changed here (Settings → Runners)
		}
		sr := secretRecordOf(r, cfg)
		sr.Broken = broken[r.Name]
		sr.OpenedAt = openedAt[r.Name]
		v.Records = append(v.Records, sr)
	}
	for _, r := range fromPB {
		r.UsedBy = secretUses(cfg, r.Name)
		r.OpenedAt = openedAt[r.Name]
		v.Passbolt = append(v.Passbolt, r)
	}
	v.PassboltKeyMissing = v.PassboltConfigured && !hasRecord(info, vault.PassboltRecord)
	v.CanChange = len(holderCreds(info, p.OID)) > 0
	return v, nil
}

// holderCreds are p's passkeys that hold the store.
func holderCreds(info *local.Info, oid string) [][]byte {
	var only [][]byte
	for _, e := range info.Person(oid).Passkeys {
		if e.Granted {
			only = append(only, e.CredentialID)
		}
	}
	return only
}

// SecretPublic returns the public half of a record (an authorized_keys line,
// a certificate in PEM) for download; "" if it has none. Administrators only.
func (g *Gate) SecretPublic(p access.Principal, name string) (string, error) {
	v, err := g.Secrets(p)
	if err != nil {
		return "", err
	}
	if r := v.Record(name); r != nil {
		return r.Public, nil
	}
	return "", errf(CodeNotFound, "no such record")
}

// ── the last unlock ─────────────────────────────────────────────────────────

// opened keeps what an unlock found (0007 D7): the records it opened (and
// so verified) at, those that did not open, and – with Passbolt – the
// folder's listing (fromPassbolt nil: unchanged). Since 0007 an unlock
// opens only what the person needs, so a record keeps what the last unlock
// that opened it found; one never opened in this process has no entry.
func (lv *localVault) opened(broken []local.BrokenRecord, opened []string, fromPassbolt []SecretRecord, at time.Time) {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	b := maps.Clone(lv.broken)
	if b == nil {
		b = map[string]string{}
	}
	o := maps.Clone(lv.openedAt)
	if o == nil {
		o = map[string]time.Time{}
	}
	for _, name := range opened {
		delete(b, name)
		o[name] = at
	}
	for _, r := range broken {
		b[r.Name] = r.Reason
		delete(o, r.Name)
	}
	lv.broken, lv.openedAt, lv.lastUnlock = b, o, at
	if fromPassbolt != nil {
		lv.fromPassbolt = fromPassbolt
	}
}

func (lv *localVault) lastOpened() (broken map[string]string, openedAt map[string]time.Time, fromPassbolt []SecretRecord, at time.Time) {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	return lv.broken, lv.openedAt, slices.Clone(lv.fromPassbolt), lv.lastUnlock
}

// forgetBroken: the record was written or removed by the gate since.
func (lv *localVault) forgetBroken(name string) {
	lv.mu.Lock()
	defer lv.mu.Unlock()
	if lv.broken[name] != "" {
		b := make(map[string]string, len(lv.broken))
		for k, v := range lv.broken {
			if k != name {
				b[k] = v
			}
		}
		lv.broken = b
	}
	if _, ok := lv.openedAt[name]; ok {
		o := maps.Clone(lv.openedAt)
		delete(o, name)
		lv.openedAt = o
	}
}

// passboltListed are the resources of the Passbolt folder's listing that are
// not records of the store (names and bindings only – the listing carries
// no secret).
func passboltListed(listed []vault.Listed, inStore []string) []SecretRecord {
	out := []SecretRecord{}
	slices.SortFunc(listed, func(a, b vault.Listed) int { return strings.Compare(a.Name, b.Name) })
	for _, r := range listed {
		name := r.Name
		if slices.Contains(inStore, name) {
			continue
		}
		out = append(out, secretRecordOf(local.Record{Name: name, Username: r.Username, URI: r.URI, Description: r.Description}, nil))
		out[len(out)-1].Passbolt = true
	}
	return out
}

// auditBroken names every record that did not open at an unlock.
func (g *Gate) auditBroken(ctx context.Context, p access.Principal, broken []local.BrokenRecord) {
	for _, b := range broken {
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "vault_record_broken",
			Message: clipText("record "+b.Name+" of the secret store "+b.Reason+"; it is not usable", maxAuditText)})
	}
}

// ── preparing ───────────────────────────────────────────────────────────────

// PrepareSecret checks an administrator's form, seals the secret (or a key
// pair generated here) to the store's public key and keeps the change for
// the passkey (ApplySecretChange). form.Secret and form.Passphrase are wiped
// whatever happens; no error carries them.
func (g *Gate) PrepareSecret(ctx context.Context, p access.Principal, form SecretForm) (*SecretChange, error) {
	defer vault.Wipe(form.Secret)
	defer vault.Wipe(form.Passphrase)
	c, err := g.prepareSecret(p, form)
	if err != nil {
		g.secretDenied(ctx, p, "secret_prepare", form.Name, err)
	}
	return c, err
}

func (g *Gate) secretDenied(ctx context.Context, p access.Principal, op, name string, err error) {
	var ge *Error
	if errors.As(err, &ge) && (ge.Code == CodeForbidden || ge.Code == CodePasskeyFailed || ge.Code == CodePasskeyRequired) {
		msg := op + " " + Clip(name)
		if d := passkeyDetail(err); d != "" {
			msg += ": " + d
		}
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: clipText(msg, maxAuditText)})
	}
}

func (g *Gate) prepareSecret(p access.Principal, form SecretForm) (*SecretChange, error) {
	if !access.IsAdmin(p) {
		return nil, errf(CodeForbidden, "administrators only")
	}
	if g.lv == nil {
		return nil, errNotLocal()
	}
	e := local.Entry{Name: form.Name, Username: form.Username, URI: form.URI, AddedBy: p.Name, AddedByOID: p.OID}
	var openpgp string
	var certYears int
	switch form.Op {
	case SecretPut, SecretGenerateSSH, SecretGenerateCert:
		e.Name = strings.TrimSpace(e.Name)
		desc, err := description(form)
		if err != nil {
			return nil, err
		}
		e.Description = desc
		kind, short, _ := strings.Cut(e.Name, ":")
		if !vault.ValidName(e.Name) {
			return nil, errf(CodeBadRequest, "the name must be ssh:<name>, ssh-password:<name>, token:<name> or key:<name>")
		}
		switch form.Op {
		case SecretPut:
			secret, public, err := checkTyped(vault.Kind(kind), short, form.Secret)
			if err != nil {
				return nil, err
			}
			e.Secret, e.Public = secret, public
		case SecretGenerateSSH:
			if kind != string(vault.KindSSH) {
				return nil, errf(CodeBadRequest, "an SSH key is generated for an ssh: record")
			}
			e.Secret, e.Public = generateSSH(short)
		case SecretGenerateCert:
			if kind != string(vault.KindKey) {
				return nil, errf(CodeBadRequest, "a certificate is generated for a key: record (a service principal's minted credentials)")
			}
			certYears = form.CertYears
			if certYears == 0 {
				certYears = DefaultCertYears
			}
			if !slices.Contains(CertYears, certYears) {
				return nil, errf(CodeBadRequest, "the certificate validity must be 1, 2, 3, 5 or 10 years")
			}
			secret, public, err := generateCert(short, g.now(), certYears)
			if err != nil {
				return nil, errf(CodeUnavailable, "the certificate could not be generated: %v", err)
			}
			e.Secret, e.Public = secret, public
		}
	case SecretPassbolt:
		value, fp, err := vault.NewAccountKey(form.Secret, form.Passphrase)
		if err != nil {
			return nil, errf(CodeBadRequest, "the Passbolt account key was not taken: %v", err)
		}
		e = local.Entry{Name: vault.PassboltRecord, AddedBy: p.Name, AddedByOID: p.OID, Secret: value}
		openpgp = fp
	default:
		return nil, errf(CodeBadRequest, "unknown operation")
	}
	defer vault.Wipe(e.Secret)
	e.Normalize()
	if err := e.Check(); err != nil {
		return nil, errf(CodeBadRequest, "%s", strings.TrimPrefix(err.Error(), local.ErrInvalid.Error()+": "))
	}
	sealed, err := g.lv.store.Seal(e, g.now())
	if err != nil {
		if errors.Is(err, local.ErrNoStore) {
			return nil, errNoStoreForSecrets()
		}
		return nil, g.vaultError(err)
	}
	prev, err := g.lv.store.Digest(e.Name)
	if err != nil && !errors.Is(err, local.ErrNotFound) {
		return nil, g.vaultError(err)
	}
	c := &SecretChange{Op: form.Op, Name: e.Name, Replaces: prev != "", OpenPGP: openpgp, CertYears: certYears, sealed: sealed, prev: prev,
		Record: secretRecordOf(sealed.Record(), g.conf())}
	return g.keepSecretChange(p, c), nil
}

// description builds a record's description from the form: the free text
// (which must not carry marker lines of its own) and the marker lines of
// the read-only box and the pin.
func description(form SecretForm) (string, error) {
	note := strings.TrimSpace(strings.ReplaceAll(form.Description, "\r\n", "\n"))
	if len(note) > maxNoteLen {
		return "", errf(CodeBadRequest, "the description is longer than %d bytes", maxNoteLen)
	}
	if noteOf(note) != note {
		return "", errf(CodeBadRequest, "the description must not contain agent-gate: lines – use the read-only box and the certificate pin field")
	}
	lines := []string{}
	if note != "" {
		lines = append(lines, note)
	}
	if form.ReadOnly {
		lines = append(lines, vault.ReadOnlyMarker)
	}
	if pin := strings.TrimSpace(form.Pin); pin != "" {
		n := config.NormalizePin(pin)
		if !rePin.MatchString(n) {
			return "", errf(CodeBadRequest, "the certificate pin must be a SHA-256 fingerprint: 64 hex digits (colons allowed)")
		}
		lines = append(lines, vault.PinMarker+" "+n)
	}
	return strings.Join(lines, "\n"), nil
}

// checkTyped checks a typed or pasted secret for its kind and returns the
// value to seal (a copy; the caller wipes it) and the public half it shows,
// if any. Errors never contain the secret.
func checkTyped(kind vault.Kind, short string, secret []byte) (value []byte, public string, err error) {
	s := bytes.TrimSpace(secret)
	if kind == vault.KindSSHPassword {
		s = bytes.TrimRight(secret, "\r\n") // blanks may be part of a password
	}
	if len(s) == 0 {
		return nil, "", errf(CodeBadRequest, "the secret is empty")
	}
	if len(s) > local.MaxSecretSize {
		return nil, "", errf(CodeBadRequest, "the secret is longer than %d bytes", local.MaxSecretSize)
	}
	if kind == vault.KindSSHPassword && len(s) < minSecretMatch {
		return nil, "", errf(CodeBadRequest, "an ssh password must have at least %d characters: a shorter one cannot be recognised in requests", minSecretMatch)
	}
	value = bytes.Clone(s)
	if (kind == vault.KindToken || kind == vault.KindSSHPassword) && bytes.ContainsAny(value, "\r\n") {
		vault.Wipe(value)
		return nil, "", errf(CodeBadRequest, "a token or password is one line")
	}
	if kind == vault.KindSSH || kind == vault.KindKey {
		value = restoreLineBreaks(value)
	}
	switch kind {
	case vault.KindSSH:
		raw, err := ssh.ParseRawPrivateKey(value)
		var pm *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &pm):
			vault.Wipe(value)
			return nil, "", errf(CodeBadRequest, "the SSH private key is protected by a passphrase – the gate needs it without one (or let the gate generate a key)")
		case err != nil:
			vault.Wipe(value)
			return nil, "", errf(CodeBadRequest, "this is not an SSH private key the gate can read (OpenSSH or PEM format)")
		}
		signer, err := ssh.NewSignerFromKey(raw)
		if err != nil {
			vault.Wipe(value)
			return nil, "", errf(CodeBadRequest, "this SSH private key is of a kind the gate cannot use")
		}
		public = authorizedLine(signer.PublicKey(), short)
	case vault.KindKey:
		if !bytes.Contains(value, []byte("PRIVATE KEY-----")) {
			vault.Wipe(value)
			return nil, "", errf(CodeBadRequest, "a key: record holds a PEM private key (a GitHub App's key, or a service principal's key with its certificate)")
		}
		if bytes.Contains(value, []byte("-----BEGIN CERTIFICATE-----")) {
			if _, err := mint.CertificateExpiry(value); err != nil {
				vault.Wipe(value)
				return nil, "", errf(CodeBadRequest, "the key and certificate cannot be used for minted credentials: %v", err)
			}
			public = certificateOf(value)
		}
	}
	return value, public, nil
}

// restoreLineBreaks returns value with its PEM blocks rebuilt (pemtext) when it
// holds none that encoding/pem can read – a key copied from a single-line
// field (Passbolt's web UI) with its line breaks lost – so the record keeps a
// normal PEM. Otherwise, or when the rebuilt text would be too long, value
// itself. The value replaced is wiped.
func restoreLineBreaks(value []byte) []byte {
	if b, _ := pem.Decode(value); b != nil {
		vault.Wipe(b.Bytes)
		return value
	}
	fixed, ok := pemtext.Rewrap(value)
	if !ok {
		return value
	}
	if len(fixed) > local.MaxSecretSize {
		vault.Wipe(fixed)
		return value
	}
	vault.Wipe(value)
	return fixed
}

// certificateOf is the first certificate of a PEM bundle, in PEM.
func certificateOf(bundle []byte) string {
	rest := bundle
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return ""
		}
		if b.Type == "CERTIFICATE" {
			return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes}))
		}
		vault.Wipe(b.Bytes)
	}
}

func authorizedLine(pk ssh.PublicKey, short string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " agent-gate:" + short
}

// generateSSH makes an Ed25519 key pair: the private key in OpenSSH form
// (the caller wipes it) and the authorized_keys line of the public key.
func generateSSH(short string) (private []byte, public string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	defer vault.Wipe(priv)
	block, err := ssh.MarshalPrivateKey(priv, "agent-gate:"+short)
	if err != nil {
		panic(err) // an Ed25519 key always marshals
	}
	private = pem.EncodeToMemory(block)
	vault.Wipe(block.Bytes)
	spk, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return private, authorizedLine(spk, short)
}

// generateCert makes what minted Entra credentials need (internal/mint): an
// RSA key and a self-signed certificate for it, valid years from now.
// private is the key (PKCS #8) and the certificate in PEM, the record's
// secret (the caller wipes it); public is the certificate alone, to upload to
// the app registration.
func generateCert(short string, now time.Time, years int) (private []byte, public string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, certRSABits)
	if err != nil {
		return nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "agent-gate " + short},
		NotBefore:    now.Add(-5 * time.Minute).UTC(),
		NotAfter:     now.AddDate(years, 0, 0).UTC(),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	defer vault.Wipe(pkcs8)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	private = append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), cert...)
	return private, string(cert), nil
}

// PrepareSecretRemove keeps the removal of a record as a change for the
// passkey. A record something refers to is not removed: the references are
// listed.
func (g *Gate) PrepareSecretRemove(ctx context.Context, p access.Principal, name string) (*SecretChange, error) {
	c, err := g.prepareSecretRemove(p, name)
	if err != nil {
		g.secretDenied(ctx, p, "secret_prepare", name, err)
	}
	return c, err
}

func (g *Gate) prepareSecretRemove(p access.Principal, name string) (*SecretChange, error) {
	if !access.IsAdmin(p) {
		return nil, errf(CodeForbidden, "administrators only")
	}
	if g.lv == nil {
		return nil, errNotLocal()
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return nil, g.vaultError(err)
	}
	i := slices.IndexFunc(info.Records, func(r local.Record) bool { return r.Name == name })
	if i < 0 || name == vault.GateIdentityRecord {
		return nil, errf(CodeNotFound, "no such record")
	}
	if uses := secretUses(g.conf(), name); len(uses) > 0 {
		return nil, errf(CodeConflict, "%s is still used by %s – change or remove that first", name, strings.Join(uses, ", "))
	}
	prev, err := g.lv.store.Digest(name)
	if err != nil {
		return nil, g.vaultError(err)
	}
	return g.keepSecretChange(p, &SecretChange{Op: SecretRemove, Name: name, Replaces: true, prev: prev,
		Record: secretRecordOf(info.Records[i], g.conf())}), nil
}

// secretHash binds a change: the operation, the record's name and kind,
// every field of the binding, the digest of the record it replaces or
// removes, and the digest of the record as it will be written (binding and
// ciphertext – local.Sealed.Digest).
func secretHash(c *SecretChange) string {
	h := sha256.New()
	field := func(s string) {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
		h.Write([]byte(s))
	}
	r := c.Record
	for _, f := range []string{"agent-gate secret change v1", c.Op, c.Name, r.Kind, r.Username, r.URI, r.Description, r.Public,
		r.AddedBy, r.AddedByOID, r.AddedAt.UTC().Format(time.RFC3339Nano), c.prev} {
		field(f)
	}
	if c.sealed != nil {
		field(c.sealed.Digest())
	} else {
		field("")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// keepSecretChange stores c as p's prepared change.
func (g *Gate) keepSecretChange(p access.Principal, c *SecretChange) *SecretChange {
	s := &g.sec
	c.oid = p.OID
	c.Hash = secretHash(c)
	c.ID = randomHex(12)
	c.Created = g.now()
	c.Expires = c.Created.Add(secretChangeTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	g.pruneSecretsLocked()
	if s.pending == nil {
		s.pending = map[string]*SecretChange{}
	}
	var mine []*SecretChange
	for _, x := range s.pending {
		if x.oid == p.OID {
			mine = append(mine, x)
		}
	}
	if len(mine) >= maxSecretChanges {
		slices.SortFunc(mine, func(a, b *SecretChange) int { return a.Created.Compare(b.Created) })
		delete(s.pending, mine[0].ID)
	}
	s.pending[c.ID] = c
	cp := *c
	return &cp
}

func (g *Gate) pruneSecretsLocked() {
	now := g.now()
	for id, c := range g.sec.pending {
		if !now.Before(c.Expires) {
			delete(g.sec.pending, id)
		}
	}
}

func (g *Gate) ownSecretChangeLocked(p access.Principal, id string) (*SecretChange, error) {
	g.pruneSecretsLocked()
	c, ok := g.sec.pending[id]
	if !ok || c.oid != p.OID {
		return nil, errf(CodeNotFound, "no such change of a secret (it may have expired – enter it again)")
	}
	return c, nil
}

// SecretChangeGet returns p's prepared change.
func (g *Gate) SecretChangeGet(p access.Principal, id string) (*SecretChange, error) {
	if err := g.adminOnly(context.Background(), p, "secret_change", ""); err != nil {
		return nil, err
	}
	g.sec.mu.Lock()
	defer g.sec.mu.Unlock()
	c, err := g.ownSecretChangeLocked(p, id)
	if err != nil {
		return nil, err
	}
	cp := *c
	return &cp, nil
}

// CancelSecretChange drops p's prepared change (the ciphertext with it).
func (g *Gate) CancelSecretChange(p access.Principal, id string) {
	if !access.IsAdmin(p) {
		return
	}
	g.sec.mu.Lock()
	defer g.sec.mu.Unlock()
	if c, err := g.ownSecretChangeLocked(p, id); err == nil {
		delete(g.sec.pending, c.ID)
	}
}

// ── confirming ──────────────────────────────────────────────────────────────

func secretBinding(c *SecretChange) passkey.Binding {
	return passkey.Binding{RequestID: "secret:" + c.ID, ContentHash: c.Hash}
}

func errNotHolder() *Error {
	return errf(CodeForbidden, "secrets are changed with a passkey that holds the secret store – enrol one of your passkeys and have it granted first (My passkeys)")
}

// BeginSecretChange starts the passkey ceremony confirming p's prepared
// change; only p's passkeys that hold the store are offered.
func (g *Gate) BeginSecretChange(ctx context.Context, p access.Principal, id string) (options, pending []byte, err error) {
	if err := g.adminOnly(ctx, p, "secret_begin", ""); err != nil {
		return nil, nil, err
	}
	g.sec.mu.Lock()
	c, err := g.ownSecretChangeLocked(p, id)
	var b passkey.Binding
	if err == nil {
		b = secretBinding(c)
	}
	g.sec.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	if g.lv == nil {
		return nil, nil, errNotLocal()
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return nil, nil, g.vaultError(err)
	}
	if len(holderCreds(info, p.OID)) == 0 {
		return nil, nil, errNotHolder()
	}
	return g.beginHolder(p, b)
}

// ApplySecretChange writes p's prepared change. In order: p is an
// administrator; hash is the change's (what the page showed); the passkey
// assertion is bound to this change and made with a passkey that holds the
// store; the store still holds what the change was prepared against. Then
// the record is written (or removed) and audited. A failure changes nothing
// (a prepared change is tried once). It returns the change as applied.
func (g *Gate) ApplySecretChange(ctx context.Context, p access.Principal, id, hash string, proof *PasskeyProof) (*SecretChange, error) {
	c, err := g.applySecretChange(ctx, p, id, hash, proof)
	if err != nil {
		e := audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: "secret_apply"}
		if c != nil {
			e.Message += " " + c.Name
		}
		if d := passkeyDetail(err); d != "" {
			e.Message += ": " + d
		}
		var ge *Error
		if errors.As(err, &ge) && ge.Code == CodeUnavailable {
			e.Type = audit.TypeError
		}
		g.record(ctx, p, e)
		return nil, err
	}
	return c, nil
}

func (g *Gate) applySecretChange(ctx context.Context, p access.Principal, id, hash string, proof *PasskeyProof) (*SecretChange, error) {
	if !access.IsAdmin(p) {
		return nil, errf(CodeForbidden, "administrators only")
	}
	g.sec.mu.Lock()
	c, err := g.ownSecretChangeLocked(p, id)
	if err == nil && hash != c.Hash {
		err = errf(CodeConflict, "the confirmed content is not the prepared change – nothing was changed")
	}
	if err == nil {
		delete(g.sec.pending, c.ID) // one attempt per prepared change
	}
	g.sec.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if g.lv == nil {
		return c, errNotLocal()
	}
	// The passkey's PRF output opens the store key through its grant
	// (holder.go): a passkey that is merely registered, or an entry written
	// into secrets.json, cannot confirm.
	use, storePub, err := g.verifyHolder(ctx, p, secretBinding(c), "", "", proof)
	if err != nil {
		return c, err
	}
	// A record is sealed at prepare to the public key the file named then.
	// It is written only if that is the key the confirming passkey just
	// opened: a key substituted in the file would otherwise receive the
	// secret (PutSealed checks the file's key as it is now).
	if c.sealed != nil && c.sealed.StoreKey() != storePub {
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "vault_substituted", Message: "the record " + c.Name + " was sealed to a store key that is not the store's: secrets.json was changed outside the gate; the record was not written"})
		return c, errf(CodeUnavailable, "the secret store's key in the file is not the store's – it was changed outside the gate; nothing was written (the operator must look at it)")
	}

	if c.Op == SecretRemove {
		// the references again: the policy may have changed meanwhile
		if uses := secretUses(g.conf(), c.Name); len(uses) > 0 {
			return c, errf(CodeConflict, "%s is still used by %s – nothing was removed", c.Name, strings.Join(uses, ", "))
		}
		err = g.lv.store.RemoveRecord(c.Name, c.prev)
	} else {
		_, err = g.lv.store.PutSealed(c.sealed, c.prev)
	}
	switch {
	case errors.Is(err, local.ErrConflict):
		return c, errf(CodeConflict, "the record was changed meanwhile (by another administrator) – nothing was changed; enter it again")
	case errors.Is(err, local.ErrNotFound):
		return c, errf(CodeConflict, "the record was removed meanwhile – nothing was changed")
	case err != nil:
		return c, g.vaultError(err)
	}
	g.lv.forgetBroken(c.Name)
	g.record(ctx, p, audit.Event{Type: audit.TypeVault, Code: secretAuditCode(c), Message: clipText(secretAuditText(c, use), maxAuditText)})
	cp := *c
	cp.sealed = nil
	return &cp, nil
}

// yearsText is "1 year" or "n years".
func yearsText(n int) string {
	if n == 1 {
		return "1 year"
	}
	return fmt.Sprintf("%d years", n)
}

func secretAuditCode(c *SecretChange) string {
	switch {
	case c.Op == SecretRemove:
		return "record_removed"
	case c.Op == SecretGenerateSSH || c.Op == SecretGenerateCert:
		return "record_generated"
	case c.Replaces:
		return "record_replaced"
	}
	return "record_added"
}

// secretAuditText describes a change for the audit log: the binding, the
// fingerprint of the public half, the passkey; never the secret.
func secretAuditText(c *SecretChange, use passkey.CredentialUse) string {
	r := c.Record
	var what string
	switch c.Op {
	case SecretRemove:
		what = "removed from the secret store"
	case SecretGenerateSSH:
		what = "generated in the gate (Ed25519 SSH key; the private key exists only in the store)"
	case SecretGenerateCert:
		what = fmt.Sprintf("generated in the gate (RSA key and self-signed certificate valid for %s, until %s; the private key exists only in the store)", yearsText(c.CertYears), r.CertExpires.UTC().Format(time.DateOnly))
	case SecretPassbolt:
		what = "put into the secret store: the Passbolt account key, OpenPGP fingerprint " + c.OpenPGP
	default:
		what = "entered into the secret store"
	}
	if c.Replaces && c.Op != SecretRemove {
		what += ", replacing the record of that name"
	}
	msg := fmt.Sprintf("record %s (kind %s) %s; username=%q uri=%q read-only=%v", c.Name, r.Kind, what, r.Username, r.URI, r.ReadOnly)
	if len(r.Pins) > 0 {
		msg += " tls-fingerprint=" + strings.Join(r.Pins, ",")
	}
	if r.Note != "" {
		msg += fmt.Sprintf(" description=%q", r.Note)
	}
	if r.PublicFingerprint != "" {
		msg += " public key fingerprint " + r.PublicFingerprint
	}
	return msg + fmt.Sprintf(", change %s, with passkey %q (credential %s)", c.Hash, use.Label, shortID(use.CredentialID))
}
