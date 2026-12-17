// Package vault keeps the gate's credentials in memory while at least one
// person's activation is live.
//
// Since 0006 §5.5 a person activates with their passkey: it opens the gate's
// own store (internal/vault/local), and – where Passbolt is configured – an
// OTP of the gate's Passbolt account then loads the Passbolt folder too, with
// the account key taken from the store (Passbolt.Merge). Every activation
// loads the credentials afresh and records an activation for that person
// only: a start time and the requested TTL. One set of credentials is shared
// by everybody; which person may use which one is decided per call: Get
// requires the person's OID and the target's TTL and refuses unless that
// person's activation is live for that target. That is the only way to obtain
// a secret.
//
// Secrets are never written to disk. They are overwritten when the last live
// activation of anybody ends (expiry, Lock of the last person, LockAll).
// Callers receive copies and must Wipe them after use.
//
// Limitation: Go strings cannot be wiped, and the Passbolt client takes and
// returns strings, so short-lived copies may remain in the heap until garbage
// collected.
package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/config"
)

// Kind of a credential, taken from the record's (or Passbolt resource's)
// name prefix.
type Kind string

const (
	KindSSH   Kind = "ssh"   // "ssh:<name>"   – OpenSSH private key
	KindToken Kind = "token" // "token:<name>" – HTTP token or "user:password"
	// KindKey is "key:<name>" – PEM private key material from which the gate
	// mints short-lived tokens (internal/mint): an RSA private key plus its
	// certificate for an Entra service principal, or a GitHub App's private
	// key. Resources of any other kind are ignored.
	KindKey Kind = "key"
)

// known reports whether k is a kind the gate uses.
func (k Kind) known() bool { return k == KindSSH || k == KindToken || k == KindKey }

// ValidName reports whether name is a record name the gate uses:
// "<kind>:<name>" with a known kind and a non-empty name.
func ValidName(name string) bool {
	kind, key, ok := strings.Cut(name, ":")
	return ok && key != "" && Kind(kind).known()
}

var (
	// ErrLocked: the person has no live activation for the target.
	ErrLocked   = errors.New("no live activation")
	ErrNotFound = errors.New("credential not found")
	// ErrLockedWhileActivating: LockAll, or Lock of the same person, happened
	// while the activation waited for its Passbolt login or the login was in
	// flight; the lock wins.
	ErrLockedWhileActivating = errors.New("locked while activating")
)

// Source fetches credentials (record name → value) with an OTP alone, for
// Activate. No gate is built with one: since 0006 the passkey is the only
// way to unlock (ActivateWith, with the gate's store and Passbolt.Merge as
// the fetch). Tests of the packages built on the vault use a Source to
// activate a person without a passkey ceremony.
type Source interface {
	Fetch(ctx context.Context, otp string) (map[string][]byte, error)
}

// Resource is one record of a source – the gate's store or the Passbolt
// folder: the secret and the record's non-secret fields.
type Resource struct {
	Value       []byte
	URI         string
	Username    string
	Description string
}

// MetaSource is a Source that also returns every record's URI, username
// and description. Activate prefers it: targets defined in the UI may use a
// credential only where its record says (see Meta).
type MetaSource interface {
	FetchResources(ctx context.Context, otp string) (map[string]Resource, error)
}

// ReadOnlyMarker, on a line of its own in a resource's description, declares
// that the account or token cannot write, so a target defined in the UI may
// use it for a trusted read (ssh-trusted, http-trusted) or a read with
// extra_routes. Matched case-insensitively, also with blanks around it and
// after the colon; within other text of a line (e.g. "not
// agent-gate:read-only") it does not count.
const ReadOnlyMarker = config.ReadOnlyMarker

// Meta is what a credential's record says about its use: where it may be
// sent (URI), as which account (Username), whether the person who stored it
// declared it read-only (ReadOnlyMarker in the description), and which
// certificate a target that pins one may present (config.PinMarker lines).
// None of it is secret.
type Meta struct {
	URI      string
	Username string
	ReadOnly bool
	Pins     []string // normalised SHA-256 fingerprints (config.NormalizePin)
}

var (
	reReadOnly = regexp.MustCompile(`(?im)^[ \t]*agent-gate:[ \t]*read-only[ \t]*\r?$`)
	rePin      = regexp.MustCompile(`(?im)^[ \t]*agent-gate:[ \t]*tls-fingerprint[ \t]*[=:]?[ \t]*([0-9a-f:]{64,95})[ \t]*\r?$`)
)

// MetaOf derives the Meta of a resource.
func MetaOf(r Resource) Meta {
	m := Meta{URI: strings.TrimSpace(r.URI), Username: strings.TrimSpace(r.Username), ReadOnly: reReadOnly.MatchString(r.Description)}
	for _, s := range rePin.FindAllStringSubmatch(r.Description, -1) {
		m.Pins = append(m.Pins, config.NormalizePin(s[1]))
	}
	return m
}

// Binding is m in the form config.CheckBinding takes.
func (m Meta) Binding() config.Binding {
	return config.Binding{URI: m.URI, Username: m.Username, ReadOnly: m.ReadOnly, Pins: m.Pins}
}

// Stages of an activation, reported to a Progress.
const (
	StageQueue = "queue" // waiting for another person's activation to finish
	StageOpen  = "open"  // opening the gate's store with the passkey
	StageLogin = "login" // logging in to Passbolt with the OTP
	StageList  = "list"  // listing the resources of the gate's folder
	StageFetch = "fetch" // reading and decrypting the resources (done of total)
)

// Progress receives the stages of an activation as it goes (for the UI). It
// must not block. It never receives anything secret.
type Progress func(stage string, done, total int)

type progressKey struct{}

// WithProgress returns ctx carrying f, which Activate and the Passbolt
// source call as the activation proceeds.
func WithProgress(ctx context.Context, f Progress) context.Context {
	return context.WithValue(ctx, progressKey{}, f)
}

// Report passes a stage to the Progress in ctx, if there is one.
func Report(ctx context.Context, stage string, done, total int) {
	if f, ok := ctx.Value(progressKey{}).(Progress); ok && f != nil {
		f(stage, done, total)
	}
}

type activation struct {
	start time.Time
	ttl   time.Duration
}

func (a activation) end() time.Time { return a.start.Add(a.ttl) }

// Vault holds the shared secrets and the personal activations.
type Vault struct {
	src    Source
	maxTTL time.Duration
	now    func() time.Time

	fetchMu sync.Mutex // serializes Passbolt logins

	mu          sync.Mutex
	secrets     map[string][]byte // "kind:name" → value; nil when nobody is active
	meta        map[string]Meta   // "kind:name" → the resource's metadata; nil with secrets
	activations map[string]activation
	timer       *time.Timer
	// Lock generations: LockAll bumps gen, Lock(oid) bumps personGen[oid]. An
	// activation submitted under older generations is discarded, so a lock
	// always wins over an activation in flight or waiting for its login.
	gen       uint64
	personGen map[string]uint64
	// onWipe runs (under mu) whenever loaded secrets are wiped or replaced.
	onWipe func()
	// onEnd runs (under mu) when the last live activation ended.
	onEnd func()
}

// OnWipe registers f to run whenever the loaded secrets are wiped – the last
// live activation ended (expiry, Lock, LockAll) – or replaced by a reload on
// activation. Everything derived from the secrets (minted tokens) must be
// dropped in f. f runs with the vault's lock held: it must not call the vault
// and must not block. Call it before the vault is used.
func (v *Vault) OnWipe(f func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.onWipe = f
}

// OnEnd registers f to run when the last live activation ended (expiry,
// Lock, LockAll) and the secrets are wiped – not when they are replaced by a
// reload. Like OnWipe, f runs with the vault's lock held: it must not call
// the vault and must not block.
func (v *Vault) OnEnd(f func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.onEnd = f
}

// New returns a vault over src. maxTTL caps every activation (> 0).
func New(src Source, maxTTL time.Duration) *Vault {
	if maxTTL <= 0 {
		panic("vault: maxTTL must be positive")
	}
	return &Vault{src: src, maxTTL: maxTTL, now: time.Now, activations: map[string]activation{}, personGen: map[string]uint64{}}
}

// SetClock replaces the clock (tests of packages built on the vault). Call it
// before the vault is used.
func (v *Vault) SetClock(now func() time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.now = now
}

// Activate fetches the secrets from the Source with otp, (re)loads them and
// records an activation of the person oid for ttl (0 < ttl <= max TTL), replacing that
// person's earlier activation. It returns the number of usable credentials.
// On any error nothing changes – neither the loaded secrets nor anybody's
// activation. If LockAll, or Lock of oid, runs while the activation waits for
// another activation or its own fetch is in flight, the fetched secrets are
// wiped and ErrLockedWhileActivating returned.
func (v *Vault) Activate(ctx context.Context, oid, otp string, ttl time.Duration) (int, error) {
	if v.src == nil {
		return 0, errors.New("this vault has no OTP source: activations open the gate's store with a passkey")
	}
	return v.ActivateWith(ctx, oid, ttl, func(ctx context.Context) (map[string]Resource, error) {
		Report(ctx, StageLogin, 0, 0)
		return v.fetch(ctx, otp)
	})
}

// ActivateWith is Activate with the secrets obtained by fetch instead of the
// Source: the gate passes the opening of its store with the person's
// passkey, followed by Passbolt.Merge where Passbolt is configured. fetch
// reports its own stages and must have proven the person's factor before it
// returns secrets; everything else – one fetch at a time, a lock winning over
// an activation in flight, nothing changed on an error – is as for Activate.
func (v *Vault) ActivateWith(ctx context.Context, oid string, ttl time.Duration, fetch func(context.Context) (map[string]Resource, error)) (int, error) {
	if oid == "" {
		return 0, errors.New("activation without a person")
	}
	if ttl <= 0 || ttl > v.maxTTL {
		return 0, fmt.Errorf("ttl must be positive and at most %s", v.maxTTL)
	}
	// The generations are taken before waiting for another login, so a lock
	// issued while this activation waits in the queue discards it too.
	v.mu.Lock()
	gen, pgen := v.gen, v.personGen[oid]
	v.mu.Unlock()
	if !v.fetchMu.TryLock() {
		Report(ctx, StageQueue, 0, 0)
		v.fetchMu.Lock()
	}
	defer v.fetchMu.Unlock()
	raw, err := fetch(ctx)
	if err != nil {
		return 0, err
	}
	discard := func() {
		for _, r := range raw {
			Wipe(r.Value)
		}
	}
	secrets := map[string][]byte{}
	meta := map[string]Meta{}
	for name, r := range raw {
		kind, key, ok := strings.Cut(name, ":")
		if !ok || key == "" || !Kind(kind).known() || len(r.Value) == 0 {
			Wipe(r.Value)
			continue // not a credential (e.g. "wg:…" kept for humans, the TOTP resource, PassboltRecord)
		}
		secrets[kind+":"+key] = r.Value
		meta[kind+":"+key] = MetaOf(r)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.gen != gen || v.personGen[oid] != pgen {
		discard()
		return 0, ErrLockedWhileActivating
	}
	v.pruneLocked()
	v.wipeSecretsLocked()
	v.secrets, v.meta = secrets, meta
	v.activations[oid] = activation{start: v.now(), ttl: ttl}
	v.scheduleLocked()
	return len(secrets), nil
}

// fetch asks the source for the folder's resources, with their metadata
// where the source provides it.
func (v *Vault) fetch(ctx context.Context, otp string) (map[string]Resource, error) {
	if ms, ok := v.src.(MetaSource); ok {
		return ms.FetchResources(ctx, otp)
	}
	raw, err := v.src.Fetch(ctx, otp)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Resource, len(raw))
	for name, val := range raw {
		out[name] = Resource{Value: val}
	}
	return out, nil
}

// Lock ends the activation of oid. Secrets are wiped if nobody else is active.
func (v *Vault) Lock(oid string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.personGen[oid]++
	delete(v.activations, oid)
	v.pruneLocked()
}

// LockAll ends every activation and wipes the secrets.
func (v *Vault) LockAll() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.gen++
	clear(v.activations)
	v.pruneLocked()
}

// Status reports whether oid has a live activation, and when it started and
// ends (the end for a particular target is start + min(ttl, target TTL)).
func (v *Vault) Status(oid string) (active bool, start, until time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked()
	a, ok := v.activations[oid]
	if !ok {
		return false, time.Time{}, time.Time{}
	}
	return true, a.start, a.end()
}

// Until returns when oid's access to a target with targetTTL ends, and
// whether it is live now. A non-positive targetTTL is never live.
func (v *Vault) Until(oid string, targetTTL time.Duration) (time.Time, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.liveLocked(oid, targetTTL)
}

func (v *Vault) liveLocked(oid string, targetTTL time.Duration) (time.Time, bool) {
	v.pruneLocked()
	a, ok := v.activations[oid]
	if !ok || oid == "" || targetTTL <= 0 || v.secrets == nil {
		return time.Time{}, false
	}
	until := a.start.Add(min(a.ttl, targetTTL))
	return until, v.now().Before(until)
}

// Get returns a copy of a credential for person oid using a target whose TTL
// is targetTTL. It fails with ErrLocked unless oid's activation is live for
// that target. The caller must Wipe the result after use.
func (v *Vault) Get(oid string, targetTTL time.Duration, kind Kind, name string) ([]byte, error) {
	b, _, err := v.GetWithMeta(oid, targetTTL, kind, name)
	return b, err
}

// GetWithMeta is Get that also returns the metadata of the credential's
// Passbolt resource, so the caller can check that the credential may be used
// for the target at hand before using it.
func (v *Vault) GetWithMeta(oid string, targetTTL time.Duration, kind Kind, name string) ([]byte, Meta, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, live := v.liveLocked(oid, targetTTL); !live {
		return nil, Meta{}, ErrLocked
	}
	s, ok := v.secrets[string(kind)+":"+name]
	if !ok {
		return nil, Meta{}, fmt.Errorf("%w: resource %q missing in the gate's secret store", ErrNotFound, string(kind)+":"+name)
	}
	return append([]byte(nil), s...), v.meta[string(kind)+":"+name], nil
}

// Values returns copies of all currently loaded secret values, for masking
// them in output. The caller must Wipe them after use.
func (v *Vault) Values() [][]byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked()
	out := make([][]byte, 0, len(v.secrets))
	for k, s := range v.secrets {
		out = append(out, append([]byte(nil), s...))
		// a token with a username field is also sent as "user:password"
		// (basic, digest): mask that form and its base64 too
		if u := v.meta[k].Username; u != "" && strings.HasPrefix(k, string(KindToken)+":") {
			out = append(out, UserPassword(u, s))
		}
	}
	return out
}

// Loaded reports whether secrets are in memory (for tests and the UI).
func (v *Vault) Loaded() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked()
	return v.secrets != nil
}

// pruneLocked drops ended activations and wipes the secrets when none is
// left. It runs on every access, so an injected clock (or a late timer) never
// leaves anything open past its end.
func (v *Vault) pruneLocked() {
	now := v.now()
	for oid, a := range v.activations {
		if !now.Before(a.end()) {
			delete(v.activations, oid)
		}
	}
	if len(v.activations) == 0 {
		if v.secrets != nil && v.onEnd != nil {
			v.onEnd()
		}
		v.wipeSecretsLocked()
		if v.timer != nil {
			v.timer.Stop()
			v.timer = nil
		}
	}
}

func (v *Vault) wipeSecretsLocked() {
	if v.secrets != nil && v.onWipe != nil {
		v.onWipe()
	}
	for k, s := range v.secrets {
		Wipe(s)
		delete(v.secrets, k)
	}
	v.secrets, v.meta = nil, nil
}

// scheduleLocked arms a timer for the latest activation end, so the secrets
// are wiped even if nobody calls the vault afterwards.
func (v *Vault) scheduleLocked() {
	if v.timer != nil {
		v.timer.Stop()
		v.timer = nil
	}
	var last time.Time
	for _, a := range v.activations {
		if a.end().After(last) {
			last = a.end()
		}
	}
	if last.IsZero() {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(last.Sub(v.now()), func() {
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.timer != t {
			return // replaced by a newer schedule
		}
		v.timer = nil
		v.pruneLocked()
		if len(v.activations) > 0 {
			v.scheduleLocked()
		}
	})
	v.timer = t
}

// Wipe overwrites b with zeros.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// UserPassword returns the "user:password" value basic and digest auth send
// for a token resource: with the resource's username field set, that
// username, a colon and the resource's password (the password may contain
// colons); without it, the password field as it is, which must then hold
// "user:password" itself. A password that already starts with
// "<username>:" is taken as it is too (resources stored the old way with
// the username filled in for reference). The caller wipes both values.
func UserPassword(username string, password []byte) []byte {
	u := strings.TrimSpace(username)
	if u == "" || bytes.HasPrefix(password, []byte(u+":")) {
		return append([]byte(nil), password...)
	}
	out := make([]byte, 0, len(u)+1+len(password))
	out = append(out, u...)
	out = append(out, ':')
	return append(out, password...)
}
