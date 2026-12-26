// Package vault keeps the gate's credentials in memory while a person's
// activation needs them.
//
// Since 0006 §5.5 a person activates with their passkey: it opens the gate's
// own store (internal/vault/local), and – where Passbolt is configured – an
// OTP of the gate's Passbolt account then loads from the Passbolt folder too,
// with the account key taken from the store (Passbolt.Merge).
//
// Since 0007 an activation is scoped: it has a level (read-only or read +
// write) and a need set – the (credential, target) pairs the person may use
// at that level, computed by the gate from the verified policy – and only
// the records in the need set are opened and loaded. The vault holds the
// union of the live activations' loads, per name. Get serves a credential to
// a person only from that person's own need set, for that target – never
// because a colleague's activation loaded the same name – and only while the
// person's activation is live for the target. That is the only way to obtain
// a secret. A name is wiped as soon as no live activation can use it any more
// (an activation ends, is narrowed or replaced, or the person's time for the
// targets that need it is over), not only when the last activation ends.
//
// Secrets are never written to disk. Callers receive copies and must Wipe
// them after use.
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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/config"
)

// Kind of a credential, taken from the record's (or Passbolt resource's)
// name prefix.
type Kind string

const (
	KindSSH Kind = "ssh" // "ssh:<name>"   – OpenSSH private key
	// KindSSHPassword is "ssh-password:<name>" – the password of an ssh
	// account (auth = "password"). A kind of its own, so that changing a
	// target's auth never sends a private key as a password.
	KindSSHPassword Kind = "ssh-password"
	KindToken       Kind = "token" // "token:<name>" – HTTP token or "user:password"
	// KindKey is "key:<name>" – PEM private key material from which the gate
	// mints short-lived tokens (internal/mint): an RSA private key plus its
	// certificate for an Entra service principal, or a GitHub App's private
	// key. Resources of any other kind are ignored.
	KindKey Kind = "key"
)

// known reports whether k is a kind the gate uses.
func (k Kind) known() bool {
	return k == KindSSH || k == KindSSHPassword || k == KindToken || k == KindKey
}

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
	// ErrNotLoaded: the credential is not in the person's own need set for
	// the target – rights or the policy changed since the unlock, or the
	// unlock is read-only (0007 §3.2). Distinct from ErrNotFound: the person
	// needs it, the sources did not hold it at the unlock.
	ErrNotLoaded = errors.New("credential not loaded for this activation")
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

// ReadOnlyMarker, on a line of its own in a resource's description, notes
// that the account or token cannot write. Matched case-insensitively, also
// with blanks around it and after the colon; within other text of a line
// (e.g. "not agent-gate:read-only") it does not count. It is a label for
// people (the Secrets page, the audit): no use of the credential depends on
// it (0006 §12.7).
const ReadOnlyMarker = "agent-gate:read-only"

// PinMarker starts the line in a resource's description that notes the
// certificate the credential's server presents ("agent-gate:tls-fingerprint
// <sha-256 hex>"). Like ReadOnlyMarker it is a label only: a target's
// tls_fingerprint, in the sealed policy, is what verifies the certificate.
const PinMarker = "agent-gate:tls-fingerprint"

// Meta is what a credential's record says about its use: where it may be
// sent (URI) and as which account (Username), which the gate checks
// (config.CheckBinding), and the labels of its description – read-only
// (ReadOnlyMarker) and a noted certificate (PinMarker lines) – which it only
// shows. None of it is secret.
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
	return config.Binding{URI: m.URI, Username: m.Username}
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

// Level is how far an activation reaches (0007 §3.1).
type Level int

const (
	// LevelNone: no live activation (what Level reports for nobody).
	LevelNone Level = iota
	// LevelRO: the person reads; no rw credential is loaded for them and no
	// write of theirs can be approved.
	LevelRO
	// LevelRW: reads, and writes can be approved.
	LevelRW
)

func (l Level) String() string {
	switch l {
	case LevelRO:
		return "read-only"
	case LevelRW:
		return "read + write"
	}
	return "none"
}

// Need is what one activation may use (0007 §3.2): credential name
// ("kind:name") → the targets that use it → each target's TTL. A credential
// is served to the person only for a target it lists.
type Need map[string]map[string]time.Duration

// Add records that target (with its TTL) needs the credential name.
func (n Need) Add(name, target string, ttl time.Duration) {
	m := n[name]
	if m == nil {
		m = map[string]time.Duration{}
		n[name] = m
	}
	m[target] = max(m[target], ttl)
}

// Wants reports whether any target needs name.
func (n Need) Wants(name string) bool { return len(n[name]) > 0 }

// For reports whether target needs name, and that target's TTL.
func (n Need) For(name, target string) (time.Duration, bool) {
	ttl, ok := n[name][target]
	return ttl, ok
}

// Names returns the needed names, sorted.
func (n Need) Names() []string {
	out := make([]string, 0, len(n))
	for name, m := range n {
		if len(m) > 0 {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// intersect is the (name, target) pairs in both n and o, with n's TTLs.
func (n Need) intersect(o Need) Need {
	out := Need{}
	for name, m := range n {
		for target, ttl := range m {
			if _, ok := o.For(name, target); ok {
				out.Add(name, target, ttl)
			}
		}
	}
	return out
}

// Grant is what an activation's fetch hands to the vault: the level, the
// person's need set and the records that were opened for it. Records not in
// the need set (and anything that is not a credential) are wiped and never
// loaded.
type Grant struct {
	Level   Level
	Need    Need
	Records map[string]Resource
}

type activation struct {
	start time.Time
	ttl   time.Duration
	level Level
	need  Need
	// has: the names this activation's own unlock loaded (need ∩ what the
	// sources held). A name in need but not in has was missing at the
	// unlock: it is not served from a colleague's load either.
	has map[string]bool
}

func (a activation) end() time.Time { return a.start.Add(a.ttl) }

// nameEnd is when a's use of name ends: the latest end among the targets
// that need it (zero if a does not hold it).
func (a activation) nameEnd(name string) time.Time {
	if !a.has[name] {
		return time.Time{}
	}
	var last time.Time
	for _, ttl := range a.need[name] {
		if e := a.start.Add(min(a.ttl, ttl)); e.After(last) {
			last = e
		}
	}
	return last
}

// pairEnded reports whether the time of one of a's loaded (credential,
// target) pairs ended in (after, now].
func (a activation) pairEnded(after, now time.Time) bool {
	for name := range a.has {
		for _, ttl := range a.need[name] {
			if e := a.start.Add(min(a.ttl, ttl)); e.After(after) && !e.After(now) {
				return true
			}
		}
	}
	return false
}

// Vault holds the loaded secrets and the personal activations.
type Vault struct {
	src    Source
	maxTTL time.Duration
	now    func() time.Time

	fetchMu sync.Mutex // serializes unlocks (one store opening / Passbolt login at a time)

	mu sync.Mutex
	// secrets is the union of what the live activations loaded: "kind:name"
	// → value. nil when nobody is active; a name no live activation needs
	// any more is wiped at once (collectLocked).
	secrets     map[string][]byte
	meta        map[string]Meta // "kind:name" → the record's metadata; nil with secrets
	activations map[string]activation
	timer       *time.Timer
	// Lock generations: LockAll bumps gen, Lock(oid) bumps personGen[oid]. An
	// activation submitted under older generations is discarded, so a lock
	// always wins over an activation in flight or waiting for its login.
	gen       uint64
	personGen map[string]uint64
	// onWipe runs (under mu) whenever loaded secrets are wiped or replaced.
	onWipe func(names []string)
	// onEnd runs (under mu) when the last live activation ended.
	onEnd func()
	// onShrink runs (under mu) whenever a person's reach shrank (OnShrink).
	onShrink func(oid string, writeEnds bool)
	// lastPrune is when pruneLocked last ran: a (credential, target) pair
	// whose end falls after it and not after now ended in between.
	lastPrune time.Time
}

// OnWipe registers f to run whenever loaded secrets are wiped – no live
// activation needs them any more (an end, a lock, a narrowing) – or replaced
// by a fresh load of the same name; names are the names concerned.
// Everything derived from them (minted tokens) must be dropped in f. f runs
// with the vault's lock held: it must not call the vault and must not block.
// Call it before the vault is used.
func (v *Vault) OnWipe(f func(names []string)) {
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

// OnShrink registers f to run whenever what a person may use shrank, even
// where no loaded name is wiped (another activation still needs it): the
// person's activation ended (expiry, Lock, LockAll), was narrowed
// (Downgrade, Drop) or replaced by a new one, or the time of one of its
// (credential, target) pairs is over. writeEnds is true when the person's
// read + write reach ended with it: the activation ended, or went to
// read-only (Downgrade, an unlock at read-only replacing one at read +
// write). Everything derived from what the person could use – minted
// tokens, the write keys of their running requests – must be dropped in f.
// Like OnWipe, f runs with the vault's lock held: it must not call the vault
// and must not block. Call it before the vault is used.
func (v *Vault) OnShrink(f func(oid string, writeEnds bool)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.onShrink = f
}

func (v *Vault) shrinkLocked(oid string, writeEnds bool) {
	if v.onShrink != nil {
		v.onShrink(oid, writeEnds)
	}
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

// Activate fetches the secrets from the Source with otp and activates the
// person oid for ttl (0 < ttl <= max TTL) at level with the need set need,
// replacing that person's earlier activation; only what need names is
// loaded. It returns the number of credentials loaded for the person. On any
// error nothing changes – neither the loaded secrets nor anybody's
// activation. If LockAll, or Lock of oid, runs while the activation waits for
// another activation or its own fetch is in flight, the fetched secrets are
// wiped and ErrLockedWhileActivating returned.
func (v *Vault) Activate(ctx context.Context, oid, otp string, ttl time.Duration, level Level, need Need) (int, error) {
	if v.src == nil {
		return 0, errors.New("this vault has no OTP source: activations open the gate's store with a passkey")
	}
	return v.ActivateWith(ctx, oid, ttl, func(ctx context.Context) (*Grant, error) {
		Report(ctx, StageLogin, 0, 0)
		raw, err := v.fetch(ctx, otp)
		if err != nil {
			return nil, err
		}
		return &Grant{Level: level, Need: need, Records: raw}, nil
	})
}

// ActivateWith is Activate with the grant obtained by fetch instead of the
// Source: the gate passes the opening of its store with the person's
// passkey, followed by Passbolt.Merge where Passbolt is configured, and the
// need set it computed from the verified policy. fetch reports its own
// stages and must have proven the person's factor before it returns secrets;
// everything else – one fetch at a time, a lock winning over an activation
// in flight, nothing changed on an error – is as for Activate.
//
// The person's earlier activation is replaced, not merged: names only it
// needed are wiped at once (an activation at a lower level or with fewer
// rights narrows what is loaded). Names other live activations need stay;
// a name this activation loaded again is refreshed with the new value.
func (v *Vault) ActivateWith(ctx context.Context, oid string, ttl time.Duration, fetch func(context.Context) (*Grant, error)) (int, error) {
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
	g, err := fetch(ctx)
	if err != nil {
		return 0, err
	}
	if g == nil || (g.Level != LevelRO && g.Level != LevelRW) {
		if g != nil {
			wipeResources(g.Records)
		}
		return 0, errors.New("activation without a level")
	}
	need := g.Need
	if need == nil {
		need = Need{}
	}
	kept := map[string]Resource{}
	for name, r := range g.Records {
		kind, key, ok := strings.Cut(name, ":")
		if !ok || key == "" || !Kind(kind).known() || len(r.Value) == 0 || !need.Wants(name) {
			// not a credential (e.g. "wg:…" kept for humans, the TOTP
			// resource, PassboltRecord), or not one this person needs
			Wipe(r.Value)
			continue
		}
		kept[name] = r
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.gen != gen || v.personGen[oid] != pgen {
		wipeResources(kept)
		return 0, ErrLockedWhileActivating
	}
	v.pruneLocked()
	if old, ok := v.activations[oid]; ok {
		// replaced: whatever was derived from the old reach goes
		v.shrinkLocked(oid, old.level == LevelRW && g.Level != LevelRW)
	}
	if v.secrets == nil {
		v.secrets, v.meta = map[string][]byte{}, map[string]Meta{}
	}
	var touched []string
	has := make(map[string]bool, len(kept))
	for name, r := range kept {
		if old, ok := v.secrets[name]; ok {
			Wipe(old)
			touched = append(touched, name)
		}
		v.secrets[name] = r.Value
		v.meta[name] = MetaOf(r)
		has[name] = true
	}
	v.activations[oid] = activation{start: v.now(), ttl: ttl, level: g.Level, need: need, has: has}
	v.collectLocked(touched)
	v.scheduleLocked()
	return len(kept), nil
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

// Lock ends the activation of oid. What only it needed is wiped at once;
// everything is wiped if nobody else is active.
func (v *Vault) Lock(oid string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.personGen[oid]++
	if _, ok := v.activations[oid]; ok {
		delete(v.activations, oid)
		v.shrinkLocked(oid, true)
	}
	v.pruneLocked()
	v.scheduleLocked()
}

// LockAll ends every activation and wipes the secrets.
func (v *Vault) LockAll() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.gen++
	for oid := range v.activations {
		delete(v.activations, oid)
		v.shrinkLocked(oid, true)
	}
	v.pruneLocked()
}

// Downgrade narrows oid's live activation to read-only (0007 §3.1): its level
// becomes LevelRO and its need set what is in both the current one and need
// (the read-only need set the caller computed); every name no live
// activation needs any more is wiped at once. It needs no secret and opens
// nothing. ErrLocked if oid has no live activation.
//
// An activation of oid in flight (its fetch running, or waiting for another
// one) is discarded when it completes (ErrLockedWhileActivating), as for
// Lock: it was started before the person went back to read-only and must not
// bring the write keys back.
func (v *Vault) Downgrade(oid string, need Need) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.personGen[oid]++
	v.pruneLocked()
	a, ok := v.activations[oid]
	if !ok {
		return ErrLocked
	}
	pairs := func(n Need) (c int) {
		for _, targets := range n {
			c += len(targets)
		}
		return c
	}
	// a Downgrade that narrows nothing (already read-only, the same need
	// set) is no shrink: it must not make the gate wipe what others use
	shrank, before := a.level == LevelRW, pairs(a.need)
	a.level = LevelRO
	a.need = a.need.intersect(need)
	shrank = shrank || pairs(a.need) != before
	has := map[string]bool{}
	for name := range a.has {
		if a.need.Wants(name) {
			has[name] = true
		}
	}
	a.has = has
	v.activations[oid] = a
	if shrank {
		v.shrinkLocked(oid, true)
	}
	v.collectLocked(nil)
	v.scheduleLocked()
	return nil
}

// Drop removes from every live activation the (credential, target) pairs
// drop selects – the gate's answer to a policy change after which a target
// no longer uses a credential that way (0007 §3.2) – and wipes at once every
// name no live activation needs any more. It never adds anything. drop runs
// with the vault's lock held: it must not call the vault.
func (v *Vault) Drop(drop func(oid, name, target string) bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked()
	for oid, a := range v.activations {
		need, changed := Need{}, false
		for name, m := range a.need {
			for target, ttl := range m {
				if drop(oid, name, target) {
					changed = true
					continue
				}
				need.Add(name, target, ttl)
			}
		}
		if !changed {
			continue
		}
		has := map[string]bool{}
		for name := range a.has {
			if need.Wants(name) {
				has[name] = true
			}
		}
		a.need, a.has = need, has
		v.activations[oid] = a
		v.shrinkLocked(oid, false)
	}
	v.collectLocked(nil)
	v.scheduleLocked()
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

// Level is the level of oid's live activation (LevelNone without one).
func (v *Vault) Level(oid string) Level {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked()
	return v.activations[oid].level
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

// Serves reports whether oid's live activation has the credential for
// target (in its need set and loaded by its unlock) – what Get would hand
// out, without the value.
func (v *Vault) Serves(oid, target string, kind Kind, name string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked()
	a, ok := v.activations[oid]
	key := string(kind) + ":" + name
	if !ok || !a.has[key] {
		return false
	}
	_, ok = a.need.For(key, target)
	return ok
}

// Get returns a copy of a credential for person oid using target, whose TTL
// is targetTTL. It fails with ErrLocked unless oid's activation is live for
// that target, and with ErrNotLoaded unless oid's own need set has the
// credential for that target. The caller must Wipe the result after use.
func (v *Vault) Get(oid, target string, targetTTL time.Duration, kind Kind, name string) ([]byte, error) {
	b, _, err := v.GetWithMeta(oid, target, targetTTL, kind, name)
	return b, err
}

// GetWithMeta is Get that also returns the metadata of the credential's
// record, so the caller can check that the credential may be used for the
// target at hand before using it.
//
// A credential is served to oid only from oid's own activation: it must be
// in oid's need set for target (ErrNotLoaded otherwise – never because a
// colleague's activation loaded the same name), loaded by oid's own unlock
// (ErrNotFound if the sources did not hold it then), and oid's use of it for
// target must not have ended.
func (v *Vault) GetWithMeta(oid, target string, targetTTL time.Duration, kind Kind, name string) ([]byte, Meta, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, meta, err := v.lookupLocked(oid, target, targetTTL, kind, name)
	if err != nil {
		return nil, Meta{}, err
	}
	return append([]byte(nil), s...), meta, nil
}

// Check is GetWithMeta without the secret: whether it would be served, its
// record's metadata and its length in bytes.
func (v *Vault) Check(oid, target string, targetTTL time.Duration, kind Kind, name string) (Meta, int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, meta, err := v.lookupLocked(oid, target, targetTTL, kind, name)
	return meta, len(s), err
}

// lookupLocked returns the vault's own copy of the secret: it must not leave
// the lock.
func (v *Vault) lookupLocked(oid, target string, targetTTL time.Duration, kind Kind, name string) ([]byte, Meta, error) {
	if _, live := v.liveLocked(oid, targetTTL); !live {
		return nil, Meta{}, ErrLocked
	}
	a := v.activations[oid]
	key := string(kind) + ":" + name
	needTTL, ok := a.need.For(key, target)
	if !ok {
		return nil, Meta{}, fmt.Errorf("%w: %q for target %q (%s unlock)", ErrNotLoaded, key, target, a.level)
	}
	if !v.now().Before(a.start.Add(min(a.ttl, needTTL, targetTTL))) {
		return nil, Meta{}, ErrLocked
	}
	s, loaded := v.secrets[key]
	if !a.has[key] || !loaded {
		return nil, Meta{}, fmt.Errorf("%w: resource %q missing in the gate's secret store", ErrNotFound, key)
	}
	return s, v.meta[key], nil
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

// Loaded reports whether anybody is active (secrets may be in memory).
func (v *Vault) Loaded() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked()
	return v.secrets != nil
}

// LoadedNames returns the names currently in memory, sorted (tests, the UI).
func (v *Vault) LoadedNames() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.pruneLocked()
	out := make([]string, 0, len(v.secrets))
	for k := range v.secrets {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// pruneLocked drops ended activations, wipes every name no live activation
// needs any more, and wipes everything when no activation is left. It runs
// on every access, so an injected clock (or a late timer) never leaves
// anything open past its end.
func (v *Vault) pruneLocked() {
	now := v.now()
	last := v.lastPrune
	v.lastPrune = now
	for oid, a := range v.activations {
		if !now.Before(a.end()) {
			delete(v.activations, oid)
			v.shrinkLocked(oid, true)
			continue
		}
		if a.pairEnded(last, now) {
			v.shrinkLocked(oid, false)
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
		return
	}
	v.collectLocked(nil)
}

// collectLocked wipes every loaded name that no live activation can still
// use (0007 §3.2: per-credential lifetime) and calls onWipe once with those
// and the names in replaced (refreshed by an activation), if any.
func (v *Vault) collectLocked(replaced []string) {
	now := v.now()
	alive := map[string]bool{}
	for _, a := range v.activations {
		for name := range a.has {
			if now.Before(a.nameEnd(name)) {
				alive[name] = true
			}
		}
	}
	names := slices.Clone(replaced)
	for name, s := range v.secrets {
		if !alive[name] {
			Wipe(s)
			delete(v.secrets, name)
			delete(v.meta, name)
			names = append(names, name)
		}
	}
	if len(names) > 0 && v.onWipe != nil {
		slices.Sort(names)
		v.onWipe(slices.Compact(names))
	}
}

func (v *Vault) wipeSecretsLocked() {
	if len(v.secrets) > 0 && v.onWipe != nil {
		names := make([]string, 0, len(v.secrets))
		for k := range v.secrets {
			names = append(names, k)
		}
		slices.Sort(names)
		v.onWipe(names)
	}
	for k, s := range v.secrets {
		Wipe(s)
		delete(v.secrets, k)
	}
	v.secrets, v.meta = nil, nil
}

// scheduleLocked arms a timer for the next moment something ends – an
// activation, or a person's use of one credential – so the secrets are
// wiped on time even if nobody calls the vault afterwards.
func (v *Vault) scheduleLocked() {
	if v.timer != nil {
		v.timer.Stop()
		v.timer = nil
	}
	now := v.now()
	var next time.Time
	consider := func(t time.Time) {
		if t.After(now) && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	for _, a := range v.activations {
		consider(a.end())
		for name := range a.has {
			for _, ttl := range a.need[name] {
				consider(a.start.Add(min(a.ttl, ttl))) // every pair's end (OnShrink), the name's last among them
			}
		}
	}
	if next.IsZero() {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(next.Sub(now), func() {
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.timer != t {
			return // replaced by a newer schedule
		}
		v.timer = nil
		v.pruneLocked()
		v.scheduleLocked()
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
