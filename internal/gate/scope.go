package gate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/mint"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// ── scoped unlock (docs/enhancements/0007) ──────────────────────────────────
//
// An activation has a level – read-only or read + write – and loads only the
// person's need set: the ro credential of every target the person sees and,
// at read + write, the rw credential of every target the person may write,
// except where the target's writes are approved with a passkey (approval
// loads that key itself, for that one request – jit). The vault serves a
// credential to a person only for a (credential, target) pair of their own
// need set. Writes – approving, executing, and put_file's reading of the
// destination at submission – need read + write.

// Level is how far an activation reaches.
type Level = vault.Level

const (
	LevelRO = vault.LevelRO // UNLOCK – READ ONLY
	LevelRW = vault.LevelRW // UNLOCK – READ + WRITE
)

// credentialName is the vault name of an access's credential, with the kind
// derived as everywhere else: ssh targets use "ssh:" (auth = "password":
// "ssh-password:"), minted accesses "key:", other http accesses "token:".
func credentialName(t config.Target, a *config.Access) (vault.Kind, string) {
	switch {
	case t.Kind == "ssh" && a.Auth == config.AuthPassword:
		return vault.KindSSHPassword, a.Credential
	case t.Kind == "ssh":
		return vault.KindSSH, a.Credential
	case a.Minted():
		return vault.KindKey, a.Credential
	}
	return vault.KindToken, a.Credential
}

func fullName(kind vault.Kind, name string) string { return string(kind) + ":" + name }

// jitWrite reports whether t's rw credential is loaded by the approval
// gesture of each request instead of with the activation (0007 §3.3): the
// target requires a passkey at approval and accepts no put_file – put_file
// reads the destination with the rw key when a request is submitted, before
// any gesture (0007 D4).
func jitWrite(t config.Target) bool { return t.RW != nil && t.PasskeyAtApproval() && t.Put == nil }

// needSet is what an activation of p at level may load, from the policy in
// effect (the caller has verified it). Targets that p does not see, or no
// longer may use as the side says, contribute nothing.
func (g *Gate) needSet(p access.Principal, level Level) vault.Need {
	need := vault.Need{}
	cfg := g.conf()
	for _, name := range g.access.VisibleTargets(p) {
		t, ok := cfg.Targets[name]
		if !ok || g.access.Check(p, name, access.RO) != nil {
			continue
		}
		ttl := cfg.TargetTTL(name)
		if t.RO != nil && t.RO.Credential != "" {
			need.Add(fullName(credentialName(t, t.RO)), name, ttl)
		}
		// A gate without its store (a test seam) cannot load at approval: there
		// the write key comes with the activation.
		if level == LevelRW && t.RW != nil && t.RW.Credential != "" && (!jitWrite(t) || g.lv == nil) && g.access.Check(p, name, access.RW) == nil {
			need.Add(fullName(credentialName(t, t.RW)), name, ttl)
		}
	}
	return need
}

// dropStalePairs narrows every live activation after the definitions of the
// changed targets were replaced by next's: a (credential, target) pair that
// the target in next no longer loads with an activation – the target is
// gone, its credential renamed, or its write key is now loaded by the
// approval (approval_passkey = "required" without put_file, 0007 §3.3) – is
// dropped, and a name nobody needs any more is wiped at once. A policy change
// never adds anything (the person unlocks again for that).
func (g *Gate) dropStalePairs(changed []string, next *config.Config) {
	if len(changed) == 0 {
		return
	}
	allowed := map[string][]string{} // target → names an activation may hold for it
	for _, name := range changed {
		t, ok := next.Targets[name]
		if !ok {
			allowed[name] = nil
			continue
		}
		var names []string
		if t.RO != nil && t.RO.Credential != "" {
			names = append(names, fullName(credentialName(t, t.RO)))
		}
		if t.RW != nil && t.RW.Credential != "" && (!jitWrite(t) || g.lv == nil) {
			names = append(names, fullName(credentialName(t, t.RW)))
		}
		allowed[name] = names
	}
	g.vault.Drop(func(_, name, target string) bool {
		names, ok := allowed[target]
		return ok && !slices.Contains(names, name)
	})
}

// ErrReadOnly marks the refusal of a write because the person's access
// is unlocked read-only (errors.Is).
var ErrReadOnly = errors.New("the activation is read-only")

// errWriteLevel: a write on target needs the read + write level; the agent
// sees this (a put_file submission, a step of a request).
func (g *Gate) errWriteLevel(target string) *Error {
	where := "the agent-gate UI"
	if g.UIURL != "" {
		where += " (" + g.UIURL + ")"
	}
	return &Error{Code: CodeLocked, err: ErrReadOnly, Msg: clipText(fmt.Sprintf(
		"your human's access is unlocked read-only, so nothing can be written to target %q. Ask them to unlock for writing (UNLOCK – READ + WRITE) in %s and to tell you when it is done, then try again; never ask for the OTP", target, where), maxAuditText)}
}

// ReadOnlyError is errWriteLevel for the person in the UI (exported for the
// UI's test fakes; errors.Is(err, ErrReadOnly)).
func ReadOnlyError() *Error {
	return &Error{Code: CodeLocked, err: ErrReadOnly, Msg: "your access is unlocked read-only – unlock for writing (UNLOCK – READ + WRITE), then approve"}
}

// errNotLoaded: the credential is not in the person's own need set for the
// target (rights or the policy changed since the unlock, or the unlock is
// read-only or without Passbolt).
func (g *Gate) errNotLoaded(target string) *Error {
	where := "the agent-gate UI"
	if g.UIURL != "" {
		where += " (" + g.UIURL + ")"
	}
	return errf(CodeLocked, "the credential of target %q is not loaded for your human's unlock: their rights or the policy changed since they unlocked, or they unlocked read-only or without Passbolt. Ask them to unlock again in %s (for writing, if this is a write; with Passbolt, if the credential is kept there) and to tell you when it is done, then try again; never ask for the OTP", target, where).seeTarget(target)
}

// WriteLevel reports whether p's live activation has the read + write
// level (false without one).
func (g *Gate) WriteLevel(p access.Principal) bool { return g.vault.Level(p.OID) == LevelRW }

// ReadOnlyNote is the note an agent gets with a write request it submitted
// while its human is unlocked read-only ("" otherwise): the request can be
// approved only after they unlock for writing.
func (g *Gate) ReadOnlyNote(p access.Principal) string {
	if g.vault.Level(p.OID) != LevelRO {
		return ""
	}
	return "Your human's access is unlocked read-only: before they can approve this request they must unlock for writing (UNLOCK – READ + WRITE) in the agent-gate UI. Tell them so with the url; never ask for the OTP."
}

// Downgrade drops p's live activation to read-only (0007 §3.1): what only
// read + write needed is wiped at once, and the write keys of p's running
// requests with it (their next step stops). It needs no gesture – dropping
// keys needs no secret; going back to read + write is a new unlock.
func (g *Gate) Downgrade(ctx context.Context, p access.Principal) error {
	if !access.MaySignIn(p) {
		g.denied(ctx, p, "downgrade", "", "", CodeForbidden)
		return errSignIn()
	}
	if err := g.vault.Downgrade(p.OID, g.needSet(p, LevelRO)); err != nil {
		return errf(CodeLocked, "your access is not active")
	}
	g.wipeHolders(func(h *reqHolder) bool { return h.oid == p.OID })
	g.record(ctx, p, audit.Event{Type: audit.TypeLock, Message: "back to read-only: the write keys were dropped"})
	return nil
}

// ── request-scoped write keys (0007 §3.3) ───────────────────────────────────

// reqHolder holds the write keys an approval gesture loaded for one request
// (jit): owned by the request's execution, used through its leases, masked
// while they exist, wiped when the request ends – or earlier by a lock, Lock
// all or a downgrade. Tokens minted from such a key live in the holder's own
// cache, never in the gate's.
type reqHolder struct {
	oid     string
	request string
	targets []string // the request's targets (closing one of them wipes the holder)

	mu      sync.Mutex
	secrets map[string][]byte     // "kind:name" → value
	meta    map[string]vault.Meta // "kind:name" → metadata of the record
	target  map[string]string     // "kind:name" → the target it was loaded for
	mint    *mint.Cache           // tokens minted here (nil until the first)
	minted  []string              // minter keys used with mint (for masking)
	wiped   bool
	// until is when the person's access to the first of the request's
	// targets ends (zero: not set); past it the holder is wiped – by timer,
	// and on the next use with the gate's clock (now).
	until time.Time
	now   func() time.Time
	timer *time.Timer
}

// newHolder is an empty holder for request r of p.
func newHolder(p access.Principal, r interface{ Targets() []string }, request string) *reqHolder {
	return &reqHolder{oid: p.OID, request: request, targets: slices.Clone(r.Targets()),
		secrets: map[string][]byte{}, meta: map[string]vault.Meta{}, target: map[string]string{}}
}

// expireAt makes the holder end at until (the end of the person's access to
// the request's targets): a timer wipes it then, and every use after it
// (by now) finds it wiped.
func (h *reqHolder) expireAt(until time.Time, now func() time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.until, h.now = until, now
	if h.wiped {
		return
	}
	d := until.Sub(now())
	if d <= 0 {
		d = 0
	}
	h.timer = time.AfterFunc(d, h.wipe)
}

// expiredLocked wipes the holder if its time is over; it reports whether
// the holder is wiped. Hold h.mu.
func (h *reqHolder) expiredLocked() bool {
	if !h.wiped && h.now != nil && !h.until.IsZero() && !h.now().Before(h.until) {
		h.wipeLocked()
	}
	return h.wiped
}

// serves reports whether the holder belongs to a request on target.
func (h *reqHolder) serves(target string) bool { return slices.Contains(h.targets, target) }

// get returns a copy of name's value for target; ok is false if the holder
// does not have it for that target, and err ErrLocked once it was wiped.
func (h *reqHolder) get(target, name string) (val []byte, meta vault.Meta, ok bool, err error) {
	if h == nil {
		return nil, vault.Meta{}, false, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.target[name] != target {
		return nil, vault.Meta{}, false, nil
	}
	if h.expiredLocked() {
		return nil, vault.Meta{}, true, vault.ErrLocked
	}
	return append([]byte(nil), h.secrets[name]...), h.meta[name], true, nil
}

// has reports whether the holder carries name for target (wiped or not).
func (h *reqHolder) has(target, name string) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.target[name] == target
}

// mintCache is the holder's own token cache (created on first use);
// minterKey is the key of the minter about to use it.
func (h *reqHolder) mintCache(minterKey string) *mint.Cache {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !slices.Contains(h.minted, minterKey) {
		h.minted = append(h.minted, minterKey)
	}
	if h.expiredLocked() {
		c := mint.NewCache(mint.CacheOptions{})
		c.Close() // every mint answers mint.ErrWiped
		return c
	}
	if h.mint == nil {
		h.mint = mint.NewCache(mint.CacheOptions{})
	}
	return h.mint
}

// values returns copies of the holder's secrets and tokens, for masking.
func (h *reqHolder) values() [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.expiredLocked() {
		return nil
	}
	var out [][]byte
	for name, s := range h.secrets {
		out = append(out, append([]byte(nil), s...))
		if u := h.meta[name].Username; u != "" && strings.HasPrefix(name, string(vault.KindToken)+":") {
			out = append(out, vault.UserPassword(u, s))
		}
	}
	if h.mint != nil {
		out = append(out, h.mint.Values(h.minted...)...)
	}
	return out
}

// wipe zeroes everything the holder has; further gets answer ErrLocked. It
// may run under the vault's lock (vault.OnShrink), so it does not wait for
// the mints in flight: their tokens are refused by the wipe (mint.ErrWiped),
// and the cache is closed in the background; a later mintCache gets a closed
// one.
func (h *reqHolder) wipe() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.wipeLocked()
}

func (h *reqHolder) wipeLocked() {
	h.wiped = true
	for k, s := range h.secrets {
		vault.Wipe(s)
		delete(h.secrets, k)
	}
	if h.timer != nil {
		h.timer.Stop()
	}
	if c := h.mint; c != nil {
		h.mint = nil
		c.Wipe()
		go c.Close()
	}
}

// holders are the request-scoped holders of running requests.
type holders struct {
	mu sync.Mutex
	m  map[string]*reqHolder // request id → holder
}

func (g *Gate) addHolder(h *reqHolder) {
	g.hold.mu.Lock()
	defer g.hold.mu.Unlock()
	if g.hold.m == nil {
		g.hold.m = map[string]*reqHolder{}
	}
	g.hold.m[h.request] = h
}

// dropHolder wipes and forgets the holder of request id (the request ended).
func (g *Gate) dropHolder(id string) {
	g.hold.mu.Lock()
	h := g.hold.m[id]
	delete(g.hold.m, id)
	g.hold.mu.Unlock()
	if h != nil {
		h.wipe()
	}
}

// wipeHolders wipes the holders match selects (they stay registered until
// their request ends, so its next step finds them wiped).
func (g *Gate) wipeHolders(match func(*reqHolder) bool) {
	g.hold.mu.Lock()
	var hs []*reqHolder
	for _, h := range g.hold.m {
		if match(h) {
			hs = append(hs, h)
		}
	}
	g.hold.mu.Unlock()
	for _, h := range hs {
		h.wipe()
	}
}

// holderValues returns copies of every running request's write keys and
// tokens, for masking.
func (g *Gate) holderValues() [][]byte {
	g.hold.mu.Lock()
	hs := make([]*reqHolder, 0, len(g.hold.m))
	for _, h := range g.hold.m {
		hs = append(hs, h)
	}
	g.hold.mu.Unlock()
	var out [][]byte
	for _, h := range hs {
		out = append(out, h.values()...)
	}
	return out
}

// jitNeeds lists the write keys approving r would have to load for p: the
// rw credential of each target of r that loads it per request (jitWrite) and
// that p's activation does not already serve (a credential the target's ro
// side shares is loaded with the activation – 0007 D3).
func (g *Gate) jitNeeds(p access.Principal, r interface{ Targets() []string }) []jitKey {
	if g.lv == nil {
		return nil // loaded with the activation (needSet)
	}
	var out []jitKey
	cfg := g.conf()
	for _, name := range r.Targets() {
		t, ok := cfg.Targets[name]
		if !ok || !jitWrite(t) {
			continue
		}
		kind, cred := credentialName(t, t.RW)
		if g.vault.Serves(p.OID, name, kind, cred) {
			continue
		}
		k := jitKey{target: name, name: fullName(kind, cred)}
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	return out
}

// jitKey is one write key an approval loads: its vault name and the target.
type jitKey struct{ target, name string }

// wipeToken drops the token the holder's cache has for a minter key (the
// target answered 401 to it).
func (h *reqHolder) wipeToken(key string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	c := h.mint
	h.mu.Unlock()
	if c != nil {
		c.WipeKey(key)
	}
}
