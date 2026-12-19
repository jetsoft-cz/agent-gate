package gate

// Minted credentials (G3): an http access with auth = entra-client-credentials
// or github-app is authenticated by a short-lived token that the gate mints
// from a long-lived PEM key in the vault ("key:<credential>").
//
// The token is obtained only on the path every credential takes: admit (sign-
// in → authorization → the person's live activation) → lease → vault.Get,
// which re-checks the activation. Only then is the cache asked; a token is
// served from the cache only to a caller that has just passed the same path.
// The long-lived key is wiped right after the cache has copied it (if a mint
// starts); the token is wiped after the target call.
//
// Tokens live only in one process-wide mint.Cache. It is wiped whenever the
// vault wipes or replaces a key: record (vault.OnWipe: nobody needs it any
// more – an expiry, a Lock, LockAll, a narrower unlock –, or a reload on
// activation), and whenever what any person may use shrinks, even where the
// key: record stays loaded for somebody else (vault.OnShrink: an activation
// ends, is narrowed by Downgrade or a policy change, or replaced, or one of
// its (credential, target) pairs runs out of time) – so a write-scoped token
// minted from a key the ro side shares does not outlive the read + write
// reach it was minted for. A write key that an approval gesture loaded for
// one request (0007 §3.3), and the rw side of every passkey target, mint
// into that request's own cache instead, which is wiped with the request;
// their tokens never reach the process-wide cache. The cache
// generation is taken before the key is read from the vault, so a mint for a
// key read before a wipe is refused (mint.ErrWiped), and a mint in flight
// during a wipe never repopulates the cache. A refused call reads its key
// again and mints again (mintTries): the vault refuses the key if the
// caller's own access ended, so a colleague's lock does not look like the
// caller being locked. Closing a target wipes only that target's tokens, and
// a Downgrade or a close that changes nothing wipes nothing – neither needs a
// gesture, so neither may empty the cache for everybody.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/mint"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// certWarnBefore: a certificate expiring within this time is audited as a
// warning (once per process, minter and certificate).
const certWarnBefore = 60 * 24 * time.Hour

// Sides of a target's access, part of the minter map key.
const (
	sideRO = "ro"
	sideRW = "rw"
)

func minterID(target, side string) string { return target + "/" + side }

// buildMinters constructs the minters of every minted access with hc (nil:
// mint's default client). The configuration was validated, so construction
// errors are not expected; a failing access gets no minter and its calls
// answer target_error.
func buildMinters(cfg *config.Config, hc *http.Client) (map[string]mint.Minter, error) {
	out := map[string]mint.Minter{}
	var errs []error
	for name, t := range cfg.Targets {
		for side, a := range map[string]*config.Access{sideRO: t.RO, sideRW: t.RW} {
			if !a.Minted() {
				continue
			}
			m, err := a.NewMinter(hc)
			if err != nil {
				errs = append(errs, fmt.Errorf("targets.%s.%s: %w", name, side, err))
				continue
			}
			out[minterID(name, side)] = m
		}
	}
	return out, errors.Join(errs...)
}

// SetMintHTTPClient replaces the HTTP client of every minter (tests: a client
// trusting a fake token provider). There is deliberately no config knob for
// it. Call it before the gate is used.
func (g *Gate) SetMintHTTPClient(hc *http.Client) error {
	g.mintHC = hc
	m, err := buildMinters(g.conf(), hc)
	if err != nil {
		return err
	}
	g.mintMu.Lock()
	defer g.mintMu.Unlock()
	g.minters = m
	return nil
}

// minter returns the minter of target's side, nil if it has none.
func (g *Gate) minter(target, side string) mint.Minter {
	g.mintMu.Lock()
	defer g.mintMu.Unlock()
	return g.minters[minterID(target, side)]
}

// mintWiped runs under the vault's lock whenever the vault wipes or replaces
// secrets (names): if a key: record is among them, every token and what was
// learnt from the keys go – the whole cache, simpler to reason about than
// tracking which minter used which key (0007 D5); tokens are minted again.
func (g *Gate) mintWiped(names []string) {
	if !slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, string(vault.KindKey)+":") }) {
		return
	}
	g.mint.Wipe()
	g.mintMu.Lock()
	clear(g.certExpiry)
	g.mintMu.Unlock()
}

// reachShrunk runs under the vault's lock whenever what a person may use
// shrank (vault.OnShrink: an activation ended by expiry, Lock or LockAll, was
// narrowed by Downgrade or a policy change, replaced, or one of its
// (credential, target) pairs ran out of time). A key: record shared by the
// ro and the rw side of a target (a GitHub App with contents:read and
// contents:write) stays loaded while anybody still reads with it, so
// mintWiped alone would keep a write-scoped token cached for a person who
// can no longer write: the whole cache goes here too (0007 D5 – tokens are
// minted again). Where the person's read + write reach ended, the write keys
// of their running requests go with it (0007 §3.3).
func (g *Gate) reachShrunk(oid string, writeEnds bool) {
	g.mint.Wipe()
	if writeEnds {
		g.wipeHolders(func(h *reqHolder) bool { return h.oid == oid })
	}
}

// minted returns the minter keys of target's minted accesses.
func (g *Gate) mintedKeys(target string) []string {
	var keys []string
	for _, side := range []string{sideRO, sideRW} {
		if m := g.minter(target, side); m != nil {
			keys = append(keys, m.Key())
		}
	}
	return keys
}

// httpCredential returns the credential of one http access of the lease's
// target and the auth to send it with: the static secret ("token:<name>")
// with the access's auth, or a minted token as bearer. mintKey is the
// minter's key for a minted token ("" otherwise). The caller wipes cred.
func (l *lease) httpCredential(ctx context.Context, a *config.Access, side string) (cred []byte, auth, mintKey string, err error) {
	if !a.Minted() {
		b, meta, err := l.secretWithMeta(ctx, vault.KindToken, a.Credential)
		if err == nil && (a.Auth == config.AuthBasic || a.Auth == config.AuthDigest) {
			joined := vault.UserPassword(meta.Username, b)
			vault.Wipe(b)
			b = joined
		}
		return b, a.Auth, "", err
	}
	m := l.g.minter(l.name, side)
	if m == nil {
		l.g.record(ctx, l.p, audit.Event{Type: audit.TypeError, Target: l.name, Code: "mint_misconfigured", Message: side + ": no minter"})
		return nil, "", "", errNoCredential()
	}
	cache := l.g.mint
	if l.jit != nil && (l.jit.has(l.name, fullName(vault.KindKey, a.Credential)) || (side == sideRW && jitWrite(l.target))) {
		// the request's own: wiped with it – for a key the approval loaded,
		// and for the rw side of a passkey target whose key the activation
		// serves (0007 D3): its write token never reaches the gate's cache
		cache = l.jit.mintCache(m.Key())
	}
	var res mint.Result
	for try := 1; ; try++ {
		var err error
		var minting bool // false: the error is the vault's or the certificate check's
		if res, minting, err = l.mintOnce(ctx, cache, m, a, side); err == nil {
			break
		}
		if !minting {
			return nil, "", "", err
		}
		// The gate's cache is wiped whenever anybody's reach shrinks
		// (a colleague's lock or expiry): that is not this person being
		// locked. Read the key again – the vault refuses it if this person's
		// access really ended – and mint again. A request's own cache is
		// wiped only with the request: no retry.
		if errors.Is(err, mint.ErrWiped) && cache == l.g.mint && try < mintTries {
			continue
		}
		return nil, "", "", l.mintError(ctx, side, err)
	}
	if res.Minted {
		l.g.record(ctx, l.p, audit.Event{Type: audit.TypeMint, Target: l.name, Code: side,
			Message: fmt.Sprintf("new %s token for %s, expires %s", side, a.Auth, res.Expires.UTC().Format(time.RFC3339))})
	}
	return res.Value, config.AuthBearer, m.Key(), nil
}

// mintTries bounds how often one call reads the key and mints again after the
// gate's cache was wiped under it.
const mintTries = 3

// mintOnce reads the key of access a and returns a token from cache, minting
// one if needed. The cache generation is taken before the key is read, so a
// wipe in between refuses the mint (mint.ErrWiped). minting reports that the
// error, if any, is the cache's (for mintError); otherwise it is final as is.
func (l *lease) mintOnce(ctx context.Context, cache *mint.Cache, m mint.Minter, a *config.Access, side string) (res mint.Result, minting bool, err error) {
	gen := cache.Generation()
	key, err := l.secret(ctx, vault.KindKey, a.Credential)
	if err != nil {
		return mint.Result{}, false, err
	}
	defer vault.Wipe(key)
	if a.Auth == config.AuthEntra {
		if err := l.checkCertificate(ctx, m.Key(), side, a.Credential, key); err != nil {
			return mint.Result{}, false, err
		}
	}
	res, err = cache.GetAt(ctx, gen, m, key)
	return res, true, err
}

// checkCertificate audits a warning, once per process, minter and
// certificate, when the certificate of an Entra key expires within
// certWarnBefore, and refuses an expired one. A bundle that cannot be parsed
// is left to mint, which refuses it with ErrInvalidSecret.
func (l *lease) checkCertificate(ctx context.Context, mintKey, side, credential string, key []byte) error {
	g := l.g
	g.mintMu.Lock()
	notAfter, known := g.certExpiry[mintKey]
	g.mintMu.Unlock()
	if !known {
		exp, err := mint.CertificateExpiry(key)
		if err != nil {
			return nil
		}
		notAfter = exp
		g.mintMu.Lock()
		g.certExpiry[mintKey] = exp
		g.mintMu.Unlock()
	}
	now := time.Now()
	date := notAfter.UTC().Format(time.DateOnly)
	if !now.Before(notAfter) {
		g.record(ctx, l.p, audit.Event{Type: audit.TypeError, Target: l.name, Code: "credential_expired",
			Message: fmt.Sprintf("%s: the certificate of key:%s expired on %s; create a new one (see the deployment guide)", side, credential, date)})
		return errCredentialRejected()
	}
	if notAfter.Sub(now) < certWarnBefore {
		warnID := mintKey + "|" + notAfter.UTC().Format(time.RFC3339)
		g.mintMu.Lock()
		seen := g.certWarned[warnID]
		g.certWarned[warnID] = true
		g.mintMu.Unlock()
		if !seen {
			g.record(ctx, l.p, audit.Event{Type: audit.TypeWarning, Target: l.name, Code: "certificate_expiring",
				Message: fmt.Sprintf("%s: the certificate of key:%s expires on %s (in %d days); create a new one before then", side, credential, date, int(notAfter.Sub(now).Hours()/24))})
		}
	}
	return nil
}

func errCredentialRejected() *Error {
	return errf(CodeCredentialRejected, "credential for this target was rejected by the provider; tell the operator – retrying will not help").see("cloud")
}

// mintError maps a failed mint to a generic error for the agent. Details (the
// provider's error code and bounded description – never a secret or token,
// see mint.Error) go to the audit log only.
func (l *lease) mintError(ctx context.Context, side string, err error) error {
	rec := func(code string) {
		l.g.record(ctx, l.p, audit.Event{Type: audit.TypeError, Target: l.name, Code: code, Message: side + ": " + err.Error()})
	}
	var me *mint.Error
	switch {
	case errors.Is(err, mint.ErrWiped):
		return l.g.errLocked(l.name)
	case errors.Is(err, mint.ErrRejected), errors.Is(err, mint.ErrInvalidSecret):
		rec("mint_rejected")
		return errCredentialRejected()
	case errors.Is(err, mint.ErrUnavailable):
		rec("mint_unavailable")
		msg := "the token provider for this target is unavailable – try again later"
		if errors.As(err, &me) && me.RetryAfter > 0 {
			msg = fmt.Sprintf("the token provider for this target is unavailable – try again in %d seconds", int(me.RetryAfter.Round(time.Second)/time.Second))
		}
		return errf(CodeUnavailable, "%s", msg).see("cloud")
	case errors.Is(err, mint.ErrGrantExceeded):
		// The App granted more than the configured permission set: it is
		// misconfigured, and for ro the read guarantee would be gone.
		rec("mint_escalated_grant")
		return errf(CodeTarget, "unexpected answer from the token provider; tell the operator")
	case errors.Is(err, mint.ErrBadResponse):
		rec("mint_bad_response")
		return errf(CodeTarget, "unexpected answer from the token provider; tell the operator")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		rec("mint_timeout")
		return errf(CodeUnavailable, "the token provider for this target did not answer in time – try again later")
	default:
		rec("mint_failed")
		return errf(CodeTarget, "credential for this target is not available; tell the operator")
	}
}

// tokenRejectedNote is what the caller learns when the target answered 401 to
// a minted token: the token was dropped, the call is not repeated.
const tokenRejectedNote = "the target rejected the minted token (HTTP 401); it was dropped and the next call mints a new one – this call was not retried"

// dropRejected drops the cached token of mintKey after the target answered
// 401 to it, and reports whether it did.
func (g *Gate) dropRejected(ctx context.Context, l *lease, mintKey string, status int) bool {
	if mintKey == "" || status != http.StatusUnauthorized {
		return false
	}
	g.mint.WipeKey(mintKey)
	l.jit.wipeToken(mintKey)
	g.record(ctx, l.p, audit.Event{Type: audit.TypeError, Target: l.name, Code: "minted_token_rejected", Message: "the target answered 401 to a minted token; it was dropped"})
	return true
}
