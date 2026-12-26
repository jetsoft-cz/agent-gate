package gate

import (
	"context"
	"errors"
	"fmt"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// ── a target opens only with a usable key ───────────────────────────────────
//
// An unlock loads what it finds: a credential may be missing, kept in
// Passbolt while the person unlocked without it, or stored for another
// address or account than the target's (config.CheckBinding). No call could
// use it, so the target is not shown as open: its ro credential is checked
// against what the vault serves the person now, without contacting the
// target. The rw credential is checked the same way; if only that one is
// unusable, the target stays open for reading and the person is told that
// writes will not work.
//
// Nothing is remembered: the answer follows every unlock, lock and policy
// change. lease.secret still checks each credential when it is used.

// keyProblem is why a credential of a target cannot be used.
type keyProblem struct {
	code   string // of the refusal: CodeLocked (another unlock helps), CodeTarget
	text   string // for the person in the UI
	detail string // for the audit log
}

func (k *keyProblem) Error() string { return k.detail }

// keyCheck checks the credentials of targets for one person. It reads the
// store's file at most once, and only if a target needs it.
type keyCheck struct {
	g    *Gate
	p    access.Principal
	info *local.Info
	read bool
}

func (g *Gate) keyCheck(p access.Principal) *keyCheck { return &keyCheck{g: g, p: p} }

func (c *keyCheck) storeInfo() *local.Info {
	if !c.read && c.g.lv != nil {
		c.read = true
		c.info, _ = c.g.lv.store.Info() // a broken store is reported where it is used
	}
	return c.info
}

// reading is what keeps target name closed: its ro credential is not usable.
// nil if it is, and without a live activation for the target.
func (c *keyCheck) reading(name string, t config.Target) *keyProblem {
	return c.loaded(name, t, t.RO)
}

// writing is what makes writes on target name impossible at read + write: its
// rw credential is not usable. nil if it is, at read-only, and where the
// person may not write.
func (c *keyCheck) writing(name string, t config.Target) *keyProblem {
	if t.RW == nil || c.g.vault.Level(c.p.OID) != LevelRW || c.g.access.Check(c.p, name, access.RW) != nil {
		return nil
	}
	if c.g.lv == nil || !jitWrite(t) {
		return c.loaded(name, t, t.RW)
	}
	kind, cred := credentialName(t, t.RW)
	if c.g.vault.Serves(c.p.OID, name, kind, cred) {
		return c.loaded(name, t, t.RW)
	}
	// Loaded by the approval (0007 §3.3): the record's binding is in the
	// store's file. One that only Passbolt can have is not known before.
	info := c.storeInfo()
	if info == nil {
		return nil
	}
	full := fullName(kind, cred)
	for _, r := range info.Records {
		if r.Name == full {
			return c.bound(t, kind, cred, vault.MetaOf(vault.Resource{URI: r.URI, Username: r.Username}))
		}
	}
	if c.g.lv.pb() != nil {
		return nil
	}
	return c.missing(full)
}

// loaded checks the credential of access a as the vault serves it.
func (c *keyCheck) loaded(name string, t config.Target, a *config.Access) *keyProblem {
	if a == nil || a.Credential == "" {
		return nil
	}
	kind, cred := credentialName(t, a)
	full := fullName(kind, cred)
	meta, size, err := c.g.vault.Check(c.p.OID, name, c.g.conf().TargetTTL(name), kind, cred)
	switch {
	case errors.Is(err, vault.ErrLocked):
		return nil // not open anyway
	case errors.Is(err, vault.ErrNotLoaded):
		k := &keyProblem{code: CodeLocked, detail: fmt.Sprintf("%q was not loaded by this unlock", full),
			text: fmt.Sprintf("its key %q was not loaded: your rights or the policy changed since you unlocked – unlock again", full)}
		if c.g.lv != nil && c.g.lv.withoutPassbolt(c.p.OID) {
			k.detail += ": it is not in the gate's own store and Passbolt was left out"
			k.text = fmt.Sprintf("its key %q is not in the gate's own store, and you unlocked without Passbolt", full)
		}
		return k
	case err != nil:
		return c.missing(full)
	case kind == vault.KindSSHPassword && size < minSecretMatch:
		return &keyProblem{code: CodeTarget, detail: fmt.Sprintf("%q is shorter than %d characters", full, minSecretMatch),
			text: fmt.Sprintf("its password %q is too short to be used (at least %d characters)", full, minSecretMatch)}
	}
	return c.bound(t, kind, cred, meta)
}

func (c *keyCheck) missing(full string) *keyProblem {
	k := &keyProblem{code: CodeTarget, detail: fmt.Sprintf("%q is missing", full), text: fmt.Sprintf("its key %q does not exist", full)}
	if c.g.lv != nil {
		if broken, _, _, _ := c.g.lv.lastOpened(); broken[full] != "" {
			k.detail = fmt.Sprintf("%q did not open: %s", full, broken[full])
			k.text = fmt.Sprintf("its key %q could not be opened – it has to be entered again", full)
		}
	}
	return k
}

func (c *keyCheck) bound(t config.Target, kind vault.Kind, cred string, meta vault.Meta) *keyProblem {
	err := checkBound(t, kind, cred, meta)
	if err == nil {
		return nil
	}
	full := fullName(kind, cred)
	k := &keyProblem{code: CodeTarget, detail: fmt.Sprintf("%q may not be used by this target: %v", full, err),
		text: fmt.Sprintf("its key %q is stored for another address or account – an administrator has to correct it", full)}
	if access.IsAdmin(c.p) { // addresses are shown to administrators only
		k.text = fmt.Sprintf("its key %q does not match the target: %v", full, err)
	}
	return k
}

// errKey is the refusal of a call on target for k. The caller learns no
// record name or address from it; k is its cause.
func (g *Gate) errKey(target string, k *keyProblem) *Error {
	e := errNoCredential()
	if k.code == CodeLocked {
		e = g.errNotLoaded(target)
	}
	e.err = k
	return e
}

// auditNotOpened names every target that p's unlock did not open, or opened
// only for reading, for want of a usable key.
func (g *Gate) auditNotOpened(ctx context.Context, p access.Principal) {
	if g.policyRefusal() != nil {
		return // nothing was loaded, and that is recorded already (policy.go)
	}
	c := g.keyCheck(p)
	cfg := g.conf()
	for _, name := range g.access.VisibleTargets(p) {
		t, ok := cfg.Targets[name]
		if !ok {
			continue
		}
		msg := ""
		if k := c.reading(name, t); k != nil {
			msg = "the target was not opened: " + k.detail
		} else if k := c.writing(name, t); k != nil {
			msg = "the target was opened for reading only: the write key " + k.detail
		}
		if msg != "" {
			g.record(ctx, p, audit.Event{Type: audit.TypeWarning, Code: "target_not_opened", Target: name, Message: clipText(msg, maxAuditText)})
		}
	}
}
