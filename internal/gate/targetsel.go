package gate

import (
	"context"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
)

// Opening is how an activation opens the person's targets.
type Opening int

const (
	// OpenAll opens every target of the person (UNLOCK ALL).
	OpenAll Opening = iota
	// OpenNone loads the secrets but leaves every target closed; the person
	// opens the targets one by one (SetTargetOpen).
	OpenNone
	// OpenKeep keeps the person's current choice of open targets (activating
	// again to extend); without a live activation it is OpenAll.
	OpenKeep
)

// targetSel is each person's choice of open targets within their
// activation. A target the person closed is treated as locked for them –
// reads, approvals and credentials – although the secrets stay loaded. The
// choice is personal and ends with the person's lock (or "Lock all").
type targetSel struct {
	mu sync.Mutex
	m  map[string]*personSel // oid → choice; absent = every target open
}

type personSel struct {
	closedByDefault bool
	explicit        map[string]bool // target → open
}

func (s *targetSel) open(oid, target string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ps := s.m[oid]
	if ps == nil {
		return true
	}
	if v, ok := ps.explicit[target]; ok {
		return v
	}
	return !ps.closedByDefault
}

func (s *targetSel) reset(oid string, closedByDefault bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !closedByDefault {
		delete(s.m, oid)
		return
	}
	if s.m == nil {
		s.m = map[string]*personSel{}
	}
	s.m[oid] = &personSel{closedByDefault: true, explicit: map[string]bool{}}
}

func (s *targetSel) set(oid, target string, open bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*personSel{}
	}
	ps := s.m[oid]
	if ps == nil {
		ps = &personSel{explicit: map[string]bool{}}
		s.m[oid] = ps
	}
	ps.explicit[target] = open
}

func (s *targetSel) clear(oid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, oid)
}

func (s *targetSel) clearAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.m)
}

// liveFor reports when p's access to target ends and whether it is live now:
// the activation is live for the target and the person has not closed it.
func (g *Gate) liveFor(p access.Principal, target string) (time.Time, bool) {
	if !g.sel.open(p.OID, target) {
		return time.Time{}, false
	}
	return g.vault.Until(p.OID, g.conf().TargetTTL(target))
}

// closedFor reports whether target is closed only by p's own choice: the
// activation itself would be live for it.
func (g *Gate) closedFor(p access.Principal, target string) bool {
	if g.sel.open(p.OID, target) {
		return false
	}
	_, live := g.vault.Until(p.OID, g.conf().TargetTTL(target))
	return live
}

// SetTargetOpen opens or closes one of p's targets within p's live
// activation. Closing takes effect at once for new calls; opening needs the
// activation to be live (it never extends it) and a usable key (keycheck.go).
func (g *Gate) SetTargetOpen(ctx context.Context, p access.Principal, target string, open bool) error {
	t, err := g.authorize(p, target, access.RO)
	if err != nil {
		g.denied(ctx, p, "target_open", target, "", denialCode(err))
		return err
	}
	if ok, _, _ := g.vault.Status(p.OID); !ok {
		return errf(CodeLocked, "your access is not active – unlock it first")
	}
	if open {
		if k := g.keyCheck(p).reading(target, t); k != nil {
			return &Error{Code: k.code, err: k, Msg: "target " + target + " cannot be opened: " + k.text}
		}
	}
	was := g.sel.open(p.OID, target)
	g.sel.set(p.OID, target, open)
	if !open && was {
		// what was derived for the closed target goes at once: the write
		// keys of p's running requests on it (0007 §3.3) and the tokens
		// minted for it (minted again by whoever still uses the target).
		// Only this target's tokens, and only when it was open: closing
		// needs no gesture, so it must not empty the cache for everybody.
		g.wipeHolders(func(h *reqHolder) bool { return h.oid == p.OID && h.serves(target) })
		for _, k := range g.mintedKeys(target) {
			g.mint.WipeKey(k)
		}
	}
	e := audit.Event{Type: audit.TypeLock, Target: target, Message: "target closed"}
	if open {
		e.Type, e.Message = audit.TypeActivate, "target opened"
	}
	g.record(ctx, p, e)
	return nil
}

// errClosed: the person closed target in the UI, the activation is live.
func (g *Gate) errClosed(target string) *Error {
	where := "the agent-gate UI"
	if g.UIURL != "" {
		where += " (" + g.UIURL + ")"
	}
	return errf(CodeLocked, "your human has closed target %q in %s (their access is active, this target is switched off). Do not retry; if you need it, tell them why and ask them to open it there and to tell you when it is done; never ask for the OTP", target, where).seeTarget(target)
}

// errNotOpen is errClosed or errLocked, whichever applies.
func (g *Gate) errNotOpen(p access.Principal, target string) *Error {
	if g.closedFor(p, target) {
		return g.errClosed(target)
	}
	return g.errLocked(target)
}
