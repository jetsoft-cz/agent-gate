package access

import (
	"fmt"
	"slices"
	"sort"
	"sync/atomic"
)

// Decider answers what a principal may do on a target. It holds the current
// target catalogue and rw filter catalogue (each replaceable atomically) and
// the Store. Each decision reads one catalogue and one assignments value, so
// it is consistent even while either is being replaced.
type Decider struct {
	store   *Store
	targets atomic.Pointer[Targets]
	filters atomic.Pointer[Filters]
}

// NewDecider returns a Decider over store and a copy of the catalogue, with
// no rw filters (SetFilters). store must not be nil.
func NewDecider(store *Store, targets Targets) *Decider {
	if store == nil {
		panic("access: NewDecider with nil store")
	}
	d := &Decider{store: store}
	d.SetTargets(targets)
	d.SetFilters(nil)
	return d
}

// SetTargets replaces the catalogue (a copy of t is kept).
func (d *Decider) SetTargets(t Targets) {
	c := t.clone()
	d.targets.Store(&c)
}

// Targets returns a copy of the current catalogue.
func (d *Decider) Targets() Targets { return d.targets.Load().clone() }

// SetFilters replaces the rw filter catalogue (a copy of f is kept).
func (d *Decider) SetFilters(f Filters) {
	c := f.clone()
	d.filters.Store(&c)
}

// Filters returns a copy of the current rw filter catalogue.
func (d *Decider) Filters() Filters { return d.filters.Load().clone() }

// Store returns the underlying store.
func (d *Decider) Store() *Store { return d.store }

// assignments is what every decision reads: the store's current value, after
// the throttled check for external changes of the file (Store.maybeRefresh;
// lock-free unless a check is due).
func (d *Decider) assignments() *Assignments {
	d.store.maybeRefresh()
	return d.store.Assignments()
}

// Effective returns p's right on target:
//   - None unless MaySignIn(p);
//   - None if the target is not in the catalogue;
//   - otherwise the highest right over p's permission roles, where RW is
//     capped to RO if the target defines no rw access, and an RW narrowed by
//     an rw filter that does not exist or has no rule for the target's kind
//     counts as RO (fail closed).
//
// RW here means "may submit writes" – possibly only writes that one of the
// rw filters allows (WriteScope).
//
// Fixed roles, unknown roles, duplicates and empty strings in p.Roles grant
// nothing; matching is exact and case-sensitive.
func (d *Decider) Effective(p Principal, target string) Right {
	r, _ := decide(*d.targets.Load(), *d.filters.Load(), d.assignments(), p, target)
	return r
}

// decide computes p's effective right on target and, when it is RW, the
// write scope (see WriteScope).
func decide(t Targets, f Filters, a *Assignments, p Principal, target string) (Right, WriteScope) {
	if !MaySignIn(p) {
		return None, WriteScope{}
	}
	info, ok := t[target]
	if !ok {
		return None, WriteScope{}
	}
	best, scope := None, WriteScope{}
	for _, role := range p.Roles {
		if ValidateRole(role) != nil {
			continue // fixed, reserved or malformed: never a permission role
		}
		g := a.GetGrant(role, target)
		r := g.Right
		if !r.valid() {
			continue
		}
		if r == RW && !info.HasRW {
			r = RO
		}
		if r == RW && g.Filter != "" {
			if f.problem(g.Filter, info.Kind) != "" {
				r = RO // fail closed: never an unfiltered RW
			} else if !slices.Contains(scope.Filters, g.Filter) {
				scope.Filters = append(scope.Filters, g.Filter)
			}
		}
		if r == RW && g.Filter == "" {
			scope.Unrestricted = true
		}
		best = max(best, r)
	}
	if best != RW {
		return best, WriteScope{}
	}
	if scope.Unrestricted {
		scope.Filters = nil
	}
	sort.Strings(scope.Filters)
	return best, scope
}

// WriteScope says what a person with RW on a target may submit for writing:
// anything (Unrestricted), or only what at least one of Filters (rw filter
// names, sorted, each defined and applicable to the target's kind) allows.
type WriteScope struct {
	Unrestricted bool
	Filters      []string
}

// Allows applies the effective rule to one write: true if the scope is
// unrestricted or match reports true for at least one of its filters. match
// decides whether the write satisfies one named filter.
func (s WriteScope) Allows(match func(filter string) bool) bool {
	if s.Unrestricted {
		return true
	}
	return slices.ContainsFunc(s.Filters, match)
}

// WriteScope returns p's write scope on target, with the same errors as
// Check(p, target, RW): the rule is "if any of p's roles grants unfiltered RW
// on the target, writes are unrestricted; otherwise a write must satisfy at
// least one of the rw filters of p's roles that grant RW on it (the union)".
// Roles granting only RO, and RW assignments whose filter cannot be applied
// (fail closed: they count as RO), contribute nothing. The scope is computed
// from the assignments and catalogues current at the call, so callers ask it
// at every decision point (submission, approval, before each step).
func (d *Decider) WriteScope(p Principal, target string) (WriteScope, error) {
	if !MaySignIn(p) {
		return WriteScope{}, ErrSignInDenied
	}
	switch have, scope := decide(*d.targets.Load(), *d.filters.Load(), d.assignments(), p, target); {
	case have == None:
		return WriteScope{}, ErrNotFound
	case have < RW:
		return WriteScope{}, ErrReadOnly
	default:
		return scope, nil
	}
}

// Can reports whether p has at least need (RO or RW) on target. Any other
// value of need is refused.
func (d *Decider) Can(p Principal, target string, need Right) bool {
	return d.Check(p, target, need) == nil
}

// Check is Can with a reason. It returns nil, or exactly one of:
//   - ErrSignInDenied – p may not use the gate at all;
//   - ErrNotFound – p has no right on target, or target does not exist; the
//     two cases are deliberately the same error value;
//   - ErrReadOnly – p has RO and need is RW;
//   - an error wrapping ErrInvalid if need is not RO or RW (a caller bug).
//
// For RW, nil means p may submit writes – possibly narrowed by rw filters;
// every write path must also apply WriteScope.
func (d *Decider) Check(p Principal, target string, need Right) error {
	if !need.valid() {
		return fmt.Errorf("%w: required right %s", ErrInvalid, need)
	}
	if !MaySignIn(p) {
		return ErrSignInDenied
	}
	switch have := d.Effective(p, target); {
	case have == None:
		return ErrNotFound
	case have < need:
		return ErrReadOnly
	}
	return nil
}

// VisibleTargets returns, sorted, the targets on which p has at least RO.
func (d *Decider) VisibleTargets(p Principal) []string {
	t, f, a := *d.targets.Load(), *d.filters.Load(), d.assignments()
	out := []string{}
	if !MaySignIn(p) {
		return out
	}
	seen := map[string]bool{}
	for _, role := range p.Roles {
		if ValidateRole(role) != nil || a == nil {
			continue
		}
		for target := range a.roles[role] {
			if r, _ := decide(t, f, a, p, target); !seen[target] && r >= RO {
				seen[target] = true
				out = append(out, target)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Set assigns r of role on target, validated against the current catalogue.
// See Store.Set.
func (d *Decider) Set(role, target string, r Right) (Change, error) {
	return d.store.Set(*d.targets.Load(), role, target, r)
}

// SetGrant assigns g (RO, RW or RW with an rw filter) of role on target,
// validated against the current catalogues. See Store.SetGrant.
func (d *Decider) SetGrant(role, target string, g Grant) (Change, error) {
	return d.store.SetGrant(*d.targets.Load(), *d.filters.Load(), role, target, g)
}

// Update changes role's right on target to r (None removes) if it is
// currently expect, validated against the current catalogue. See
// Store.Update.
func (d *Decider) Update(role, target string, r, expect Right) (Change, error) {
	return d.store.Update(*d.targets.Load(), role, target, r, expect)
}

// UpdateGrant changes role's grant on target to g (Right None removes) if
// it is currently expect (right and filter), validated against the current
// catalogues. See Store.UpdateGrant.
func (d *Decider) UpdateGrant(role, target string, g, expect Grant) (Change, error) {
	return d.store.UpdateGrant(*d.targets.Load(), *d.filters.Load(), role, target, g, expect)
}

// Refresh re-reads the assignments file if it changed. See Store.Refresh.
func (d *Decider) Refresh() error { return d.store.Refresh() }

// Dangling returns the stored assignments whose target is not in the current
// catalogue. See Assignments.Dangling.
func (d *Decider) Dangling() []Entry {
	return d.store.Assignments().Dangling(*d.targets.Load())
}

// Capped returns the stored RW assignments on targets that define no rw
// access. See Assignments.Capped.
func (d *Decider) Capped() []Entry {
	return d.store.Assignments().Capped(*d.targets.Load())
}

// UnusableFilters returns the stored filtered RW assignments whose filter is
// not defined or does not apply to the target's kind (they grant only RO).
// See Assignments.UnusableFilters.
func (d *Decider) UnusableFilters() []UnusableFilter {
	return d.store.Assignments().UnusableFilters(*d.targets.Load(), *d.filters.Load())
}
