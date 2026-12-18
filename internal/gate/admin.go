package gate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
)

// ── administration of role → target assignments ─────────────────────────────
//
// Administrators (access.IsAdmin) see every configured target and every
// assignment, and change assignments: permission role → target → ro | rw |
// none. Target definitions come only from the configuration and are never
// changed here (I4). A change goes through access.Decider (validation against
// the current catalogue, optimistic concurrency, atomic file write), applies
// to every subsequent decision at once and is one audit record of type
// assignment; a refusal of a non-administrator is a denied record, like the
// other administrator operations.

// TargetDef is a configured target as the administrator sees it: read-only
// facts from the configuration, no hosts, no credentials. Filters are the rw
// filters of the configuration that apply to the target's kind (offered when
// rw is assigned).
type TargetDef struct {
	Name, Kind, Description, ROMode string
	RW                              bool
	UnlockTTL                       time.Duration
	Filters                         []FilterDesc
	// Via is the runner the target is reached through ("" the gate's own
	// network). Administrators only: never in what an agent sees.
	Via string
}

// Assignments is the administrator's view of the assignments file, taken
// from one state of it.
type Assignments struct {
	Entries  []access.Entry
	Dangling []access.Entry // target no longer configured: ignored
	Capped   []access.Entry // rw on a target without rw: acts as ro
	// Unusable are rw assignments whose rw filter is not defined in the
	// configuration or has no rule for the target's kind: they grant only ro.
	Unusable []access.UnusableFilter
	// Problem is set when the file was changed outside the gate and does not
	// load: the entries above (the last good state) stay in effect and
	// changes are refused until the file is fixed.
	Problem *access.Problem
}

// Catalogue returns every configured target and every assignment
// (administrators only – it reveals targets a person may not see). It first
// picks up changes of the file made outside the gate (the CLI).
func (g *Gate) Catalogue(p access.Principal) ([]TargetDef, *Assignments, error) {
	if !access.IsAdmin(p) {
		g.denied(context.Background(), p, "catalogue", "", "", CodeForbidden)
		return nil, nil, errf(CodeForbidden, "administrators only")
	}
	g.access.Refresh() // a bad file is reported in Problem
	filters := g.access.Filters()
	var names []string
	for name := range filters {
		names = append(names, name)
	}
	slices.Sort(names)
	var defs []TargetDef
	for name, t := range g.conf().Targets {
		d := TargetDef{Name: name, Kind: t.Kind, Description: t.Description, ROMode: t.RO.Mode,
			RW: t.RW != nil, UnlockTTL: g.conf().TargetTTL(name), Via: t.ViaRunner()}
		for _, f := range names {
			if filters[f].Applies(t.Kind) {
				d.Filters = append(d.Filters, FilterDesc{Name: f, Description: filters[f].Description})
			}
		}
		defs = append(defs, d)
	}
	slices.SortFunc(defs, func(a, b TargetDef) int { return strings.Compare(a.Name, b.Name) })
	targets, cur := g.access.Targets(), g.access.Store().Assignments()
	a := &Assignments{Entries: cur.Entries(), Dangling: cur.Dangling(targets), Capped: cur.Capped(targets),
		Unusable: cur.UnusableFilters(targets, filters), Problem: g.access.Store().Problem()}
	return defs, a, nil
}

// SetAssignment gives role the right r (access.RO or access.RW, without an rw
// filter) on target, provided the current value is expect (access.None when
// the caller saw no assignment) without a filter. See changeAssignment.
func (g *Gate) SetAssignment(ctx context.Context, p access.Principal, role, target string, r, expect access.Right) (access.Change, error) {
	return g.changeAssignment(ctx, p, "assignment_set", role, target, access.Grant{Right: r}, access.Grant{Right: expect})
}

// SetAssignmentGrant gives role the grant gr on target – RO, RW, or RW
// narrowed by the rw filter gr.Filter – provided the current value (right
// and filter) is expect. See changeAssignment.
func (g *Gate) SetAssignmentGrant(ctx context.Context, p access.Principal, role, target string, gr, expect access.Grant) (access.Change, error) {
	return g.changeAssignment(ctx, p, "assignment_set", role, target, gr, expect)
}

// RemoveAssignment revokes role's right on target, provided the current value
// is expect (without a filter). It works for targets that are no longer
// configured (dangling entries).
func (g *Gate) RemoveAssignment(ctx context.Context, p access.Principal, role, target string, expect access.Right) (access.Change, error) {
	return g.changeAssignment(ctx, p, "assignment_remove", role, target, access.Grant{}, access.Grant{Right: expect})
}

// RemoveAssignmentGrant is RemoveAssignment with an expected value that may
// carry an rw filter.
func (g *Gate) RemoveAssignmentGrant(ctx context.Context, p access.Principal, role, target string, expect access.Grant) (access.Change, error) {
	return g.changeAssignment(ctx, p, "assignment_remove", role, target, access.Grant{}, expect)
}

// changeAssignment is the one implementation of all of them. In order:
//   - p must be an administrator, else forbidden and a denied record (op);
//   - role must be a permission role (access.ValidateRole), target a valid
//     name; setting requires the target to be configured and, for rw, to
//     define an rw access; an rw filter goes only with rw, must be defined in
//     the configuration and have a rule for the target's kind – else
//     bad_request (the echoed role is bounded);
//   - the file is re-read if it changed outside the gate; if it is invalid,
//     unavailable and nothing changes;
//   - if the current value (right and filter) is not expect, conflict and
//     nothing changes (two administrators, or an administrator and the CLI,
//     never silently overwrite each other);
//   - otherwise the change is written and published atomically and one
//     audit record of type assignment names the administrator, role, target,
//     old and new right (and old and new filter when one is involved). A
//     change to the value already in place (no-op) writes nothing and records
//     nothing.
func (g *Gate) changeAssignment(ctx context.Context, p access.Principal, op, role, target string, gr, expect access.Grant) (access.Change, error) {
	if !access.IsAdmin(p) {
		g.denied(ctx, p, op, target, "", CodeForbidden)
		return access.Change{}, errf(CodeForbidden, "administrators only")
	}
	if g.pol.dir != "" {
		return access.Change{}, errf(CodeBadRequest, "assignments are part of the policy: a change needs your passkey (prepare it in Settings → Assignments)")
	}
	r := gr.Right
	if op == "assignment_set" && r != access.RO && r != access.RW {
		return access.Change{}, errf(CodeBadRequest, "the right must be ro or rw")
	}
	if expect.Right != access.None && expect.Right != access.RO && expect.Right != access.RW {
		return access.Change{}, errf(CodeBadRequest, "the expected right must be none, ro or rw")
	}
	if expect.Filter != "" && (expect.Right != access.RW || access.ValidateFilterName(expect.Filter) != nil) {
		return access.Change{}, errf(CodeBadRequest, "the expected value is invalid (an rw filter goes only with rw)")
	}
	if access.ValidateRole(role) != nil {
		return access.Change{}, roleError(role)
	}
	if access.ValidateTarget(target) != nil {
		return access.Change{}, errf(CodeBadRequest, "invalid target name (targets are named in the configuration: lower-case letters, digits and '-')")
	}
	if gr.Filter != "" {
		switch {
		case r != access.RW:
			return access.Change{}, errf(CodeBadRequest, "an rw filter narrows rw – it cannot be set with %s", r)
		case access.ValidateFilterName(gr.Filter) != nil:
			return access.Change{}, errf(CodeBadRequest, "invalid rw filter name (filters are named in the configuration: lower-case letters, digits and '-')")
		}
	}
	if r != access.None {
		info, ok := g.access.Targets()[target]
		switch {
		case !ok:
			return access.Change{}, errf(CodeBadRequest, "target %q is not in the configuration", target)
		case r == access.RW && !info.HasRW:
			return access.Change{}, errf(CodeBadRequest, "target %q defines no rw access – only ro can be assigned", target)
		}
		if gr.Filter != "" {
			f, ok := g.access.Filters()[gr.Filter]
			switch {
			case !ok:
				return access.Change{}, errf(CodeBadRequest, "rw filter %q is not defined in the configuration", gr.Filter)
			case !f.Applies(info.Kind):
				return access.Change{}, errf(CodeBadRequest, "rw filter %q has no rule for %s targets like %q", gr.Filter, info.Kind, target)
			}
		}
	}
	c, err := g.access.UpdateGrant(role, target, gr, expect)
	switch {
	case err == nil:
	case errors.Is(err, access.ErrConflict):
		return c, &Error{Code: CodeConflict, err: err, Msg: fmt.Sprintf(
			"%s on %s was changed in the meantime (by another administrator or the CLI): it is %s now, the page showed %s – nothing was changed",
			role, target, c.OldGrant(), expect)}
	case errors.Is(err, access.ErrFileProblem):
		return access.Change{}, &Error{Code: CodeUnavailable, err: err, Msg: access.FileName +
			" was changed outside the gate and is invalid – the last good assignments stay in effect; fix the file, changes here are refused until then"}
	case errors.Is(err, access.ErrInvalid): // the catalogue changed between the checks above and the update
		return access.Change{}, &Error{Code: CodeBadRequest, err: err, Msg: clipText(err.Error(), maxAuditText)}
	default:
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "assignment_write", Target: target, Message: err.Error()})
		return access.Change{}, &Error{Code: CodeUnavailable, err: err, Msg: "the assignments file could not be written – nothing was changed"}
	}
	if c.NoOp() {
		return c, nil
	}
	g.record(ctx, p, audit.Event{Type: audit.TypeAssignment, Target: target, Message: c.AuditMessage()})
	return c, nil
}

// roleError explains the rule for permission roles. The submitted name is
// echoed bounded (Clip: at most 64 printable bytes).
func roleError(role string) *Error {
	if role == access.RoleAdmin || role == access.RoleMember {
		return errf(CodeBadRequest, "%q is a sign-in role and grants no target – assign a permission role %s<name>", role, access.ScopeRolePrefix)
	}
	shown := Clip(role)
	if shown != role {
		shown += "…"
	}
	return errf(CodeBadRequest,
		"role %q is not a permission role: it must be %s<name>, all lower case – <name> starts with a letter or digit and continues with letters a-z, digits, '.', '_' or '-'; at most 63 characters in all (e.g. %ssite)",
		shown, access.ScopeRolePrefix, access.ScopeRolePrefix)
}

// assignmentsReloaded audits external changes of the assignments file
// noticed by the store: a valid file loaded, or – once per distinct bad
// state – a file that does not load (the last good state stays in effect).
func (g *Gate) assignmentsReloaded(ev access.ReloadEvent) {
	if g.Audit == nil {
		return
	}
	e := audit.Event{Type: audit.TypeAssignment, Code: "reloaded",
		Message: fmt.Sprintf("%s changed outside the gate and was reloaded: %d assignments in effect", access.FileName, ev.Count)}
	if ev.Problem != nil {
		e = audit.Event{Type: audit.TypeError, Code: "assignments_invalid",
			Message: "the assignments file was changed outside the gate and does not load; the last good assignments stay in effect and changes in the UI are refused until it is fixed: " + ev.Problem.Message}
	}
	g.Audit.Record(clipEvent(e))
}

// AuditForwardState returns the state of the audit forwarder for the admin
// page (administrators only); nil when forwarding is not configured.
func (g *Gate) AuditForwardState(p access.Principal) (*audit.ForwardState, error) {
	if !access.IsAdmin(p) {
		g.denied(context.Background(), p, "audit_forward_state", "", "", CodeForbidden)
		return nil, errf(CodeForbidden, "administrators only")
	}
	if g.AuditForward == nil || g.AuditForward.State().URL == "" {
		return nil, nil
	}
	st := g.AuditForward.State()
	return &st, nil
}
