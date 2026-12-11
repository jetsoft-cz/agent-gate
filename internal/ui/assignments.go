package ui

import (
	"errors"
	"net/http"
	"sort"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// The settings page (administrators only): the targets and rw filters as
// read-only facts from the configuration, and the permissions editor –
// permission role → target → ro | rw | rw narrowed by an rw filter | none.
// Each role is a card listing only its assigned targets (change, remove) with
// an "Add target" row offering the targets it has no assignment on. Every form
// carries the value the page was rendered with (expect – right and filter);
// the gate refuses the change as a conflict if the value has changed since,
// and the page is shown again with the current state. A successful change
// redirects back to the page (POST-redirect-GET) with a confirmation. The gate
// decides everything – the UI only renders and passes the form on with the
// signed-in person's principal.
//
// A value travels in forms as access.Grant.String(): "none", "ro", "rw" or
// "rw:<filter>". One select per cell offers them all (no JavaScript), the
// filters being those of the configuration that apply to the target's kind.

// option is one choice of a select.
type option struct {
	Value, Label string
}

// cellView is one target in a role's row.
type cellView struct {
	Target   string
	Current  string   // a Grant's string – also the form's expect
	Options  []option // what the select offers (rw only where the target defines rw)
	Capped   bool     // rw stored, but the target defines no rw: acts as ro
	Unusable bool     // rw with a filter that is unknown or does not apply: acts as ro
}

type roleView struct {
	Role      string
	Cells     []cellView       // the role's assigned, configured targets
	Available []gate.TargetDef // configured targets the role has no assignment on
}

// flaggedView is a dangling, capped or unusable entry; Value is the stored
// grant (the remove form's expect).
type flaggedView struct {
	Role, Target, Value, Why, Flag string // Flag: dangling, capped or unusable
}

// addForm is the "new role" form, refilled after a refused submission.
type addForm struct {
	Role, Target, Right string
}

// filterView is an rw filter of the configuration.
type filterView struct {
	Name, Description, Kinds string
}

type targetsPageData struct {
	header
	Targets    []gate.TargetDef
	Filters    []filterView
	AddOptions []option
	Roles      []roleView
	Flagged    []flaggedView
	Problem    *access.Problem
	Error      string // why the last submission changed nothing
	Add        addForm
	UIEnabled  bool            // targets can be defined on this page
	Broken     []gate.UITarget // UI targets not in effect
}

// adminTargetsMoved sends the former address of the page to Settings.
func adminTargetsMoved(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, path("/settings"), http.StatusMovedPermanently)
}

func (s *Server) adminSettings(w http.ResponseWriter, r *http.Request, ss *session) {
	s.renderTargets(w, ss, http.StatusOK, "", addForm{Right: "ro"})
}

// filterLabel is how a filtered rw is offered.
func filterLabel(f gate.FilterDesc) string {
	return "rw – filter " + f.Name + ": " + f.Description
}

// renderTargets renders the editor with the current state (status and an
// error message after a refused submission).
func (s *Server) renderTargets(w http.ResponseWriter, ss *session, status int, msg string, add addForm) {
	defs, a, err := s.gate.Catalogue(ss.p)
	if err != nil {
		adminOnly(w)
		return
	}
	d := targetsPageData{header: s.header(ss, "Settings", "settings"), Targets: defs, Problem: a.Problem, Error: msg, Add: add,
		AddOptions: []option{{"ro", "ro"}, {"rw", "rw"}}}
	d.UIEnabled = s.gate.UITargetsEnabled()
	if list, err := s.gate.UITargets(ss.p); err == nil {
		for _, t := range list {
			if t.Problem != "" {
				d.Broken = append(d.Broken, t)
			}
		}
	}

	// the configuration's filters (each listed once, with the kinds it applies to)
	kinds := map[string]map[string]bool{}
	descs := map[string]string{}
	for _, t := range defs {
		for _, f := range t.Filters {
			if kinds[f.Name] == nil {
				kinds[f.Name] = map[string]bool{}
			}
			kinds[f.Name][t.Kind] = true
			descs[f.Name] = f.Description
		}
	}
	names := make([]string, 0, len(kinds))
	for n := range kinds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		k := ""
		for _, kind := range []string{"http", "ssh"} {
			if kinds[n][kind] {
				if k != "" {
					k += ", "
				}
				k += kind
			}
		}
		d.Filters = append(d.Filters, filterView{n, descs[n], k})
		d.AddOptions = append(d.AddOptions, option{"rw:" + n, filterLabel(gate.FilterDesc{Name: n, Description: descs[n]}) + " (" + k + " targets)"})
	}

	unusable := map[string]string{}
	for _, u := range a.Unusable {
		unusable[u.Role+"\x00"+u.Target] = u.Reason
	}
	current := map[string]map[string]access.Grant{}
	for _, e := range a.Entries {
		if current[e.Role] == nil {
			current[e.Role] = map[string]access.Grant{}
		}
		current[e.Role][e.Target] = e.Grant()
	}
	roles := make([]string, 0, len(current))
	for role := range current {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	for _, role := range roles {
		rv := roleView{Role: role}
		for _, t := range defs {
			cur, assigned := current[role][t.Name]
			if !assigned {
				rv.Available = append(rv.Available, t)
				continue
			}
			_, bad := unusable[role+"\x00"+t.Name]
			c := cellView{Target: t.Name, Current: cur.String(), Options: []option{{"none", "none"}, {"ro", "ro"}},
				Capped: cur.Right == access.RW && !t.RW, Unusable: bad}
			if t.RW {
				c.Options = append(c.Options, option{"rw", "rw"})
				for _, f := range t.Filters {
					c.Options = append(c.Options, option{"rw:" + f.Name, filterLabel(f)})
				}
			}
			if !containsOption(c.Options, c.Current) { // e.g. a filter no longer defined: keep it selectable as is
				c.Options = append(c.Options, option{c.Current, c.Current + " (as stored)"})
			}
			rv.Cells = append(rv.Cells, c)
		}
		d.Roles = append(d.Roles, rv)
	}
	for _, e := range a.Dangling {
		d.Flagged = append(d.Flagged, flaggedView{e.Role, e.Target, e.Grant().String(), "the target is not in the configuration – ignored", "dangling"})
	}
	for _, e := range a.Capped {
		d.Flagged = append(d.Flagged, flaggedView{e.Role, e.Target, e.Grant().String(), "the target defines no rw access – acts as ro", "capped"})
	}
	for _, u := range a.Unusable {
		d.Flagged = append(d.Flagged, flaggedView{u.Role, u.Target, u.Grant().String(), u.Reason, "unusable"})
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	adminSettingsPage.Execute(w, d)
}

func containsOption(opts []option, v string) bool {
	for _, o := range opts {
		if o.Value == v {
			return true
		}
	}
	return false
}

func adminOnly(w http.ResponseWriter) {
	errorPage(w, http.StatusForbidden, "administrators only")
}

// formGrant parses a value from a form: none, ro, rw or rw:<filter>.
// Anything else is an invalid value, which the gate refuses (after its
// administrator check).
func formGrant(v string) access.Grant {
	g, err := access.ParseGrant(v)
	if err != nil {
		return access.Grant{Right: access.Right(255)}
	}
	return g
}

// assignmentSet changes one assignment: ro | rw | rw:<filter> sets, none
// removes. It serves the per-target forms and the "new role" form
// (form=add).
func (s *Server) assignmentSet(w http.ResponseWriter, r *http.Request, ss *session) {
	role, target := r.PostFormValue("role"), r.PostFormValue("target")
	right, expect := formGrant(r.PostFormValue("right")), formGrant(r.PostFormValue("expect"))
	var (
		c   access.Change
		err error
	)
	if right.Right == access.None && right.Filter == "" {
		c, err = s.gate.RemoveAssignmentGrant(r.Context(), ss.p, role, target, expect)
	} else {
		c, err = s.gate.SetAssignmentGrant(r.Context(), ss.p, role, target, right, expect)
	}
	add := addForm{Right: "ro"}
	if r.PostFormValue("form") == "add" {
		// refilled bounded; the template escapes it
		add = addForm{Role: gate.Clip(role), Target: gate.Clip(target), Right: gate.Clip(r.PostFormValue("right"))}
	}
	s.afterChange(w, r, ss, c, err, add)
}

// assignmentRemove revokes one assignment (also a dangling one).
func (s *Server) assignmentRemove(w http.ResponseWriter, r *http.Request, ss *session) {
	c, err := s.gate.RemoveAssignmentGrant(r.Context(), ss.p, r.PostFormValue("role"), r.PostFormValue("target"), formGrant(r.PostFormValue("expect")))
	s.afterChange(w, r, ss, c, err, addForm{Right: "ro"})
}

func (s *Server) afterChange(w http.ResponseWriter, r *http.Request, ss *session, c access.Change, err error, add addForm) {
	var ge *gate.Error
	switch {
	case err == nil:
		if c.NoOp() {
			s.setFlash(ss, toneInfo, "no change: "+c.Role+" → "+c.Target+" is already "+c.NewGrant().String())
		} else {
			s.setFlash(ss, toneSuccess, c.Role+" → "+c.Target+": "+c.OldGrant().String()+" → "+c.NewGrant().String()+" – applies to every request from now on")
		}
		http.Redirect(w, r, path("/settings"), http.StatusSeeOther)
	case errors.As(err, &ge) && ge.Code == gate.CodeForbidden:
		adminOnly(w)
	case errors.As(err, &ge) && ge.Code == gate.CodeConflict:
		s.renderTargets(w, ss, http.StatusConflict, "Nothing was changed: "+ge.Msg+". The page now shows the current state – review it and try again.", add)
	case errors.As(err, &ge) && ge.Code == gate.CodeUnavailable:
		s.renderTargets(w, ss, http.StatusServiceUnavailable, "Nothing was changed: "+ge.Msg, add)
	default:
		s.renderTargets(w, ss, http.StatusBadRequest, "Nothing was changed: "+errMsg(err), add)
	}
}
