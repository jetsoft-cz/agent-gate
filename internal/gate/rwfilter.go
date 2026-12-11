package gate

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

// ── rw filters ──────────────────────────────────────────────────────────────
//
// An rw assignment may be narrowed by an rw filter (config [rw_filters.*],
// referenced by name from assignments.json). Which filters apply to a person
// on a target is decided by internal/access (Decider.WriteScope: any role with
// unfiltered rw → unrestricted; otherwise the union of the filters of the
// person's rw roles; a filter that is unknown or has no rule for the target's
// kind grants only ro). This file matches requests against those filters. A
// filter never replaces approval: it only narrows what may be submitted.
//
// The check runs at submission, at approval and before every executed step,
// each time with the roles of that moment and the assignments and filters
// current then – so a filter added after submission blocks the approval of a
// request that no longer fits, and a filter removed makes it approvable.
//
// Under a filter the stored content is canonical, so what is approved is
// byte for byte what is executed:
//   - ssh: the command is parsed like an ro ssh-allowlist command
//     (policy.Split: no shell metacharacters, quotes are literal), argv must
//     pass the filter's allowlist, and the stored command is every argument
//     re-quoted (policy.RemoteCommand) – free-form shell is not available.
//     If the admitting filter (the first by name among the person's
//     filters that admits argv) has an ssh_prefix, it is stored with the
//     step (approval.Step.Prefix) and sent as prefix + " " + command, like
//     the ro prefix. The prefix is part of the stored content and of the
//     hash: approval covers the exact bytes sent. At approval and before
//     every step the prefix is derived again from the configuration; if it
//     differs from the stored one (the filter's ssh_prefix changed, or
//     another filter now admits the command first), the request no longer
//     fits and cannot be approved or run – it has to be submitted again.
//   - http: the path is resolved exactly as the executor resolves it
//     (httpexec.ResolvePath: no dot segments, no encoded '.', '/' or '\'),
//     its decoded form must not contain '?' or '#' (an encoded '?' would make
//     the matched path differ from the sent one), "METHOD /path" must match a
//     route of the filter (policy.RouteMatch; the query string is not
//     matched, like ro extra_routes), headers that can change the method or
//     route (X-HTTP-Method-Override, X-Original-URL, …) are refused, and the
//     stored path is the executor's form (decoded, then escaped) plus the
//     query as given.
// At approval and execution a step whose stored content is not in that
// canonical form (it was submitted while the person's rw was unrestricted)
// does not fit a filter.

// filterBase resolves agent paths for matching; only the path is used.
const filterBase = "http://rw-filter.invalid"

// writeScope returns p's write scope on target (rw already authorized).
func (g *Gate) writeScope(p access.Principal, target string) (access.WriteScope, error) {
	sc, err := g.access.WriteScope(p, target)
	switch {
	case err == nil:
		return sc, nil
	case errors.Is(err, access.ErrSignInDenied):
		return sc, errSignIn()
	case errors.Is(err, access.ErrReadOnly):
		return sc, errReadOnly(target)
	}
	return sc, errNotFound(target)
}

// canonicalStep returns the canonical form of one step for filter matching,
// with what matching needs: argv (ssh) or the method and the decoded path
// (http). It refuses what can never satisfy a filter.
func canonicalStep(kind string, s approval.Step, submit bool) (canon approval.Step, argv []string, method, path string, err error) {
	switch kind {
	case "ssh":
		if !submit {
			// stored: must be exactly the re-quoted form made at submission
			argv, err = policy.ParseRemoteCommand(s.Exec)
			if err != nil {
				return s, nil, "", "", errors.New("it was submitted while your write access was not filtered and is not in the form a filter checks")
			}
			return s, argv, "", "", nil
		}
		argv, err = policy.Split(s.Exec)
		if err != nil {
			return s, nil, "", "", fmt.Errorf("under an rw filter an ssh step is one program with literal arguments, without shell syntax: %v", err)
		}
		return approval.Step{Exec: policy.RemoteCommand("", argv)}, argv, "", "", nil
	case "http":
		if s.HTTP == nil {
			return s, nil, "", "", errors.New("not an http step")
		}
		h := *s.HTTP
		if name, ok := policy.OverrideHeader(h.Headers); ok {
			return s, nil, "", "", fmt.Errorf("header %q can change the method or route on the target and is not allowed under an rw filter", name)
		}
		u, err := httpexec.ResolvePath(filterBase, h.Path)
		if err != nil {
			return s, nil, "", "", err
		}
		if strings.ContainsAny(u.Path, "?#") {
			return s, nil, "", "", errors.New("the path must not contain an encoded '?' or '#' under an rw filter")
		}
		h.Method = strings.ToUpper(h.Method)
		h.Path = (&url.URL{Path: u.Path}).EscapedPath()
		if u.RawQuery != "" {
			h.Path += "?" + u.RawQuery
		}
		return approval.Step{HTTP: &h}, nil, h.Method, u.Path, nil
	}
	return s, nil, "", "", fmt.Errorf("target kind %q has no rw filters", kind)
}

// stepMatches reports whether one canonical step satisfies the named filter
// on a target of kind.
func (g *Gate) stepMatches(filter, kind string, argv []string, method, path string) bool {
	rf := g.conf().RWFilter(filter)
	if rf == nil {
		return false
	}
	switch kind {
	case "ssh":
		return rf.SSHAllowlist != nil && rf.SSHAllowlist.Check(argv) == nil
	case "http":
		return len(rf.HTTP) > 0 && policy.RouteAllowed(rf.HTTP, method, path)
	}
	return false
}

// applyFilters checks steps against p's write scope on target. At
// submission (submit true) it returns the steps in canonical form (the form
// that is stored, hashed, shown and executed); at approval and execution the
// stored steps must already be canonical. An unrestricted scope returns the
// steps unchanged. first is the number (from 1) of the first step, for
// messages; a refusal has code CodeRWFilter.
func (g *Gate) applyFilters(p access.Principal, target string, t config.Target, steps []approval.Step, submit bool, first int) ([]approval.Step, error) {
	scope, err := g.writeScope(p, target)
	if err != nil {
		return nil, err
	}
	if scope.Unrestricted {
		return steps, nil
	}
	out := make([]approval.Step, len(steps))
	for i, s := range steps {
		n := first + i
		if s.Put != nil {
			// put_file: dest must match the put rules of one of the filters
			// (a filter without put rules admits no put_file step)
			if !scope.Allows(func(f string) bool { return g.putMatches(f, s.Put.Dest) }) {
				return nil, g.filterRefusal(target, t.Kind, scope, n, "a put_file step must match the put rules of one of them, and its dest matches none", submit)
			}
			out[i] = s
			continue
		}
		canon, argv, method, path, err := canonicalStep(t.Kind, s, submit)
		if err != nil {
			return nil, g.filterRefusal(target, t.Kind, scope, n, err.Error(), submit)
		}
		if !scope.Allows(func(f string) bool { return g.stepMatches(f, t.Kind, argv, method, path) }) {
			return nil, g.filterRefusal(target, t.Kind, scope, n, "it matches none of them", submit)
		}
		if t.Kind == "ssh" {
			// the fixed prefix of the admitting filter (first by name)
			name, prefix := g.sshPrefix(scope, argv)
			canon.Prefix, canon.PrefixFilter = prefix, ""
			if prefix != "" {
				canon.PrefixFilter = name
			}
			if !submit && canon.Prefix != s.Prefix {
				// never the prefix texts: this message also reaches the agent
				// (a step refused at execution, in rw_status)
				return nil, g.filterRefusal(target, t.Kind, scope, n, fmt.Sprintf("the fixed prefix (of rw filter %q) is no longer the one the request was submitted with", name), submit)
			}
		}
		if !submit && !sameStep(canon, s) {
			return nil, g.filterRefusal(target, t.Kind, scope, n, "it was submitted while your write access was not filtered and is not in the form a filter checks", submit)
		}
		out[i] = canon
	}
	return out, nil
}

// sshPrefix picks the rw filter whose ssh_prefix applies to an admitted ssh
// command: the first filter of the scope, by name, that admits argv. It
// returns that filter's name and prefix ("" if it has none). Deterministic,
// so submission, approval and execution agree as long as the configuration
// and assignments do.
func (g *Gate) sshPrefix(scope access.WriteScope, argv []string) (filter, prefix string) {
	names := slices.Clone(scope.Filters)
	slices.Sort(names)
	for _, f := range names {
		if g.stepMatches(f, "ssh", argv, "", "") {
			return f, g.conf().RWFilter(f).SSHPrefix
		}
	}
	return "", ""
}

// sameStep reports whether two steps carry the same content.
func sameStep(a, b approval.Step) bool {
	if (a.HTTP == nil) != (b.HTTP == nil) || a.Exec != b.Exec || a.Prefix != b.Prefix {
		return false
	}
	if a.HTTP == nil {
		return true
	}
	x, y := a.HTTP, b.HTTP
	if x.Method != y.Method || x.Path != y.Path || x.Body != y.Body || len(x.Headers) != len(y.Headers) {
		return false
	}
	for k, v := range x.Headers {
		if w, ok := y.Headers[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// filterRefusal explains a refusal by the rw filters. At submission it names
// the allowed forms in general terms – the descriptions of the filters that
// apply (the agent acts for a person who holds those roles).
func (g *Gate) filterRefusal(target, kind string, scope access.WriteScope, step int, why string, submit bool) *Error {
	if !submit {
		return errf(CodeRWFilter, "step %d does not fit the rw filters of your roles on target %q as they are now (%s) – the request cannot be approved or run; reject it", step, target, why).seeTarget(target)
	}
	form := ""
	switch kind {
	case "ssh":
		form = " An ssh step under a filter is a single program with literal arguments (no pipes, redirects or other shell syntax); it is checked like an ro command and stored with every argument quoted."
	case "http":
		form = " An http step under a filter must match one of the filter's METHOD /path routes (the query string is not checked)."
	}
	return errf(CodeRWFilter, "step %d: your write access to target %q is limited by rw filters and %s. Allowed: %s.%s", step, target, why, g.describeFilters(scope), form).seeTarget(target)
}

// describeFilters lists the filters of a scope as "name (description)".
func (g *Gate) describeFilters(scope access.WriteScope) string {
	var parts []string
	for _, f := range g.filterInfos(scope) {
		parts = append(parts, f.Name+" ("+f.Description+")")
	}
	return strings.Join(parts, "; ")
}

// FilterDesc names an rw filter and says what it allows (its description
// from the configuration).
type FilterDesc struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (g *Gate) filterInfos(scope access.WriteScope) []FilterDesc {
	var out []FilterDesc
	for _, f := range scope.Filters {
		d := FilterDesc{Name: f}
		if rf := g.conf().RWFilter(f); rf != nil {
			d.Description = rf.Description
		}
		out = append(out, d)
	}
	return out
}
