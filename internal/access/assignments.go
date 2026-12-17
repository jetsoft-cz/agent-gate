package access

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// File format versions of assignments.json. Version 1 has only string values
// ("ro" | "rw"); version 2 adds the object value {"right": "rw", "filter":
// "<name>"} for an rw narrowed by an rw filter. A file without "version" is
// read as version 1; any other value is rejected. Encode writes version 1
// unless an assignment carries a filter (then FileVersionFilters), so a
// deployment without filters keeps exactly the file it had.
const (
	FileVersion        = 1
	FileVersionFilters = 2
)

// Assignments maps permission role → target → Grant (RO, RW, or RW narrowed
// by a named rw filter). A value is immutable: mutations produce a new value,
// so a reader holding one never observes a half-applied change. The zero
// value and nil are empty.
//
// File format (assignments.json):
//
//	{ "version": 1, "roles": { "<role>": { "<target>": "ro" | "rw" } } }
//	{ "version": 2, "roles": { "<role>": { "<target>": "ro" | "rw" | {"right": "rw", "filter": "<name>"} } } }
//
// Parsing is strict: unknown or duplicate keys (also inside an object
// value), invalid names, fixed or reserved roles, rights other than
// "ro"/"rw", an object value in a version 1 file, an object without both
// "right" and "filter", an empty or invalid filter name, a filter with "ro",
// trailing data and an empty file are errors. A role with no targets is
// accepted and dropped. Targets and filters are not checked against the
// configuration when parsing: assignments of targets that no longer exist are
// kept (see Dangling) and ignored by decisions; an assignment naming a filter
// that does not exist (or does not apply to the target's kind) grants only RO
// (see UnusableFilters).
type Assignments struct {
	roles map[string]map[string]Grant
}

// Grant is a stored assignment value: RO, or RW – unrestricted (Filter "")
// or narrowed to what the named rw filter allows to be submitted. A filter
// with RO is invalid.
type Grant struct {
	Right  Right
	Filter string
}

// String returns "none", "ro", "rw" or "rw:<filter>".
func (g Grant) String() string {
	if g.Filter != "" {
		return g.Right.String() + ":" + g.Filter
	}
	return g.Right.String()
}

// ParseGrant parses the form written by String: "none" (the zero Grant),
// "ro", "rw" or "rw:<filter>". It is the form of the UI's forms.
func ParseGrant(s string) (Grant, error) {
	if s == "none" {
		return Grant{}, nil
	}
	right, filter, hasFilter := strings.Cut(s, ":")
	r, err := ParseRight(right)
	if err != nil {
		return Grant{}, err
	}
	g := Grant{Right: r, Filter: filter}
	if hasFilter {
		if filter == "" {
			return Grant{}, fmt.Errorf("%w: empty filter name", ErrInvalid)
		}
		if err := g.validate(); err != nil {
			return Grant{}, err
		}
	}
	return g, nil
}

// validate checks a stored grant: RO or RW, and a filter only with RW and
// with a valid name.
func (g Grant) validate() error {
	if !g.Right.valid() {
		return fmt.Errorf("%w: right %s (want ro or rw)", ErrInvalid, g.Right)
	}
	if g.Filter == "" {
		return nil
	}
	if g.Right != RW {
		return fmt.Errorf("%w: an rw filter (%q) narrows rw; it cannot be combined with %s", ErrInvalid, g.Filter, g.Right)
	}
	return ValidateFilterName(g.Filter)
}

// Entry is one assignment.
type Entry struct {
	Role   string
	Target string
	Right  Right
	Filter string // rw filter narrowing an RW ("" = unrestricted)
}

// Grant returns the entry's value.
func (e Entry) Grant() Grant { return Grant{e.Right, e.Filter} }

// Get returns the right a role holds on a target (None if unassigned).
func (a *Assignments) Get(role, target string) Right {
	return a.GetGrant(role, target).Right
}

// GetGrant returns what a role holds on a target (zero Grant if unassigned).
func (a *Assignments) GetGrant(role, target string) Grant {
	if a == nil {
		return Grant{}
	}
	return a.roles[role][target]
}

// HasFilters reports whether any assignment carries an rw filter.
func (a *Assignments) HasFilters() bool {
	if a == nil {
		return false
	}
	for _, ts := range a.roles {
		for _, g := range ts {
			if g.Filter != "" {
				return true
			}
		}
	}
	return false
}

// Len returns the number of assignments.
func (a *Assignments) Len() int {
	if a == nil {
		return 0
	}
	n := 0
	for _, ts := range a.roles {
		n += len(ts)
	}
	return n
}

// Entries returns all assignments sorted by role, then target.
func (a *Assignments) Entries() []Entry {
	return a.filter(func(Entry) bool { return true })
}

// Dangling returns the assignments whose target is not in the catalogue,
// sorted. They are ignored by decisions; the UI flags them.
func (a *Assignments) Dangling(t Targets) []Entry {
	return a.filter(func(e Entry) bool { _, ok := t[e.Target]; return !ok })
}

// Capped returns the RW assignments of existing targets that define no rw
// access, sorted. Decisions treat them as RO; the UI flags them.
func (a *Assignments) Capped(t Targets) []Entry {
	return a.filter(func(e Entry) bool {
		info, ok := t[e.Target]
		return ok && e.Right == RW && !info.HasRW
	})
}

// UnusableFilter is an RW assignment whose rw filter cannot be applied: the
// filter is not defined in the configuration, or it has no rule for the
// target's kind. Decisions treat it as RO (fail closed: never as an
// unfiltered RW); the UI flags it.
type UnusableFilter struct {
	Entry
	Reason string
}

// UnusableFilters returns the filtered RW assignments of configured targets
// that define rw whose filter is unknown or does not apply to the target's
// kind, sorted.
func (a *Assignments) UnusableFilters(t Targets, f Filters) []UnusableFilter {
	out := []UnusableFilter{}
	for _, e := range a.filter(func(e Entry) bool {
		info, ok := t[e.Target]
		return ok && info.HasRW && e.Right == RW && e.Filter != ""
	}) {
		if why := f.problem(e.Filter, t[e.Target].Kind); why != "" {
			out = append(out, UnusableFilter{e, why})
		}
	}
	return out
}

func (a *Assignments) filter(keep func(Entry) bool) []Entry {
	out := []Entry{}
	if a == nil {
		return out
	}
	for role, ts := range a.roles {
		for target, g := range ts {
			if e := (Entry{role, target, g.Right, g.Filter}); keep(e) {
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		return out[i].Target < out[j].Target
	})
	return out
}

// withGrant returns a copy of a with role/target set to g (Right None removes
// it). Only the changed role's inner map is copied; others are shared, which
// is safe because values are never mutated after construction.
func (a *Assignments) withGrant(role, target string, g Grant) *Assignments {
	out := &Assignments{roles: map[string]map[string]Grant{}}
	if a != nil {
		for k, v := range a.roles {
			out.roles[k] = v
		}
	}
	inner := map[string]Grant{}
	for k, v := range out.roles[role] {
		inner[k] = v
	}
	if g.Right == None {
		delete(inner, target)
	} else {
		inner[target] = g
	}
	if len(inner) == 0 {
		delete(out.roles, role)
	} else {
		out.roles[role] = inner
	}
	return out
}

// withoutRole returns a copy of a without role.
func (a *Assignments) withoutRole(role string) *Assignments {
	out := &Assignments{roles: map[string]map[string]Grant{}}
	if a != nil {
		for k, v := range a.roles {
			if k != role {
				out.roles[k] = v
			}
		}
	}
	return out
}

// Encode returns the file form of a: indented JSON with sorted keys and a
// trailing newline. Parse(Encode(a)) equals a. The version is
// FileVersionFilters if any assignment carries an rw filter and FileVersion
// otherwise – a file without filters is byte for byte what earlier versions
// of the gate wrote.
func (a *Assignments) Encode() []byte {
	type filtered struct {
		Right  string `json:"right"`
		Filter string `json:"filter"`
	}
	type file struct {
		Version int                       `json:"version"`
		Roles   map[string]map[string]any `json:"roles"`
	}
	f := file{Version: FileVersion, Roles: map[string]map[string]any{}}
	if a.HasFilters() {
		f.Version = FileVersionFilters
	}
	if a != nil {
		for role, ts := range a.roles {
			m := map[string]any{}
			for target, g := range ts {
				if g.Filter != "" {
					m[target] = filtered{g.Right.String(), g.Filter}
				} else {
					m[target] = g.Right.String()
				}
			}
			f.Roles[role] = m
		}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		panic(err) // cannot happen: only strings and maps of strings
	}
	return append(b, '\n')
}

// Parse reads the file form of assignments (see Assignments).
func Parse(data []byte) (*Assignments, error) {
	p := parser{dec: json.NewDecoder(bytes.NewReader(data))}
	p.dec.UseNumber()
	a, err := p.file()
	if err != nil {
		return nil, fmt.Errorf("assignments: %w", err)
	}
	return a, nil
}

// parser walks the JSON token stream so that duplicate keys, which
// encoding/json would silently resolve to the last one, are rejected.
type parser struct {
	dec     *json.Decoder
	version int    // as declared (0 = absent, read as 1)
	objects string // the first role/target with an object value, if any
}

var errSyntax = errors.New("malformed assignments file")

func (p *parser) token() (json.Token, error) {
	tok, err := p.dec.Token()
	if err == io.EOF {
		return nil, fmt.Errorf("%w: unexpected end of input", errSyntax)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSyntax, err)
	}
	return tok, nil
}

func (p *parser) delim(want json.Delim) error {
	tok, err := p.token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("%w: expected %q, got %v", errSyntax, want, tok)
	}
	return nil
}

func (p *parser) key(seen map[string]bool, where string) (string, error) {
	tok, err := p.token()
	if err != nil {
		return "", err
	}
	k, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("%w: expected a key in %s, got %v", errSyntax, where, tok)
	}
	if seen[k] {
		return "", fmt.Errorf("%w: duplicate key %q in %s", errSyntax, k, where)
	}
	seen[k] = true
	return k, nil
}

func (p *parser) file() (*Assignments, error) {
	a := &Assignments{roles: map[string]map[string]Grant{}}
	if err := p.delim('{'); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for p.dec.More() {
		k, err := p.key(seen, "the top level")
		if err != nil {
			return nil, err
		}
		switch k {
		case "version":
			tok, err := p.token()
			if err != nil {
				return nil, err
			}
			n, ok := tok.(json.Number)
			switch {
			case ok && n.String() == "1":
				p.version = FileVersion
			case ok && n.String() == "2":
				p.version = FileVersionFilters
			default:
				return nil, fmt.Errorf("%w: unsupported version %v (want %d or %d)", errSyntax, tok, FileVersion, FileVersionFilters)
			}
		case "roles":
			if err := p.roles(a); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%w: unknown field %q", errSyntax, k)
		}
	}
	if err := p.delim('}'); err != nil {
		return nil, err
	}
	if _, err := p.dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after the object", errSyntax)
	}
	// "version" may come after "roles", so the object form is checked here.
	if p.objects != "" && p.version != FileVersionFilters {
		return nil, fmt.Errorf("%w: %s: an object value (rw filter) needs \"version\": %d", errSyntax, p.objects, FileVersionFilters)
	}
	return a, nil
}

func (p *parser) roles(a *Assignments) error {
	if err := p.delim('{'); err != nil {
		return err
	}
	seen := map[string]bool{}
	for p.dec.More() {
		role, err := p.key(seen, "roles")
		if err != nil {
			return err
		}
		if err := ValidateRole(role); err != nil {
			return err
		}
		if err := p.delim('{'); err != nil {
			return err
		}
		ts := map[string]Grant{}
		tseen := map[string]bool{}
		for p.dec.More() {
			target, err := p.key(tseen, "role "+role)
			if err != nil {
				return err
			}
			if err := ValidateTarget(target); err != nil {
				return err
			}
			g, err := p.value(role, target)
			if err != nil {
				return err
			}
			ts[target] = g
		}
		if err := p.delim('}'); err != nil {
			return err
		}
		if len(ts) > 0 {
			a.roles[role] = ts
		}
	}
	return p.delim('}')
}

// value reads one assignment value: a string "ro" | "rw", or (version 2) an
// object {"right": "rw", "filter": "<name>"} with exactly these two keys.
func (p *parser) value(role, target string) (Grant, error) {
	where := role + "/" + target
	tok, err := p.token()
	if err != nil {
		return Grant{}, err
	}
	switch v := tok.(type) {
	case string:
		r, err := ParseRight(v)
		if err != nil {
			return Grant{}, fmt.Errorf("%s: %w", where, err)
		}
		return Grant{Right: r}, nil
	case json.Delim:
		if v != '{' {
			break
		}
		if p.objects == "" {
			p.objects = where
		}
		var (
			g     Grant
			right string
		)
		seen := map[string]bool{}
		for p.dec.More() {
			k, err := p.key(seen, where)
			if err != nil {
				return Grant{}, err
			}
			if k != "right" && k != "filter" {
				return Grant{}, fmt.Errorf("%w: %s: unknown field %q (an object value has \"right\" and \"filter\")", errSyntax, where, k)
			}
			tok, err := p.token()
			if err != nil {
				return Grant{}, err
			}
			s, ok := tok.(string)
			if !ok {
				return Grant{}, fmt.Errorf("%w: %s: %q must be a string, got %v", errSyntax, where, k, tok)
			}
			if k == "right" {
				right = s
			} else {
				g.Filter = s
			}
		}
		if err := p.delim('}'); err != nil {
			return Grant{}, err
		}
		if !seen["right"] || !seen["filter"] {
			return Grant{}, fmt.Errorf("%w: %s: an object value needs both \"right\" and \"filter\" (an unfiltered right is written as a string)", errSyntax, where)
		}
		r, err := ParseRight(right)
		if err != nil {
			return Grant{}, fmt.Errorf("%s: %w", where, err)
		}
		g.Right = r
		if g.Filter == "" {
			return Grant{}, fmt.Errorf("%s: %w: empty filter name", where, ErrInvalid)
		}
		if err := g.validate(); err != nil {
			return Grant{}, fmt.Errorf("%s: %w", where, err)
		}
		return g, nil
	}
	return Grant{}, fmt.Errorf("%w: right of %s must be a string or an object, got %v", errSyntax, where, tok)
}

// with is withGrant for an unfiltered right.
func (a *Assignments) with(role, target string, r Right) *Assignments {
	return a.withGrant(role, target, Grant{Right: r})
}

// WithGrant returns a copy of a with role/target set to g (Right None
// removes it); a is not changed.
func (a *Assignments) WithGrant(role, target string, g Grant) *Assignments {
	return a.withGrant(role, target, g)
}

// Map returns the assignments as role → target → grant string (Grant.String),
// the form of an exported policy's [assignments] section.
func (a *Assignments) Map() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, e := range a.Entries() {
		if out[e.Role] == nil {
			out[e.Role] = map[string]string{}
		}
		out[e.Role][e.Target] = e.Grant().String()
	}
	return out
}

// FromMap builds assignments from role → target → grant string (the form of
// Map). Names and values are validated; targets and filters are not checked
// against a configuration (as Parse).
func FromMap(m map[string]map[string]string) (*Assignments, error) {
	out := &Assignments{roles: map[string]map[string]Grant{}}
	for role, ts := range m {
		if err := ValidateRole(role); err != nil {
			return nil, err
		}
		for target, s := range ts {
			if err := ValidateTarget(target); err != nil {
				return nil, err
			}
			g, err := ParseGrant(s)
			if err != nil {
				return nil, err
			}
			if g.Right == None {
				return nil, fmt.Errorf("%w: %s on %s: none is not an assignment", ErrInvalid, role, target)
			}
			out = out.withGrant(role, target, g)
		}
	}
	return out, nil
}
