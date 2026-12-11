package access

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Targets and filters of the rw filter tests.
func filterTargets() Targets {
	return Targets{
		"ha":     {HasRW: true, Kind: "http"},
		"box":    {HasRW: true, Kind: "ssh"},
		"viewer": {HasRW: false, Kind: "http"},
	}
}

func filterCatalogue() Filters {
	return Filters{
		"ha-lights":  {Description: "light services", HTTP: true},
		"ha-switch":  {Description: "switch services", HTTP: true},
		"ha-restart": {Description: "restart core", SSH: true},
		"both":       {Description: "both kinds", HTTP: true, SSH: true},
	}
}

const filterFile = `{
  "version": 2,
  "roles": {
    "agent-gate-scope-free":    { "ha": "rw", "box": "rw" },
    "agent-gate-scope-lights":  { "ha": {"right": "rw", "filter": "ha-lights"} },
    "agent-gate-scope-switch":  { "ha": {"right": "rw", "filter": "ha-switch"} },
    "agent-gate-scope-reader":  { "ha": "ro", "box": "ro" },
    "agent-gate-scope-restart": { "box": {"right": "rw", "filter": "ha-restart"} },
    "agent-gate-scope-unknown": { "ha": {"right": "rw", "filter": "no-such-filter"}, "box": {"right": "rw", "filter": "no-such-filter"} },
    "agent-gate-scope-wrongkind": { "ha": {"right": "rw", "filter": "ha-restart"}, "box": {"right": "rw", "filter": "ha-lights"} },
    "agent-gate-scope-capped":  { "viewer": {"right": "rw", "filter": "ha-lights"} }
  }
}`

func filterDecider(t *testing.T) *Decider {
	t.Helper()
	d := newTestDecider(t, filterFile, filterTargets())
	d.SetFilters(filterCatalogue())
	return d
}

// TestWriteScopeTruthTable is the decision truth table of the effective rule:
// unfiltered rw wins, filters of several roles are a union, an unknown filter
// or one without a rule for the target's kind grants only ro, ro roles add
// nothing.
func TestWriteScopeTruthTable(t *testing.T) {
	d := filterDecider(t)
	const s = ScopeRolePrefix
	tests := []struct {
		name    string
		roles   []string
		target  string
		right   Right
		err     error
		unr     bool
		filters []string
	}{
		{"unfiltered rw", []string{s + "free"}, "ha", RW, nil, true, nil},
		{"one filter", []string{s + "lights"}, "ha", RW, nil, false, []string{"ha-lights"}},
		{"union of filters", []string{s + "lights", s + "switch"}, "ha", RW, nil, false, []string{"ha-lights", "ha-switch"}},
		{"unfiltered wins over a filter", []string{s + "lights", s + "free"}, "ha", RW, nil, true, nil},
		{"unfiltered wins in any order", []string{s + "free", s + "switch", s + "lights"}, "ha", RW, nil, true, nil},
		{"ro role adds nothing to a filter", []string{s + "reader", s + "lights"}, "ha", RW, nil, false, []string{"ha-lights"}},
		{"ro only", []string{s + "reader"}, "ha", RO, ErrReadOnly, false, nil},
		{"unknown filter is ro", []string{s + "unknown"}, "ha", RO, ErrReadOnly, false, nil},
		{"unknown filter is ro on ssh too", []string{s + "unknown"}, "box", RO, ErrReadOnly, false, nil},
		{"ssh filter on http target is ro", []string{s + "wrongkind"}, "ha", RO, ErrReadOnly, false, nil},
		{"http filter on ssh target is ro", []string{s + "wrongkind"}, "box", RO, ErrReadOnly, false, nil},
		{"unknown filter does not widen a valid one", []string{s + "unknown", s + "lights"}, "ha", RW, nil, false, []string{"ha-lights"}},
		{"unknown filter with unfiltered rw", []string{s + "unknown", s + "free"}, "ha", RW, nil, true, nil},
		{"ssh filter", []string{s + "restart"}, "box", RW, nil, false, []string{"ha-restart"}},
		{"filter on a target without rw is capped", []string{s + "capped"}, "viewer", RO, ErrReadOnly, false, nil},
		{"no role", []string{}, "ha", None, ErrNotFound, false, nil},
		{"duplicate roles", []string{s + "lights", s + "lights"}, "ha", RW, nil, false, []string{"ha-lights"}},
	}
	for _, tt := range tests {
		p := member(tt.roles...)
		if got := d.Effective(p, tt.target); got != tt.right {
			t.Errorf("%s: Effective = %s, want %s", tt.name, got, tt.right)
		}
		sc, err := d.WriteScope(p, tt.target)
		if !errors.Is(err, tt.err) || (tt.err == nil && err != nil) {
			t.Errorf("%s: WriteScope error %v, want %v", tt.name, err, tt.err)
			continue
		}
		if err != nil {
			continue
		}
		if sc.Unrestricted != tt.unr || !slices.Equal(sc.Filters, tt.filters) {
			t.Errorf("%s: WriteScope = %+v, want unrestricted=%v filters=%v", tt.name, sc, tt.unr, tt.filters)
		}
	}
	// signing in is still required
	if _, err := d.WriteScope(Principal{OID: "x", Roles: []string{s + "free"}}, "ha"); !errors.Is(err, ErrSignInDenied) {
		t.Errorf("no member role: %v", err)
	}
}

func TestWriteScopeAllows(t *testing.T) {
	only := func(name string) func(string) bool { return func(f string) bool { return f == name } }
	never := func(string) bool { return false }
	if !(WriteScope{Unrestricted: true}).Allows(never) {
		t.Error("unrestricted must allow anything")
	}
	sc := WriteScope{Filters: []string{"a", "b"}}
	if !sc.Allows(only("b")) || !sc.Allows(only("a")) || sc.Allows(only("c")) || sc.Allows(never) {
		t.Error("union")
	}
	if (WriteScope{}).Allows(func(string) bool { return true }) {
		t.Error("an empty scope allows nothing")
	}
}

// A filter added to or removed from the configuration changes decisions at
// once (each decision reads the current catalogue).
func TestWriteScopeFollowsCatalogue(t *testing.T) {
	d := filterDecider(t)
	p := member(ScopeRolePrefix + "unknown")
	if d.Effective(p, "ha") != RO {
		t.Fatal("unknown filter must be ro")
	}
	f := filterCatalogue()
	f["no-such-filter"] = FilterInfo{HTTP: true}
	d.SetFilters(f)
	if sc, err := d.WriteScope(p, "ha"); err != nil || !slices.Equal(sc.Filters, []string{"no-such-filter"}) {
		t.Fatalf("after defining the filter: %+v %v", sc, err)
	}
	if d.Effective(p, "box") != RO {
		t.Error("an http-only filter must stay ro on the ssh target")
	}
	d.SetFilters(nil)
	if d.Effective(member(ScopeRolePrefix+"lights"), "ha") != RO {
		t.Error("all filters gone: filtered assignments must be ro")
	}
	if d.Effective(member(ScopeRolePrefix+"free"), "ha") != RW {
		t.Error("unfiltered rw is unaffected by the filter catalogue")
	}
}

func TestUnusableFilters(t *testing.T) {
	d := filterDecider(t)
	got := d.UnusableFilters()
	var keys []string
	for _, u := range got {
		keys = append(keys, u.Role+"/"+u.Target+"/"+u.Filter)
		if u.Reason == "" || !strings.Contains(u.Reason, "grants only ro") {
			t.Errorf("reason %q", u.Reason)
		}
	}
	want := []string{
		"agent-gate-scope-unknown/box/no-such-filter", "agent-gate-scope-unknown/ha/no-such-filter",
		"agent-gate-scope-wrongkind/box/ha-lights", "agent-gate-scope-wrongkind/ha/ha-restart",
	}
	if !slices.Equal(keys, want) {
		t.Errorf("unusable %v, want %v", keys, want)
	}
	if !strings.Contains(got[0].Reason, "not defined") || !strings.Contains(got[2].Reason, "no rule for ssh targets") {
		t.Errorf("reasons %q / %q", got[0].Reason, got[2].Reason)
	}
	// capped (no rw on the target) is reported as capped, not as unusable
	if c := d.Capped(); len(c) != 1 || c[0].Target != "viewer" || c[0].Filter != "ha-lights" {
		t.Errorf("capped %v", c)
	}
}

func TestSetGrantValidation(t *testing.T) {
	d := filterDecider(t)
	const role = ScopeRolePrefix + "new"
	bad := []struct {
		name   string
		target string
		g      Grant
	}{
		{"filter with ro", "ha", Grant{RO, "ha-lights"}},
		{"unknown filter", "ha", Grant{RW, "nope"}},
		{"wrong kind", "ha", Grant{RW, "ha-restart"}},
		{"wrong kind ssh", "box", Grant{RW, "ha-lights"}},
		{"invalid filter name", "ha", Grant{RW, "Bad Name"}},
		{"target without rw", "viewer", Grant{RW, "ha-lights"}},
		{"unknown target", "gone", Grant{RW, "ha-lights"}},
	}
	for _, tt := range bad {
		if _, err := d.SetGrant(role, tt.target, tt.g); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
	for _, tt := range []struct {
		target string
		g      Grant
	}{{"ha", Grant{RW, "ha-lights"}}, {"ha", Grant{RW, "both"}}, {"box", Grant{RW, "both"}}, {"box", Grant{RW, "ha-restart"}}} {
		if _, err := d.SetGrant(role, tt.target, tt.g); err != nil {
			t.Errorf("%s %s: %v", tt.target, tt.g, err)
		}
	}
	if _, err := d.UpdateGrant(role, "ha", Grant{None, "x"}, Grant{RW, "both"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("remove with a filter: %v", err)
	}
	if _, err := d.UpdateGrant(role, "ha", Grant{RW, ""}, Grant{RO, "both"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("expect ro with a filter: %v", err)
	}
}

// Conflict detection covers the filter: a change that saw another filter (or
// none) changes nothing.
func TestUpdateGrantConflictCoversFilter(t *testing.T) {
	d := filterDecider(t)
	const role = ScopeRolePrefix + "lights"
	c, err := d.UpdateGrant(role, "ha", Grant{RW, ""}, Grant{RW, "ha-switch"})
	if !errors.Is(err, ErrConflict) || c.OldGrant() != (Grant{RW, "ha-lights"}) {
		t.Fatalf("other filter expected: %+v %v", c, err)
	}
	if _, err := d.UpdateGrant(role, "ha", Grant{RO, ""}, Grant{RW, ""}); !errors.Is(err, ErrConflict) {
		t.Errorf("unfiltered expected: %v", err)
	}
	// the legacy Update (rights only) never matches a filtered value
	if _, err := d.Update(role, "ha", RO, RW); !errors.Is(err, ErrConflict) {
		t.Errorf("legacy Update over a filter: %v", err)
	}
	if g := d.Store().Assignments().GetGrant(role, "ha"); g != (Grant{RW, "ha-lights"}) {
		t.Fatalf("changed by a conflict: %v", g)
	}
	c, err = d.UpdateGrant(role, "ha", Grant{RW, "ha-switch"}, Grant{RW, "ha-lights"})
	if err != nil || c.NoOp() || c.AuditMessage() != "role=agent-gate-scope-lights old=rw new=rw filter_old=ha-lights filter_new=ha-switch" {
		t.Fatalf("change filter: %+v %v %q", c, err, c.AuditMessage())
	}
	c, err = d.UpdateGrant(role, "ha", Grant{RW, "ha-switch"}, Grant{RW, "ha-switch"})
	if err != nil || !c.NoOp() {
		t.Errorf("same value: %+v %v", c, err)
	}
	c, err = d.UpdateGrant(role, "ha", Grant{RW, ""}, Grant{RW, "ha-switch"})
	if err != nil || c.AuditMessage() != "role=agent-gate-scope-lights old=rw new=rw filter_old=ha-switch filter_new=none" {
		t.Errorf("drop filter: %v %q", err, c.AuditMessage())
	}
	c, err = d.UpdateGrant(role, "ha", Grant{RO, ""}, Grant{RW, ""})
	if err != nil || c.AuditMessage() != "role=agent-gate-scope-lights old=rw new=ro" {
		t.Errorf("no filter involved: the message is unchanged: %v %q", err, c.AuditMessage())
	}
	// Set (the CLI without --filter) replaces a filtered value with an unfiltered one
	d.SetGrant(role, "ha", Grant{RW, "ha-lights"})
	if c, err := d.Set(role, "ha", RW); err != nil || c.OldFilter != "ha-lights" || c.NewFilter != "" {
		t.Errorf("Set over a filter: %+v %v", c, err)
	}
}

// File format: version 1 keeps loading and is still written when no filter
// is present; version 2 is written as soon as one is; both read back.
func TestFileFormatVersions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	v1 := "{\"version\":1,\"roles\":{\"agent-gate-scope-a\":{\"ha\":\"rw\",\"box\":\"ro\"}}}"
	os.WriteFile(path, []byte(v1), 0o600)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDecider(s, filterTargets())
	d.SetFilters(filterCatalogue())

	// a change without filters writes version 1, exactly as before
	if _, err := d.Set("agent-gate-scope-a", "box", RW); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), `"version": 1`) || strings.Contains(string(b), "{\n        \"right\"") {
		t.Fatalf("no filter, want version 1:\n%s", b)
	}
	want1 := "{\n  \"version\": 1,\n  \"roles\": {\n    \"agent-gate-scope-a\": {\n      \"box\": \"rw\",\n      \"ha\": \"rw\"\n    }\n  }\n}\n"
	if string(b) != want1 {
		t.Fatalf("version 1 file:\n%s\nwant:\n%s", b, want1)
	}

	// a filter makes it version 2
	if _, err := d.SetGrant("agent-gate-scope-a", "ha", Grant{RW, "ha-lights"}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	want2 := "{\n  \"version\": 2,\n  \"roles\": {\n    \"agent-gate-scope-a\": {\n      \"box\": \"rw\",\n      \"ha\": {\n        \"right\": \"rw\",\n        \"filter\": \"ha-lights\"\n      }\n    }\n  }\n}\n"
	if string(b) != want2 {
		t.Fatalf("version 2 file:\n%s\nwant:\n%s", b, want2)
	}
	a, err := Parse(b)
	if err != nil || a.GetGrant("agent-gate-scope-a", "ha") != (Grant{RW, "ha-lights"}) || a.Get("agent-gate-scope-a", "box") != RW {
		t.Fatalf("round trip: %v %v", a, err)
	}
	if !slices.Equal(Must(Parse(a.Encode())).Entries(), a.Entries()) {
		t.Error("Parse(Encode(a)) != a")
	}
	// reopening reads version 2
	s2, err := Open(path)
	if err != nil || s2.Assignments().GetGrant("agent-gate-scope-a", "ha").Filter != "ha-lights" {
		t.Fatalf("reopen: %v", err)
	}

	// removing the last filter goes back to version 1
	if _, err := d.SetGrant("agent-gate-scope-a", "ha", Grant{RW, ""}); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	if string(b) != want1 {
		t.Fatalf("after the last filter is gone:\n%s", b)
	}

	// a file without "version" and strings only is version 1; strings in a version 2 file are fine
	for _, ok := range []string{
		`{"roles":{"agent-gate-scope-a":{"ha":"ro"}}}`,
		`{"version":2,"roles":{"agent-gate-scope-a":{"ha":"rw","box":"ro"}}}`,
		`{"roles":{"agent-gate-scope-a":{"ha":{"filter":"f","right":"rw"}}},"version":2}`,
	} {
		if _, err := Parse([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}

// Must is a test helper.
func Must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestParseFilterStrict(t *testing.T) {
	const r = `"agent-gate-scope-a"`
	bad := map[string]string{
		"object in version 1":       `{"version":1,"roles":{` + r + `:{"ha":{"right":"rw","filter":"f"}}}}`,
		"object without version":    `{"roles":{` + r + `:{"ha":{"right":"rw","filter":"f"}}}}`,
		"version after roles, v1":   `{"roles":{` + r + `:{"ha":{"right":"rw","filter":"f"}}},"version":1}`,
		"filter with ro":            `{"version":2,"roles":{` + r + `:{"ha":{"right":"ro","filter":"f"}}}}`,
		"empty filter":              `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":""}}}}`,
		"invalid filter name":       `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":"Bad Name"}}}}`,
		"unknown field":             `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":"f","note":"x"}}}}`,
		"duplicate field":           `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":"f","filter":"g"}}}}`,
		"missing filter":            `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw"}}}}`,
		"missing right":             `{"version":2,"roles":{` + r + `:{"ha":{"filter":"f"}}}}`,
		"empty object":              `{"version":2,"roles":{` + r + `:{"ha":{}}}}`,
		"non-string filter":         `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":1}}}}`,
		"non-string right":          `{"version":2,"roles":{` + r + `:{"ha":{"right":true,"filter":"f"}}}}`,
		"bad right in object":       `{"version":2,"roles":{` + r + `:{"ha":{"right":"admin","filter":"f"}}}}`,
		"nested object":             `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":{"x":1}}}}}`,
		"array value":               `{"version":2,"roles":{` + r + `:{"ha":["rw"]}}}`,
		"number value":              `{"version":2,"roles":{` + r + `:{"ha":2}}}`,
		"null value":                `{"version":2,"roles":{` + r + `:{"ha":null}}}`,
		"version 2 as string":       `{"version":"2","roles":{}}`,
		"version 2.0":               `{"version":2.0,"roles":{}}`,
		"object, missing close":     `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":"f"}}}`,
		"filter with colon":         `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":"a:b"}}}}`,
		"filter name too long":      `{"version":2,"roles":{` + r + `:{"ha":{"right":"rw","filter":"` + strings.Repeat("a", 64) + `"}}}}`,
		"object for a fixed role":   `{"version":2,"roles":{"agent-gate-admin":{"ha":{"right":"rw","filter":"f"}}}}`,
		"trailing data after v2":    `{"version":2,"roles":{}} {}`,
		"string with filter syntax": `{"version":2,"roles":{` + r + `:{"ha":"rw:f"}}}`,
	}
	for name, in := range bad {
		if a, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: Parse succeeded: %v", name, a.Entries())
		}
	}
}

func TestParseGrant(t *testing.T) {
	for in, want := range map[string]Grant{"none": {}, "ro": {RO, ""}, "rw": {RW, ""}, "rw:ha-lights": {RW, "ha-lights"}} {
		if g, err := ParseGrant(in); err != nil || g != want || (in != "none" && g.String() != in) {
			t.Errorf("%q: %v %v", in, g, err)
		}
	}
	for _, in := range []string{"", "ro:x", "rw:", "rw:Bad", "admin", "none:x", "rw:a:b"} {
		if g, err := ParseGrant(in); err == nil {
			t.Errorf("%q accepted: %v", in, g)
		}
	}
}
