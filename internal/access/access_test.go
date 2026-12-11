package access

import (
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// testTargets: "router" and "ha" define rw, "cam" is read-only.
func testTargets() Targets {
	return Targets{
		"router": {HasRW: true},
		"ha":     {HasRW: true},
		"cam":    {HasRW: false},
	}
}

const testFile = `{
  "version": 1,
  "roles": {
    "agent-gate-scope-infra-ro":   { "router": "ro", "ha": "ro" },
    "agent-gate-scope-infra-rw":   { "router": "rw" },
    "agent-gate-scope-cam.rw_bad": { "cam": "rw" },
    "agent-gate-scope-old":        { "gone": "rw", "ha": "ro" }
  }
}`

// newTestDecider writes content (if not empty) to a fresh assignments file
// and returns a Decider over it.
func newTestDecider(t *testing.T, content string, targets Targets) *Decider {
	t.Helper()
	path := filepath.Join(t.TempDir(), FileName)
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return NewDecider(s, targets)
}

func member(roles ...string) Principal {
	return Principal{OID: "00000000-0000-0000-0000-000000000001", Name: "Test", Roles: append([]string{RoleMember}, roles...)}
}

func TestMaySignInAndIsAdmin(t *testing.T) {
	const oid = "oid-1"
	cases := []struct {
		name         string
		p            Principal
		signIn, admn bool
	}{
		{"no roles", Principal{OID: oid}, false, false},
		{"nil roles empty oid", Principal{}, false, false},
		{"member", Principal{OID: oid, Roles: []string{RoleMember}}, true, false},
		{"admin", Principal{OID: oid, Roles: []string{RoleAdmin}}, true, true},
		{"both", Principal{OID: oid, Roles: []string{RoleAdmin, RoleMember}}, true, true},
		{"permission role only", Principal{OID: oid, Roles: []string{"agent-gate-scope-infra-rw"}}, false, false},
		{"member empty oid", Principal{Roles: []string{RoleMember}}, false, false},
		{"admin empty oid", Principal{Roles: []string{RoleAdmin}}, false, false},
		{"case differs", Principal{OID: oid, Roles: []string{"Agent-Gate-Member", "AGENT-GATE-ADMIN"}}, false, false},
		{"whitespace", Principal{OID: oid, Roles: []string{" agent-gate-member", "agent-gate-admin "}}, false, false},
		{"prefix only", Principal{OID: oid, Roles: []string{"agent-gate-", "agent-gate-memberx"}}, false, false},
		{"empty strings and dupes", Principal{OID: oid, Roles: []string{"", RoleMember, "", RoleMember}}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := MaySignIn(c.p); got != c.signIn {
				t.Errorf("MaySignIn = %v, want %v", got, c.signIn)
			}
			if got := IsAdmin(c.p); got != c.admn {
				t.Errorf("IsAdmin = %v, want %v", got, c.admn)
			}
		})
	}
}

func TestRight(t *testing.T) {
	if !(None < RO && RO < RW) {
		t.Fatal("rights not ordered None < RO < RW")
	}
	for _, c := range []struct {
		r Right
		s string
	}{{None, "none"}, {RO, "ro"}, {RW, "rw"}, {Right(9), "invalid(9)"}} {
		if c.r.String() != c.s {
			t.Errorf("%d.String() = %q, want %q", c.r, c.r.String(), c.s)
		}
	}
	for s, want := range map[string]Right{"ro": RO, "rw": RW} {
		if r, err := ParseRight(s); err != nil || r != want {
			t.Errorf("ParseRight(%q) = %v, %v", s, r, err)
		}
	}
	for _, s := range []string{"", "none", "RO", "Rw", " ro", "ro ", "r", "read", "wo", "0", "1"} {
		if r, err := ParseRight(s); err == nil || !errors.Is(err, ErrInvalid) || r != None {
			t.Errorf("ParseRight(%q) = %v, %v; want error", s, r, err)
		}
	}
}

func TestValidateNames(t *testing.T) {
	sp := ScopeRolePrefix
	goodRoles := []string{sp + "site", sp + "farm", sp + "guest", sp + "a", sp + "0", sp + "task.read", sp + "ops_team",
		sp + "azure-prod-read", sp + "x" + strings.Repeat("y", 45)} // 63 characters
	badRoles := []string{"", "infra-site", "site", "a", "agent-gate", "agentgate-admin", RoleAdmin, RoleMember,
		"agent-gate-", "agent-gate-auditor", "agent-gate-scope", sp, sp + "-x", sp + ".x", sp + "_x", sp + "Site",
		"Agent-Gate-Scope-site", "AGENT-GATE-SCOPE-SITE", sp + "si te", sp + "si/te", sp + "x" + strings.Repeat("y", 46),
		sp + "site\n", sp + "sité", " " + sp + "site", sp + "site ", "agent-gate-scopesite", "x-" + sp + "site"}
	if len(sp+"x"+strings.Repeat("y", 45)) != 63 {
		t.Fatal("test setup: boundary is not 63")
	}
	for _, r := range goodRoles {
		if err := ValidateRole(r); err != nil {
			t.Errorf("ValidateRole(%q) = %v", r, err)
		}
	}
	for _, r := range badRoles {
		if err := ValidateRole(r); err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("ValidateRole(%q) = %v, want ErrInvalid", r, err)
		}
	}
	goodTargets := []string{"router", "ha-site-api", "a", "9", "x" + strings.Repeat("y", 62)}
	badTargets := []string{"", "-x", "Router", "a.b", "a_b", "a b", "x" + strings.Repeat("y", 63), "../x", "tur\x00ris"}
	for _, n := range goodTargets {
		if err := ValidateTarget(n); err != nil {
			t.Errorf("ValidateTarget(%q) = %v", n, err)
		}
	}
	for _, n := range badTargets {
		if err := ValidateTarget(n); err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("ValidateTarget(%q) = %v, want ErrInvalid", n, err)
		}
	}
}

// TestEffectiveTruthTable covers every combination the spec names.
func TestEffectiveTruthTable(t *testing.T) {
	d := newTestDecider(t, testFile, testTargets())
	const oid = "oid-1"
	cases := []struct {
		name   string
		p      Principal
		target string
		want   Right
	}{
		{"no roles", Principal{OID: oid}, "router", None},
		{"member only", member(), "router", None},
		{"admin only", Principal{OID: oid, Roles: []string{RoleAdmin}}, "router", None},
		{"admin and member, no permission role", Principal{OID: oid, Roles: []string{RoleAdmin, RoleMember}}, "router", None},
		{"permission role without member", Principal{OID: oid, Roles: []string{"agent-gate-scope-infra-rw"}}, "router", None},
		{"permission roles without member", Principal{OID: oid, Roles: []string{"agent-gate-scope-infra-ro", "agent-gate-scope-infra-rw"}}, "ha", None},
		{"admin plus permission role", Principal{OID: oid, Roles: []string{RoleAdmin, "agent-gate-scope-infra-rw"}}, "router", RW},
		{"member + ro role", member("agent-gate-scope-infra-ro"), "router", RO},
		{"member + ro role other target", member("agent-gate-scope-infra-ro"), "ha", RO},
		{"member + ro role unassigned target", member("agent-gate-scope-infra-ro"), "cam", None},
		{"member + rw role", member("agent-gate-scope-infra-rw"), "router", RW},
		{"member + rw role, target not in role", member("agent-gate-scope-infra-rw"), "ha", None},
		{"ro+rw -> rw", member("agent-gate-scope-infra-ro", "agent-gate-scope-infra-rw"), "router", RW},
		{"rw+ro -> rw (order)", member("agent-gate-scope-infra-rw", "agent-gate-scope-infra-ro"), "router", RW},
		{"member last", Principal{OID: oid, Roles: []string{"agent-gate-scope-infra-rw", "agent-gate-scope-infra-ro", RoleMember}}, "router", RW},
		{"two roles, union of targets", member("agent-gate-scope-infra-rw", "agent-gate-scope-old"), "ha", RO},
		{"unknown target", member("agent-gate-scope-infra-ro", "agent-gate-scope-infra-rw"), "nope", None},
		{"empty target name", member("agent-gate-scope-infra-ro"), "", None},
		{"dangling assignment", member("agent-gate-scope-old"), "gone", None},
		{"rw assigned on ro-only target is capped", member("agent-gate-scope-cam.rw_bad"), "cam", RO},
		{"empty oid", Principal{Roles: []string{RoleMember, "agent-gate-scope-infra-rw"}}, "router", None},
		{"unknown role", member("nobody"), "router", None},
		{"role case differs", member("AGENT-GATE-SCOPE-INFRA-RW", "agent-gate-scope-Infra-Ro"), "router", None},
		{"role with whitespace", member(" agent-gate-scope-infra-rw", "agent-gate-scope-infra-rw "), "router", None},
		{"duplicates and empty strings", member("", "agent-gate-scope-infra-ro", "agent-gate-scope-infra-ro", ""), "router", RO},
		{"fixed roles as permission roles grant nothing", member(RoleAdmin, RoleMember), "ha", None},
		{"name without the prefix grants nothing", member("infra-rw", "infra-ro"), "router", None},
		{"other agent-gate- role grants nothing", member("agent-gate-infra-rw", "agent-gate-scope"), "router", None},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := d.Effective(c.p, c.target); got != c.want {
				t.Errorf("Effective = %v, want %v", got, c.want)
			}
			for _, need := range []Right{RO, RW} {
				if got, want := d.Can(c.p, c.target, need), c.want >= need; got != want {
					t.Errorf("Can(%v) = %v, want %v", need, got, want)
				}
			}
			vis := slices.Contains(d.VisibleTargets(c.p), c.target)
			if vis != (c.want >= RO) {
				t.Errorf("visible = %v, want %v", vis, c.want >= RO)
			}
		})
	}
}

func TestVisibleTargets(t *testing.T) {
	d := newTestDecider(t, testFile, testTargets())
	cases := []struct {
		p    Principal
		want []string
	}{
		{Principal{OID: "x", Roles: []string{RoleAdmin}}, []string{}},
		{Principal{OID: "x", Roles: []string{"agent-gate-scope-infra-ro"}}, []string{}},
		{member(), []string{}},
		{member("agent-gate-scope-infra-ro"), []string{"ha", "router"}},
		{member("agent-gate-scope-old"), []string{"ha"}}, // "gone" is dangling
		{member("agent-gate-scope-cam.rw_bad", "agent-gate-scope-infra-rw", "agent-gate-scope-old", "agent-gate-scope-old"), []string{"cam", "ha", "router"}},
	}
	for _, c := range cases {
		got := d.VisibleTargets(c.p)
		if got == nil || !slices.Equal(got, c.want) {
			t.Errorf("VisibleTargets(%v) = %#v, want %#v", c.p.Roles, got, c.want)
		}
	}
}

func TestCheckErrors(t *testing.T) {
	d := newTestDecider(t, testFile, testTargets())
	cases := []struct {
		name   string
		p      Principal
		target string
		need   Right
		want   error
	}{
		{"allowed ro", member("agent-gate-scope-infra-ro"), "router", RO, nil},
		{"allowed rw", member("agent-gate-scope-infra-rw"), "router", RW, nil},
		{"rw includes ro", member("agent-gate-scope-infra-rw"), "router", RO, nil},
		{"read only", member("agent-gate-scope-infra-ro"), "router", RW, ErrReadOnly},
		{"capped read only", member("agent-gate-scope-cam.rw_bad"), "cam", RW, ErrReadOnly},
		{"unassigned", member("agent-gate-scope-infra-ro"), "cam", RO, ErrNotFound},
		{"non-existent", member("agent-gate-scope-infra-ro"), "nope", RO, ErrNotFound},
		{"dangling", member("agent-gate-scope-old"), "gone", RW, ErrNotFound},
		{"no sign-in", Principal{OID: "x", Roles: []string{"agent-gate-scope-infra-rw"}}, "router", RO, ErrSignInDenied},
		{"no sign-in, unknown target", Principal{OID: "x"}, "nope", RO, ErrSignInDenied},
		{"empty oid", Principal{Roles: []string{RoleMember, "agent-gate-scope-infra-rw"}}, "router", RO, ErrSignInDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := d.Check(c.p, c.target, c.need)
			if err != c.want { // exact sentinel values, not wrapped
				t.Errorf("Check = %v, want %v", err, c.want)
			}
		})
	}
	// A need other than RO/RW is a caller bug and never allows anything.
	for _, need := range []Right{None, Right(3), Right(255)} {
		err := d.Check(member("agent-gate-scope-infra-rw"), "router", need)
		if err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("Check(need=%v) = %v, want ErrInvalid", need, err)
		}
		if d.Can(member("agent-gate-scope-infra-rw"), "router", need) {
			t.Errorf("Can(need=%v) = true", need)
		}
	}
}

// TestNotFoundIndistinguishable: an unassigned target and a non-existent one
// must produce identical errors for every principal and required right.
func TestNotFoundIndistinguishable(t *testing.T) {
	d := newTestDecider(t, testFile, testTargets())
	principals := []Principal{member(), member("agent-gate-scope-infra-ro"), member("agent-gate-scope-old"), member("agent-gate-scope-cam.rw_bad")}
	for _, p := range principals {
		for _, need := range []Right{RO, RW} {
			// "cam"/"ha"/"router" exist; pick one p has no right on.
			var unassigned string
			for _, tg := range []string{"cam", "ha", "router"} {
				if d.Effective(p, tg) == None {
					unassigned = tg
					break
				}
			}
			if unassigned == "" {
				continue
			}
			e1 := d.Check(p, unassigned, need)
			e2 := d.Check(p, "does-not-exist", need)
			e3 := d.Check(p, "gone", need) // dangling: exists in the file only
			if e1 != e2 || e1 != e3 || e1.Error() != e2.Error() || e1.Error() != e3.Error() || e1 != ErrNotFound {
				t.Errorf("%v need %v: %v / %v / %v differ", p.Roles, need, e1, e2, e3)
			}
		}
	}
}

func TestCatalogueReplace(t *testing.T) {
	targets := testTargets()
	d := newTestDecider(t, testFile, targets)
	p := member("agent-gate-scope-infra-rw", "agent-gate-scope-old")
	// The decider keeps a copy: mutating the caller's map changes nothing.
	delete(targets, "router")
	if d.Effective(p, "router") != RW {
		t.Fatal("caller's map mutation leaked into the decider")
	}
	got := d.Targets()
	delete(got, "ha")
	if d.Effective(p, "ha") != RO {
		t.Fatal("Targets() returned the live map")
	}
	// Reload: router loses rw, gone comes back.
	d.SetTargets(Targets{"router": {HasRW: false}, "gone": {HasRW: true}})
	if r := d.Effective(p, "router"); r != RO {
		t.Errorf("router after reload = %v, want ro (capped)", r)
	}
	if r := d.Effective(p, "gone"); r != RW {
		t.Errorf("gone after reload = %v, want rw", r)
	}
	if r := d.Effective(p, "ha"); r != None {
		t.Errorf("ha after reload = %v, want none", r)
	}
	if got, want := d.Dangling(), []Entry{{"agent-gate-scope-cam.rw_bad", "cam", RW, ""}, {"agent-gate-scope-infra-ro", "ha", RO, ""}, {"agent-gate-scope-old", "ha", RO, ""}}; !slices.Equal(got, want) {
		t.Errorf("Dangling = %v, want %v", got, want)
	}
	if got, want := d.Capped(), []Entry{{"agent-gate-scope-infra-rw", "router", RW, ""}}; !slices.Equal(got, want) {
		t.Errorf("Capped = %v, want %v", got, want)
	}
	d.SetTargets(nil)
	if r := d.Effective(p, "gone"); r != None {
		t.Errorf("empty catalogue: %v", r)
	}
}

func TestDanglingAndCapped(t *testing.T) {
	d := newTestDecider(t, testFile, testTargets())
	if got, want := d.Dangling(), []Entry{{"agent-gate-scope-old", "gone", RW, ""}}; !slices.Equal(got, want) {
		t.Errorf("Dangling = %v, want %v", got, want)
	}
	if got, want := d.Capped(), []Entry{{"agent-gate-scope-cam.rw_bad", "cam", RW, ""}}; !slices.Equal(got, want) {
		t.Errorf("Capped = %v, want %v", got, want)
	}
	empty := newTestDecider(t, "", testTargets())
	if got := empty.Dangling(); got == nil || len(got) != 0 {
		t.Errorf("empty Dangling = %#v", got)
	}
}

// TestDefenceInDepth injects state that Parse and Set never produce (fixed
// and reserved roles as keys, an out-of-range right) and checks that
// decisions still grant nothing from it.
func TestDefenceInDepth(t *testing.T) {
	d := newTestDecider(t, "", testTargets())
	bad := (&Assignments{}).
		with(RoleMember, "router", RW).
		with(RoleAdmin, "ha", RW).
		with("agent-gate-ops", "router", RW).
		with("agent-gate-scope-weird", "ha", Right(7)).
		with("agent-gate-scope-ok", "cam", RO)
	d.store.cur.Store(bad)
	cases := []struct {
		p      Principal
		target string
		want   Right
	}{
		{member(), "router", None},
		{Principal{OID: "x", Roles: []string{RoleAdmin}}, "ha", None},
		{member("agent-gate-ops"), "router", None},
		{member("agent-gate-scope-weird"), "ha", None},
		{member("agent-gate-scope-weird", "agent-gate-scope-ok"), "cam", RO},
	}
	for _, c := range cases {
		if got := d.Effective(c.p, c.target); got != c.want {
			t.Errorf("Effective(%v, %s) = %v, want %v", c.p.Roles, c.target, got, c.want)
		}
	}
	if got := d.VisibleTargets(member("agent-gate-ops", "agent-gate-scope-weird", "infra-legacy", RoleAdmin)); len(got) != 0 {
		t.Errorf("VisibleTargets = %v", got)
	}
}

// TestEffectiveProperty checks Effective against a brute-force model on
// random catalogues, assignments and principals.
func TestEffectiveProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	targetNames := []string{"t0", "t1", "t2", "t3", "t4", "t5"}
	roleNames := []string{"agent-gate-scope-r0", "agent-gate-scope-r1", "agent-gate-scope-r2", "agent-gate-scope-r3", "agent-gate-scope-r4", "agent-gate-scope-r5", "agent-gate-scope-r6"}
	for iter := 0; iter < 300; iter++ {
		// Catalogue: a random subset of targets, random HasRW.
		cat := Targets{}
		for _, tg := range targetNames {
			if rng.IntN(4) != 0 {
				cat[tg] = TargetInfo{HasRW: rng.IntN(2) == 0}
			}
		}
		// Assignments built directly, so they may name absent targets and
		// carry rw on targets without rw (as an old file could).
		a := &Assignments{}
		for _, role := range roleNames {
			for _, tg := range targetNames {
				switch rng.IntN(4) {
				case 1:
					a = a.with(role, tg, RO)
				case 2:
					a = a.with(role, tg, RW)
				}
			}
		}
		parsed, err := Parse(a.Encode())
		if err != nil {
			t.Fatalf("round trip: %v", err)
		}
		if !slices.Equal(parsed.Entries(), a.Entries()) {
			t.Fatalf("round trip changed entries")
		}
		d := newTestDecider(t, string(a.Encode()), cat)

		for pi := 0; pi < 20; pi++ {
			p := Principal{OID: "oid"}
			if rng.IntN(8) == 0 {
				p.OID = ""
			}
			pool := append(slices.Clone(roleNames), RoleMember, RoleAdmin, "", "R1", "r1", "agent-gate-r1", "unknown")
			for _, r := range pool {
				if rng.IntN(3) == 0 {
					p.Roles = append(p.Roles, r)
				}
			}
			signIn := p.OID != "" && (slices.Contains(p.Roles, RoleMember) || slices.Contains(p.Roles, RoleAdmin))

			var visible []string
			for _, tg := range append(slices.Clone(targetNames), "absent") {
				// Model.
				var maxAny Right
				for _, r := range p.Roles {
					maxAny = max(maxAny, a.Get(r, tg))
				}
				want := maxAny
				info, ok := cat[tg]
				switch {
				case !signIn || !ok:
					want = None
				case want == RW && !info.HasRW:
					want = RO
				}
				got := d.Effective(p, tg)
				if got != want {
					t.Fatalf("iter %d: Effective(%v, %s) = %v, want %v", iter, p, tg, got, want)
				}
				if got > maxAny {
					t.Fatalf("iter %d: Effective exceeds every single assignment", iter)
				}
				// Order independence.
				q := p
				q.Roles = slices.Clone(p.Roles)
				rng.Shuffle(len(q.Roles), func(i, j int) { q.Roles[i], q.Roles[j] = q.Roles[j], q.Roles[i] })
				if d.Effective(q, tg) != got {
					t.Fatalf("iter %d: role order changed the result", iter)
				}
				if got >= RO {
					visible = append(visible, tg)
				}
			}
			if got := d.VisibleTargets(p); !slices.Equal(got, append([]string{}, visible...)) {
				t.Fatalf("iter %d: VisibleTargets = %v, want %v", iter, got, visible)
			}
		}
	}
}

// A file with a role key that is not agent-gate-scope-<name> does not load
// (fail closed), and the error names the role.
func TestFileWithNonScopeRoleFails(t *testing.T) {
	for _, role := range []string{"infra-site", RoleMember, RoleAdmin, "agent-gate-ops", "agent-gate-scope-", "Agent-Gate-Scope-x"} {
		path := filepath.Join(t.TempDir(), FileName)
		content := `{"version": 1, "roles": {"agent-gate-scope-ok": {"ha": "ro"}, "` + role + `": {"ha": "ro"}}}`
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Open(path)
		if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), `"`+role+`"`) {
			t.Errorf("Open with role %q: %v", role, err)
		}
		if _, err := Parse([]byte(content)); err == nil {
			t.Errorf("Parse accepted role %q", role)
		}
	}
}
