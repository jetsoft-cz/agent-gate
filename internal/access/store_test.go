package access

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestParseValid(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []Entry
	}{
		{"empty object", `{}`, nil},
		{"version only", `{"version":1}`, nil},
		{"empty roles", `{"roles":{}}`, nil},
		{"no version (spec example)", `{ "roles": { "agent-gate-scope-site": { "router": "rw", "ha-site-api": "ro" }, "agent-gate-scope-azure-read": { "azure-arm": "ro" } } }`,
			[]Entry{{"agent-gate-scope-azure-read", "azure-arm", RO, ""}, {"agent-gate-scope-site", "ha-site-api", RO, ""}, {"agent-gate-scope-site", "router", RW, ""}}},
		{"role without targets is dropped", `{"version":1,"roles":{"agent-gate-scope-a":{},"agent-gate-scope-b":{"t":"ro"}}}`, []Entry{{"agent-gate-scope-b", "t", RO, ""}}},
		{"version after roles, whitespace", "\n\t{ \"roles\" : { \"agent-gate-scope-x.y_z\" : { \"t\" : \"rw\" } } , \"version\" : 1 }\n\n", []Entry{{"agent-gate-scope-x.y_z", "t", RW, ""}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, err := Parse([]byte(c.in))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got := a.Entries(); !slices.Equal(got, c.want) {
				t.Errorf("Entries = %v, want %v", got, c.want)
			}
			if a.Len() != len(c.want) {
				t.Errorf("Len = %d", a.Len())
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	cases := map[string]string{
		"empty file":          ``,
		"whitespace":          "  \n",
		"null":                `null`,
		"array":               `[]`,
		"truncated":           `{"roles":{"agent-gate-scope-a":{"t":"ro"}}`,
		"trailing data":       `{} {}`,
		"trailing garbage":    `{}x`,
		"unknown field":       `{"version":1,"roles":{},"comment":"x"}`,
		"case field":          `{"Roles":{}}`,
		"duplicate top key":   `{"roles":{},"roles":{"agent-gate-scope-a":{"t":"rw"}}}`,
		"duplicate role":      `{"roles":{"agent-gate-scope-a":{"t":"ro"},"agent-gate-scope-a":{"t":"rw"}}}`,
		"duplicate target":    `{"roles":{"agent-gate-scope-a":{"t":"ro","t":"rw"}}}`,
		"version 3":           `{"version":3,"roles":{}}`,
		"version 1.0":         `{"version":1.0,"roles":{}}`,
		"version string":      `{"version":"1","roles":{}}`,
		"version null":        `{"version":null}`,
		"roles null":          `{"roles":null}`,
		"roles array":         `{"roles":[]}`,
		"role value string":   `{"roles":{"agent-gate-scope-a":"rw"}}`,
		"role value null":     `{"roles":{"agent-gate-scope-a":null}}`,
		"right none":          `{"roles":{"agent-gate-scope-a":{"t":"none"}}}`,
		"right upper":         `{"roles":{"agent-gate-scope-a":{"t":"RW"}}}`,
		"right empty":         `{"roles":{"agent-gate-scope-a":{"t":""}}}`,
		"right number":        `{"roles":{"agent-gate-scope-a":{"t":2}}}`,
		"right bool":          `{"roles":{"agent-gate-scope-a":{"t":true}}}`,
		"right object":        `{"roles":{"agent-gate-scope-a":{"t":{}}}}`,
		"admin as key":        `{"roles":{"agent-gate-admin":{"t":"ro"}}}`,
		"member as key":       `{"roles":{"agent-gate-member":{"t":"ro"}}}`,
		"reserved prefix":     `{"roles":{"agent-gate-ops":{"t":"ro"}}}`,
		"empty role":          `{"roles":{"":{"t":"ro"}}}`,
		"role with space":     `{"roles":{"infra site":{"t":"ro"}}}`,
		"role upper":          `{"roles":{"Infra":{"t":"ro"}}}`,
		"role without prefix": `{"roles":{"infra":{"t":"ro"}}}`,
		"scope prefix only":   `{"roles":{"agent-gate-scope-":{"t":"ro"}}}`,
		"scope prefix upper":  `{"roles":{"Agent-Gate-Scope-x":{"t":"ro"}}}`,
		"empty target":        `{"roles":{"agent-gate-scope-a":{"":"ro"}}}`,
		"target with dot":     `{"roles":{"agent-gate-scope-a":{"t.x":"ro"}}}`,
		"target upper":        `{"roles":{"agent-gate-scope-a":{"Router":"ro"}}}`,
		"invalid utf8 role":   "{\"roles\":{\"a\xff\":{\"t\":\"ro\"}}}",
		"escaped admin role":  `{"roles":{"agent-gate-admin":{"t":"ro"}}}`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if a, err := Parse([]byte(in)); err == nil {
				t.Errorf("Parse succeeded: %v", a.Entries())
			}
		})
	}
}

func TestEncodeDeterministic(t *testing.T) {
	a := (&Assignments{}).with("agent-gate-scope-b", "t2", RW).with("agent-gate-scope-b", "t1", RO).with("agent-gate-scope-a", "z", RO)
	want := "{\n  \"version\": 1,\n  \"roles\": {\n    \"agent-gate-scope-a\": {\n      \"z\": \"ro\"\n    },\n    \"agent-gate-scope-b\": {\n      \"t1\": \"ro\",\n      \"t2\": \"rw\"\n    }\n  }\n}\n"
	for i := 0; i < 5; i++ {
		if got := string(a.Encode()); got != want {
			t.Fatalf("Encode =\n%s\nwant\n%s", got, want)
		}
	}
	if got := string((*Assignments)(nil).Encode()); got != "{\n  \"version\": 1,\n  \"roles\": {}\n}\n" {
		t.Errorf("empty Encode = %q", got)
	}
}

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), FileName)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

func TestOpen(t *testing.T) {
	t.Run("missing file is empty", func(t *testing.T) {
		s, path := openTemp(t)
		if s.Assignments().Len() != 0 || len(s.Snapshot()) != 0 {
			t.Error("not empty")
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Error("Open created the file")
		}
	})
	t.Run("missing directory", func(t *testing.T) {
		if _, err := Open(filepath.Join(t.TempDir(), "nope", FileName)); err == nil {
			t.Error("no error")
		}
	})
	t.Run("directory is a file", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "file")
		os.WriteFile(f, nil, 0o600)
		if _, err := Open(filepath.Join(f, FileName)); err == nil {
			t.Error("no error")
		}
	})
	t.Run("path is a directory", func(t *testing.T) {
		if _, err := Open(t.TempDir()); err == nil {
			t.Error("no error")
		}
	})
	for name, content := range map[string]string{
		"malformed":     `{"roles":`,
		"unknown field": `{"roles":{},"extra":1}`,
		"empty file":    ``,
		"fixed role":    `{"roles":{"agent-gate-admin":{"t":"rw"}}}`,
	} {
		t.Run(name+" fails closed", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), FileName)
			os.WriteFile(path, []byte(content), 0o600)
			if s, err := Open(path); err == nil || s != nil {
				t.Errorf("Open = %v, %v; want error", s, err)
			}
		})
	}
}

func TestStoreSetRemove(t *testing.T) {
	s, path := openTemp(t)
	tg := testTargets()

	steps := []struct {
		name string
		do   func() (Change, error)
		want Change
	}{
		{"add ro", func() (Change, error) { return s.Set(tg, "agent-gate-scope-infra", "router", RO) }, Change{"agent-gate-scope-infra", "router", None, RO, "", ""}},
		{"upgrade rw", func() (Change, error) { return s.Set(tg, "agent-gate-scope-infra", "router", RW) }, Change{"agent-gate-scope-infra", "router", RO, RW, "", ""}},
		{"same again is no-op", func() (Change, error) { return s.Set(tg, "agent-gate-scope-infra", "router", RW) }, Change{"agent-gate-scope-infra", "router", RW, RW, "", ""}},
		{"second target", func() (Change, error) { return s.Set(tg, "agent-gate-scope-infra", "cam", RO) }, Change{"agent-gate-scope-infra", "cam", None, RO, "", ""}},
		{"downgrade", func() (Change, error) { return s.Set(tg, "agent-gate-scope-infra", "router", RO) }, Change{"agent-gate-scope-infra", "router", RW, RO, "", ""}},
		{"remove", func() (Change, error) { return s.Remove("agent-gate-scope-infra", "router") }, Change{"agent-gate-scope-infra", "router", RO, None, "", ""}},
		{"remove absent is no-op", func() (Change, error) { return s.Remove("agent-gate-scope-infra", "router") }, Change{"agent-gate-scope-infra", "router", None, None, "", ""}},
		{"remove unknown role is no-op", func() (Change, error) { return s.Remove("agent-gate-scope-nobody", "ha") }, Change{"agent-gate-scope-nobody", "ha", None, None, "", ""}},
	}
	for _, st := range steps {
		before, _ := os.ReadFile(path)
		before2, _ := os.Stat(path)
		c, err := st.do()
		if err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		if c != st.want {
			t.Fatalf("%s: change = %+v, want %+v", st.name, c, st.want)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		if c.NoOp() && before2 != nil {
			after2, _ := os.Stat(path)
			if string(before) != string(after) || !after2.ModTime().Equal(before2.ModTime()) {
				t.Errorf("%s: no-op rewrote the file", st.name)
			}
		}
		// The file always equals the in-memory state.
		if string(after) != string(s.Assignments().Encode()) {
			t.Errorf("%s: file and memory differ:\n%s", st.name, after)
		}
	}
	if got, want := s.Snapshot(), []Entry{{"agent-gate-scope-infra", "cam", RO, ""}}; !slices.Equal(got, want) {
		t.Errorf("Snapshot = %v, want %v", got, want)
	}
	// Removing the last target of a role removes the role from the file.
	if _, err := s.Remove("agent-gate-scope-infra", "cam"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "agent-gate-scope-infra") {
		t.Errorf("empty role kept in file: %s", b)
	}
	// No temporary files left behind.
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 || entries[0].Name() != FileName {
		t.Errorf("directory contents: %v", entries)
	}
}

func TestStoreSetValidation(t *testing.T) {
	s, path := openTemp(t)
	tg := testTargets()
	cases := []struct {
		name         string
		role, target string
		r            Right
	}{
		{"admin role", RoleAdmin, "router", RO},
		{"member role", RoleMember, "router", RO},
		{"reserved prefix", "agent-gate-x", "router", RO},
		{"empty role", "", "router", RO},
		{"role with space", "infra site", "router", RO},
		{"upper role", "Infra", "router", RO},
		{"role without prefix", "infra", "router", RO},
		{"prefix only", "agent-gate-scope-", "router", RO},
		{"bad target", "agent-gate-scope-infra", "Router", RO},
		{"empty target", "agent-gate-scope-infra", "", RO},
		{"unknown target", "agent-gate-scope-infra", "nope", RO},
		{"none", "agent-gate-scope-infra", "router", None},
		{"invalid right", "agent-gate-scope-infra", "router", Right(3)},
		{"rw on ro-only target", "agent-gate-scope-infra", "cam", RW},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ch, err := s.Set(tg, c.role, c.target, c.r)
			if err == nil || !errors.Is(err, ErrInvalid) {
				t.Errorf("Set = %+v, %v; want ErrInvalid", ch, err)
			}
			if ch != (Change{}) {
				t.Errorf("change reported on error: %+v", ch)
			}
		})
	}
	for _, c := range [][2]string{{RoleAdmin, "router"}, {"", "router"}, {"agent-gate-scope-infra", "Bad"}} {
		if _, err := s.Remove(c[0], c[1]); err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("Remove(%q,%q) = %v", c[0], c[1], err)
		}
	}
	if _, err := s.RemoveRole(RoleMember); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("RemoveRole(member) = %v", err)
	}
	if s.Assignments().Len() != 0 {
		t.Error("state changed")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("file written")
	}
}

func TestStoreDecider(t *testing.T) {
	d := newTestDecider(t, testFile, testTargets())
	// Set through the decider uses its catalogue.
	if _, err := d.Set("agent-gate-scope-new", "gone", RO); err == nil {
		t.Error("Set on a target outside the catalogue succeeded")
	}
	if _, err := d.Set("agent-gate-scope-new", "cam", RW); err == nil {
		t.Error("rw on ro-only target succeeded")
	}
	if c, err := d.Set("agent-gate-scope-new", "ha", RW); err != nil || c != (Change{"agent-gate-scope-new", "ha", None, RW, "", ""}) {
		t.Fatalf("Set = %+v, %v", c, err)
	}
	if d.Effective(member("agent-gate-scope-new"), "ha") != RW {
		t.Error("change not effective")
	}
	// Dangling assignments can be removed.
	if c, err := d.Store().Remove("agent-gate-scope-old", "gone"); err != nil || c.Old != RW {
		t.Errorf("Remove dangling = %+v, %v", c, err)
	}
	if len(d.Dangling()) != 0 {
		t.Errorf("Dangling = %v", d.Dangling())
	}
}

func TestStoreRemoveRole(t *testing.T) {
	d := newTestDecider(t, testFile, testTargets())
	s := d.Store()
	got, err := s.RemoveRole("agent-gate-scope-old")
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{{"agent-gate-scope-old", "gone", RW, None, "", ""}, {"agent-gate-scope-old", "ha", RO, None, "", ""}}
	if !slices.Equal(got, want) {
		t.Errorf("RemoveRole = %v, want %v", got, want)
	}
	got, err = s.RemoveRole("agent-gate-scope-old")
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("second RemoveRole = %#v, %v", got, err)
	}
	if d.Effective(member("agent-gate-scope-old"), "ha") != None {
		t.Error("role still effective")
	}
	s2, err := Open(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s2.Snapshot(), s.Snapshot()) {
		t.Error("file differs from memory")
	}
}

func TestStoreRoundTrip(t *testing.T) {
	s, path := openTemp(t)
	tg := testTargets()
	s.Set(tg, "agent-gate-scope-b", "router", RW)
	s.Set(tg, "agent-gate-scope-a", "cam", RO)
	s.Set(tg, "agent-gate-scope-a.x_y", "ha", RW)
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{"agent-gate-scope-a", "cam", RO, ""}, {"agent-gate-scope-a.x_y", "ha", RW, ""}, {"agent-gate-scope-b", "router", RW, ""}}
	if got := s2.Snapshot(); !slices.Equal(got, want) {
		t.Errorf("reopened = %v, want %v", got, want)
	}
	b, _ := os.ReadFile(path)
	if a, err := Parse(b); err != nil || !slices.Equal(a.Entries(), want) {
		t.Errorf("file = %s, %v", b, err)
	}
}

func TestStoreWriteFailureLeavesStateUnchanged(t *testing.T) {
	tg := testTargets()

	t.Run("directory removed", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		os.Mkdir(dir, 0o700)
		s, err := Open(filepath.Join(dir, FileName))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Set(tg, "agent-gate-scope-infra", "router", RO); err != nil {
			t.Fatal(err)
		}
		before := s.Assignments()
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if c, err := s.Set(tg, "agent-gate-scope-infra", "router", RW); err == nil || c != (Change{}) {
			t.Fatalf("Set = %+v, %v; want error", c, err)
		}
		if c, err := s.Remove("agent-gate-scope-infra", "router"); err == nil || c != (Change{}) {
			t.Fatalf("Remove = %+v, %v; want error", c, err)
		}
		if c, err := s.RemoveRole("agent-gate-scope-infra"); err == nil || c != nil {
			t.Fatalf("RemoveRole = %+v, %v; want error", c, err)
		}
		if s.Assignments() != before || s.Assignments().Get("agent-gate-scope-infra", "router") != RO {
			t.Error("memory changed after failed write")
		}
	})

	t.Run("target path is a directory", func(t *testing.T) {
		s, path := openTemp(t)
		if _, err := s.Set(tg, "agent-gate-scope-infra", "router", RO); err != nil {
			t.Fatal(err)
		}
		// Replace the file by a non-empty directory: rename onto it fails.
		os.Remove(path)
		os.MkdirAll(filepath.Join(path, "x"), 0o700)
		if _, err := s.Set(tg, "agent-gate-scope-infra", "ha", RO); err == nil {
			t.Fatal("Set succeeded")
		}
		if got := s.Snapshot(); !slices.Equal(got, []Entry{{"agent-gate-scope-infra", "router", RO, ""}}) {
			t.Errorf("memory changed: %v", got)
		}
		entries, _ := os.ReadDir(filepath.Dir(path))
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".tmp") {
				t.Errorf("temporary file left: %s", e.Name())
			}
		}
	})
}

func TestStoreFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix file modes on Windows")
	}
	path := filepath.Join(t.TempDir(), FileName)
	os.WriteFile(path, []byte(`{}`), 0o644)
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(testTargets(), "agent-gate-scope-infra", "router", RO); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if m := st.Mode().Perm(); m != 0o600 {
		t.Errorf("mode = %o, want 600", m)
	}
}

// TestConcurrency: readers decide while writers flip a role between ro and
// rw and the catalogue is swapped. Run with -race. A reader must only ever
// see RO or RW, never None or a torn state.
func TestConcurrency(t *testing.T) {
	d := newTestDecider(t, `{"roles":{"agent-gate-scope-flip":{"router":"ro"},"agent-gate-scope-keep":{"ha":"ro"}}}`, testTargets())
	p := member("agent-gate-scope-flip", "agent-gate-scope-keep")
	const n = 50
	var wg sync.WaitGroup
	stop := make(chan struct{})
	errs := make(chan string, 16)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if r := d.Effective(p, "router"); r != RO && r != RW {
					errs <- "router: " + r.String()
					return
				}
				if r := d.Effective(p, "ha"); r != RO {
					errs <- "ha: " + r.String()
					return
				}
				vis := d.VisibleTargets(p)
				if !slices.Equal(vis, []string{"ha", "router"}) {
					errs <- "visible: " + strings.Join(vis, ",")
					return
				}
				_ = d.Store().Snapshot()
			}
		}()
	}
	var writers sync.WaitGroup
	for w := 0; w < 2; w++ {
		writers.Add(1)
		go func(w int) {
			defer writers.Done()
			for i := 0; i < n; i++ {
				r := RO
				if (i+w)%2 == 0 {
					r = RW
				}
				if _, err := d.Set("agent-gate-scope-flip", "router", r); err != nil {
					errs <- err.Error()
					return
				}
				d.SetTargets(testTargets())
			}
		}(w)
	}
	writers.Wait()
	close(stop)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	// The file matches the final in-memory state.
	s2, err := Open(d.Store().Path())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s2.Snapshot(), d.Store().Snapshot()) {
		t.Error("file and memory differ after concurrent writes")
	}
}
