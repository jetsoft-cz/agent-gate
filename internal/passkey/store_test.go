package passkey

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const validCred = `{"id":"AQID","public_key":"BAUG","sign_count":3,"backup_eligible":false,"backup_state":false,"label":"Laptop","created_at":"2026-12-05T10:00:00Z"}`

func writeStoreFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestOpenMissingAndValid(t *testing.T) {
	s, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if has, err := s.Has(oidA); err != nil || has {
		t.Fatalf("Has = %v, %v", has, err)
	}
	if cs, err := s.List(oidA); err != nil || len(cs) != 0 || cs == nil {
		t.Fatalf("List = %v, %v", cs, err)
	}
	if _, err := OpenStore(filepath.Join(t.TempDir(), "nope")); !errors.Is(err, ErrFileProblem) {
		t.Fatalf("missing dir: %v", err)
	}

	dir := writeStoreFile(t, `{"version":1,"people":{"`+oidA+`":[`+validCred+`]}}`)
	s, err = OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cs, _ := s.List(oidA)
	if len(cs) != 1 || cs[0].SignCount != 3 || string(cs[0].ID) != "\x01\x02\x03" || cs[0].Label != "Laptop" {
		t.Fatalf("%+v", cs)
	}
	// List returns copies
	cs[0].ID[0] = 9
	cs[0].Label = "x"
	cs2, _ := s.List(oidA)
	if cs2[0].ID[0] != 1 || cs2[0].Label != "Laptop" {
		t.Fatal("List exposes internal state")
	}
	if _, err := OpenStore(writeStoreFile(t, `{"version":1,"people":{}}`)); err != nil {
		t.Fatal(err)
	}
}

func TestStrictParsing(t *testing.T) {
	people := func(s string) string { return `{"version":1,"people":{` + s + `}}` }
	one := func(cred string) string { return people(`"` + oidA + `":[` + cred + `]`) }
	with := func(old, new string) string { return one(strings.Replace(validCred, old, new, 1)) }
	cases := map[string]string{
		"empty":               ``,
		"not json":            `nope`,
		"array":               `[]`,
		"null":                `null`,
		"trailing data":       people(``) + ` {}`,
		"trailing garbage":    people(``) + `x`,
		"missing version":     `{"people":{}}`,
		"missing people":      `{"version":1}`,
		"null people":         `{"version":1,"people":null}`,
		"version 2":           `{"version":2,"people":{}}`,
		"version string":      `{"version":"1","people":{}}`,
		"unknown top field":   `{"version":1,"people":{},"x":1}`,
		"duplicate top key":   `{"version":1,"people":{},"people":{}}`,
		"duplicate person":    people(`"` + oidA + `":[` + validCred + `],"` + oidA + `":[` + validCred + `]`),
		"duplicate cred key":  one(strings.Replace(validCred, `"sign_count":3`, `"sign_count":3,"sign_count":4`, 1)),
		"unknown cred field":  with(`"sign_count":3`, `"sign_count":3,"secret":"x"`),
		"empty list":          people(`"` + oidA + `":[]`),
		"bad oid":             people(`"a b":[` + validCred + `]`),
		"long oid":            people(`"` + strings.Repeat("x", 65) + `":[` + validCred + `]`),
		"id not base64url":    with(`"id":"AQID"`, `"id":"AQ+D"`),
		"id padded":           with(`"id":"AQID"`, `"id":"AQI="`),
		"id empty":            with(`"id":"AQID"`, `"id":""`),
		"pk missing":          with(`"public_key":"BAUG",`, ``),
		"negative counter":    with(`"sign_count":3`, `"sign_count":-1`),
		"float counter":       with(`"sign_count":3`, `"sign_count":1.5`),
		"huge counter":        with(`"sign_count":3`, `"sign_count":4294967296`),
		"aaguid short":        with(`"sign_count":3`, `"sign_count":3,"aaguid":"abcd"`),
		"aaguid upper":        with(`"sign_count":3`, `"sign_count":3,"aaguid":"ABCDEF0123456789ABCDEF0123456789"`),
		"unknown transport":   with(`"sign_count":3`, `"sign_count":3,"transports":["pigeon"]`),
		"repeated transport":  with(`"sign_count":3`, `"sign_count":3,"transports":["usb","usb"]`),
		"empty transports":    with(`"sign_count":3`, `"sign_count":3,"transports":[]`),
		"bs without be":       with(`"backup_state":false`, `"backup_state":true`),
		"label empty":         with(`"label":"Laptop"`, `"label":""`),
		"label control":       with(`"label":"Laptop"`, `"label":"Lap\u0007top"`),
		"label spaces":        with(`"label":"Laptop"`, `"label":" Laptop"`),
		"label long":          with(`"label":"Laptop"`, `"label":"`+strings.Repeat("x", 65)+`"`),
		"created missing":     with(`,"created_at":"2026-12-05T10:00:00Z"`, ``),
		"created bad":         with(`2026-12-05T10:00:00Z`, `yesterday`),
		"last used zero":      with(`"label"`, `"last_used_at":"0001-01-01T00:00:00Z","label"`),
		"same id two persons": people(`"` + oidA + `":[` + validCred + `],"` + oidB + `":[` + validCred + `]`),
		"same id twice":       one(validCred + `,` + validCred),
		"too many":            one(strings.TrimSuffix(strings.Repeat(validCred+",", 11), ",")),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := OpenStore(writeStoreFile(t, content))
			if !errors.Is(err, ErrFileProblem) {
				t.Fatalf("err = %v\n%s", err, content)
			}
		})
	}
	// too large
	_, err := OpenStore(writeStoreFile(t, people(``)+strings.Repeat(" ", MaxFileSize)))
	if !errors.Is(err, ErrFileProblem) {
		t.Fatalf("large file: %v", err)
	}
}

func TestWriteFailureLeavesStateUnchanged(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, true)
	e.mustRegister(a, oidA, "A")
	before := e.file()
	st := e.svc.Store()
	st.writeFile = func(string, []byte) (stamp, error) { return stamp{}, errors.New("disk full") }

	_, err := e.register(newSoftAuth(t, false), oidA, "B", tweak{})
	wantErr(t, err, ErrFileProblem)
	_, err = e.approve(a, oidA, reqA, tweak{})
	wantErr(t, err, ErrFileProblem)
	_, err = st.Remove(oidA, a.CredID)
	wantErr(t, err, ErrFileProblem)
	_, err = st.RemoveAll(oidA)
	wantErr(t, err, ErrFileProblem)

	cs, _ := st.List(oidA)
	if len(cs) != 1 || cs[0].SignCount != 1 || !cs[0].LastUsedAt.IsZero() || e.file() != before {
		t.Fatalf("state changed: %+v", cs)
	}
	st.writeFile = writeAtomic
	// the counter of the failed approval was consumed by the authenticator;
	// a later one is higher and works
	if _, err := e.approve(a, oidA, reqA, tweak{}); err != nil {
		t.Fatal(err)
	}
}

func TestAtomicWriteLeavesNoTemp(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, true)
	e.mustRegister(a, oidA, "A")
	if _, err := e.approve(a, oidA, reqA, tweak{}); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(e.dir)
	if len(ents) != 1 || ents[0].Name() != FileName {
		t.Fatalf("directory: %v", ents)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(e.dir, FileName))
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode())
		}
	}
	// encode/parse round trip is canonical
	data := e.file()
	st, err := parseFile([]byte(data))
	if err != nil || string(encodeFile(st)) != data {
		t.Fatalf("round trip: %v", err)
	}
}

func TestRemove(t *testing.T) {
	e := newEnv(t)
	a, b := newSoftAuth(t, false), newSoftAuth(t, false)
	e.mustRegister(a, oidA, "one")
	e.mustRegister(b, oidA, "two")
	st := e.svc.Store()
	_, err := st.Remove(oidB, a.CredID) // not B's
	wantErr(t, err, ErrNotFound)
	c, err := st.Remove(oidA, a.CredID)
	if err != nil || c.Label != "one" {
		t.Fatalf("Remove = %+v, %v", c, err)
	}
	_, err = st.Remove(oidA, a.CredID)
	wantErr(t, err, ErrNotFound)
	all, err := st.RemoveAll(oidA)
	if err != nil || len(all) != 1 || all[0].Label != "two" {
		t.Fatalf("RemoveAll = %+v, %v", all, err)
	}
	all, err = st.RemoveAll(oidA)
	if err != nil || len(all) != 0 || all == nil {
		t.Fatalf("RemoveAll again = %+v, %v", all, err)
	}
	if !strings.Contains(e.file(), `"people": {}`) {
		t.Fatalf("file:\n%s", e.file())
	}
	_, _, err = e.svc.BeginApproval(oidA, reqA)
	wantErr(t, err, ErrNoCredentials)
}

func TestExternalChanges(t *testing.T) {
	e := newEnv(t)
	a, b := newSoftAuth(t, false), newSoftAuth(t, false)
	e.mustRegister(a, oidA, "one")
	e.mustRegister(b, oidA, "two")
	path := filepath.Join(e.dir, FileName)
	good := e.file()

	// An operator removes credential "one" with another store (the CLI).
	other, err := OpenStore(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	opts, pend := e.begin(oidA, reqA)
	resp := a.Assert(t, opts, []byte(oidA), tweak{})
	time.Sleep(20 * time.Millisecond) // a distinct modification time
	if _, err := other.Remove(oidA, a.CredID); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.FinishApproval(oidA, reqA, pend, resp, t0.Add(time.Second))
	wantErr(t, err, ErrVerification)

	// A broken file: fail closed, nothing is overwritten.
	if err := os.WriteFile(path, []byte(`{"version":1,"people":{`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Store().List(oidA)
	wantErr(t, err, ErrFileProblem)
	_, _, err = e.svc.BeginApproval(oidA, reqA)
	wantErr(t, err, ErrFileProblem)
	_, err = e.svc.Store().RemoveAll(oidA)
	wantErr(t, err, ErrFileProblem)
	if b, _ := os.ReadFile(path); string(b) != `{"version":1,"people":{` {
		t.Fatal("bad file was overwritten")
	}
	// A vanished file is not "nobody has passkeys".
	os.Remove(path)
	_, err = e.svc.Store().Has(oidA)
	wantErr(t, err, ErrFileProblem)
	// Fixed: back to normal.
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if cs, err := e.svc.Store().List(oidA); err != nil || len(cs) != 2 {
		t.Fatalf("after fix: %v, %v", cs, err)
	}
}

func TestLabels(t *testing.T) {
	cases := map[string]string{
		"Laptop":                                  "Laptop",
		"  YubiKey   5\tNFC \n":                   "YubiKey 5 NFC",
		"a\x00b\x07c\x1bd\u007fe":                 "abcde",
		"<script>alert(1)</script>":               "<script>alert(1)</script>",
		"evil" + string(rune(0x202e)) + "gnp.exe": "evilgnp.exe",
		"zero" + string(rune(0x200b)) + "width":   "zerowidth",
		"line" + string(rune(0x2028)) + "sep":     "line sep",
		"\xff\xfe":                                DefaultLabel,
		"":                                        DefaultLabel,
		"\x00\x01 ":                               DefaultLabel,
		"Žluťoučký kůň 🔑":                         "Žluťoučký kůň 🔑",
		strings.Repeat("é", 100):                  strings.Repeat("é", MaxLabelLen),
		strings.Repeat("ab ", 30):                 strings.TrimSpace(strings.Repeat("ab ", 30)[:MaxLabelLen]),
		strings.Repeat("x", 63) + " y":            strings.Repeat("x", 63),
	}
	for in, want := range cases {
		got := SanitizeLabel(in)
		if got != want {
			t.Errorf("SanitizeLabel(%q) = %q, want %q", in, got, want)
		}
		if SanitizeLabel(got) != got {
			t.Errorf("not idempotent for %q", in)
		}
	}
	// stored as plain text, JSON-escaped in the file
	e := newEnv(t)
	c := e.mustRegister(newSoftAuth(t, false), oidA, `<img src=x onerror=alert(1)>`)
	if c.Label != `<img src=x onerror=alert(1)>` {
		t.Fatal(c.Label)
	}
	escaped := strings.NewReplacer("<", `\`+"u003c", ">", `\`+"u003e").Replace(c.Label)
	if f := e.file(); strings.Contains(f, "<img") || !strings.Contains(f, `"label": "`+escaped+`"`) {
		t.Fatalf("file:\n%s", f)
	}
}

// TestConcurrent runs List, Has, approvals and registrations in parallel.
// Run with -count=20; the race detector is not available on every machine.
func TestConcurrent(t *testing.T) {
	e := newEnv(t)
	const people = 4
	auths := make([]*softAuth, people)
	oids := make([]string, people)
	for i := range auths {
		oids[i] = fmt.Sprintf("person-%d", i)
		auths[i] = newSoftAuth(t, false) // non-counting: concurrent uses do not race on the counter
		e.mustRegister(auths[i], oids[i], "k")
	}
	var wg sync.WaitGroup
	errs := make(chan error, 1000)
	for i := 0; i < people; i++ {
		wg.Add(3)
		go func(i int) { // approvals
			defer wg.Done()
			for j := 0; j < 10; j++ {
				b := Binding{RequestID: fmt.Sprintf("req-%d-%d", i, j), ContentHash: "h"}
				opts, pend, err := e.svc.BeginApproval(oids[i], b)
				if err != nil {
					errs <- err
					return
				}
				if _, err := e.svc.FinishApproval(oids[i], b, pend, auths[i].Assert(t, opts, nil, tweak{}), t0.Add(time.Second)); err != nil {
					errs <- err
				}
			}
		}(i)
		go func(i int) { // readers
			defer wg.Done()
			for j := 0; j < 50; j++ {
				cs, err := e.svc.Store().List(oids[i])
				if err != nil || len(cs) == 0 {
					errs <- fmt.Errorf("List: %v %d", err, len(cs))
					return
				}
				if has, err := e.svc.Store().Has(oids[(i+1)%people]); err != nil || !has {
					errs <- fmt.Errorf("Has: %v", err)
					return
				}
			}
		}(i)
		go func(i int) { // registrations
			defer wg.Done()
			for j := 0; j < 3; j++ {
				a := newSoftAuth(t, false)
				opts, pend, err := e.svc.BeginRegistration(oids[i], "x")
				if err != nil {
					errs <- err
					return
				}
				if _, err := e.svc.FinishRegistration(oids[i], pend, a.Register(t, opts, tweak{}), "extra", t0.Add(time.Second)); err != nil {
					errs <- err
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	st, err := OpenStore(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, oid := range oids {
		cs, _ := st.List(oid)
		if len(cs) != 4 {
			t.Fatalf("%s has %d credentials", oid, len(cs))
		}
		if cs[0].LastUsedAt.IsZero() {
			t.Fatalf("%s: last use not stored", oid)
		}
	}
}
