package local

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

var t0 = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

const (
	alice = "11111111-1111-1111-1111-111111111111"
	bob   = "22222222-2222-2222-2222-222222222222"
)

// fixture is a new store, created by the passkey creator of the person
// admin, with its recovery key and one record.
type fixture struct {
	t        *testing.T
	dir      string
	s        *Store
	recovery []byte
	creator  passkey
}

const admin = "00000000-0000-0000-0000-00000000000a"

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	s := Open(dir)
	creator := newPasskey()
	rec, err := s.Create(admin, creator.id, creator.prf, random(KeySize), t0)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, dir: dir, s: s, recovery: rec, creator: creator}
	f.importPlain(Plain{Name: "token:api", Username: "svc", URI: "https://api.example.com", Description: "agent-gate:read-only", Secret: []byte("TOP-SECRET-TOKEN")})
	return f
}

func (f *fixture) importPlain(ps ...Plain) {
	f.t.Helper()
	in, err := f.s.Info()
	if err != nil {
		f.t.Fatal(err)
	}
	b, err := Seal(in.StoreKey, ps)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, _, err := f.s.Import(b, t0); err != nil {
		f.t.Fatal(err)
	}
}

// passkey stands for an authenticator: a credential id and its PRF output.
type passkey struct{ id, prf []byte }

func newPasskey() passkey { return passkey{id: random(16), prf: random(KeySize)} }

func (f *fixture) enrolled(oid string) passkey {
	f.t.Helper()
	pk := newPasskey()
	if already, err := f.s.Enroll(oid, pk.id, pk.prf, t0); err != nil || already {
		f.t.Fatalf("enroll: already %v, err %v", already, err)
	}
	return pk
}

func (f *fixture) granted(oid string) passkey {
	f.t.Helper()
	pk := f.enrolled(oid)
	if n, err := f.s.GrantWithRecovery(f.recovery, oid, t0); err != nil || n != 1 {
		f.t.Fatalf("grant with recovery: n %d, err %v", n, err)
	}
	return pk
}

func (f *fixture) unlock(oid string, pk passkey) (map[string]vault.Resource, error) {
	return f.s.Unlock(context.Background(), oid, pk.id, pk.prf)
}

func TestLifecycle(t *testing.T) {
	f := newFixture(t)

	// not enrolled, then enrolled but not granted
	pk := newPasskey()
	if _, err := f.unlock(alice, pk); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("unlock before enrolling: %v", err)
	}
	if _, err := f.s.Enroll(alice, pk.id, pk.prf, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.unlock(alice, pk); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("unlock before the grant: %v", err)
	}
	// enrolling the same passkey again changes nothing
	if already, err := f.s.Enroll(alice, pk.id, pk.prf, t0); err != nil || !already {
		t.Fatalf("second enroll: already %v, err %v", already, err)
	}

	// the first grant comes from the recovery key
	if n, err := f.s.GrantWithRecovery(f.recovery, alice, t0); err != nil || n != 1 {
		t.Fatalf("grant with recovery: n %d, err %v", n, err)
	}
	if _, err := f.s.GrantWithRecovery(f.recovery, alice, t0); !errors.Is(err, ErrNothingToGrant) {
		t.Fatalf("second grant: %v", err)
	}
	got, err := f.unlock(alice, pk)
	if err != nil {
		t.Fatal(err)
	}
	r := got["token:api"]
	if string(r.Value) != "TOP-SECRET-TOKEN" || r.Username != "svc" || r.URI != "https://api.example.com" || !vault.MetaOf(r).ReadOnly {
		t.Fatalf("record: %+v", r)
	}
	// a granted passkey that enrols again keeps its grant
	if already, err := f.s.Enroll(alice, pk.id, pk.prf, t0); err != nil || !already {
		t.Fatalf("enroll of a granted passkey: already %v, err %v", already, err)
	}
	if _, err := f.unlock(alice, pk); err != nil {
		t.Fatal(err)
	}

	// alice grants bob with her own passkey
	bpk := f.enrolled(bob)
	if _, err := f.s.Grant(bob, bpk.id, bpk.prf, bob, t0); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("bob granting himself: %v", err)
	}
	if n, err := f.s.Grant(alice, pk.id, pk.prf, bob, t0.Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("grant: n %d, err %v", n, err)
	}
	if got, err := f.unlock(bob, bpk); err != nil || string(got["token:api"].Value) != "TOP-SECRET-TOKEN" {
		t.Fatalf("bob's unlock: %v", err)
	}
	in, err := f.s.Info()
	if err != nil {
		t.Fatal(err)
	}
	b := in.Person(bob)
	if !b.Granted() || b.Passkeys[0].GrantedBy != alice || !b.Passkeys[0].GrantedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("bob's entry: %+v", b)
	}
	if a := in.Person(alice); a.Passkeys[0].GrantedBy != GrantedByRecovery {
		t.Fatalf("alice's entry: %+v", a)
	}

	// removing bob ends his access; alice's stays
	if n, err := f.s.RemovePerson(bob); err != nil || n != 1 {
		t.Fatalf("remove: n %d, err %v", n, err)
	}
	if _, err := f.unlock(bob, bpk); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("bob after removal: %v", err)
	}
	if _, err := f.unlock(alice, pk); err != nil {
		t.Fatal(err)
	}
	if removed, err := f.s.RemovePasskey(alice, pk.id); err != nil || !removed {
		t.Fatalf("remove passkey: %v %v", removed, err)
	}
	if in, _ := f.s.Info(); len(in.People) != 1 || in.People[0].OID != admin {
		t.Fatalf("people left: %+v", in.People)
	}
}

// S1: neither the file nor a PRF output of another passkey opens anything.
func TestWrongKeys(t *testing.T) {
	f := newFixture(t)
	pk := f.granted(alice)

	other := newPasskey()
	if _, err := f.s.Unlock(context.Background(), alice, pk.id, other.prf); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another PRF output: %v", err)
	}
	// the entry is bound to the person: the same passkey and key under
	// another oid does not open
	if _, err := f.s.Unlock(context.Background(), bob, pk.id, pk.prf); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("another person: %v", err)
	}
	if _, err := f.s.Unlock(context.Background(), alice, pk.id, pk.prf[:16]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short PRF output: %v", err)
	}
	if _, err := f.s.GrantWithRecovery(random(KeySize), alice, t0); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another recovery key: %v", err)
	}
	// other key material for the same passkey (another PRF salt): the
	// passkey enrols again and needs a new grant
	if already, err := f.s.Enroll(alice, pk.id, other.prf, t0); err != nil || already {
		t.Fatalf("enroll with other key material: already %v, err %v", already, err)
	}
	if _, err := f.s.Unlock(context.Background(), alice, pk.id, other.prf); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("after re-enrolling: %v", err)
	}
}

func TestNothingReadableOnDisk(t *testing.T) {
	f := newFixture(t)
	pk := f.granted(alice)
	data, err := os.ReadFile(f.s.Path())
	if err != nil {
		t.Fatal(err)
	}
	for what, secret := range map[string][]byte{"the record's secret": []byte("TOP-SECRET-TOKEN"), "the PRF output": pk.prf,
		"the creator's PRF output": f.creator.prf, "the recovery key": f.recovery} {
		for _, form := range [][]byte{secret, []byte(b64(secret))} {
			if bytes.Contains(data, form) {
				t.Errorf("secrets.json contains %s", what)
			}
		}
	}
	// the metadata is there in clear, by design
	if !bytes.Contains(data, []byte("https://api.example.com")) {
		t.Error("the record's URI should be readable")
	}
}

// Ciphertexts are bound to their place: moved elsewhere they do not open.
func TestTampering(t *testing.T) {
	edit := func(f *fixture, change func(d *fileDoc)) {
		t.Helper()
		if err := f.s.mutate(func(d *fileDoc) error { change(d); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("record under another name", func(t *testing.T) {
		f := newFixture(t)
		pk := f.granted(alice)
		edit(f, func(d *fileDoc) {
			d.Records["token:other"] = d.Records["token:api"]
			delete(d.Records, "token:api")
		})
		if _, err := f.unlock(alice, pk); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "token:other") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("store key of another person", func(t *testing.T) {
		f := newFixture(t)
		apk := f.granted(alice)
		bpk := f.enrolled(bob)
		edit(f, func(d *fileDoc) { d.People[bob][0].StoreKey = d.People[alice][0].StoreKey })
		if _, err := f.unlock(bob, bpk); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("got %v", err)
		}
		if _, err := f.unlock(alice, apk); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("private key of another person", func(t *testing.T) {
		f := newFixture(t)
		f.granted(alice)
		bpk := f.enrolled(bob)
		edit(f, func(d *fileDoc) {
			d.People[bob][0].PrivateKey, d.People[bob][0].StoreKey = d.People[alice][0].PrivateKey, d.People[alice][0].StoreKey
		})
		if _, err := f.unlock(bob, bpk); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("store public key replaced", func(t *testing.T) {
		f := newFixture(t)
		pk := f.granted(alice)
		_, pub := keyPair()
		edit(f, func(d *fileDoc) { d.Store.PublicKey = b64(pub) })
		if _, err := f.unlock(alice, pk); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestImport(t *testing.T) {
	f := newFixture(t)
	pk := f.granted(alice)
	in, _ := f.s.Info()

	// replace one, add one
	b, err := Seal(in.StoreKey, []Plain{
		{Name: "token:api", Secret: []byte("NEW")},
		{Name: "ssh:router", Username: " root ", URI: "ssh://10.0.0.1", Secret: []byte("KEY")},
	})
	if err != nil {
		t.Fatal(err)
	}
	// the bundle survives its file form
	raw, _ := json.Marshal(b)
	b, err = ParseBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("NEW")) && bytes.Contains(raw, []byte(`"KEY"`)) {
		t.Fatal("the bundle holds a plain secret")
	}
	added, replaced, err := f.s.Import(b, t0)
	if err != nil || added != 1 || replaced != 1 {
		t.Fatalf("import: %d added, %d replaced, %v", added, replaced, err)
	}
	got, err := f.unlock(alice, pk)
	if err != nil {
		t.Fatal(err)
	}
	if string(got["token:api"].Value) != "NEW" || string(got["ssh:router"].Value) != "KEY" || got["ssh:router"].Username != "root" {
		t.Fatalf("records: %+v", got)
	}
	// replacing dropped the old metadata
	if got["token:api"].URI != "" {
		t.Fatalf("old metadata kept: %+v", got["token:api"])
	}

	// a bundle for another store is refused whole
	_, otherPub := keyPair()
	ob, _ := Seal(otherPub, []Plain{{Name: "token:x", Secret: []byte("X")}})
	if _, _, err := f.s.Import(ob, t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bundle of another store: %v", err)
	}

	if err := f.s.RemoveRecord("ssh:router"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RemoveRecord("ssh:router"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second remove: %v", err)
	}
	if in, _ := f.s.Info(); len(in.Records) != 1 || in.Records[0].Name != "token:api" {
		t.Fatalf("records: %+v", in.Records)
	}
}

func TestSealRefuses(t *testing.T) {
	_, pub := keyPair()
	for name, ps := range map[string][]Plain{
		"unknown kind":                {{Name: "wg:peer", Secret: []byte("x")}},
		"no kind":                     {{Name: "router", Secret: []byte("x")}},
		"space in name":               {{Name: "ssh:my router", Secret: []byte("x")}},
		"empty secret":                {{Name: "ssh:r"}},
		"twice":                       {{Name: "ssh:r", Secret: []byte("x")}, {Name: "ssh:r", Secret: []byte("y")}},
		"control in uri":              {{Name: "ssh:r", URI: "ssh://h\x00", Secret: []byte("x")}},
		"huge secret":                 {{Name: "ssh:r", Secret: make([]byte, MaxSecretSize+1)}},
		"account key with a username": {{Name: vault.PassboltRecord, Username: "gate", Secret: []byte("x")}},
	} {
		if _, err := Seal(pub, ps); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Seal(pub, []Plain{{Name: vault.PassboltRecord, Secret: []byte("x")}}); err != nil {
		t.Errorf("the Passbolt account key record: %v", err)
	}
	if _, err := Seal(pub, []Plain{{Name: "key:app", Description: "line one\nagent-gate:read-only", Secret: []byte("x")}}); err != nil {
		t.Errorf("a description of several lines: %v", err)
	}
}

// Create: the store comes into being with the passkey that creates it,
// which holds it at once; the recovery key opens it too; it happens once.
func TestCreate(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	if _, err := s.Info(); !errors.Is(err, ErrNoStore) {
		t.Fatalf("before create: %v", err)
	}
	pk, salt := newPasskey(), random(KeySize)
	for name, try := range map[string]func() error{
		"short salt":    func() error { _, err := s.Create(alice, pk.id, pk.prf, salt[:16], t0); return err },
		"short PRF":     func() error { _, err := s.Create(alice, pk.id, pk.prf[:16], salt, t0); return err },
		"no credential": func() error { _, err := s.Create(alice, nil, pk.prf, salt, t0); return err },
		"bad oid":       func() error { _, err := s.Create("a b", pk.id, pk.prf, salt, t0); return err },
	} {
		if err := try(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(s.Path()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("a refused create left a file")
	}
	rec, err := s.Create(alice, pk.id, pk.prf, salt, t0)
	if err != nil || len(rec) != KeySize {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.Create(bob, newPasskey().id, newPasskey().prf, salt, t0); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	in, err := s.Info()
	if err != nil || !bytes.Equal(in.PRFSalt, salt) || len(in.Recovery) != 1 {
		t.Fatalf("info: %+v %v", in, err)
	}
	if p := in.Person(alice); !p.Granted() || p.Passkeys[0].GrantedBy != GrantedByCreation {
		t.Fatalf("the creator: %+v", p)
	}
	if got, err := s.Unlock(context.Background(), alice, pk.id, pk.prf); err != nil || len(got) != 0 {
		t.Fatalf("unlock of an empty store: %v %v", got, err)
	}
	// the recovery key round-trips through its text form and opens S
	parsed, err := ParseRecoveryKey(FormatRecoveryKey(rec))
	if err != nil {
		t.Fatal(err)
	}
	bpk := newPasskey()
	if _, err := s.Enroll(bob, bpk.id, bpk.prf, t0); err != nil {
		t.Fatal(err)
	}
	if n, err := s.GrantWithRecovery(parsed, bob, t0); err != nil || n != 1 {
		t.Fatalf("grant with the recovery key: %d %v", n, err)
	}
	if _, err := s.Unlock(context.Background(), bob, bpk.id, bpk.prf); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRecoveryKey("AGENT-GATE-RECOVERY-1-abc"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short recovery key: %v", err)
	}
}

// A store file of version 1 (with the gate key of 0004) is refused with a
// message that says why, not with a complaint about a field.
func TestOldFormatRefused(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	v1 := `{"version": 1, "store": {"public_key": "x", "prf_salt": "y", "created_at": "2026-12-01T00:00:00Z", "first_access": "z"}, "recovery": []}`
	if err := os.WriteFile(s.Path(), []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := s.Info()
	if !errors.Is(err, ErrFileProblem) || !strings.Contains(err.Error(), "version 1 is not supported") || !strings.Contains(err.Error(), "gate key") {
		t.Fatalf("version 1: %v", err)
	}
	if _, err := s.Create(alice, random(16), random(KeySize), random(KeySize), t0); !errors.Is(err, ErrExists) {
		t.Fatalf("create over an old file: %v", err)
	}
}

// Recovery works on a copy of the file anywhere (OpenFile), with nothing
// but the recovery key.
func TestRecoveryOnACopy(t *testing.T) {
	f := newFixture(t)
	pk := f.enrolled(alice)
	data, err := os.ReadFile(f.s.Path())
	if err != nil {
		t.Fatal(err)
	}
	cp := filepath.Join(t.TempDir(), "copy-of-secrets.json")
	if err := os.WriteFile(cp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	c := OpenFile(cp)
	if n, err := c.GrantWithRecovery(f.recovery, alice, t0); err != nil || n != 1 {
		t.Fatalf("recovery on the copy: %d %v", n, err)
	}
	got, err := c.Unlock(context.Background(), alice, pk.id, pk.prf)
	if err != nil || string(got["token:api"].Value) != "TOP-SECRET-TOKEN" {
		t.Fatalf("unlock of the copy: %v", err)
	}
	if _, err := os.Stat(cp + ".lock"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the lock file was left behind")
	}
}

func TestFileProblems(t *testing.T) {
	f := newFixture(t)
	good, _ := os.ReadFile(f.s.Path())
	for name, content := range map[string]string{
		"not json":      "{",
		"unknown field": strings.Replace(string(good), `"version"`, `"extra": 1, "version"`, 1),
		"other version": strings.Replace(string(good), `"version": 2`, `"version": 3`, 1),
		"trailing data": string(good) + "{}",
	} {
		if err := os.WriteFile(f.s.Path(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.Info(); !errors.Is(err, ErrFileProblem) {
			t.Errorf("%s: %v", name, err)
		}
		// a bad file is never replaced
		if _, err := f.s.Enroll(alice, random(16), random(KeySize), t0); !errors.Is(err, ErrFileProblem) {
			t.Errorf("%s: enroll: %v", name, err)
		}
		if now, _ := os.ReadFile(f.s.Path()); string(now) != content {
			t.Errorf("%s: the file was rewritten", name)
		}
	}
}

func TestLimits(t *testing.T) {
	f := newFixture(t)
	for range MaxPerPerson {
		f.enrolled(alice)
	}
	pk := newPasskey()
	if _, err := f.s.Enroll(alice, pk.id, pk.prf, t0); !errors.Is(err, ErrLimit) {
		t.Fatalf("one passkey too many: %v", err)
	}
}
