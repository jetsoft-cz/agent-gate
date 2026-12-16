package local

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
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

// fixture is a new store with a recovery key, a gate key and one record.
type fixture struct {
	t        *testing.T
	dir      string
	s        *Store
	recovery []byte
	gateKey  []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	rec, err := Init(dir, nil, nil, t0)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, dir: dir, s: Open(dir), recovery: rec, gateKey: NewGateKey()}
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
	if already, err := f.s.Enroll(oid, pk.id, pk.prf, f.gateKey, t0); err != nil || already {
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
	return f.s.Unlock(context.Background(), oid, pk.id, pk.prf, f.gateKey)
}

func TestLifecycle(t *testing.T) {
	f := newFixture(t)

	// not enrolled, then enrolled but not granted
	pk := newPasskey()
	if _, err := f.unlock(alice, pk); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("unlock before enrolling: %v", err)
	}
	if _, err := f.s.Enroll(alice, pk.id, pk.prf, f.gateKey, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.unlock(alice, pk); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("unlock before the grant: %v", err)
	}
	// enrolling the same passkey again changes nothing
	if already, err := f.s.Enroll(alice, pk.id, pk.prf, f.gateKey, t0); err != nil || !already {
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
	if already, err := f.s.Enroll(alice, pk.id, pk.prf, f.gateKey, t0); err != nil || !already {
		t.Fatalf("enroll of a granted passkey: already %v, err %v", already, err)
	}
	if _, err := f.unlock(alice, pk); err != nil {
		t.Fatal(err)
	}

	// alice grants bob with her own passkey
	bpk := f.enrolled(bob)
	if _, err := f.s.Grant(bob, bpk.id, bpk.prf, f.gateKey, bob, t0); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("bob granting himself: %v", err)
	}
	if n, err := f.s.Grant(alice, pk.id, pk.prf, f.gateKey, bob, t0.Add(time.Hour)); err != nil || n != 1 {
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
	if in, _ := f.s.Info(); len(in.People) != 0 {
		t.Fatalf("people left: %+v", in.People)
	}
}

// S1: neither the file, nor the file with the gate key, nor a PRF output
// with another gate key opens anything.
func TestWrongKeys(t *testing.T) {
	f := newFixture(t)
	pk := f.granted(alice)

	other := newPasskey()
	if _, err := f.s.Unlock(context.Background(), alice, pk.id, other.prf, f.gateKey); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another PRF output: %v", err)
	}
	if _, err := f.s.Unlock(context.Background(), alice, pk.id, pk.prf, NewGateKey()); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another gate key: %v", err)
	}
	// the entry is bound to the person: the same passkey and key under
	// another oid does not open
	if _, err := f.s.Unlock(context.Background(), bob, pk.id, pk.prf, f.gateKey); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("another person: %v", err)
	}
	if _, err := f.s.Unlock(context.Background(), alice, pk.id, pk.prf[:16], f.gateKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short PRF output: %v", err)
	}
	if _, err := f.s.GrantWithRecovery(random(KeySize), alice, t0); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another recovery key: %v", err)
	}
	// a new gate key (a new VM): the passkey enrols again and needs a new grant
	newKey := NewGateKey()
	if already, err := f.s.Enroll(alice, pk.id, pk.prf, newKey, t0); err != nil || already {
		t.Fatalf("enroll under a new gate key: already %v, err %v", already, err)
	}
	if _, err := f.s.Unlock(context.Background(), alice, pk.id, pk.prf, newKey); !errors.Is(err, ErrNotGranted) {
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
		"the gate key": f.gateKey, "the recovery key": f.recovery} {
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
		"unknown kind":   {{Name: "wg:peer", Secret: []byte("x")}},
		"no kind":        {{Name: "router", Secret: []byte("x")}},
		"space in name":  {{Name: "ssh:my router", Secret: []byte("x")}},
		"empty secret":   {{Name: "ssh:r"}},
		"twice":          {{Name: "ssh:r", Secret: []byte("x")}, {Name: "ssh:r", Secret: []byte("y")}},
		"control in uri": {{Name: "ssh:r", URI: "ssh://h\x00", Secret: []byte("x")}},
		"huge secret":    {{Name: "ssh:r", Secret: make([]byte, MaxSecretSize+1)}},
	} {
		if _, err := Seal(pub, ps); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Seal(pub, []Plain{{Name: "key:app", Description: "line one\nagent-gate:read-only", Secret: []byte("x")}}); err != nil {
		t.Errorf("a description of several lines: %v", err)
	}
}

func TestInit(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir).Info(); !errors.Is(err, ErrNoStore) {
		t.Fatalf("before init: %v", err)
	}
	// a recovery key generated elsewhere: nothing private is returned
	recPriv, recPub := keyPair()
	if priv, err := Init(dir, recPub, nil, t0); err != nil || priv != nil {
		t.Fatalf("init: %v %v", priv, err)
	}
	if _, err := Init(dir, nil, nil, t0); !errors.Is(err, ErrExists) {
		t.Fatalf("second init: %v", err)
	}
	s := Open(dir)
	in, err := s.Info()
	if err != nil || len(in.Recovery) != 1 || in.Recovery[0] != Fingerprint(recPub) {
		t.Fatalf("info: %+v %v", in, err)
	}
	gk := NewGateKey()
	pk := newPasskey()
	if _, err := s.Enroll(alice, pk.id, pk.prf, gk, t0); err != nil {
		t.Fatal(err)
	}
	// the recovery key round-trips through its text form
	parsed, err := ParseRecoveryKey(FormatRecoveryKey(recPriv))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GrantWithRecovery(parsed, alice, t0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Unlock(context.Background(), alice, pk.id, pk.prf, gk); err != nil || len(got) != 0 {
		t.Fatalf("unlock of an empty store: %v %v", got, err)
	}
	if _, err := ParseRecoveryKey("AGENT-GATE-RECOVERY-1-abc"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short recovery key: %v", err)
	}
}

func TestFileProblems(t *testing.T) {
	f := newFixture(t)
	good, _ := os.ReadFile(f.s.Path())
	for name, content := range map[string]string{
		"not json":      "{",
		"unknown field": strings.Replace(string(good), `"version"`, `"extra": 1, "version"`, 1),
		"other version": strings.Replace(string(good), `"version": 1`, `"version": 2`, 1),
		"trailing data": string(good) + "{}",
	} {
		if err := os.WriteFile(f.s.Path(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.s.Info(); !errors.Is(err, ErrFileProblem) {
			t.Errorf("%s: %v", name, err)
		}
		// a bad file is never replaced
		if _, err := f.s.Enroll(alice, random(16), random(KeySize), f.gateKey, t0); !errors.Is(err, ErrFileProblem) {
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
	if _, err := f.s.Enroll(alice, pk.id, pk.prf, f.gateKey, t0); !errors.Is(err, ErrLimit) {
		t.Fatalf("one passkey too many: %v", err)
	}
}

func TestGateKeyFile(t *testing.T) {
	dir := t.TempDir()
	key := NewGateKey()
	data, err := EncodeGateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/vault-gate", data, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadGateKey(dir, "vault-gate")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("load: %v", err)
	}
	if _, err := LoadGateKey(dir, "../vault-gate"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("path in the name: %v", err)
	}
	if _, err := LoadGateKey(dir, "missing"); !errors.Is(err, ErrFileProblem) {
		t.Fatalf("missing: %v", err)
	}
	os.WriteFile(dir+"/short", []byte(`{"gate_key":"YWJj"}`), 0o600)
	if _, err := LoadGateKey(dir, "short"); !errors.Is(err, ErrFileProblem) {
		t.Fatalf("short key: %v", err)
	}
}

// The first access: the gate key alone gives a new store to one enrolled
// passkey, once.
func TestClaim(t *testing.T) {
	dir := t.TempDir()
	gateKey := NewGateKey()
	if _, err := ReadGatePublic(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("no gate public key yet: %v", err)
	}
	if err := WriteGatePublic(dir, gateKey); err != nil {
		t.Fatal(err)
	}
	gatePub, err := ReadGatePublic(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, nil, gatePub, t0); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, dir: dir, s: Open(dir), gateKey: gateKey}
	f.importPlain(Plain{Name: "token:api", Secret: []byte("TOP-SECRET-TOKEN")})
	if in, _ := f.s.Info(); !in.FirstAccess {
		t.Fatal("a new store offers the first access")
	}

	a1, a2 := f.enrolled(alice), f.enrolled(alice)
	if err := f.s.Claim(alice, random(16), gateKey, t0); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("claim for a passkey that is not enrolled: %v", err)
	}
	if err := f.s.Claim(alice, a1.id, NewGateKey(), t0); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("claim with another gate key: %v", err)
	}
	if in, _ := f.s.Info(); !in.FirstAccess {
		t.Fatal("failed claims leave the first access")
	}
	if err := f.s.Claim(alice, a1.id, gateKey, t0); err != nil {
		t.Fatal(err)
	}
	res, err := f.s.Unlock(context.Background(), alice, a1.id, a1.prf, gateKey)
	if err != nil || string(res["token:api"].Value) != "TOP-SECRET-TOKEN" {
		t.Fatalf("unlock after the claim: %v", err)
	}
	// Only the passkey that claimed got the store, and nobody can claim again.
	if _, err := f.s.Unlock(context.Background(), alice, a2.id, a2.prf, gateKey); !errors.Is(err, ErrNotGranted) {
		t.Fatalf("the other passkey: %v", err)
	}
	in, _ := f.s.Info()
	if in.FirstAccess || in.Person(alice).Passkeys[0].GrantedBy != GrantedByFirst {
		t.Fatalf("after the claim: %+v", in)
	}
	b := f.enrolled(bob)
	if err := f.s.Claim(bob, b.id, gateKey, t0); !errors.Is(err, ErrNoFirstAccess) {
		t.Fatalf("second claim: %v", err)
	}
	// Not even after the first person is gone: then it is the recovery key.
	if _, err := f.s.RemovePerson(alice); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Claim(bob, b.id, gateKey, t0); !errors.Is(err, ErrNoFirstAccess) {
		t.Fatalf("claim after everybody left: %v", err)
	}
	data, _ := os.ReadFile(f.s.Path())
	if strings.Contains(string(data), "first_access") {
		t.Fatal("the first access entry must be gone from the file")
	}
}

// A grant with the recovery key ends the first access too; a store created
// without it never offers it.
func TestClaimNotOffered(t *testing.T) {
	f := newFixture(t)
	pk := f.enrolled(alice)
	if in, _ := f.s.Info(); in.FirstAccess {
		t.Fatal("a store created without a gate public key offers no first access")
	}
	if err := f.s.Claim(alice, pk.id, f.gateKey, t0); !errors.Is(err, ErrNoFirstAccess) {
		t.Fatalf("claim: %v", err)
	}

	dir := t.TempDir()
	gateKey := NewGateKey()
	gatePub, _ := GatePublicKey(gateKey)
	rec, err := Init(dir, nil, gatePub, t0)
	if err != nil {
		t.Fatal(err)
	}
	g := &fixture{t: t, dir: dir, s: Open(dir), recovery: rec, gateKey: gateKey}
	g.granted(alice)
	b := g.enrolled(bob)
	if err := g.s.Claim(bob, b.id, gateKey, t0); !errors.Is(err, ErrNoFirstAccess) {
		t.Fatalf("claim after a recovery grant: %v", err)
	}
}
