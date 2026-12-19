package local

import (
	"bytes"
	"context"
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
	f.put(Entry{Name: "token:api", Username: "svc", URI: "https://api.example.com", Description: "agent-gate:read-only", Secret: []byte("TOP-SECRET-TOKEN")})
	return f
}

func (f *fixture) put(es ...Entry) {
	f.t.Helper()
	for _, e := range es {
		if _, err := f.s.Put(e, t0); err != nil {
			f.t.Fatal(err)
		}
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
		got, broken, err := unlockBroken(f, alice, pk)
		if err != nil || len(got) != 0 || len(broken) != 1 || broken[0].Name != "token:other" {
			t.Fatalf("got %v %v %v", got, broken, err)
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
		// the person's key is bound to the store's key (version 4)
		if _, err := f.unlock(alice, pk); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("store substituted with every grant", func(t *testing.T) {
		// A writer of the file puts a store key of their own and encrypts it
		// to every person's (public) key: the file is consistent, but the
		// people's wrapped keys were made for the real store key.
		f := newFixture(t)
		pk := f.granted(alice)
		sPriv, sPub := keyPair()
		edit(f, func(d *fileDoc) {
			d.Store.PublicKey = b64(sPub)
			pub, _ := unb64(d.People[alice][0].PublicKey, "", KeySize)
			box, err := sealTo(pub, personInfo(alice, pk.id), sPriv)
			if err != nil {
				t.Fatal(err)
			}
			d.People[alice][0].StoreKey = b64(box)
		})
		if _, err := f.unlock(alice, pk); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("unlock: got %v", err)
		}
		if _, _, err := f.s.Holder(alice, pk.id, pk.prf); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("holder: got %v", err)
		}
	})
	t.Run("person public key replaced", func(t *testing.T) {
		// a grant would encrypt the store key to whatever public key the
		// file names; the entry's own key must be the one that opens
		f := newFixture(t)
		apk := f.granted(alice)
		bpk := f.enrolled(bob)
		_, evil := keyPair()
		edit(f, func(d *fileDoc) { d.People[bob][0].PublicKey = b64(evil) })
		if _, err := f.s.Enroll(bob, bpk.id, bpk.prf, t0); err != nil {
			t.Fatal(err) // the entry no longer opens as it is: it is made again
		}
		info, _ := f.s.Info()
		if info.Person(bob).Granted() {
			t.Fatal("granted")
		}
		// a grant to entries nobody confirmed is refused
		n, err := f.s.GrantTrusted(alice, apk.id, apk.prf, bob, t0, func(string, string) bool { return false })
		if n != 0 || !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("grant to an unconfirmed entry: n %d, %v", n, err)
		}
	})
}

func TestEnrollKeyProvesThePublicKey(t *testing.T) {
	f := newFixture(t)
	apk := f.granted(alice)
	bpk := newPasskey()
	_, pub, err := f.s.EnrollKey(bob, bpk.id, bpk.prf, t0)
	if err != nil || pub == "" {
		t.Fatal(pub, err)
	}
	already, pub2, err := f.s.EnrollKey(bob, bpk.id, bpk.prf, t0)
	if err != nil || !already || pub2 != pub {
		t.Fatal(already, pub2, err)
	}
	trust := func(cred, key string) bool { return cred == b64(bpk.id) && key == pub }
	if n, err := f.s.GrantTrusted(alice, apk.id, apk.prf, bob, t0, trust); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := f.unlock(bob, bpk); err != nil {
		t.Fatal(err)
	}
	storePub, seal, err := f.s.Holder(bob, bpk.id, bpk.prf)
	if err != nil || storePub == "" || len(seal) != KeySize {
		t.Fatal(err)
	}
	if _, _, err := f.s.Holder(bob, bpk.id, random(KeySize)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("holder with another PRF output: %v", err)
	}
}

func unlockBroken(f *fixture, oid string, pk passkey) (map[string]vault.Resource, []BrokenRecord, error) {
	got, key, broken, err := f.s.UnlockSealed(context.Background(), oid, pk.id, pk.prf)
	wipe(key)
	return got, broken, err
}

// The binding is the associated data of the secret's encryption: changing
// any field of it in the file makes that record fail to open – it is left
// out and named – while the other records open as usual.
func TestBindingIsBound(t *testing.T) {
	for field, change := range map[string]func(r *fileRecord){
		"username":     func(r *fileRecord) { r.Username = "root" },
		"uri":          func(r *fileRecord) { r.URI = "https://evil.example.com" },
		"description":  func(r *fileRecord) { r.Description = "" }, // drops the read-only mark
		"read-only":    func(r *fileRecord) { r.Description += "\nagent-gate:read-only" },
		"pin":          func(r *fileRecord) { r.Description += "\nagent-gate:tls-fingerprint " + strings.Repeat("ab", 32) },
		"public half":  func(r *fileRecord) { r.Public = "ssh-ed25519 AAAA other" },
		"added by":     func(r *fileRecord) { r.AddedBy = "Mallory" },
		"added by oid": func(r *fileRecord) { r.AddedByOID = bob },
		"added at":     func(r *fileRecord) { r.AddedAt = r.AddedAt.Add(time.Second) },
		"secret":       func(r *fileRecord) { b, _ := unb64(r.Secret, "", 1<<20); b[len(b)-1] ^= 1; r.Secret = b64(b) },
	} {
		t.Run(field, func(t *testing.T) {
			f := newFixture(t)
			f.put(Entry{Name: "ssh:box", Username: "claude", URI: "ssh://10.0.0.2", Description: "plain", Public: "ssh-ed25519 AAAA box", Secret: []byte("BOX-KEY")})
			pk := f.granted(alice)
			if err := f.s.mutate(func(d *fileDoc) error {
				r := d.Records["ssh:box"]
				change(&r)
				d.Records["ssh:box"] = r
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			got, broken, err := unlockBroken(f, alice, pk)
			if err != nil {
				t.Fatal(err)
			}
			if len(broken) != 1 || broken[0].Name != "ssh:box" || broken[0].Reason == "" {
				t.Fatalf("broken: %+v", broken)
			}
			if _, ok := got["ssh:box"]; ok || string(got["token:api"].Value) != "TOP-SECRET-TOKEN" {
				t.Fatalf("records: %v", got)
			}
		})
	}
	// the kind is part of the name, and of the binding
	t.Run("kind", func(t *testing.T) {
		f := newFixture(t)
		pk := f.granted(alice)
		f.s.mutate(func(d *fileDoc) error {
			d.Records["key:api"] = d.Records["token:api"]
			delete(d.Records, "token:api")
			return nil
		})
		if _, broken, _ := unlockBroken(f, alice, pk); len(broken) != 1 || broken[0].Name != "key:api" {
			t.Fatalf("broken: %+v", broken)
		}
	})
	// untouched, everything opens with its binding
	f := newFixture(t)
	pk := f.granted(alice)
	got, broken, err := unlockBroken(f, alice, pk)
	if err != nil || len(broken) != 0 || got["token:api"].Username != "svc" || !vault.MetaOf(got["token:api"]).ReadOnly {
		t.Fatalf("%v %v %+v", err, broken, got)
	}
}

func TestPutAndRemove(t *testing.T) {
	f := newFixture(t)
	pk := f.granted(alice)
	before, _ := f.s.Digest("token:api")

	// replace one (the binding with it), add one
	f.put(Entry{Name: "token:api", Secret: []byte("NEW")},
		Entry{Name: "ssh:router", Username: " root ", URI: "ssh://10.0.0.1", Public: "ssh-ed25519 AAAA x", AddedBy: "Ada", AddedByOID: admin, Secret: []byte("KEY")})
	got, err := f.unlock(alice, pk)
	if err != nil {
		t.Fatal(err)
	}
	if string(got["token:api"].Value) != "NEW" || string(got["ssh:router"].Value) != "KEY" || got["ssh:router"].Username != "root" {
		t.Fatalf("records: %+v", got)
	}
	if got["token:api"].URI != "" { // replacing dropped the old binding
		t.Fatalf("old binding kept: %+v", got["token:api"])
	}
	in, _ := f.s.Info()
	if r := in.Records[0]; r.Name != "ssh:router" || r.Public != "ssh-ed25519 AAAA x" || r.AddedBy != "Ada" || r.AddedByOID != admin || !r.AddedAt.Equal(t0) || r.Kind() != "ssh" {
		t.Fatalf("record: %+v", r)
	}

	// a sealed record names its digest; written against a stale digest it is refused
	sd, err := f.s.Seal(Entry{Name: "token:api", Secret: []byte("NEWER")}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if sd.Digest() == before || len(sd.Digest()) != 64 || sd.Record().Name != "token:api" {
		t.Fatalf("digest %q", sd.Digest())
	}
	if _, err := f.s.PutSealed(sd, before); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale: %v", err)
	}
	if _, err := f.s.PutSealed(sd, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("not new: %v", err)
	}
	now, _ := f.s.Digest("token:api")
	if replaced, err := f.s.PutSealed(sd, now); err != nil || !replaced {
		t.Fatalf("put: %v %v", replaced, err)
	}
	// sealed for another store key: refused
	other := newFixture(t)
	osd, _ := other.s.Seal(Entry{Name: "token:x", Secret: []byte("X")}, t0)
	if _, err := f.s.PutSealed(osd, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("other store: %v", err)
	}

	if err := f.s.RemoveRecord("ssh:router", "0000"); !errors.Is(err, ErrConflict) {
		t.Fatalf("remove with a stale digest: %v", err)
	}
	if err := f.s.RemoveRecord("ssh:router", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RemoveRecord("ssh:router", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second remove: %v", err)
	}
	if in, _ := f.s.Info(); len(in.Records) != 1 || in.Records[0].Name != "token:api" {
		t.Fatalf("records: %+v", in.Records)
	}
}

func TestEntryRefused(t *testing.T) {
	for name, e := range map[string]Entry{
		"unknown kind":                {Name: "wg:peer", Secret: []byte("x")},
		"no kind":                     {Name: "router", Secret: []byte("x")},
		"space in name":               {Name: "ssh:my router", Secret: []byte("x")},
		"empty secret":                {Name: "ssh:r"},
		"control in uri":              {Name: "ssh:r", URI: "ssh://h\x00", Secret: []byte("x")},
		"huge secret":                 {Name: "ssh:r", Secret: make([]byte, MaxSecretSize+1)},
		"huge public half":            {Name: "ssh:r", Public: strings.Repeat("a", MaxPublicLen+1), Secret: []byte("x")},
		"account key with a username": {Name: vault.PassboltRecord, Username: "gate", Secret: []byte("x")},
	} {
		e.Normalize()
		if err := e.Check(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, e := range []Entry{{Name: vault.PassboltRecord, Secret: []byte("x")},
		{Name: "key:app", Description: "line one\nagent-gate:read-only", Public: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", Secret: []byte("x")}} {
		if err := e.Check(); err != nil {
			t.Errorf("%s: %v", e.Name, err)
		}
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
	v2 := `{"version": 2, "store": {"public_key": "x", "prf_salt": "y", "created_at": "2026-12-01T00:00:00Z"}, "recovery": [], "records": {"token:a": {"uri": "u", "secret": "s", "updated_at": "2026-12-01T00:00:00Z"}}}`
	if err := os.WriteFile(s.Path(), []byte(v2), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Info(); !errors.Is(err, ErrFileProblem) || !strings.Contains(err.Error(), "version 2 is not supported") || !strings.Contains(err.Error(), "binding") {
		t.Fatalf("version 2: %v", err)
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
		"other version": strings.Replace(string(good), `"version": 4`, `"version": 5`, 1),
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

// An unlock opens only the records the caller wants (0007 §3.2): choose
// gets the seal key before any record is decrypted, an unwanted record is
// not touched – a damaged one is not even noticed – and an error of choose
// opens nothing.
func TestUnlockScoped(t *testing.T) {
	f := newFixture(t)
	f.put(Entry{Name: "ssh:box", URI: "ssh://10.0.0.2", Secret: []byte("BOX-KEY")},
		Entry{Name: "ssh:broken", URI: "ssh://10.0.0.3", Secret: []byte("BROKEN-KEY")})
	pk := f.granted(alice)
	f.s.mutate(func(d *fileDoc) error {
		r := d.Records["ssh:broken"]
		r.Username = "changed in the file"
		d.Records["ssh:broken"] = r
		return nil
	})
	ctx := context.Background()
	var seen []byte
	got, key, broken, err := f.s.UnlockScoped(ctx, alice, pk.id, pk.prf, func(sealKey []byte) (func(string) bool, error) {
		seen = bytes.Clone(sealKey)
		return func(name string) bool { return name == "ssh:box" }, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(key)
	if !bytes.Equal(seen, key) || len(key) != KeySize {
		t.Fatal("choose did not get the seal key that is returned")
	}
	if len(got) != 1 || string(got["ssh:box"].Value) != "BOX-KEY" {
		t.Fatalf("records %v", got)
	}
	if len(broken) != 0 {
		t.Fatalf("an unwanted record was opened: %+v", broken)
	}
	// wanting the damaged one reports it
	_, key2, broken, err := f.s.UnlockScoped(ctx, alice, pk.id, pk.prf, func([]byte) (func(string) bool, error) {
		return func(name string) bool { return name == "ssh:broken" }, nil
	})
	wipe(key2)
	if err != nil || len(broken) != 1 || broken[0].Name != "ssh:broken" {
		t.Fatalf("wanted damaged record: %+v %v", broken, err)
	}
	// choose refuses (a policy mismatch): nothing is opened or returned
	boom := errors.New("policy mismatch")
	got, key3, _, err := f.s.UnlockScoped(ctx, alice, pk.id, pk.prf, func([]byte) (func(string) bool, error) { return nil, boom })
	if !errors.Is(err, boom) || got != nil || key3 != nil {
		t.Fatalf("refused choice: %v %v %v", got, key3, err)
	}
	// a nil want opens nothing
	got, key4, _, err := f.s.UnlockScoped(ctx, alice, pk.id, pk.prf, func([]byte) (func(string) bool, error) { return nil, nil })
	wipe(key4)
	if err != nil || len(got) != 0 {
		t.Fatalf("nil want: %v %v", got, err)
	}
	// a wrong PRF output opens nothing and never asks choose
	asked := false
	if _, _, _, err := f.s.UnlockScoped(ctx, alice, pk.id, random(KeySize), func([]byte) (func(string) bool, error) { asked = true; return nil, nil }); !errors.Is(err, ErrWrongKey) || asked {
		t.Fatalf("wrong key: %v, asked %v", err, asked)
	}
}

// HolderOpen is the gesture of an approval that also opens the request's
// write key: only the wanted records, after choose accepted the seal key.
func TestHolderOpen(t *testing.T) {
	f := newFixture(t)
	f.put(Entry{Name: "ssh:rw", URI: "ssh://10.0.0.2", Secret: []byte("RW-KEY")})
	pk := f.granted(alice)
	ctx := context.Background()
	pub, seal, recs, broken, err := f.s.HolderOpen(ctx, alice, pk.id, pk.prf, func([]byte) (func(string) bool, error) {
		return func(name string) bool { return name == "ssh:rw" }, nil
	})
	defer wipe(seal)
	if err != nil || pub == "" || len(broken) != 0 || len(recs) != 1 || string(recs["ssh:rw"].Value) != "RW-KEY" {
		t.Fatalf("HolderOpen: %q %v %v %v", pub, recs, broken, err)
	}
	_, hseal, err := f.s.Holder(alice, pk.id, pk.prf)
	defer wipe(hseal)
	if err != nil || !bytes.Equal(hseal, seal) {
		t.Fatalf("Holder and HolderOpen disagree on the seal key: %v", err)
	}
	refused := errors.New("not the store in effect")
	if _, seal, recs, _, err := f.s.HolderOpen(ctx, alice, pk.id, pk.prf, func([]byte) (func(string) bool, error) { return nil, refused }); !errors.Is(err, refused) || recs != nil || seal != nil {
		t.Fatalf("refused HolderOpen: %v %v", recs, err)
	}
}
