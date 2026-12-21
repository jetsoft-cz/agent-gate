// Package local is the gate's own secret store, the one thing a person
// unlocks (docs/enhancements/0004, key hierarchy as amended by
// docs/enhancements/0006 §5). Where Passbolt is configured as an additional
// source, the Passbolt account key is one record of this store
// (vault.PassboltRecord, 0006 §5.5).
//
// The secrets are in one file, secrets.json in the state directory, each
// encrypted to the store's public key. The store's private key S is not on
// the gate in a usable form:
//
//	person's passkey --PRF--> 32 bytes --HKDF--> KEK
//	KEK  opens  P = the person's private key  (per passkey)
//	P    opens  S = the store's private key
//	S    opens  every record
//
// The PRF output exists only while the person's authenticator answers a
// user-verified WebAuthn assertion. Nothing on the server takes part: a copy
// of the file without a passkey opens nothing, a copy of the file together
// with one granted passkey opens everything (0006 §9, H2).
//
// What needs no secret, only the file: adding or replacing a record (it is
// encrypted to the store's public key – Put), removing records and
// people, enrolling a passkey (creates P; it opens nothing until granted).
// What needs S: reading (Unlock) and granting the store to an enrolled
// passkey (Grant by a person who has it, GrantWithRecovery with the offline
// recovery key). S opens every record, but since 0007 an unlock decrypts
// only the records the caller wants (UnlockScoped, HolderOpen): S is held
// only within the call, and the caller decides from its verified policy –
// with the seal key derived from S – which records the person needs.
//
// Creation. There is no store until the first administrator enrols a passkey
// (Create, called by the gate): S, the PRF salt and a recovery key pair are
// generated then, S is granted to that one passkey, and the recovery private
// key is handed back once for the person to keep offline. Everybody after
// that is granted by a person, or with the recovery key when no passkey
// opens the store any more.
//
// Records (0006 §5.3). A record is its secret, encrypted to the store's
// public key, and its binding in clear: name (kind:name), username, URI,
// description (with the agent-gate:read-only and agent-gate:tls-fingerprint
// lines), the public half of a key the gate generated, who added it and
// when. The binding is the associated data of the encryption (recordAAD):
// changing any of it in the file makes the record fail to open. Such a
// record is left out of an unlock and named (UnlockSealed's broken list);
// the others open as usual. A binding is changed only by entering the
// secret again (Put).
//
// The file is not confidential but integrity-relevant, like passkeys.json:
// who can write it can replace a record or the store's public key, or remove
// a record (not read anything). It is written with mode 0600, atomically.
//
// Limitation, as for the whole gate: Go cannot wipe the private key objects
// of crypto/ecdh; the raw key bytes this package handles are wiped after use,
// copies inside the standard library live until garbage collected.
package local

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

const (
	// FileName is the store file in the state directory.
	FileName = "secrets.json"
	// FileVersion is the version of the file format. Version 1 (0004) mixed
	// the gate key into every KEK; its passkey entries cannot be opened
	// without it, so such a file is refused (nothing was deployed with it).
	// Version 2 kept a record's binding beside the secret, not bound to it;
	// version 3 makes it the associated data of the secret's encryption
	// (0006 §5.3). A version 2 file is refused too: its records do not open
	// with the version 3 construction (nothing was deployed with it either).
	// Version 4 binds every person's wrapped key to the store's public key
	// (personAAD): a version 3 file's people do not open with it.
	FileVersion = 4

	// MaxFileSize bounds secrets.json (read and write).
	MaxFileSize = 8 << 20
	// MaxSecretSize bounds one secret, in bytes (a PEM bundle with a
	// certificate chain fits many times).
	MaxSecretSize = 64 << 10
	// MaxRecords bounds the number of records.
	MaxRecords = 2000
	// MaxPeople bounds the number of enrolled people, MaxPerPerson the
	// passkeys of one person (as internal/passkey).
	MaxPeople    = 1000
	MaxPerPerson = 10
	// MaxRecovery bounds the number of recovery keys.
	MaxRecovery = 4

	maxOIDLen  = 64
	maxNameLen = 128
	maxMetaLen = 2048
	// MaxPublicLen bounds the public half of a generated key (an
	// authorized_keys line, a certificate in PEM).
	MaxPublicLen = 8 << 10
	// GrantedByRecovery is recorded as the granter when the recovery key was
	// used.
	GrantedByRecovery = "recovery"
	// GrantedByCreation is recorded as the granter of the passkey that
	// created the store (Create).
	GrantedByCreation = "creation"
)

// Errors of the package; every error wraps exactly one of them.
var (
	// ErrNoStore: secrets.json does not exist yet (the first administrator's
	// enrolment creates it).
	ErrNoStore = errors.New("the secret store does not exist yet")
	// ErrExists: Create found a store already there.
	ErrExists = errors.New("the secret store already exists")
	// ErrFileProblem: secrets.json cannot be read, parsed, locked or written.
	ErrFileProblem = errors.New("secret store file problem")
	// ErrInvalid: an argument is invalid.
	ErrInvalid = errors.New("invalid secret store argument")
	// ErrNotEnrolled: this passkey of the person is not enrolled.
	ErrNotEnrolled = errors.New("the passkey is not enrolled for unlocking")
	// ErrNotGranted: the passkey is enrolled but nobody granted it the store.
	ErrNotGranted = errors.New("the passkey was not granted the secret store yet")
	// ErrWrongKey: the key derived from the PRF output does not open the
	// passkey's entry (another passkey's or salt's output, a changed entry),
	// or the recovery key is not one of the store's.
	ErrWrongKey = errors.New("the key does not open the secret store")
	// ErrNothingToGrant: the person has no enrolled passkey waiting.
	ErrNothingToGrant = errors.New("the person has no enrolled passkey waiting for a grant")
	// ErrNotFound: no such record or person.
	ErrNotFound = errors.New("not found in the secret store")
	// ErrLimit: a limit of the store would be exceeded.
	ErrLimit = errors.New("secret store limit reached")
	// ErrCorrupt: a record or a key in the file does not decrypt with the
	// store's key – the file was damaged or changed by hand.
	ErrCorrupt = errors.New("the secret store is damaged")
	// ErrConflict: the record changed between preparing a change and writing
	// it, or the store's key did.
	ErrConflict = errors.New("the secret store changed meanwhile")
	// ErrUnconfirmed: the person's waiting passkeys were not confirmed by an
	// enrolment the gate saw (GrantTrusted): their public keys are only what
	// the file says.
	ErrUnconfirmed = errors.New("the waiting passkey's entry was not confirmed by its enrolment")
)

// ── the file ────────────────────────────────────────────────────────────────

type fileDoc struct {
	Version  int                     `json:"version"`
	Store    fileStore               `json:"store"`
	Recovery []fileRecovery          `json:"recovery"`
	People   map[string][]filePerson `json:"people,omitempty"`
	Records  map[string]fileRecord   `json:"records,omitempty"`
}

type fileStore struct {
	PublicKey string    `json:"public_key"`
	PRFSalt   string    `json:"prf_salt"`
	CreatedAt time.Time `json:"created_at"`
}

type fileRecovery struct {
	PublicKey string `json:"public_key"`
	StoreKey  string `json:"store_key"` // S encrypted to the recovery public key
}

type filePerson struct {
	Credential string     `json:"credential"`          // WebAuthn credential id
	PublicKey  string     `json:"public_key"`          // P, public half
	PrivateKey string     `json:"private_key"`         // P, private half, wrapped by the KEK
	StoreKey   string     `json:"store_key,omitempty"` // S encrypted to P; absent until granted
	EnrolledAt time.Time  `json:"enrolled_at"`
	GrantedAt  *time.Time `json:"granted_at,omitempty"`
	GrantedBy  string     `json:"granted_by,omitempty"` // oid, or "recovery"
}

// fileRecord is one record. Every field but Secret is its binding: the
// associated data of Secret's encryption (recordAAD).
type fileRecord struct {
	Username    string `json:"username,omitempty"`
	URI         string `json:"uri,omitempty"`
	Description string `json:"description,omitempty"`
	// Public is the public half of a key generated in the gate (an
	// authorized_keys line, a certificate in PEM); "" for a typed secret.
	Public     string    `json:"public,omitempty"`
	AddedBy    string    `json:"added_by,omitempty"`
	AddedByOID string    `json:"added_by_oid,omitempty"`
	AddedAt    time.Time `json:"added_at"`
	Secret     string    `json:"secret"` // encrypted to the store's public key, the binding as associated data
}

// recordAAD is the associated data of a record's encryption: a label, then
// the record's kind, name and every field of its binding, each as
// uint32be(len) || bytes. The time is in UTC, RFC 3339 with nanoseconds.
func recordAAD(name string, r fileRecord) []byte {
	kind, _, _ := strings.Cut(name, ":")
	b := []byte("agent-gate record binding v3\x00")
	for _, f := range []string{kind, name, r.Username, r.URI, r.Description, r.Public, r.AddedBy, r.AddedByOID,
		r.AddedAt.UTC().Format(time.RFC3339Nano)} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

func parseDoc(data []byte) (*fileDoc, error) {
	// The version first, leniently: a file of another version may have
	// fields this one does not know, and deserves a message about its
	// version, not about a field.
	var v struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	switch {
	case v.Version == 1:
		return nil, fmt.Errorf("version 1 is not supported: its passkey entries need the gate key of a gate VM, which this gate no longer has (docs/enhancements/0006 §5.1) – move the file away and let the first administrator create the store again by enrolling a passkey")
	case v.Version == 2:
		return nil, fmt.Errorf("version 2 is not supported: its records keep their binding (URI, username, description) beside the secret instead of inside its encryption (docs/enhancements/0006 §5.3), and do not open with this version – move the file away, let the first administrator create the store again by enrolling a passkey and enter the secrets on the settings page")
	case v.Version == 3:
		return nil, fmt.Errorf("version 3 is not supported: its people's keys are not bound to the store's key, so whoever could write the file could substitute the store (docs/enhancements/0006, review of the whole) – move the file away, let the first administrator create the store again by enrolling a passkey and enter the secrets on the settings page")
	case v.Version != FileVersion:
		return nil, fmt.Errorf("version %d is not supported (this gate writes version %d)", v.Version, FileVersion)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var d fileDoc
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the object")
	}
	if b, err := unb64(d.Store.PublicKey, "store.public_key", KeySize); err != nil || len(b) != KeySize {
		return nil, errors.New("store.public_key must be 32 bytes in base64url")
	}
	if b, err := unb64(d.Store.PRFSalt, "store.prf_salt", KeySize); err != nil || len(b) != KeySize {
		return nil, errors.New("store.prf_salt must be 32 bytes in base64url")
	}
	if len(d.Recovery) > MaxRecovery {
		return nil, fmt.Errorf("at most %d recovery keys", MaxRecovery)
	}
	for i, r := range d.Recovery {
		if b, err := unb64(r.PublicKey, "public_key", KeySize); err != nil || len(b) != KeySize {
			return nil, fmt.Errorf("recovery %d: public_key must be 32 bytes in base64url", i+1)
		}
		if _, err := unb64(r.StoreKey, "store_key", 1024); err != nil {
			return nil, fmt.Errorf("recovery %d: %v", i+1, err)
		}
	}
	if len(d.People) > MaxPeople {
		return nil, fmt.Errorf("at most %d people", MaxPeople)
	}
	for oid, ps := range d.People {
		if err := checkOID(oid); err != nil {
			return nil, err
		}
		if len(ps) == 0 || len(ps) > MaxPerPerson {
			return nil, fmt.Errorf("person %s: 1-%d passkeys (remove the key if none)", oid, MaxPerPerson)
		}
		seen := map[string]bool{}
		for i, p := range ps {
			if _, err := unb64(p.Credential, "credential", maxCredentialIDLen); err != nil {
				return nil, fmt.Errorf("person %s, passkey %d: %v", oid, i+1, err)
			}
			if seen[p.Credential] {
				return nil, fmt.Errorf("person %s: passkey %s enrolled twice", oid, p.Credential)
			}
			seen[p.Credential] = true
			if b, err := unb64(p.PublicKey, "public_key", KeySize); err != nil || len(b) != KeySize {
				return nil, fmt.Errorf("person %s, passkey %d: public_key must be 32 bytes in base64url", oid, i+1)
			}
			if _, err := unb64(p.PrivateKey, "private_key", 1024); err != nil {
				return nil, fmt.Errorf("person %s, passkey %d: %v", oid, i+1, err)
			}
			if p.StoreKey != "" {
				if _, err := unb64(p.StoreKey, "store_key", 1024); err != nil {
					return nil, fmt.Errorf("person %s, passkey %d: %v", oid, i+1, err)
				}
			}
		}
	}
	if len(d.Records) > MaxRecords {
		return nil, fmt.Errorf("at most %d records", MaxRecords)
	}
	for name, r := range d.Records {
		if err := checkRecord(name, r); err != nil {
			return nil, err
		}
		if _, err := unb64(r.Secret, "secret", 2*MaxSecretSize); err != nil {
			return nil, fmt.Errorf("record %s: %v", name, err)
		}
	}
	return &d, nil
}

func checkOID(oid string) error {
	if oid == "" || len(oid) > maxOIDLen {
		return fmt.Errorf("%w: person id must be 1-%d bytes", ErrInvalid, maxOIDLen)
	}
	for _, r := range oid {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) || r == ' ' {
			return fmt.Errorf("%w: person id must be printable ASCII without spaces", ErrInvalid)
		}
	}
	return nil
}

// checkRecord validates a record's name and binding: the name is
// "<kind>:<name>" of a kind the gate uses (vault.ValidName), or the reserved
// vault.PassboltRecord (the Passbolt account key, without username, URI,
// description or public half) or vault.GateIdentityRecord (the gate's
// identity key for runners, with a public half); the other fields are plain text of bounded
// length (a description and a public half may have several lines).
func checkRecord(name string, r fileRecord) error {
	if name == vault.PassboltRecord {
		if r.Username != "" || r.URI != "" || r.Description != "" || r.Public != "" {
			return fmt.Errorf("%w: record %s holds the Passbolt account key and has no username, uri, description or public half", ErrInvalid, name)
		}
	} else if name == vault.GateIdentityRecord {
		if r.Username != "" || r.URI != "" || r.Public == "" {
			return fmt.Errorf("%w: record %s holds the gate's identity key: a public half, no username or uri", ErrInvalid, name)
		}
	} else if !vault.ValidName(name) || len(name) > maxNameLen {
		return fmt.Errorf("%w: record name %q must be ssh:<name>, token:<name> or key:<name> (at most %d bytes)", ErrInvalid, name, maxNameLen)
	}
	for _, c := range name {
		if c > unicode.MaxASCII || !unicode.IsPrint(c) || c == ' ' {
			return fmt.Errorf("%w: record name %q must be printable ASCII without spaces", ErrInvalid, name)
		}
	}
	for _, f := range []struct {
		what, v   string
		max       int
		multiline bool
	}{
		{"username", r.Username, maxMetaLen, false},
		{"uri", r.URI, maxMetaLen, false},
		{"description", r.Description, maxMetaLen, true},
		{"public half", r.Public, MaxPublicLen, true},
		{"added by", r.AddedBy, maxMetaLen, false},
		{"added by (oid)", r.AddedByOID, maxOIDLen, false},
	} {
		if len(f.v) > f.max || !utf8.ValidString(f.v) {
			return fmt.Errorf("%w: record %s: %s must be at most %d bytes of UTF-8", ErrInvalid, name, f.what, f.max)
		}
		for _, c := range f.v {
			if unicode.IsControl(c) && !(f.multiline && (c == '\n' || c == '\r' || c == '\t')) {
				return fmt.Errorf("%w: record %s: %s contains a control character", ErrInvalid, name, f.what)
			}
		}
	}
	return nil
}

// ── the store ───────────────────────────────────────────────────────────────

// Store works on secrets.json in a state directory. It keeps nothing in
// memory between calls: every call reads the file, so a change made by the
// offline recovery (agent-gate recover) or another process is seen at once.
// Changes are made under a lock file and written atomically. Safe for
// concurrent use.
type Store struct {
	path string
	mu   sync.Mutex
}

// Open returns the store of stateDir. The file need not exist yet.
func Open(stateDir string) *Store { return OpenFile(filepath.Join(stateDir, FileName)) }

// OpenFile returns the store kept in the file path – a copy of secrets.json
// taken away from the gate (agent-gate recover). The lock file is created
// next to it.
func OpenFile(path string) *Store { return &Store{path: path} }

// Path returns the file's path.
func (s *Store) Path() string { return s.path }

func (s *Store) read() (*fileDoc, error) {
	f, err := os.Open(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s does not exist – the first administrator creates it by enrolling a passkey in the UI", ErrNoStore, s.path)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFileProblem, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFileProblem, err)
	}
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrFileProblem, s.path, MaxFileSize)
	}
	d, err := parseDoc(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrFileProblem, s.path, err)
	}
	return d, nil
}

func (s *Store) write(d *fileDoc) error {
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxFileSize {
		return fmt.Errorf("%w: the file would be larger than %d bytes", ErrLimit, MaxFileSize)
	}
	if err := writeAtomic(s.path, data); err != nil {
		return fmt.Errorf("%w: %v", ErrFileProblem, err)
	}
	return nil
}

func writeAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if runtime.GOOS != "windows" {
		if err = f.Chmod(0o600); err != nil {
			return err
		}
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	if d, derr := os.Open(dir); derr == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// Lock file: the gate and agent-gate recover may change the store at the same
// time (a recovery while somebody enrols). A lock older than staleLock is
// taken to be left over by a process that died.
const (
	lockWait  = 10 * time.Second
	staleLock = 2 * time.Minute
)

func (s *Store) lockFile() (unlock func(), err error) {
	lock := s.path + ".lock"
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(lock) }, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("%w: lock: %v", ErrFileProblem, err)
		}
		if fi, serr := os.Stat(lock); serr == nil && time.Since(fi.ModTime()) > staleLock {
			os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%w: %s is held by another process", ErrFileProblem, lock)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// mutate reads the file, lets f change the document and writes it. If f
// returns an error nothing is written.
func (s *Store) mutate(f func(d *fileDoc) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockFile()
	if err != nil {
		return err
	}
	defer unlock()
	d, err := s.read()
	if err != nil {
		return err
	}
	if err := f(d); err != nil {
		return err
	}
	return s.write(d)
}

// ── creation ────────────────────────────────────────────────────────────────

// Create creates the store with the first administrator's passkey
// (docs/enhancements/0006 §5.2): a new store key S, the PRF salt the passkey
// answered with (prfSalt, 32 bytes – the gate chose it for the ceremony) and
// a new recovery key pair. The passkey credentialID of oid is enrolled with
// its PRF output prf and granted S at once; the recovery private key is
// returned – the caller shows it to the person once and wipes it.
// ErrExists if secrets.json is already there. The caller has verified the
// assertion that came with prf and decides who may (the gate: an
// administrator).
func (s *Store) CreateSealed(oid string, credentialID, prf, prfSalt []byte, now time.Time) (recoveryPriv, sealKey []byte, err error) {
	if err := checkOID(oid); err != nil {
		return nil, nil, err
	}
	if len(credentialID) == 0 || len(credentialID) > maxCredentialIDLen {
		return nil, nil, fmt.Errorf("%w: credential id", ErrInvalid)
	}
	if len(prfSalt) != KeySize {
		return nil, nil, fmt.Errorf("%w: the PRF salt must be %d bytes", ErrInvalid, KeySize)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockFile()
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	if _, err := os.Stat(s.path); err == nil {
		return nil, nil, fmt.Errorf("%w: %s", ErrExists, s.path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: %v", ErrFileProblem, err)
	}
	sPriv, sPub := keyPair()
	defer wipe(sPriv)
	entry, err := newEntry(oid, credentialID, prf, b64(sPub), now)
	if err != nil {
		return nil, nil, err
	}
	recoveryPriv, recoveryPub := keyPair()
	fail := func(err error) ([]byte, []byte, error) {
		wipe(recoveryPriv)
		return nil, nil, err
	}
	forRecovery, err := sealTo(recoveryPub, labelRecovery, sPriv)
	if err != nil {
		return fail(err)
	}
	d := &fileDoc{Version: FileVersion,
		Store:    fileStore{PublicKey: b64(sPub), PRFSalt: b64(prfSalt), CreatedAt: now.UTC()},
		Recovery: []fileRecovery{{PublicKey: b64(recoveryPub), StoreKey: b64(forRecovery)}},
		People:   map[string][]filePerson{oid: {entry}}}
	if _, err := grant(d, sPriv, oid, GrantedByCreation, credentialID, nil, now); err != nil {
		return fail(err)
	}
	if err := s.write(d); err != nil {
		return fail(err)
	}
	return recoveryPriv, PolicySealKey(sPriv), nil
}

// ── what the file says (no key needed) ──────────────────────────────────────

// Enrollment is one enrolled passkey of a person.
type Enrollment struct {
	CredentialID []byte
	PublicKey    string // the entry's public key as the file says it (base64url)
	Granted      bool   // it can open the store
	EnrolledAt   time.Time
	GrantedAt    time.Time
	GrantedBy    string // oid of the granter, or GrantedByRecovery
}

// Person is a person with enrolled passkeys.
type Person struct {
	OID      string
	Passkeys []Enrollment
}

// Granted reports whether at least one of the person's passkeys opens the store.
func (p Person) Granted() bool {
	return slices.ContainsFunc(p.Passkeys, func(e Enrollment) bool { return e.Granted })
}

// Record is a record's binding – everything but the secret. It is what the
// file says: it is verified (as the associated data of the secret's
// encryption) only when the record is opened at an unlock.
type Record struct {
	Name        string
	Username    string
	URI         string
	Description string
	Public      string // the public half of a key generated in the gate ("" if none)
	AddedBy     string // the name of who added it
	AddedByOID  string
	AddedAt     time.Time
}

// Kind is the record's kind: the part of its name before the colon.
func (r Record) Kind() string {
	k, _, _ := strings.Cut(r.Name, ":")
	return k
}

// Info is everything the file says without a key.
type Info struct {
	StoreKey  []byte // the store's public key: records are encrypted to it
	PRFSalt   []byte // the PRF input of every unlock ceremony
	CreatedAt time.Time
	Recovery  []string // fingerprints of the recovery public keys
	People    []Person // sorted by oid
	Records   []Record // sorted by name
}

// Person returns the entry of oid (zero if not enrolled).
func (i *Info) Person(oid string) Person {
	for _, p := range i.People {
		if p.OID == oid {
			return p
		}
	}
	return Person{OID: oid}
}

// Info reads the store's public content. ErrNoStore before Create.
func (s *Store) Info() (*Info, error) {
	d, err := s.read()
	if err != nil {
		return nil, err
	}
	in := &Info{CreatedAt: d.Store.CreatedAt}
	in.StoreKey, _ = unb64(d.Store.PublicKey, "", KeySize)
	in.PRFSalt, _ = unb64(d.Store.PRFSalt, "", KeySize)
	for _, r := range d.Recovery {
		pub, _ := unb64(r.PublicKey, "", KeySize)
		in.Recovery = append(in.Recovery, Fingerprint(pub))
	}
	for oid, ps := range d.People {
		p := Person{OID: oid}
		for _, fp := range ps {
			e := Enrollment{Granted: fp.StoreKey != "", PublicKey: fp.PublicKey, EnrolledAt: fp.EnrolledAt, GrantedBy: fp.GrantedBy}
			e.CredentialID, _ = unb64(fp.Credential, "", maxCredentialIDLen)
			if fp.GrantedAt != nil {
				e.GrantedAt = *fp.GrantedAt
			}
			p.Passkeys = append(p.Passkeys, e)
		}
		in.People = append(in.People, p)
	}
	sort.Slice(in.People, func(a, b int) bool { return in.People[a].OID < in.People[b].OID })
	for name, r := range d.Records {
		in.Records = append(in.Records, recordOf(name, r))
	}
	sort.Slice(in.Records, func(a, b int) bool { return in.Records[a].Name < in.Records[b].Name })
	return in, nil
}

// ── keys ────────────────────────────────────────────────────────────────────

func findPasskey(d *fileDoc, oid string, credentialID []byte) int {
	id := b64(credentialID)
	return slices.IndexFunc(d.People[oid], func(p filePerson) bool { return p.Credential == id })
}

// personKey opens the private key P of an enrolled passkey. The caller wipes
// it.
func personKey(d *fileDoc, oid string, credentialID, prf []byte) (priv []byte, entry *filePerson, err error) {
	i := findPasskey(d, oid, credentialID)
	if i < 0 {
		return nil, nil, fmt.Errorf("%w: person %s, credential %s", ErrNotEnrolled, oid, b64(credentialID))
	}
	entry = &d.People[oid][i]
	k, err := kek(prf, credentialID, oid)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(k)
	box, _ := unb64(entry.PrivateKey, "", 1024)
	priv, err = unwrap(k, personAAD(oid, credentialID, d.Store.PublicKey), box)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: person %s, credential %s: the passkey's entry does not open (other key material than at the enrolment, the entry or the store's key was changed) – enrol the passkey again", ErrWrongKey, oid, b64(credentialID))
	}
	// The public half is what a grant encrypts the store key to: it must be
	// this private key's, not one put into the file beside it.
	if pub, perr := publicOf(priv); perr != nil || b64(pub) != entry.PublicKey {
		wipe(priv)
		return nil, nil, fmt.Errorf("%w: person %s, credential %s: the passkey's public key in the file is not its own – the entry was changed; enrol the passkey again", ErrWrongKey, oid, b64(credentialID))
	}
	return priv, entry, nil
}

// storeKey opens S through an enrolled and granted passkey. The caller wipes
// it.
func storeKey(d *fileDoc, oid string, credentialID, prf []byte) ([]byte, error) {
	pPriv, entry, err := personKey(d, oid, credentialID, prf)
	if err != nil {
		return nil, err
	}
	defer wipe(pPriv)
	if entry.StoreKey == "" {
		return nil, fmt.Errorf("%w: person %s, credential %s", ErrNotGranted, oid, b64(credentialID))
	}
	box, _ := unb64(entry.StoreKey, "", 1024)
	sPriv, err := openWith(pPriv, personInfo(oid, credentialID), box)
	if err != nil {
		return nil, fmt.Errorf("%w: the store key of person %s, credential %s does not decrypt", ErrCorrupt, oid, b64(credentialID))
	}
	return sPriv, checkStoreKey(d, sPriv)
}

// checkStoreKey makes sure an opened S is the key the records are encrypted
// to (a grant from before a rotation, or a file changed by hand, is not).
func checkStoreKey(d *fileDoc, sPriv []byte) error {
	pub, err := publicOf(sPriv)
	if err != nil || b64(pub) != d.Store.PublicKey {
		wipe(sPriv)
		return fmt.Errorf("%w: the opened store key is not the store's current key", ErrCorrupt)
	}
	return nil
}

// ── unlocking ───────────────────────────────────────────────────────────────

// Unlock decrypts every record for a person whose passkey (credentialID)
// answered with the PRF output prf. The caller has verified the WebAuthn
// assertion that came with it; a PRF output that did not come from the
// enrolled passkey fails here anyway (ErrWrongKey). The caller wipes the
// values (vault.Wipe) – the vault does when it takes them. A record that
// does not open is left out (UnlockSealed names it).
func (s *Store) Unlock(ctx context.Context, oid string, credentialID, prf []byte) (map[string]vault.Resource, error) {
	_, sealKey, out, _, err := s.open(ctx, oid, credentialID, prf, openAll)
	wipe(sealKey)
	return out, err
}

// openAll is a choice that opens every record.
func openAll([]byte) (func(string) bool, error) { return func(string) bool { return true }, nil }

// BrokenRecord is a record that did not open at an unlock: its binding (or
// secret) was changed in the file, or it was encrypted to another store's
// key. It is left out; the others are usable.
type BrokenRecord struct {
	Name   string
	Reason string
}

// open opens S through the passkey's grant, derives the policy seal key from
// it, and asks choose (with that key) which records are wanted – the caller
// verifies its policy with the key first and decides from the verified
// policy (0007 §3.2). Only the wanted records are decrypted; the others are
// not touched. choose nil, or a nil want, opens no record. On an error of
// choose nothing is opened and everything is wiped. S never leaves this
// function; the seal key does, and the caller wipes it.
//
// A record that does not open is not an error of the unlock: one changed
// record must not take every other credential away (that would hand anybody
// who can write the file a way to stop the gate – they can remove the file
// too, but that is visible), and a record that does not open is never used.
// It is returned in broken, for the caller to audit and show; it stays in
// the file until an administrator enters it again or removes it.
func (s *Store) open(ctx context.Context, oid string, credentialID, prf []byte, choose func(sealKey []byte) (func(string) bool, error)) (storePub string, sealKey []byte, out map[string]vault.Resource, broken []BrokenRecord, err error) {
	d, err := s.read()
	if err != nil {
		return "", nil, nil, nil, err
	}
	sPriv, err := storeKey(d, oid, credentialID, prf)
	if err != nil {
		return "", nil, nil, nil, err
	}
	defer wipe(sPriv)
	sealKey = PolicySealKey(sPriv)
	out = map[string]vault.Resource{}
	fail := func(err error) (string, []byte, map[string]vault.Resource, []BrokenRecord, error) {
		for _, r := range out {
			vault.Wipe(r.Value)
		}
		wipe(sealKey)
		return "", nil, nil, nil, err
	}
	var want func(string) bool
	if choose != nil {
		if want, err = choose(sealKey); err != nil {
			return fail(err)
		}
	}
	var names []string
	if want != nil {
		for name := range d.Records {
			if want(name) {
				names = append(names, name)
			}
		}
	}
	sort.Strings(names)
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		vault.Report(ctx, vault.StageFetch, i, len(names))
		r := d.Records[name]
		box, _ := unb64(r.Secret, "", 2*MaxSecretSize)
		val, err := openWithAAD(sPriv, labelRecord, recordAAD(name, r), box)
		if err != nil {
			broken = append(broken, BrokenRecord{Name: name, Reason: "does not open with the store's key: its binding (username, URI, description, public half, who or when added) or its secret was changed in the file, or it was not encrypted for this store – enter it again or remove it"})
			continue
		}
		out[name] = vault.Resource{Value: val, URI: r.URI, Username: r.Username, Description: r.Description}
	}
	vault.Report(ctx, vault.StageFetch, len(names), len(names))
	return d.Store.PublicKey, sealKey, out, broken, nil
}

// ── people ──────────────────────────────────────────────────────────────────

// Enroll makes a passkey of a person able to hold the store key: it creates
// the person's key pair P for that passkey, the private half wrapped by the
// key derived from prf. It opens nothing until somebody grants it (Grant,
// GrantWithRecovery). The caller has verified the assertion that came with
// prf.
//
// A passkey that is already enrolled and whose entry opens with this key is
// left as it is (already true, also when it was granted). An entry that does
// not open – it was changed, or made from other key material – is replaced,
// and needs a new grant.
func (s *Store) Enroll(oid string, credentialID, prf []byte, now time.Time) (already bool, err error) {
	already, _, err = s.EnrollKey(oid, credentialID, prf, now)
	return already, err
}

// EnrollKey is Enroll that also returns the public key of the passkey's
// entry (base64url, as in the file) – the key a grant will encrypt the store
// key to, proven by this enrolment: it belongs to the private key that the
// passkey's PRF output just wrapped or opened. The gate grants only to entries
// proven this way (GrantTrusted), never to a public key the file merely says.
func (s *Store) EnrollKey(oid string, credentialID, prf []byte, now time.Time) (already bool, publicKey string, err error) {
	if err := checkOID(oid); err != nil {
		return false, "", err
	}
	if len(credentialID) == 0 || len(credentialID) > maxCredentialIDLen {
		return false, "", fmt.Errorf("%w: credential id", ErrInvalid)
	}
	err = s.mutate(func(d *fileDoc) error {
		if priv, e, perr := personKey(d, oid, credentialID, prf); perr == nil {
			wipe(priv)
			already, publicKey = true, e.PublicKey
			return nil
		} else if !errors.Is(perr, ErrNotEnrolled) && !errors.Is(perr, ErrWrongKey) {
			return perr
		}
		entry, err := newEntry(oid, credentialID, prf, d.Store.PublicKey, now)
		if err != nil {
			return err
		}
		publicKey = entry.PublicKey
		if i := findPasskey(d, oid, credentialID); i >= 0 {
			d.People[oid][i] = entry
			return nil
		}
		if len(d.People[oid]) >= MaxPerPerson {
			return fmt.Errorf("%w: at most %d passkeys per person", ErrLimit, MaxPerPerson)
		}
		if _, known := d.People[oid]; !known && len(d.People) >= MaxPeople {
			return fmt.Errorf("%w: at most %d people", ErrLimit, MaxPeople)
		}
		if d.People == nil {
			d.People = map[string][]filePerson{}
		}
		d.People[oid] = append(d.People[oid], entry)
		return nil
	})
	if err != nil {
		publicKey = ""
	}
	return already, publicKey, err
}

// newEntry makes a new key pair P for a passkey, the private half wrapped by
// the key derived from prf and bound to the store's public key storePub;
// not granted.
func newEntry(oid string, credentialID, prf []byte, storePub string, now time.Time) (filePerson, error) {
	k, err := kek(prf, credentialID, oid)
	if err != nil {
		return filePerson{}, err
	}
	defer wipe(k)
	pPriv, pPub := keyPair()
	defer wipe(pPriv)
	box, err := wrap(k, personAAD(oid, credentialID, storePub), pPriv)
	if err != nil {
		return filePerson{}, err
	}
	return filePerson{Credential: b64(credentialID), PublicKey: b64(pPub), PrivateKey: b64(box), EnrolledAt: now.UTC()}, nil
}

// grant encrypts S to every enrolled passkey of toOID that does not hold it
// yet (only: just that credential; trust, if not nil: only the entries whose
// credential and public key it accepts – ErrUnconfirmed if it accepts none
// of the waiting ones).
func grant(d *fileDoc, sPriv []byte, toOID, by string, only []byte, trust func(credential, publicKey string) bool, now time.Time) (int, error) {
	n, untrusted := 0, 0
	for i := range d.People[toOID] {
		p := &d.People[toOID][i]
		if p.StoreKey != "" || (only != nil && p.Credential != b64(only)) {
			continue
		}
		if trust != nil && !trust(p.Credential, p.PublicKey) {
			untrusted++
			continue
		}
		pub, _ := unb64(p.PublicKey, "", KeySize)
		cred, _ := unb64(p.Credential, "", maxCredentialIDLen)
		box, err := sealTo(pub, personInfo(toOID, cred), sPriv)
		if err != nil {
			return 0, fmt.Errorf("%w: person %s, credential %s: %v", ErrCorrupt, toOID, p.Credential, err)
		}
		t := now.UTC()
		p.StoreKey, p.GrantedAt, p.GrantedBy = b64(box), &t, by
		n++
	}
	if n == 0 && untrusted > 0 {
		return 0, fmt.Errorf("%w: %s", ErrUnconfirmed, toOID)
	}
	if n == 0 {
		return 0, fmt.Errorf("%w: %s", ErrNothingToGrant, toOID)
	}
	return n, nil
}

// Grant gives the store to every enrolled passkey of toOID that does not
// hold it yet, with the store key opened through the granter's own passkey
// (which must be enrolled and granted). The caller has verified the
// granter's assertion. It returns how many passkeys were granted.
func (s *Store) Grant(granterOID string, credentialID, prf []byte, toOID string, now time.Time) (n int, err error) {
	return s.GrantTrusted(granterOID, credentialID, prf, toOID, now, nil)
}

// GrantTrusted is Grant to only the waiting entries trust accepts (nil:
// all). The file says which public key a waiting passkey has, and whoever
// can write the file could put their own there and receive the store key
// with the next grant; the gate therefore passes the keys that the person's
// own enrolment proved (EnrollKey).
func (s *Store) GrantTrusted(granterOID string, credentialID, prf []byte, toOID string, now time.Time, trust func(credential, publicKey string) bool) (n int, err error) {
	if err := checkOID(toOID); err != nil {
		return 0, err
	}
	err = s.mutate(func(d *fileDoc) error {
		sPriv, err := storeKey(d, granterOID, credentialID, prf)
		if err != nil {
			return err
		}
		defer wipe(sPriv)
		n, err = grant(d, sPriv, toOID, granterOID, nil, trust, now)
		return err
	})
	return n, err
}

// Holder opens the store key through a granted passkey (credentialID of
// oid, with the PRF output prf that came with a verified assertion) and
// returns what proves it: the store's public key (base64url) and the policy
// seal key derived from S (PolicySealKey; the caller wipes it). A passkey
// that is only registered, or an entry somebody wrote into the file, opens
// nothing here: the store key exists only in the grants of passkeys that
// held it.
func (s *Store) Holder(oid string, credentialID, prf []byte) (storePub string, sealKey []byte, err error) {
	storePub, sealKey, _, _, err = s.open(context.Background(), oid, credentialID, prf, nil)
	return storePub, sealKey, err
}

// HolderOpen is Holder that also decrypts the records choose wants – the
// write key of a request approved with a passkey (0007 §3.3). choose gets
// the seal key first, so the caller can refuse a store that is not the one
// in effect before any record is opened; its error is returned and nothing
// is opened. The caller wipes the seal key and the values.
func (s *Store) HolderOpen(ctx context.Context, oid string, credentialID, prf []byte, choose func(sealKey []byte) (func(string) bool, error)) (storePub string, sealKey []byte, records map[string]vault.Resource, broken []BrokenRecord, err error) {
	return s.open(ctx, oid, credentialID, prf, choose)
}

// GrantWithRecovery is Grant with the store key opened by a recovery private
// key: the way back when no passkey opens the store any more (lost passkeys,
// a new host name that invalidated every passkey). It runs offline, on a
// copy of the file (agent-gate recover, docs/enhancements/0006 §5.4).
func (s *Store) GrantWithRecovery(recoveryPriv []byte, toOID string, now time.Time) (n int, err error) {
	return s.GrantWithRecoveryTo(recoveryPriv, toOID, nil, now)
}

// GrantWithRecoveryTo is GrantWithRecovery to only the waiting passkeys of
// toOID whose credential ids are in only (nil: every waiting passkey). A
// named passkey that is not waiting is not granted; if none of them is,
// the error is ErrNothingToGrant.
func (s *Store) GrantWithRecoveryTo(recoveryPriv []byte, toOID string, only [][]byte, now time.Time) (n int, err error) {
	if only != nil && len(only) == 0 {
		return 0, fmt.Errorf("%w: %s (no passkey chosen)", ErrNothingToGrant, toOID)
	}
	if err := checkOID(toOID); err != nil {
		return 0, err
	}
	pub, err := publicOf(recoveryPriv)
	if err != nil {
		return 0, fmt.Errorf("%w: recovery key", ErrInvalid)
	}
	err = s.mutate(func(d *fileDoc) error {
		i := slices.IndexFunc(d.Recovery, func(r fileRecovery) bool { return r.PublicKey == b64(pub) })
		if i < 0 {
			return fmt.Errorf("%w: this is not a recovery key of this store (fingerprint %s)", ErrWrongKey, Fingerprint(pub))
		}
		box, _ := unb64(d.Recovery[i].StoreKey, "", 1024)
		sPriv, err := openWith(recoveryPriv, labelRecovery, box)
		if err != nil {
			return fmt.Errorf("%w: the store key does not decrypt with the recovery key", ErrCorrupt)
		}
		defer wipe(sPriv)
		if err := checkStoreKey(d, sPriv); err != nil {
			return err
		}
		var pick func(credential, publicKey string) bool
		if only != nil {
			pick = func(credential, _ string) bool {
				return slices.ContainsFunc(only, func(c []byte) bool { return credential == b64(c) })
			}
		}
		n, err = grant(d, sPriv, toOID, GrantedByRecovery, nil, pick, now)
		if errors.Is(err, ErrUnconfirmed) {
			err = fmt.Errorf("%w: %s (none of the chosen passkeys is waiting)", ErrNothingToGrant, toOID)
		}
		return err
	})
	return n, err
}

// RemovePerson removes every enrolled passkey of oid and returns how many
// there were (ErrNotFound if none).
func (s *Store) RemovePerson(oid string) (n int, err error) {
	err = s.mutate(func(d *fileDoc) error {
		n = len(d.People[oid])
		if n == 0 {
			return fmt.Errorf("%w: person %s", ErrNotFound, oid)
		}
		delete(d.People, oid)
		return nil
	})
	return n, err
}

// RemovePasskey removes one enrolled passkey of oid; removed is false if it
// was not enrolled.
func (s *Store) RemovePasskey(oid string, credentialID []byte) (removed bool, err error) {
	err = s.mutate(func(d *fileDoc) error {
		i := findPasskey(d, oid, credentialID)
		if i < 0 {
			return nil
		}
		removed = true
		if d.People[oid] = slices.Delete(d.People[oid], i, i+1); len(d.People[oid]) == 0 {
			delete(d.People, oid)
		}
		return nil
	})
	return removed, err
}

// ── records ─────────────────────────────────────────────────────────────────

// Entry is a record to put into the store: its binding and its secret.
type Entry struct {
	Name        string
	Username    string
	URI         string
	Description string
	Public      string // the public half of a key generated in the gate
	AddedBy     string // the name of who adds it
	AddedByOID  string
	Secret      []byte // not modified; the caller wipes it
}

// Normalize trims the surrounding white space of the binding's one-line
// fields and the description; the secret is taken as it is. Put does the
// same; a caller that hashes an entry before putting it (the gate's gesture
// binding) normalizes it first.
func (e *Entry) Normalize() {
	e.Name = strings.TrimSpace(e.Name)
	e.Username = strings.TrimSpace(e.Username)
	e.URI = strings.TrimSpace(e.URI)
	e.Description = strings.TrimSpace(e.Description)
	e.Public = strings.TrimSpace(e.Public)
}

// Check validates an entry (normalized) without the store: its name, its
// binding and the size of the secret.
func (e Entry) Check() error {
	if err := checkRecord(e.Name, e.record(time.Time{})); err != nil {
		return err
	}
	if len(e.Secret) == 0 || len(e.Secret) > MaxSecretSize {
		return fmt.Errorf("%w: record %s: the secret must be 1-%d bytes", ErrInvalid, e.Name, MaxSecretSize)
	}
	return nil
}

func (e Entry) record(now time.Time) fileRecord {
	return fileRecord{Username: e.Username, URI: e.URI, Description: e.Description, Public: e.Public,
		AddedBy: e.AddedBy, AddedByOID: e.AddedByOID, AddedAt: now.UTC()}
}

// Sealed is a record encrypted for one store (Seal), not written yet. It
// holds no plaintext: only the binding and the ciphertext, which nobody
// opens without the store's key.
type Sealed struct {
	name     string
	rec      fileRecord
	storeKey string // the public key it is encrypted to (base64url)
}

// Name is the record's name.
func (sd *Sealed) Name() string { return sd.name }

// StoreKey is the store public key (base64url) the record is sealed to.
func (sd *Sealed) StoreKey() string { return sd.storeKey }

// Record is the sealed record's binding.
func (sd *Sealed) Record() Record { return recordOf(sd.name, sd.rec) }

// Digest is the SHA-256 (hex) of the record as it will be written: its
// binding (recordAAD) and its ciphertext. It names exactly this secret with
// exactly this binding, and reveals nothing about the secret: the ciphertext
// is randomized (a fresh HPKE key each time).
func (sd *Sealed) Digest() string { return recordDigest(sd.name, sd.rec) }

func recordDigest(name string, r fileRecord) string {
	h := sha256.New()
	aad := recordAAD(name, r)
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(aad))))
	h.Write(aad)
	h.Write([]byte(r.Secret))
	return hex.EncodeToString(h.Sum(nil))
}

func recordOf(name string, r fileRecord) Record {
	return Record{Name: name, Username: r.Username, URI: r.URI, Description: r.Description, Public: r.Public,
		AddedBy: r.AddedBy, AddedByOID: r.AddedByOID, AddedAt: r.AddedAt}
}

// Seal encrypts an entry to the store's public key with its binding as the
// associated data (recordAAD). No key is needed – the store need not be
// open – and nothing is written: PutSealed writes it. The entry is
// normalized and checked first; e.Secret is not modified.
func (s *Store) Seal(e Entry, now time.Time) (*Sealed, error) {
	e.Normalize()
	if err := e.Check(); err != nil {
		return nil, err
	}
	d, err := s.read()
	if err != nil {
		return nil, err
	}
	pub, _ := unb64(d.Store.PublicKey, "", KeySize)
	r := e.record(now)
	box, err := sealWithAAD(pub, labelRecord, recordAAD(e.Name, r), e.Secret)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	r.Secret = b64(box)
	return &Sealed{name: e.Name, rec: r, storeKey: d.Store.PublicKey}, nil
}

// PutSealed writes a sealed record, adding it or replacing the record of the
// same name. prev is the Digest of the record it replaces as the caller saw
// it ("" for none): if the file holds another one now, nothing is written
// (ErrConflict). The store's key must still be the one it was sealed to.
func (s *Store) PutSealed(sd *Sealed, prev string) (replaced bool, err error) {
	err = s.mutate(func(d *fileDoc) error {
		if d.Store.PublicKey != sd.storeKey {
			return fmt.Errorf("%w: the record was sealed for another store key", ErrConflict)
		}
		cur, had := d.Records[sd.name]
		if (had && recordDigest(sd.name, cur) != prev) || (!had && prev != "") {
			return fmt.Errorf("%w: record %s was changed meanwhile", ErrConflict, sd.name)
		}
		if !had && len(d.Records) >= MaxRecords {
			return fmt.Errorf("%w: at most %d records", ErrLimit, MaxRecords)
		}
		if d.Records == nil {
			d.Records = map[string]fileRecord{}
		}
		d.Records[sd.name], replaced = sd.rec, had
		return nil
	})
	return replaced, err
}

// Put seals an entry and writes it, replacing any record of the same name.
func (s *Store) Put(e Entry, now time.Time) (replaced bool, err error) {
	sd, err := s.Seal(e, now)
	if err != nil {
		return false, err
	}
	prev, _ := s.Digest(sd.name)
	return s.PutSealed(sd, prev)
}

// Digest is the Digest of the record name as the file holds it now ("" and
// ErrNotFound if there is none).
func (s *Store) Digest(name string) (string, error) {
	d, err := s.read()
	if err != nil {
		return "", err
	}
	r, ok := d.Records[name]
	if !ok {
		return "", fmt.Errorf("%w: record %s", ErrNotFound, name)
	}
	return recordDigest(name, r), nil
}

// RemoveRecord removes a record (ErrNotFound if there is none). prev, if
// not "", is the Digest of the record as the caller saw it: if the file
// holds another one now, nothing is removed (ErrConflict).
func (s *Store) RemoveRecord(name, prev string) error {
	return s.mutate(func(d *fileDoc) error {
		r, ok := d.Records[name]
		if !ok {
			return fmt.Errorf("%w: record %s", ErrNotFound, name)
		}
		if prev != "" && recordDigest(name, r) != prev {
			return fmt.Errorf("%w: record %s was changed meanwhile", ErrConflict, name)
		}
		delete(d.Records, name)
		return nil
	})
}

// Create is CreateSealed without the policy seal key.
func (s *Store) Create(oid string, credentialID, prf, prfSalt []byte, now time.Time) (recoveryPriv []byte, err error) {
	rec, seal, err := s.CreateSealed(oid, credentialID, prf, prfSalt, now)
	wipe(seal)
	return rec, err
}

// labelPolicySeal is the HKDF info of the policy seal key.
const labelPolicySeal = "agent-gate policy seal v1"

// PolicySealKey derives the key of the policy seal (0006 §6, the gate's
// policy.seal) from the store key S:
//
//	HKDF-SHA256( ikm = S, salt = none, info = "agent-gate policy seal v1" )
//
// It exists only where S is open – at the store's creation and at an unlock
// (CreateSealed, UnlockSealed) – and opens nothing: it only authenticates
// the policy files. The caller wipes it.
func PolicySealKey(sPriv []byte) []byte {
	k, err := hkdf.Key(sha256.New, sPriv, nil, labelPolicySeal, KeySize)
	if err != nil {
		panic(err) // cannot happen: the length is fixed and small
	}
	return k
}

// UnlockSealed is Unlock that also returns the policy seal key derived from
// S (PolicySealKey) and the records that did not open (broken: left out of
// the values). The caller wipes the values and the key.
func (s *Store) UnlockSealed(ctx context.Context, oid string, credentialID, prf []byte) (map[string]vault.Resource, []byte, []BrokenRecord, error) {
	return s.UnlockScoped(ctx, oid, credentialID, prf, openAll)
}

// UnlockScoped is an unlock that opens only the records choose wants (0007
// §3.2): choose gets the policy seal key derived from S, verifies the policy
// with it and returns, from the verified policy, which records the person
// needs; the others are not decrypted. An error of choose opens nothing.
// The caller wipes the values and the key.
func (s *Store) UnlockScoped(ctx context.Context, oid string, credentialID, prf []byte, choose func(sealKey []byte) (func(string) bool, error)) (map[string]vault.Resource, []byte, []BrokenRecord, error) {
	_, sealKey, out, broken, err := s.open(ctx, oid, credentialID, prf, choose)
	if err != nil {
		return nil, nil, nil, err
	}
	return out, sealKey, broken, nil
}
