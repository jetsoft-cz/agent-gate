// Package local is the gate's own secret store: the vault backend that needs
// no password manager (docs/enhancements/0004).
//
// The secrets are in one file, secrets.json in the state directory, each
// encrypted to the store's public key. The store's private key S is not on
// the gate in a usable form:
//
//	person's passkey --PRF--> 32 bytes --HKDF(+ gate key)--> KEK
//	KEK  opens  P = the person's private key  (per passkey)
//	P    opens  S = the store's private key
//	S    opens  every record
//
// The PRF output exists only while the person's authenticator answers a
// user-verified WebAuthn assertion; the gate key is sealed to the gate VM's
// vTPM. A copy of the file, root on the VM without a passkey, or a PRF
// output without the VM – none of them opens a record.
//
// What needs no secret, only the file: adding or replacing a record (it is
// encrypted to the store's public key – Seal, Import), removing records and
// people, enrolling a passkey (creates P; it opens nothing until granted).
// What needs S: reading (Unlock) and granting the store to an enrolled
// passkey (Grant by a person who has it, GrantWithRecovery with the offline
// recovery key).
//
// The first access. A new store has no person who could grant. Init therefore
// leaves S once more in the file, encrypted to a public key derived from the
// gate key (store.first_access): with it the gate – and only the gate, it
// needs the gate key – gives the store to the first person (Claim; the gate
// lets only an administrator do it). The first grant of any kind removes that
// entry for good. Until then the gate VM alone can open the store; that is
// the window in which the operator who set it up holds the recovery key
// anyway. Afterwards a passkey is needed again, and the recovery key is the
// only way back when no passkey opens the store.
//
// The file is not confidential but integrity-relevant, like passkeys.json:
// who can write it can replace a record or the store's public key (not read
// anything). It is written with mode 0600, atomically.
//
// Limitation, as for the whole gate: Go cannot wipe the private key objects
// of crypto/ecdh; the raw key bytes this package handles are wiped after use,
// copies inside the standard library live until garbage collected. The gate
// VM runs without swap and with mlock.
package local

import (
	"bytes"
	"context"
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
	// GatePublicFile is where the gate writes the public key derived from its
	// gate key (GatePublicKey) when it starts, for Init to read.
	GatePublicFile = "gate-key.pub"
	// FileVersion is the version of the file format.
	FileVersion = 1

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
	// GrantedByRecovery is recorded as the granter when the recovery key was
	// used.
	GrantedByRecovery = "recovery"
	// GrantedByFirst is recorded as the granter of the first access (Claim).
	GrantedByFirst = "first-access"
)

// Errors of the package; every error wraps exactly one of them.
var (
	// ErrNoStore: secrets.json does not exist yet (agent-gate secrets init).
	ErrNoStore = errors.New("the secret store is not initialised")
	// ErrExists: Init found a store already there.
	ErrExists = errors.New("the secret store already exists")
	// ErrFileProblem: secrets.json cannot be read, parsed, locked or written.
	ErrFileProblem = errors.New("secret store file problem")
	// ErrInvalid: an argument is invalid.
	ErrInvalid = errors.New("invalid secret store argument")
	// ErrNotEnrolled: this passkey of the person is not enrolled.
	ErrNotEnrolled = errors.New("the passkey is not enrolled for unlocking")
	// ErrNotGranted: the passkey is enrolled but nobody granted it the store.
	ErrNotGranted = errors.New("the passkey was not granted the secret store yet")
	// ErrWrongKey: the key derived from the PRF output and the gate key does
	// not open the passkey's entry (another passkey, another gate key, a
	// changed entry), or the recovery key is not one of the store's.
	ErrWrongKey = errors.New("the key does not open the secret store")
	// ErrNoFirstAccess: the store's first access is not there to take – it
	// was taken, somebody already holds the store, or the store was created
	// without it.
	ErrNoFirstAccess = errors.New("the first access to the secret store is not available")
	// ErrNothingToGrant: the person has no enrolled passkey waiting.
	ErrNothingToGrant = errors.New("the person has no enrolled passkey waiting for a grant")
	// ErrNotFound: no such record or person.
	ErrNotFound = errors.New("not found in the secret store")
	// ErrLimit: a limit of the store would be exceeded.
	ErrLimit = errors.New("secret store limit reached")
	// ErrCorrupt: a record or a key in the file does not decrypt with the
	// store's key – the file was damaged or changed by hand.
	ErrCorrupt = errors.New("the secret store is damaged")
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
	// FirstAccess is S encrypted to the public key derived from the gate key;
	// removed by the first grant.
	FirstAccess string `json:"first_access,omitempty"`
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

type fileRecord struct {
	Username    string    `json:"username,omitempty"`
	URI         string    `json:"uri,omitempty"`
	Description string    `json:"description,omitempty"`
	Secret      string    `json:"secret"` // encrypted to the store's public key
	UpdatedAt   time.Time `json:"updated_at"`
}

func parseDoc(data []byte) (*fileDoc, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var d fileDoc
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the object")
	}
	if d.Version != FileVersion {
		return nil, fmt.Errorf("version %d is not supported (this gate writes version %d)", d.Version, FileVersion)
	}
	if b, err := unb64(d.Store.PublicKey, "store.public_key", KeySize); err != nil || len(b) != KeySize {
		return nil, errors.New("store.public_key must be 32 bytes in base64url")
	}
	if b, err := unb64(d.Store.PRFSalt, "store.prf_salt", KeySize); err != nil || len(b) != KeySize {
		return nil, errors.New("store.prf_salt must be 32 bytes in base64url")
	}
	if d.Store.FirstAccess != "" {
		if _, err := unb64(d.Store.FirstAccess, "store.first_access", 1024); err != nil {
			return nil, err
		}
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
		if err := checkRecord(name, r.Username, r.URI, r.Description); err != nil {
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

// checkRecord validates a record's name and metadata: the name is
// "<kind>:<name>" of a kind the gate uses (vault.ValidName), the metadata
// plain text of bounded length (a description may have several lines).
func checkRecord(name, username, uri, description string) error {
	if !vault.ValidName(name) || len(name) > maxNameLen {
		return fmt.Errorf("%w: record name %q must be ssh:<name>, token:<name> or key:<name> (at most %d bytes)", ErrInvalid, name, maxNameLen)
	}
	for _, r := range name {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) || r == ' ' {
			return fmt.Errorf("%w: record name %q must be printable ASCII without spaces", ErrInvalid, name)
		}
	}
	for what, v := range map[string]string{"username": username, "uri": uri, "description": description} {
		if len(v) > maxMetaLen || !utf8.ValidString(v) {
			return fmt.Errorf("%w: record %s: %s must be at most %d bytes of UTF-8", ErrInvalid, name, what, maxMetaLen)
		}
		for _, r := range v {
			if unicode.IsControl(r) && !(what == "description" && (r == '\n' || r == '\r' || r == '\t')) {
				return fmt.Errorf("%w: record %s: %s contains a control character", ErrInvalid, name, what)
			}
		}
	}
	return nil
}

// ── the store ───────────────────────────────────────────────────────────────

// Store works on secrets.json in a state directory. It keeps nothing in
// memory between calls: every call reads the file, so a change made by the
// command line (agent-gate secrets …) or another process is seen at once.
// Changes are made under a lock file and written atomically. Safe for
// concurrent use.
type Store struct {
	path string
	mu   sync.Mutex
}

// Open returns the store of stateDir. The file need not exist yet.
func Open(stateDir string) *Store { return &Store{path: filepath.Join(stateDir, FileName)} }

// Path returns the file's path.
func (s *Store) Path() string { return s.path }

func (s *Store) read() (*fileDoc, error) {
	f, err := os.Open(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s does not exist – run `agent-gate secrets init`", ErrNoStore, s.path)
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

// Lock file: the gate and the command line may change the store at the same
// time (an import while somebody enrols). A lock older than staleLock is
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

// Init creates the store: a new store key, a new PRF salt and one recovery
// key. With recoveryPub nil a recovery key pair is generated and its private
// half returned – the caller shows it to the operator once and wipes it;
// otherwise recoveryPub (32 bytes, generated offline) is used and nil
// returned. ErrExists if secrets.json is already there.
//
// gatePub is the public key derived from the gate key (GatePublicKey, read
// with ReadGatePublic): the store key is encrypted to it for the first
// access (Claim). With gatePub nil there is none, and the first grant needs
// the recovery key.
func Init(stateDir string, recoveryPub, gatePub []byte, now time.Time) (recoveryPriv []byte, err error) {
	s := Open(stateDir)
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lockFile()
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := os.Stat(s.path); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrExists, s.path)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %v", ErrFileProblem, err)
	}
	if recoveryPub == nil {
		recoveryPriv, recoveryPub = keyPair()
	} else if len(recoveryPub) != KeySize {
		return nil, fmt.Errorf("%w: the recovery public key must be %d bytes", ErrInvalid, KeySize)
	}
	sPriv, sPub := keyPair()
	defer wipe(sPriv)
	forRecovery, err := sealTo(recoveryPub, labelRecovery, sPriv)
	if err != nil {
		wipe(recoveryPriv)
		return nil, fmt.Errorf("%w: recovery public key: %v", ErrInvalid, err)
	}
	d := &fileDoc{Version: FileVersion,
		Store:    fileStore{PublicKey: b64(sPub), PRFSalt: b64(random(KeySize)), CreatedAt: now.UTC()},
		Recovery: []fileRecovery{{PublicKey: b64(recoveryPub), StoreKey: b64(forRecovery)}}}
	if gatePub != nil {
		forGate, err := sealTo(gatePub, labelFirst+b64(sPub), sPriv)
		if err != nil {
			wipe(recoveryPriv)
			return nil, fmt.Errorf("%w: gate public key: %v", ErrInvalid, err)
		}
		d.Store.FirstAccess = b64(forGate)
	}
	if err := s.write(d); err != nil {
		wipe(recoveryPriv)
		return nil, err
	}
	return recoveryPriv, nil
}

// ── what the file says (no key needed) ──────────────────────────────────────

// Enrollment is one enrolled passkey of a person.
type Enrollment struct {
	CredentialID []byte
	Granted      bool // it can open the store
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

// Record is a record's non-secret part.
type Record struct {
	Name        string
	Username    string
	URI         string
	Description string
	UpdatedAt   time.Time
}

// Info is everything the file says without a key.
type Info struct {
	StoreKey  []byte // the store's public key: records are encrypted to it
	PRFSalt   []byte // the PRF input of every unlock ceremony
	CreatedAt time.Time
	Recovery  []string // fingerprints of the recovery public keys
	// FirstAccess: nobody holds the store yet and the gate can give it to
	// the first person (Claim).
	FirstAccess bool
	People      []Person // sorted by oid
	Records     []Record // sorted by name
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

// Info reads the store's public content. ErrNoStore before Init.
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
			e := Enrollment{Granted: fp.StoreKey != "", EnrolledAt: fp.EnrolledAt, GrantedBy: fp.GrantedBy}
			e.CredentialID, _ = unb64(fp.Credential, "", maxCredentialIDLen)
			if fp.GrantedAt != nil {
				e.GrantedAt = *fp.GrantedAt
			}
			p.Passkeys = append(p.Passkeys, e)
		}
		in.People = append(in.People, p)
	}
	sort.Slice(in.People, func(a, b int) bool { return in.People[a].OID < in.People[b].OID })
	in.FirstAccess = d.Store.FirstAccess != "" && !anyGranted(d)
	for name, r := range d.Records {
		in.Records = append(in.Records, Record{Name: name, Username: r.Username, URI: r.URI, Description: r.Description, UpdatedAt: r.UpdatedAt})
	}
	sort.Slice(in.Records, func(a, b int) bool { return in.Records[a].Name < in.Records[b].Name })
	return in, nil
}

// ── keys ────────────────────────────────────────────────────────────────────

// anyGranted reports whether any passkey of anybody holds the store key.
func anyGranted(d *fileDoc) bool {
	for _, ps := range d.People {
		if slices.ContainsFunc(ps, func(p filePerson) bool { return p.StoreKey != "" }) {
			return true
		}
	}
	return false
}

func findPasskey(d *fileDoc, oid string, credentialID []byte) int {
	id := b64(credentialID)
	return slices.IndexFunc(d.People[oid], func(p filePerson) bool { return p.Credential == id })
}

// personKey opens the private key P of an enrolled passkey. The caller wipes
// it.
func personKey(d *fileDoc, oid string, credentialID, prf, gateKey []byte) (priv []byte, entry *filePerson, err error) {
	i := findPasskey(d, oid, credentialID)
	if i < 0 {
		return nil, nil, fmt.Errorf("%w: person %s, credential %s", ErrNotEnrolled, oid, b64(credentialID))
	}
	entry = &d.People[oid][i]
	k, err := kek(prf, gateKey, credentialID, oid)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(k)
	box, _ := unb64(entry.PrivateKey, "", 1024)
	priv, err = unwrap(k, personAAD(oid, credentialID), box)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: person %s, credential %s: the passkey's entry does not open (another gate key, or the entry was changed) – enrol the passkey again", ErrWrongKey, oid, b64(credentialID))
	}
	return priv, entry, nil
}

// storeKey opens S through an enrolled and granted passkey. The caller wipes
// it.
func storeKey(d *fileDoc, oid string, credentialID, prf, gateKey []byte) ([]byte, error) {
	pPriv, entry, err := personKey(d, oid, credentialID, prf, gateKey)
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
// values (vault.Wipe) – the vault does when it takes them.
func (s *Store) Unlock(ctx context.Context, oid string, credentialID, prf, gateKey []byte) (map[string]vault.Resource, error) {
	d, err := s.read()
	if err != nil {
		return nil, err
	}
	sPriv, err := storeKey(d, oid, credentialID, prf, gateKey)
	if err != nil {
		return nil, err
	}
	defer wipe(sPriv)
	out := make(map[string]vault.Resource, len(d.Records))
	fail := func(err error) (map[string]vault.Resource, error) {
		for _, r := range out {
			vault.Wipe(r.Value)
		}
		return nil, err
	}
	names := make([]string, 0, len(d.Records))
	for name := range d.Records {
		names = append(names, name)
	}
	sort.Strings(names)
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		vault.Report(ctx, vault.StageFetch, i, len(names))
		r := d.Records[name]
		box, _ := unb64(r.Secret, "", 2*MaxSecretSize)
		val, err := openWith(sPriv, labelRecord+name, box)
		if err != nil {
			return fail(fmt.Errorf("%w: record %q does not decrypt with the store's key – import it again or remove it (agent-gate secrets remove)", ErrCorrupt, name))
		}
		out[name] = vault.Resource{Value: val, URI: r.URI, Username: r.Username, Description: r.Description}
	}
	vault.Report(ctx, vault.StageFetch, len(names), len(names))
	return out, nil
}

// ── people ──────────────────────────────────────────────────────────────────

// Enroll makes a passkey of a person able to hold the store key: it creates
// the person's key pair P for that passkey, the private half wrapped by the
// key derived from prf and the gate key. It opens nothing until somebody
// grants it (Grant, GrantWithRecovery). The caller has verified the
// assertion that came with prf.
//
// A passkey that is already enrolled and whose entry opens with this key is
// left as it is (already true, also when it was granted). An entry that does
// not open – the gate key changed – is replaced, and needs a new grant.
func (s *Store) Enroll(oid string, credentialID, prf, gateKey []byte, now time.Time) (already bool, err error) {
	if err := checkOID(oid); err != nil {
		return false, err
	}
	if len(credentialID) == 0 || len(credentialID) > maxCredentialIDLen {
		return false, fmt.Errorf("%w: credential id", ErrInvalid)
	}
	err = s.mutate(func(d *fileDoc) error {
		if priv, _, perr := personKey(d, oid, credentialID, prf, gateKey); perr == nil {
			wipe(priv)
			already = true
			return nil
		} else if !errors.Is(perr, ErrNotEnrolled) && !errors.Is(perr, ErrWrongKey) {
			return perr
		}
		k, err := kek(prf, gateKey, credentialID, oid)
		if err != nil {
			return err
		}
		defer wipe(k)
		pPriv, pPub := keyPair()
		defer wipe(pPriv)
		box, err := wrap(k, personAAD(oid, credentialID), pPriv)
		if err != nil {
			return err
		}
		entry := filePerson{Credential: b64(credentialID), PublicKey: b64(pPub), PrivateKey: b64(box), EnrolledAt: now.UTC()}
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
	return already, err
}

// grant encrypts S to every enrolled passkey of toOID that does not hold it
// yet (only: just that credential). Once somebody holds the store the first
// access is over: its entry is removed.
func grant(d *fileDoc, sPriv []byte, toOID, by string, only []byte, now time.Time) (int, error) {
	n := 0
	for i := range d.People[toOID] {
		p := &d.People[toOID][i]
		if p.StoreKey != "" || (only != nil && p.Credential != b64(only)) {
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
	if n == 0 {
		return 0, fmt.Errorf("%w: %s", ErrNothingToGrant, toOID)
	}
	d.Store.FirstAccess = ""
	return n, nil
}

// Claim is the first access to a new store: it gives the store to the
// enrolled passkey credentialID of oid, with the store key opened by the
// gate key. It works once, and only while nobody holds the store
// (ErrNoFirstAccess otherwise); the entry it uses is removed. The caller
// decides who may (the gate: an administrator, right after the ceremony that
// enrolled the passkey).
func (s *Store) Claim(oid string, credentialID, gateKey []byte, now time.Time) error {
	if err := checkOID(oid); err != nil {
		return err
	}
	return s.mutate(func(d *fileDoc) error {
		if d.Store.FirstAccess == "" || anyGranted(d) {
			return fmt.Errorf("%w: the store was already given to its first person, or was created without a first access – use a grant", ErrNoFirstAccess)
		}
		if findPasskey(d, oid, credentialID) < 0 {
			return fmt.Errorf("%w: person %s, credential %s", ErrNotEnrolled, oid, b64(credentialID))
		}
		priv, err := gateFirstKey(gateKey)
		if err != nil {
			return err
		}
		defer wipe(priv)
		box, _ := unb64(d.Store.FirstAccess, "", 1024)
		sPriv, err := openWith(priv, labelFirst+d.Store.PublicKey, box)
		if err != nil {
			return fmt.Errorf("%w: the first access does not open with this gate's key (the store was created for another gate key) – use `agent-gate secrets grant` with the recovery key", ErrWrongKey)
		}
		defer wipe(sPriv)
		if err := checkStoreKey(d, sPriv); err != nil {
			return err
		}
		_, err = grant(d, sPriv, oid, GrantedByFirst, credentialID, now)
		return err
	})
}

// WriteGatePublic writes the public key derived from gateKey into stateDir
// (GatePublicFile), for Init. The gate does it when it starts.
func WriteGatePublic(stateDir string, gateKey []byte) error {
	pub, err := GatePublicKey(gateKey)
	if err != nil {
		return err
	}
	path := filepath.Join(stateDir, GatePublicFile)
	if old, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(old)) == b64(pub) {
		return nil
	}
	if err := writeAtomic(path, []byte(b64(pub)+"\n")); err != nil {
		return fmt.Errorf("%w: %v", ErrFileProblem, err)
	}
	return nil
}

// ReadGatePublic reads what WriteGatePublic wrote. The error wraps
// fs.ErrNotExist when the gate has not written it yet.
func ReadGatePublic(stateDir string) ([]byte, error) {
	path := filepath.Join(stateDir, GatePublicFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFileProblem, err)
	}
	pub, err := unb64(strings.TrimSpace(string(data)), GatePublicFile, KeySize)
	if err != nil || len(pub) != KeySize {
		return nil, fmt.Errorf("%w: %s must hold a %d-byte key in base64url", ErrFileProblem, path, KeySize)
	}
	return pub, nil
}

// Grant gives the store to every enrolled passkey of toOID that does not
// hold it yet, with the store key opened through the granter's own passkey
// (which must be enrolled and granted). The caller has verified the
// granter's assertion. It returns how many passkeys were granted.
func (s *Store) Grant(granterOID string, credentialID, prf, gateKey []byte, toOID string, now time.Time) (n int, err error) {
	if err := checkOID(toOID); err != nil {
		return 0, err
	}
	err = s.mutate(func(d *fileDoc) error {
		sPriv, err := storeKey(d, granterOID, credentialID, prf, gateKey)
		if err != nil {
			return err
		}
		defer wipe(sPriv)
		n, err = grant(d, sPriv, toOID, granterOID, nil, now)
		return err
	})
	return n, err
}

// GrantWithRecovery is Grant with the store key opened by a recovery private
// key: the way back when no passkey opens the store any more (lost passkeys,
// a new gate VM with a new gate key), and the first grant of a store created
// without a first access.
func (s *Store) GrantWithRecovery(recoveryPriv []byte, toOID string, now time.Time) (n int, err error) {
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
		n, err = grant(d, sPriv, toOID, GrantedByRecovery, nil, now)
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

// Plain is a record before it is encrypted (command line only).
type Plain struct {
	Name        string
	Username    string
	URI         string
	Description string
	Secret      []byte
}

// Bundle is an import file: records whose secrets are already encrypted to
// the public key of one store. It holds nothing readable without that
// store's key, so it can be carried and uploaded freely.
type Bundle struct {
	Version int            `json:"version"`
	Store   string         `json:"store"` // the store's public key the secrets are encrypted to
	Records []BundleRecord `json:"records"`
}

// BundleRecord is one record of a Bundle.
type BundleRecord struct {
	Name        string `json:"name"`
	Username    string `json:"username,omitempty"`
	URI         string `json:"uri,omitempty"`
	Description string `json:"description,omitempty"`
	Secret      string `json:"secret"`
}

// Seal encrypts records to a store's public key. It needs no secret and no
// store file: it runs anywhere (the administrator's workstation). Surrounding
// white space of the metadata is trimmed; the secret is taken as it is.
func Seal(storeKey []byte, records []Plain) (*Bundle, error) {
	if len(storeKey) != KeySize {
		return nil, fmt.Errorf("%w: the store key must be %d bytes", ErrInvalid, KeySize)
	}
	b := &Bundle{Version: FileVersion, Store: b64(storeKey)}
	seen := map[string]bool{}
	for _, p := range records {
		r := BundleRecord{Name: p.Name, Username: strings.TrimSpace(p.Username), URI: strings.TrimSpace(p.URI), Description: strings.TrimSpace(p.Description)}
		if err := checkRecord(r.Name, r.Username, r.URI, r.Description); err != nil {
			return nil, err
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("%w: record %s is given twice", ErrInvalid, r.Name)
		}
		seen[r.Name] = true
		if len(p.Secret) == 0 || len(p.Secret) > MaxSecretSize {
			return nil, fmt.Errorf("%w: record %s: the secret must be 1-%d bytes", ErrInvalid, r.Name, MaxSecretSize)
		}
		box, err := sealTo(storeKey, labelRecord+r.Name, p.Secret)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		r.Secret = b64(box)
		b.Records = append(b.Records, r)
	}
	return b, nil
}

// ParseBundle reads an import file.
func ParseBundle(data []byte) (*Bundle, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("%w: import file: %v", ErrInvalid, err)
	}
	if b.Version != FileVersion {
		return nil, fmt.Errorf("%w: import file version %d is not supported", ErrInvalid, b.Version)
	}
	return &b, nil
}

// Import adds the records of a bundle, replacing records of the same name.
// The bundle must have been sealed to this store's key. No key is needed.
func (s *Store) Import(b *Bundle, now time.Time) (added, replaced int, err error) {
	err = s.mutate(func(d *fileDoc) error {
		if b.Store != d.Store.PublicKey {
			return fmt.Errorf("%w: the import file was sealed for another store (its key %s, this store's %s)", ErrInvalid, fingerprintOf(b.Store), fingerprintOf(d.Store.PublicKey))
		}
		if d.Records == nil {
			d.Records = map[string]fileRecord{}
		}
		seen := map[string]bool{}
		for _, r := range b.Records {
			if err := checkRecord(r.Name, r.Username, r.URI, r.Description); err != nil {
				return err
			}
			if seen[r.Name] {
				return fmt.Errorf("%w: record %s is given twice", ErrInvalid, r.Name)
			}
			seen[r.Name] = true
			if _, err := unb64(r.Secret, "secret", 2*MaxSecretSize); err != nil {
				return fmt.Errorf("%w: record %s: %v", ErrInvalid, r.Name, err)
			}
			if _, had := d.Records[r.Name]; had {
				replaced++
			} else {
				added++
			}
			d.Records[r.Name] = fileRecord{Username: r.Username, URI: r.URI, Description: r.Description, Secret: r.Secret, UpdatedAt: now.UTC()}
		}
		if len(d.Records) > MaxRecords {
			return fmt.Errorf("%w: at most %d records", ErrLimit, MaxRecords)
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return added, replaced, nil
}

func fingerprintOf(pubB64 string) string {
	pub, err := unb64(pubB64, "", KeySize)
	if err != nil {
		return "malformed"
	}
	return Fingerprint(pub)
}

// RemoveRecord removes a record (ErrNotFound if there is none).
func (s *Store) RemoveRecord(name string) error {
	return s.mutate(func(d *fileDoc) error {
		if _, ok := d.Records[name]; !ok {
			return fmt.Errorf("%w: record %s", ErrNotFound, name)
		}
		delete(d.Records, name)
		return nil
	})
}

// ── the gate key ────────────────────────────────────────────────────────────

// GateKeyFile is the content of the gate's sealed credential for the local
// store: the gate key. On the gate VM it exists only encrypted by
// systemd-creds (vTPM) and is decrypted by systemd into
// $CREDENTIALS_DIRECTORY when the service starts.
type GateKeyFile struct {
	GateKey string `json:"gate_key"`
}

// EncodeGateKey renders a gate key for `systemd-creds encrypt`.
func EncodeGateKey(key []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: the gate key must be %d bytes", ErrInvalid, KeySize)
	}
	return json.Marshal(GateKeyFile{GateKey: b64(key)})
}

// LoadGateKey reads the gate key from a systemd credentials directory.
func LoadGateKey(credsDir, credential string) ([]byte, error) {
	if credential == "" || strings.ContainsAny(credential, `/\.`) {
		return nil, fmt.Errorf("%w: credential name %q", ErrInvalid, credential)
	}
	data, err := os.ReadFile(filepath.Join(credsDir, credential))
	if err != nil {
		return nil, fmt.Errorf("%w: loading the sealed gate key: %v", ErrFileProblem, err)
	}
	defer wipe(data)
	var f GateKeyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%w: sealed gate key %q: %v", ErrFileProblem, credential, err)
	}
	key, err := unb64(f.GateKey, "gate_key", KeySize)
	if err != nil || len(key) != KeySize {
		return nil, fmt.Errorf("%w: sealed gate key %q: gate_key must be %d bytes in base64url", ErrFileProblem, credential, KeySize)
	}
	return key, nil
}
