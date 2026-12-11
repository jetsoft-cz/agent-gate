package passkey

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"time"
)

const (
	// FileName is the name of the store file in the state directory.
	FileName = "passkeys.json"
	// FileVersion is the version of the file format.
	FileVersion = 1
	// MaxPerPerson is the maximum number of credentials of one person.
	MaxPerPerson = 10
	// MaxFileSize bounds passkeys.json, in bytes (read and write).
	MaxFileSize = 1 << 20

	maxCredentialIDLen = 1023 // WebAuthn: credential ids are at most 1023 bytes
	maxPublicKeyLen    = 2048 // COSE ES256/EdDSA ~ 80 bytes, RSA-4096 ~ 550
	maxTransports      = 8
)

// knownTransports are the AuthenticatorTransport values kept; others are
// dropped at registration (they are only a hint for the browser).
var knownTransports = map[string]bool{
	"usb": true, "nfc": true, "ble": true, "smart-card": true, "hybrid": true, "internal": true,
}

// Credential is one registered passkey of a person. It holds public data
// only. Values returned by the package are copies; changing them has no
// effect on the store.
type Credential struct {
	ID             []byte    // credential id (raw bytes)
	PublicKey      []byte    // COSE public key, as the WebAuthn library stores it
	SignCount      uint32    // last signature counter seen (0: the authenticator does not count)
	AAGUID         []byte    // authenticator model, 16 bytes (all zero for most passkeys); may be empty
	Transports     []string  // hint for the browser
	BackupEligible bool      // BE flag: a synced passkey (fixed for the credential's life)
	BackupState    bool      // BS flag at the last use
	Label          string    // human label, see SanitizeLabel
	CreatedAt      time.Time // registration time (UTC)
	LastUsedAt     time.Time // last successful approval (UTC); zero = never used
}

// IDString returns the credential id in base64url without padding, the form
// used in the file, in audit records and by Remove callers coming from a form.
func (c Credential) IDString() string { return base64.RawURLEncoding.EncodeToString(c.ID) }

// ParseCredentialID decodes the IDString form.
func ParseCredentialID(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > maxCredentialIDLen {
		return nil, fmt.Errorf("%w: credential id", ErrInvalid)
	}
	return b, nil
}

func (c Credential) clone() Credential {
	c.ID = slices.Clone(c.ID)
	c.PublicKey = slices.Clone(c.PublicKey)
	c.AAGUID = slices.Clone(c.AAGUID)
	c.Transports = slices.Clone(c.Transports)
	return c
}

// state is an immutable snapshot of the file content.
type state struct {
	people map[string][]Credential
}

func (st *state) creds(oid string) []Credential { return st.people[oid] }

// owner returns the person a credential id is registered to.
func (st *state) owner(id []byte) (string, bool) {
	for oid, cs := range st.people {
		for _, c := range cs {
			if subtle.ConstantTimeCompare(c.ID, id) == 1 {
				return oid, true
			}
		}
	}
	return "", false
}

// with returns a copy of st with the credentials of oid replaced (removed if
// cs is empty). Untouched slices are shared; they are never modified.
func (st *state) with(oid string, cs []Credential) *state {
	next := &state{people: make(map[string][]Credential, len(st.people)+1)}
	for k, v := range st.people {
		next.people[k] = v
	}
	if len(cs) == 0 {
		delete(next.people, oid)
	} else {
		next.people[oid] = cs
	}
	return next
}

// stamp identifies a state of the file on disk.
type stamp struct {
	exists  bool
	modTime time.Time
	size    int64
}

func (a stamp) equal(b stamp) bool {
	return a.exists == b.exists && a.size == b.size && a.modTime.Equal(b.modTime)
}

// Store keeps the registered credentials in memory and in passkeys.json.
// Every operation first checks (one stat, under the store's lock) whether the
// file was changed outside the store – e.g. a credential removed by an
// operator – and re-reads it if so; a removed passkey therefore stops working
// at once. A file that disappeared or does not parse is never replaced by an
// empty state: every operation then fails with ErrFileProblem (fail closed)
// until a valid file is in place. Mutations write the whole file atomically
// and only then publish the new state, so after any error both the file and
// memory are unchanged. Safe for concurrent use.
type Store struct {
	path string

	mu   sync.Mutex
	cur  *state
	seen stamp
	bad  error // non-nil while the file on disk is bad

	writeFile func(path string, data []byte) (stamp, error) // tests replace it
}

// OpenStore loads FileName from stateDir (which must exist). A missing file
// means no credentials; a file that cannot be read or parsed is an error.
func OpenStore(stateDir string) (*Store, error) {
	if st, err := os.Stat(stateDir); err != nil {
		return nil, fmt.Errorf("%w: state directory: %v", ErrFileProblem, err)
	} else if !st.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrFileProblem, stateDir)
	}
	s := &Store{path: filepath.Join(stateDir, FileName), writeFile: writeAtomic}
	st, data, err := s.read()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.cur = &state{people: map[string][]Credential{}}
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrFileProblem, err)
	}
	cur, err := parseFile(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrFileProblem, s.path, err)
	}
	s.cur, s.seen = cur, st
	return s, nil
}

// Path returns the file path.
func (s *Store) Path() string { return s.path }

func (s *Store) read() (stamp, []byte, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return stamp{}, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return stamp{}, nil, err
	}
	if fi.IsDir() {
		return stamp{}, nil, fmt.Errorf("%s is a directory", s.path)
	}
	if fi.Size() > MaxFileSize {
		return stamp{}, nil, fmt.Errorf("%s is larger than %d bytes", s.path, MaxFileSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return stamp{}, nil, err
	}
	if len(data) > MaxFileSize {
		return stamp{}, nil, fmt.Errorf("%s is larger than %d bytes", s.path, MaxFileSize)
	}
	return stamp{exists: true, modTime: fi.ModTime(), size: fi.Size()}, data, nil
}

// refreshLocked re-reads the file if its stamp changed and returns the
// current state, or an error wrapping ErrFileProblem while the file is bad.
func (s *Store) refreshLocked() (*state, error) {
	var cur stamp
	fi, err := os.Stat(s.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrFileProblem, err)
	default:
		cur = stamp{exists: true, modTime: fi.ModTime(), size: fi.Size()}
	}
	if cur.equal(s.seen) {
		if s.bad != nil {
			return nil, s.bad
		}
		return s.cur, nil
	}
	var (
		st   stamp
		data []byte
		next *state
	)
	if cur.exists {
		st, data, err = s.read()
	} else {
		err = fs.ErrNotExist
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// It existed before (or the stamps would be equal): a vanished file
		// is not "nobody has a passkey".
		err = errors.New("the file disappeared; restore it (an empty store is {\"version\":1,\"people\":{}})")
	case err == nil:
		next, err = parseFile(data)
	}
	s.seen = st
	if err != nil {
		s.bad = fmt.Errorf("%w: %s: %v", ErrFileProblem, s.path, err)
		return nil, s.bad
	}
	s.cur, s.bad = next, nil
	return next, nil
}

// snapshot returns the current state after a refresh.
func (s *Store) snapshot() (*state, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshLocked()
}

// List returns copies of the person's credentials in registration order
// (empty if none).
func (s *Store) List(oid string) ([]Credential, error) {
	if err := validateOID(oid); err != nil {
		return nil, err
	}
	st, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	cs := st.creds(oid)
	out := make([]Credential, len(cs))
	for i, c := range cs {
		out[i] = c.clone()
	}
	return out, nil
}

// Has reports whether the person has at least one credential.
func (s *Store) Has(oid string) (bool, error) {
	if err := validateOID(oid); err != nil {
		return false, err
	}
	st, err := s.snapshot()
	if err != nil {
		return false, err
	}
	return len(st.creds(oid)) > 0, nil
}

// People returns how many credentials each person with at least one has
// (for an administrator's overview).
func (s *Store) People() (map[string]int, error) {
	st, err := s.snapshot()
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(st.people))
	for oid, cs := range st.people {
		out[oid] = len(cs)
	}
	return out, nil
}

// Remove deletes one credential of the person and returns it (for the audit
// record). ErrNotFound if the person has no such credential.
func (s *Store) Remove(oid string, credentialID []byte) (Credential, error) {
	if err := validateOID(oid); err != nil {
		return Credential{}, err
	}
	var removed Credential
	err := s.mutate(func(st *state) (*state, error) {
		cs := st.creds(oid)
		i := slices.IndexFunc(cs, func(c Credential) bool { return bytes.Equal(c.ID, credentialID) })
		if i < 0 {
			return nil, fmt.Errorf("%w: person %s has no such credential", ErrNotFound, oid)
		}
		removed = cs[i].clone()
		return st.with(oid, slices.Delete(slices.Clone(cs), i, i+1)), nil
	})
	if err != nil {
		return Credential{}, err
	}
	return removed, nil
}

// RemoveAll deletes every credential of the person and returns them (empty
// if there were none; the file is then not rewritten).
func (s *Store) RemoveAll(oid string) ([]Credential, error) {
	if err := validateOID(oid); err != nil {
		return nil, err
	}
	var removed []Credential
	err := s.mutate(func(st *state) (*state, error) {
		cs := st.creds(oid)
		if len(cs) == 0 {
			return nil, nil
		}
		removed = make([]Credential, len(cs))
		for i, c := range cs {
			removed[i] = c.clone()
		}
		return st.with(oid, nil), nil
	})
	if err != nil {
		return nil, err
	}
	if removed == nil {
		removed = []Credential{}
	}
	return removed, nil
}

// mutate runs f on the current state under the lock; a non-nil result is
// written and published. f must not modify its argument. A nil result with
// a nil error means no change.
func (s *Store) mutate(f func(*state) (*state, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.refreshLocked()
	if err != nil {
		return err
	}
	next, err := f(st)
	if err != nil || next == nil {
		return err
	}
	data := encodeFile(next)
	if len(data) > MaxFileSize {
		return fmt.Errorf("%w: the passkeys file would exceed %d bytes", ErrLimit, MaxFileSize)
	}
	stp, err := s.writeFile(s.path, data)
	if err != nil {
		return fmt.Errorf("%w: write %s: %v", ErrFileProblem, s.path, err)
	}
	s.seen, s.cur, s.bad = stp, next, nil
	return nil
}

// writeAtomic replaces path with data: a temporary file in the same
// directory (mode 0600), fsync, rename, then a best-effort fsync of the
// directory. After an error the old file is intact. The stamp is taken
// before the rename (a rename keeps modification time and size).
func writeAtomic(path string, data []byte) (_ stamp, err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return stamp{}, err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	// CreateTemp already uses 0600 on Unix; be explicit. Windows has no such
	// modes (the file inherits the directory ACL).
	if runtime.GOOS != "windows" {
		if err = f.Chmod(0o600); err != nil {
			return stamp{}, err
		}
	}
	if _, err = f.Write(data); err != nil {
		return stamp{}, err
	}
	if err = f.Sync(); err != nil {
		return stamp{}, err
	}
	if err = f.Close(); err != nil {
		return stamp{}, err
	}
	fi, err := os.Stat(tmp)
	if err != nil {
		return stamp{}, err
	}
	if err = os.Rename(tmp, path); err != nil {
		return stamp{}, err
	}
	if d, derr := os.Open(dir); derr == nil {
		d.Sync()
		d.Close()
	}
	return stamp{exists: true, modTime: fi.ModTime(), size: fi.Size()}, nil
}
