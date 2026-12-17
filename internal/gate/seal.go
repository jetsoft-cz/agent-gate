package gate

// The policy seal (0006 §6, I4′).
//
// The policy is two files in the state directory: policy.json (the items –
// allowlists, rw filters, sources, targets, settings, the Passbolt
// connection) and assignments.json (role → target). One MAC covers both:
//
//	key = HKDF-SHA256(S, info = "agent-gate policy seal v1")   (local.PolicySealKey)
//	mac = HMAC-SHA256(key, "agent-gate policy seal v1\n"
//	                       || uint64be(revision)
//	                       || for each file, in the fixed order of sealedFiles:
//	                            uint32be(len(name)) || name
//	                            || 0x00                                   (missing)
//	                             | 0x01 || uint64be(len(bytes)) || bytes  (present))
//
// stored beside them in policy.seal with the revision. Every field is
// length-prefixed and the set of names is fixed, so no two different states
// encode alike: a changed byte, a missing or added file, a changed revision
// each change the MAC. S – and so the key – exists only while the store is
// open: at its creation and at an unlock (the gate keeps the derived key
// while anybody's activation is live, policy.go). Whoever can write the
// directory but has no passkey can therefore change the files, not produce
// a seal for them.
//
// Write order (writePolicyFiles). A change is written as
//
//  1. policy.journal: the complete new content of every policy file, the new
//     revision and the MAC over them (one atomic write);
//  2. each policy file (each an atomic write, or removed);
//  3. policy.seal (an atomic write);
//  4. the journal is removed.
//
// A crash before 1 completes leaves the old pair; after 1 the journal holds
// a sealed copy of the new state. At the next verification (an unlock) a
// journal whose MAC verifies is completed (steps 2–4 again), so the files
// and the seal can never be left as a mismatching pair that would look like
// tampering. A journal that does not verify is not used (and is reported).
//
// Residual (stated in the docs, not closed): somebody who can write the
// directory can put back an older, validly sealed state – files and seal
// (or journal) of an earlier revision together. Nothing on the server
// remembers the latest revision across a restart.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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

	"github.com/jetsoft-cz/agent-gate/internal/access"
)

// Files of the policy in the state directory.
const (
	PolicyFileName  = "policy.json"
	SealFileName    = "policy.seal"
	JournalFileName = "policy.journal"
)

// sealedFiles are the policy files the seal covers, in MAC order.
var sealedFiles = []string{access.FileName, PolicyFileName}

const (
	sealLabel   = "agent-gate policy seal v1\n"
	sealVersion = 1
	// maxPolicyFile bounds a policy file read from disk.
	maxPolicyFile = 8 << 20
)

// policyFiles is the content of the policy files: name → bytes; a missing
// file has no entry.
type policyFiles map[string][]byte

func (f policyFiles) clone() policyFiles {
	out := policyFiles{}
	for k, v := range f {
		out[k] = bytes.Clone(v)
	}
	return out
}

func (f policyFiles) equal(o policyFiles) bool {
	for _, n := range sealedFiles {
		a, aok := f[n]
		b, bok := o[n]
		if aok != bok || !bytes.Equal(a, b) {
			return false
		}
	}
	return true
}

// empty reports whether no policy file exists.
func (f policyFiles) empty() bool {
	for _, n := range sealedFiles {
		if _, ok := f[n]; ok {
			return false
		}
	}
	return true
}

// sealMAC is the MAC of files at revision rev under key.
func sealMAC(key []byte, rev uint64, files policyFiles) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(sealLabel))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], rev)
	m.Write(n[:])
	for _, name := range sealedFiles {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(name)))
		m.Write(l[:])
		m.Write([]byte(name))
		b, ok := files[name]
		if !ok {
			m.Write([]byte{0})
			continue
		}
		m.Write([]byte{1})
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		m.Write(n[:])
		m.Write(b)
	}
	return m.Sum(nil)
}

// contentHash is a hash of files (no key: for binding a re-seal to the
// content an administrator reviewed).
func contentHash(files policyFiles) string {
	h := sha256.New()
	for _, name := range sealedFiles {
		b, ok := files[name]
		fmt.Fprintf(h, "%d:%s:%t:%d:", len(name), name, ok, len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sealDoc is policy.seal.
type sealDoc struct {
	Version  int    `json:"version"`
	Revision uint64 `json:"revision"`
	MAC      string `json:"mac"` // hex
}

// journalDoc is policy.journal: a sealed copy of a state being written.
type journalDoc struct {
	Version  int                `json:"version"`
	Revision uint64             `json:"revision"`
	Files    map[string]*string `json:"files"` // name → base64 content, null = missing
	MAC      string             `json:"mac"`
}

// readPolicyFiles reads the policy files of dir.
func readPolicyFiles(dir string) (policyFiles, error) {
	out := policyFiles{}
	for _, name := range sealedFiles {
		b, err := readBounded(filepath.Join(dir, name))
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, err
		default:
			out[name] = b
		}
	}
	return out, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	n, err := buf.ReadFrom(io.LimitReader(f, maxPolicyFile+1))
	if err != nil {
		return nil, err
	}
	if n > maxPolicyFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxPolicyFile)
	}
	return buf.Bytes(), nil
}

// readSeal reads policy.seal (nil, nil if there is none).
func readSeal(dir string) (*sealDoc, error) {
	b, err := readBounded(filepath.Join(dir, SealFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s sealDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil || s.Version != sealVersion || len(s.MAC) != 2*sha256.Size {
		return nil, fmt.Errorf("%s does not parse", SealFileName)
	}
	return &s, nil
}

// readJournal reads policy.journal (nil, nil if there is none).
func readJournal(dir string) (*journalDoc, policyFiles, error) {
	b, err := readBounded(filepath.Join(dir, JournalFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var j journalDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil || j.Version != sealVersion {
		return nil, nil, fmt.Errorf("%s does not parse", JournalFileName)
	}
	files := policyFiles{}
	for name, v := range j.Files {
		if !isSealedFile(name) {
			return nil, nil, fmt.Errorf("%s names an unknown file", JournalFileName)
		}
		if v == nil {
			continue
		}
		c, err := base64.StdEncoding.DecodeString(*v)
		if err != nil {
			return nil, nil, fmt.Errorf("%s does not parse", JournalFileName)
		}
		files[name] = c
	}
	return &j, files, nil
}

func isSealedFile(name string) bool {
	for _, n := range sealedFiles {
		if n == name {
			return true
		}
	}
	return false
}

// verifySeal reports whether s seals files under key.
func verifySeal(key []byte, s *sealDoc, files policyFiles) bool {
	if s == nil {
		return false
	}
	want, err := hex.DecodeString(s.MAC)
	return err == nil && hmac.Equal(want, sealMAC(key, s.Revision, files))
}

// writePolicyFiles writes files at revision rev, sealed with key, in the
// order described at the top of this file. On an error after the journal
// was written the journal stays: the next verification completes it.
func writePolicyFiles(dir string, key []byte, rev uint64, files policyFiles) error {
	if err := writeFileAtomic(filepath.Join(dir, JournalFileName), journalFor(key, rev, files)); err != nil {
		return fmt.Errorf("writing %s: %w", JournalFileName, err)
	}
	return completeJournal(dir, rev, hex.EncodeToString(sealMAC(key, rev, files)), files)
}

// journalFor is the journal of files at revision rev, sealed with key.
func journalFor(key []byte, rev uint64, files policyFiles) []byte {
	j := journalDoc{Version: sealVersion, Revision: rev, Files: map[string]*string{}, MAC: hex.EncodeToString(sealMAC(key, rev, files))}
	for _, name := range sealedFiles {
		if b, ok := files[name]; ok {
			s := base64.StdEncoding.EncodeToString(b)
			j.Files[name] = &s
		} else {
			j.Files[name] = nil
		}
	}
	jb, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		panic(err) // strings only
	}
	return append(jb, '\n')
}

// completeJournal writes the files and the seal of a journal (verified or
// just written) and removes it.
func completeJournal(dir string, rev uint64, mac string, files policyFiles) error {
	for _, name := range sealedFiles {
		path := filepath.Join(dir, name)
		if b, ok := files[name]; ok {
			if err := writeFileAtomic(path, b); err != nil {
				return fmt.Errorf("writing %s: %w", name, err)
			}
		} else if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("removing %s: %w", name, err)
		}
	}
	sb, err := json.MarshalIndent(sealDoc{Version: sealVersion, Revision: rev, MAC: mac}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, SealFileName), append(sb, '\n')); err != nil {
		return fmt.Errorf("writing %s: %w", SealFileName, err)
	}
	if err := os.Remove(filepath.Join(dir, JournalFileName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", JournalFileName, err)
	}
	syncDir(dir)
	return nil
}

// writeFileAtomic replaces path with data: a temporary file in the same
// directory (mode 0600), fsync, rename.
func writeFileAtomic(path string, data []byte) (err error) {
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
	return os.Rename(tmp, path)
}

// syncDir makes the renames durable where the platform supports it.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}
