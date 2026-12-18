package access

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FileName is the name of the assignments file in the state directory.
const FileName = "assignments.json"

// RefreshInterval is how often, at most, the decision path checks whether the
// file was changed outside the store (Decider.Effective and friends). The
// administration paths check on every call (Store.Refresh, every mutation).
const RefreshInterval = 30 * time.Second

var (
	// ErrConflict: the caller's expected old value is not the current one
	// (somebody else – another administrator or the CLI – changed the
	// assignment in the meantime). Nothing was changed.
	ErrConflict = errors.New("assignment changed in the meantime")

	// ErrFileProblem: the file was changed outside the store and cannot be
	// read or parsed. The last good assignments stay in effect; mutations are
	// refused (they would overwrite the file) until the file is fixed.
	ErrFileProblem = errors.New("assignments file is invalid")
)

// Change describes the effect of one mutation, for the audit log. Old == New
// (right and filter) means nothing changed (and the file was not rewritten).
// After ErrConflict, Old/OldFilter are the current value (what the caller
// should have expected).
type Change struct {
	Role      string
	Target    string
	Old       Right
	New       Right
	OldFilter string // rw filter before ("" = none)
	NewFilter string // rw filter after
}

// OldGrant and NewGrant return the values before and after.
func (c Change) OldGrant() Grant { return Grant{c.Old, c.OldFilter} }
func (c Change) NewGrant() Grant { return Grant{c.New, c.NewFilter} }

// NoOp reports whether the mutation changed nothing.
func (c Change) NoOp() bool { return c.OldGrant() == c.NewGrant() }

// AuditMessage is the message of the assignment audit record of c:
// "role=<role> old=<none|ro|rw> new=<none|ro|rw>", followed by
// " filter_old=<name|none> filter_new=<name|none>" when either side carries
// an rw filter (so records of deployments without filters are unchanged).
func (c Change) AuditMessage() string {
	msg := fmt.Sprintf("role=%s old=%s new=%s", c.Role, c.Old, c.New)
	if c.OldFilter != "" || c.NewFilter != "" {
		none := func(s string) string {
			if s == "" {
				return "none"
			}
			return s
		}
		msg += fmt.Sprintf(" filter_old=%s filter_new=%s", none(c.OldFilter), none(c.NewFilter))
	}
	return msg
}

// Problem describes an externally modified file that could not be loaded.
type Problem struct {
	Message string    // the read or parse error
	ModTime time.Time // of the bad file (zero if it is missing)
	Size    int64
	Since   time.Time // when the store first saw this bad state
}

// ReloadEvent is reported to the hook set with OnReload when the store
// notices an external change of the file: either a valid file was loaded
// (Problem nil; Count is the number of assignments now in effect) or a new,
// distinct bad state was found (Problem set; the last good assignments stay
// in effect). The same bad state is reported once, however often it is seen.
type ReloadEvent struct {
	Problem *Problem
	Count   int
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

// Store keeps the assignments in memory and in a file. Reads are lock-free
// and see either the state before or after a mutation or reload, never a mix.
// Mutations are serialized; each first re-reads the file if it was changed
// outside the store, then validates, writes the whole file atomically and
// only then publishes the new state, so on any error both the file and the
// in-memory state are unchanged.
//
// External changes (the CLI, an operator) are picked up by Refresh: if the
// file's modification time or size differs from the state the store last
// saw, it is re-read and parsed strictly, as at Open. A file that does not
// parse – or that disappeared, or cannot be read – never replaces the
// assignments in memory: the last good state stays in effect, Problem
// reports the bad state and mutations fail with ErrFileProblem until a valid
// file is in place.
type Store struct {
	path string
	mu   sync.Mutex // serializes mutations and reloads; guards seen, badSum
	cur  atomic.Pointer[Assignments]

	seen    stamp    // the file state last read (good or bad)
	badSum  [32]byte // content hash of the current bad state (dedupes reports)
	problem atomic.Pointer[Problem]

	now       func() time.Time // tests replace it
	lastCheck atomic.Int64     // UnixNano of the last throttled check
	hook      atomic.Pointer[func(ReloadEvent)]
	memory    atomic.Bool // NewMemory: no file, no reloads
}

// Open loads the assignments file at path. A missing file means no
// assignments; its directory must exist. A file that cannot be read or
// parsed is an error: the gate must not run with a policy it cannot read.
func Open(path string) (*Store, error) {
	dir := filepath.Dir(path)
	if st, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("assignments: state directory: %w", err)
	} else if !st.IsDir() {
		return nil, fmt.Errorf("assignments: %s is not a directory", dir)
	}
	s := &Store{path: path, now: time.Now}
	st, data, err := s.read()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.cur.Store(&Assignments{})
		s.seen = stamp{}
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("assignments: %w", err)
	}
	a, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.cur.Store(a)
	s.seen = st
	return s, nil
}

// read returns the stamp and content of the file. The stamp is taken from
// the open file, so it belongs to the content read.
func (s *Store) read() (stamp, []byte, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return stamp{}, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return stamp{}, nil, err
	}
	if st.IsDir() {
		return stamp{}, nil, fmt.Errorf("%s is a directory", s.path)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return stamp{}, nil, err
	}
	return stamp{exists: true, modTime: st.ModTime(), size: st.Size()}, buf.Bytes(), nil
}

// statFile returns the current stamp of the file (exists false if missing).
func (s *Store) statFile() (stamp, error) {
	st, err := os.Stat(s.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return stamp{}, nil
	case err != nil:
		return stamp{}, err
	}
	return stamp{exists: true, modTime: st.ModTime(), size: st.Size()}, nil
}

// Path returns the file path.
func (s *Store) Path() string { return s.path }

// Assignments returns the current state. The value is immutable.
func (s *Store) Assignments() *Assignments { return s.cur.Load() }

// Snapshot returns all assignments sorted by role, then target (for the UI).
func (s *Store) Snapshot() []Entry { return s.cur.Load().Entries() }

// Problem returns the current bad state of the file, or nil if the file
// matches the assignments in effect.
func (s *Store) Problem() *Problem { return s.problem.Load() }

// OnReload sets the hook called (synchronously, while the store's mutation
// lock is held – the hook must not call back into the store's mutations)
// when an external change is noticed. See ReloadEvent.
func (s *Store) OnReload(f func(ReloadEvent)) {
	if f == nil {
		s.hook.Store(nil)
		return
	}
	s.hook.Store(&f)
}

func (s *Store) report(ev ReloadEvent) {
	if f := s.hook.Load(); f != nil {
		(*f)(ev)
	}
}

// Refresh re-reads the file if it was changed outside the store and returns
// an error wrapping ErrFileProblem while the file is bad (nil otherwise).
func (s *Store) Refresh() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshLocked()
}

// maybeRefresh is the decision path's check: at most once per
// RefreshInterval, and never waiting for the lock – if a mutation or another
// reload holds it, the check is skipped (that holder reads the file anyway).
// The fast path is one atomic load and a clock read.
func (s *Store) maybeRefresh() {
	if s.memory.Load() {
		return
	}
	now := s.now().UnixNano()
	last := s.lastCheck.Load()
	if now-last < int64(RefreshInterval) && now >= last {
		return
	}
	if !s.lastCheck.CompareAndSwap(last, now) {
		return // another reader is checking
	}
	if !s.mu.TryLock() {
		return
	}
	defer s.mu.Unlock()
	s.refreshLocked()
}

// refreshLocked does the work of Refresh; s.mu is held.
func (s *Store) refreshLocked() error {
	if s.memory.Load() {
		return nil
	}
	cur, err := s.statFile()
	if err == nil && cur.equal(s.seen) {
		if p := s.problem.Load(); p != nil {
			return fmt.Errorf("%w: %s", ErrFileProblem, p.Message)
		}
		return nil
	}
	var (
		st   stamp
		data []byte
	)
	if err == nil {
		st, data, err = s.read()
	}
	var a *Assignments
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// It was there before (otherwise the stamps would be equal): a
		// vanished file is not "no assignments".
		err = errors.New("the file disappeared; restore it (an empty policy is {})")
	case err == nil:
		a, err = Parse(data)
	}
	if err == nil {
		s.seen = st
		s.cur.Store(a)
		s.problem.Store(nil)
		s.badSum = [32]byte{}
		s.report(ReloadEvent{Count: a.Len()})
		return nil
	}
	msg := fmt.Sprintf("%s: %v", s.path, err)
	sum := sha256.Sum256(append([]byte(msg+"\x00"), data...))
	s.seen = st
	if old := s.problem.Load(); old != nil && sum == s.badSum {
		// the same bad state again (e.g. touched): keep the first report
		return fmt.Errorf("%w: %s", ErrFileProblem, old.Message)
	}
	p := &Problem{Message: msg, ModTime: st.modTime, Size: st.size, Since: s.now()}
	s.badSum = sum
	s.problem.Store(p)
	s.report(ReloadEvent{Problem: p})
	return fmt.Errorf("%w: %s", ErrFileProblem, msg)
}

// Set assigns right r (RO or RW) of role on target. The target must be in
// the catalogue, and RW requires the target to define an rw access. An rw
// filter the assignment had is dropped (SetGrant sets one).
func (s *Store) Set(targets Targets, role, target string, r Right) (Change, error) {
	return s.SetGrant(targets, nil, role, target, Grant{Right: r})
}

// SetGrant assigns g of role on target: RO, RW, or RW narrowed by the rw
// filter g.Filter, which must be defined in filters and have a rule for the
// target's kind. The target must be in the catalogue, and RW requires the
// target to define an rw access.
func (s *Store) SetGrant(targets Targets, filters Filters, role, target string, g Grant) (Change, error) {
	if err := validateSet(targets, filters, role, target, g); err != nil {
		return Change{}, err
	}
	return s.apply(role, target, g, nil)
}

// Remove revokes role's assignment on target. It works for targets that are
// no longer configured too. Removing an absent assignment is a no-op.
func (s *Store) Remove(role, target string) (Change, error) {
	if err := validateRemove(role, target); err != nil {
		return Change{}, err
	}
	return s.apply(role, target, Grant{}, nil)
}

// Update sets role's right on target to r, but only if the current value is
// expect (None = no assignment) without an rw filter: optimistic concurrency
// for editors that show a state and change it later. See UpdateGrant.
func (s *Store) Update(targets Targets, role, target string, r, expect Right) (Change, error) {
	return s.UpdateGrant(targets, nil, role, target, Grant{Right: r}, Grant{Right: expect})
}

// UpdateGrant sets role's grant on target to g, but only if the current
// value – right and rw filter – is expect (the zero Grant = no assignment):
// optimistic concurrency for editors that show a state and change it later.
// g.Right None removes the assignment (this works for targets that are no
// longer configured); otherwise g is validated as in SetGrant. If the current
// value differs from expect, nothing is changed and the error wraps
// ErrConflict; the returned Change then has Old/OldFilter = the current
// value. g equal to the current value (and to expect) is a no-op.
func (s *Store) UpdateGrant(targets Targets, filters Filters, role, target string, g, expect Grant) (Change, error) {
	if expect.Right != None || expect.Filter != "" {
		if err := expect.validate(); err != nil {
			return Change{}, fmt.Errorf("expected value: %w", err)
		}
	}
	var err error
	if g.Right == None {
		if g.Filter != "" {
			err = fmt.Errorf("%w: removing an assignment takes no rw filter", ErrInvalid)
		} else {
			err = validateRemove(role, target)
		}
	} else {
		err = validateSet(targets, filters, role, target, g)
	}
	if err != nil {
		return Change{}, err
	}
	return s.apply(role, target, g, &expect)
}

func validateSet(targets Targets, filters Filters, role, target string, g Grant) error {
	if err := ValidateRole(role); err != nil {
		return err
	}
	if err := ValidateTarget(target); err != nil {
		return err
	}
	if !g.Right.valid() {
		return fmt.Errorf("%w: right %s (want ro or rw; use Remove to revoke)", ErrInvalid, g.Right)
	}
	if err := g.validate(); err != nil {
		return err
	}
	info, ok := targets[target]
	if !ok {
		return fmt.Errorf("%w: target %q is not configured", ErrInvalid, target)
	}
	if g.Right == RW && !info.HasRW {
		return fmt.Errorf("%w: target %q defines no rw access", ErrInvalid, target)
	}
	if g.Filter != "" {
		if why := filters.problem(g.Filter, info.Kind); why != "" {
			return fmt.Errorf("%w: target %q: %s", ErrInvalid, target, strings.TrimSuffix(why, " – grants only ro"))
		}
	}
	return nil
}

func validateRemove(role, target string) error {
	if err := ValidateRole(role); err != nil {
		return err
	}
	return ValidateTarget(target)
}

func (s *Store) apply(role, target string, g Grant, expect *Grant) (Change, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Whatever is on disk now is what this change builds on; a bad file is
	// not overwritten.
	if err := s.refreshLocked(); err != nil {
		return Change{}, err
	}
	cur := s.cur.Load()
	old := cur.GetGrant(role, target)
	c := Change{Role: role, Target: target, Old: old.Right, New: g.Right, OldFilter: old.Filter, NewFilter: g.Filter}
	if expect != nil && *expect != old {
		return c, fmt.Errorf("%w: %s on %s is %s now, not %s", ErrConflict, role, target, old, *expect)
	}
	if c.NoOp() {
		return c, nil
	}
	next := cur.withGrant(role, target, g)
	if err := s.write(next); err != nil {
		return Change{}, err
	}
	return c, nil
}

// write stores next in the file and publishes it; s.mu is held.
func (s *Store) write(next *Assignments) error {
	if s.memory.Load() {
		s.cur.Store(next)
		return nil
	}
	st, err := writeAtomic(s.path, next.Encode())
	if err != nil {
		return err
	}
	// Remember the state we wrote, so it is not taken for an external change.
	s.seen = st
	s.cur.Store(next)
	return nil
}

// RemoveRole revokes every assignment of role and returns one Change per
// removed assignment, sorted by target (empty if the role had none).
func (s *Store) RemoveRole(role string) ([]Change, error) {
	if err := ValidateRole(role); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.refreshLocked(); err != nil {
		return nil, err
	}
	cur := s.cur.Load()
	var changes []Change
	for _, e := range cur.Entries() {
		if e.Role == role {
			changes = append(changes, Change{Role: role, Target: e.Target, Old: e.Right, New: None, OldFilter: e.Filter})
		}
	}
	if len(changes) == 0 {
		return []Change{}, nil
	}
	if err := s.write(cur.withoutRole(role)); err != nil {
		return nil, err
	}
	return changes, nil
}

// writeAtomic replaces path with data: a temporary file in the same
// directory (mode 0600), fsync, rename, then a best-effort fsync of the
// directory. After an error the old file is intact. It returns the stamp of
// the written file, taken before the rename (a rename keeps modification
// time and size), so a concurrent external write cannot be mistaken for it.
func writeAtomic(path string, data []byte) (_ stamp, err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return stamp{}, fmt.Errorf("assignments: write: %w", err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
			err = fmt.Errorf("assignments: write: %w", err)
		}
	}()
	// CreateTemp already uses 0600 on Unix; be explicit against a future
	// change. Windows has no such modes (the file inherits the directory ACL).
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
	// The new file is in place; a failing directory sync (unsupported on
	// Windows) must not report failure, or memory and disk would disagree.
	if d, derr := os.Open(dir); derr == nil {
		d.Sync()
		d.Close()
	}
	return stamp{exists: true, modTime: fi.ModTime(), size: fi.Size()}, nil
}

// NewMemory returns a store that keeps a (nil: none) in memory only: it
// reads and writes no file and never reloads. The gate uses it since 0006:
// assignments are policy, written and sealed by the gate together with the
// rest of it, and taken from disk only where the seal is verified.
func NewMemory(a *Assignments) *Store {
	s := &Store{now: time.Now}
	s.memory.Store(true)
	if a == nil {
		a = &Assignments{}
	}
	s.cur.Store(a)
	return s
}

// Replace publishes a as the assignments in effect (a memory store only).
func (s *Store) Replace(a *Assignments) {
	if !s.memory.Load() {
		panic("access: Replace on a file store")
	}
	if a == nil {
		a = &Assignments{}
	}
	s.mu.Lock()
	s.cur.Store(a)
	s.mu.Unlock()
}

// Memory reports whether s is a memory store (NewMemory).
func (s *Store) Memory() bool { return s.memory.Load() }

// ValidateGrant checks that g of role on target may be stored: the checks of
// SetGrant (a permission role, a configured target, rw only where the target
// defines it, an rw filter that exists and applies to the target's kind).
func ValidateGrant(targets Targets, filters Filters, role, target string, g Grant) error {
	return validateSet(targets, filters, role, target, g)
}
