package access

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is a clock for the store's throttle.
type fakeClock struct{ ns atomic.Int64 }

func newFakeClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	return c
}
func (c *fakeClock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *fakeClock) add(d time.Duration) { c.ns.Add(int64(d)) }

// external writes the file as another process would (the CLI: temporary file
// and rename) with a distinct modification time, so the change is visible
// even on file systems with a coarse clock. On Windows a rename onto a file
// another goroutine has open can fail transiently; it is retried.
var extSeq atomic.Int64

func external(t testing.TB, path, content string) {
	t.Helper()
	tmp := fmt.Sprintf("%s.ext%d", path, extSeq.Add(1))
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	mt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(extSeq.Load()) * time.Second)
	if err := os.Chtimes(tmp, mt, mt); err != nil {
		t.Fatal(err)
	}
	var err error
	for i := 0; i < 200; i++ {
		if err = os.Rename(tmp, path); err == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal(err)
}

type reloadEnv struct {
	d      *Decider
	s      *Store
	path   string
	clock  *fakeClock
	mu     sync.Mutex
	events []ReloadEvent
}

func (e *reloadEnv) reports() []ReloadEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.events)
}

func (e *reloadEnv) problems() int {
	n := 0
	for _, ev := range e.reports() {
		if ev.Problem != nil {
			n++
		}
	}
	return n
}

func newReloadEnv(t *testing.T, content string) *reloadEnv {
	t.Helper()
	d := newTestDecider(t, content, testTargets())
	e := &reloadEnv{d: d, s: d.Store(), path: d.Store().Path(), clock: newFakeClock()}
	e.s.now = e.clock.now
	e.s.OnReload(func(ev ReloadEvent) { e.mu.Lock(); e.events = append(e.events, ev); e.mu.Unlock() })
	return e
}

const fileRO = `{"roles":{"agent-gate-scope-a":{"router":"ro"}}}`
const fileRW = `{"roles":{"agent-gate-scope-a":{"router":"rw"},"agent-gate-scope-b":{"ha":"ro"}}}`

// A valid external change is picked up by Refresh at once and by decisions
// within RefreshInterval, not sooner.
func TestReloadExternalValidChange(t *testing.T) {
	e := newReloadEnv(t, fileRO)
	p := member("agent-gate-scope-a")
	if r := e.d.Effective(p, "router"); r != RO { // first decision checks the file
		t.Fatalf("start: %s", r)
	}
	external(t, e.path, fileRW)
	e.clock.add(RefreshInterval - time.Second)
	if r := e.d.Effective(p, "router"); r != RO {
		t.Fatalf("picked up before the interval: %s", r)
	}
	e.clock.add(time.Second)
	if r := e.d.Effective(p, "router"); r != RW {
		t.Fatalf("not picked up after the interval: %s", r)
	}
	if ev := e.reports(); len(ev) != 1 || ev[0].Problem != nil || ev[0].Count != 2 {
		t.Fatalf("reports: %+v", ev)
	}
	// Refresh (admin page, mutation) does not wait for the interval.
	external(t, e.path, fileRO)
	if err := e.s.Refresh(); err != nil {
		t.Fatal(err)
	}
	if e.s.Assignments().Get("agent-gate-scope-a", "router") != RO {
		t.Fatal("Refresh did not reload")
	}
	// A refresh without a change reports nothing.
	e.s.Refresh()
	if n := len(e.reports()); n != 2 {
		t.Fatalf("%d reports", n)
	}
	// The store's own writes are not taken for external changes.
	if _, err := e.d.Set("agent-gate-scope-a", "ha", RO); err != nil {
		t.Fatal(err)
	}
	e.s.Refresh()
	if n := len(e.reports()); n != 2 {
		t.Fatalf("own write reported as external: %d", n)
	}
}

// An externally broken file never replaces the last good state, is reported
// once per distinct bad state, blocks every mutation without touching the
// file, and the store recovers when the file is fixed.
func TestReloadMalformedKeepsLastGood(t *testing.T) {
	bad := map[string]string{
		"syntax":     `{"roles":`,
		"empty":      ``,
		"fixed role": `{"roles":{"agent-gate-admin":{"router":"rw"}}}`,
		"no prefix":  `{"roles":{"ops":{"router":"rw"}}}`,
		"duplicate":  `{"roles":{"agent-gate-scope-a":{"router":"ro","router":"rw"}}}`,
		"right none": `{"roles":{"agent-gate-scope-a":{"router":"none"}}}`,
	}
	for name, content := range bad {
		t.Run(name, func(t *testing.T) {
			e := newReloadEnv(t, fileRW)
			p := member("agent-gate-scope-a", "agent-gate-scope-b")
			before := e.s.Assignments()
			external(t, e.path, content)
			if err := e.s.Refresh(); !errors.Is(err, ErrFileProblem) {
				t.Fatalf("Refresh = %v", err)
			}
			if e.s.Assignments() != before || e.d.Effective(p, "router") != RW || e.d.Effective(p, "ha") != RO {
				t.Fatal("last good state not kept")
			}
			pr := e.s.Problem()
			if pr == nil || !strings.Contains(pr.Message, FileName) {
				t.Fatalf("problem: %+v", pr)
			}
			// decisions after the interval still use the last good state
			e.clock.add(RefreshInterval)
			if e.d.Effective(p, "router") != RW || !slices.Equal(e.d.VisibleTargets(p), []string{"ha", "router"}) {
				t.Fatal("decision fell back after a bad reload")
			}
			// the same bad state is reported once, also when touched
			e.s.Refresh()
			mt := time.Now().Add(time.Hour)
			os.Chtimes(e.path, mt, mt)
			e.s.Refresh()
			e.clock.add(RefreshInterval)
			e.d.Effective(p, "router")
			if n := e.problems(); n != 1 {
				t.Fatalf("%d problem reports, want 1", n)
			}
			// mutations are refused and the file is untouched
			mutations := map[string]func() error{
				"Set":        func() error { _, err := e.d.Set("agent-gate-scope-a", "ha", RO); return err },
				"Remove":     func() error { _, err := e.s.Remove("agent-gate-scope-a", "router"); return err },
				"Update":     func() error { _, err := e.d.Update("agent-gate-scope-a", "router", RO, RW); return err },
				"RemoveRole": func() error { _, err := e.s.RemoveRole("agent-gate-scope-a"); return err },
			}
			for mname, m := range mutations {
				if err := m(); !errors.Is(err, ErrFileProblem) {
					t.Errorf("%s = %v, want ErrFileProblem", mname, err)
				}
			}
			if got, _ := os.ReadFile(e.path); string(got) != content {
				t.Fatalf("bad file overwritten: %q", got)
			}
			if e.s.Assignments() != before {
				t.Fatal("memory changed")
			}
			// a different bad state is reported again
			external(t, e.path, `{"roles":{"agent-gate-scope-a":{"router":"xx"}}}`)
			e.s.Refresh()
			if n := e.problems(); n != 2 {
				t.Fatalf("%d problem reports after a new bad state, want 2", n)
			}
			// recovery
			external(t, e.path, fileRO)
			if err := e.s.Refresh(); err != nil {
				t.Fatal(err)
			}
			if e.s.Problem() != nil || e.d.Effective(p, "router") != RO || e.d.Effective(p, "ha") != None {
				t.Fatal("not recovered")
			}
			if _, err := e.d.Update("agent-gate-scope-a", "router", RW, RO); err != nil {
				t.Fatalf("mutation after recovery: %v", err)
			}
		})
	}
}

// A file that disappears is not "no assignments": the last good state stays
// and mutations are refused until it is restored.
func TestReloadVanishedFile(t *testing.T) {
	e := newReloadEnv(t, fileRW)
	if err := os.Remove(e.path); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Refresh(); !errors.Is(err, ErrFileProblem) {
		t.Fatalf("Refresh = %v", err)
	}
	if e.s.Assignments().Len() != 2 || e.s.Problem() == nil {
		t.Fatal("fell back to empty")
	}
	if _, err := e.d.Set("agent-gate-scope-a", "ha", RO); !errors.Is(err, ErrFileProblem) {
		t.Fatalf("Set = %v", err)
	}
	if _, err := os.Stat(e.path); !os.IsNotExist(err) {
		t.Fatal("file recreated by a refused mutation")
	}
	e.s.Refresh()
	if e.problems() != 1 {
		t.Fatal("reported more than once")
	}
	external(t, e.path, `{}`)
	if err := e.s.Refresh(); err != nil || e.s.Assignments().Len() != 0 || e.s.Problem() != nil {
		t.Fatalf("restore: %v", err)
	}
}

// A file that never existed stays "no assignments" without a problem; the
// CLI creating it is an ordinary external change.
func TestReloadMissingFromStart(t *testing.T) {
	e := newReloadEnv(t, "")
	if err := e.s.Refresh(); err != nil || e.s.Problem() != nil {
		t.Fatalf("Refresh = %v", err)
	}
	external(t, e.path, fileRO)
	if err := e.s.Refresh(); err != nil || e.s.Assignments().Get("agent-gate-scope-a", "router") != RO {
		t.Fatalf("created file not loaded: %v", err)
	}
}

// Update: optimistic concurrency, no-ops, validation, removal of dangling
// entries; a mutation builds on the file as it is now.
func TestStoreUpdate(t *testing.T) {
	e := newReloadEnv(t, `{"roles":{"agent-gate-scope-a":{"router":"ro","gone":"rw"}}}`)
	d := e.d
	// set with the right expectation
	c, err := d.Update("agent-gate-scope-a", "router", RW, RO)
	if err != nil || c != (Change{"agent-gate-scope-a", "router", RO, RW, "", ""}) {
		t.Fatalf("Update = %+v, %v", c, err)
	}
	// stale expectation: conflict, nothing changed, Old is the current value
	c, err = d.Update("agent-gate-scope-a", "router", None, RO)
	if !errors.Is(err, ErrConflict) || c.Old != RW || e.s.Assignments().Get("agent-gate-scope-a", "router") != RW {
		t.Fatalf("stale remove = %+v, %v", c, err)
	}
	c, err = d.Update("agent-gate-scope-a", "ha", RO, RO)
	if !errors.Is(err, ErrConflict) || c.Old != None || e.s.Assignments().Get("agent-gate-scope-a", "ha") != None {
		t.Fatalf("stale set = %+v, %v", c, err)
	}
	// an external change (the CLI) is seen by the next mutation: conflict
	external(t, e.path, `{"roles":{"agent-gate-scope-a":{"router":"ro","gone":"rw"}}}`)
	if c, err := d.Update("agent-gate-scope-a", "router", None, RW); !errors.Is(err, ErrConflict) || c.Old != RO {
		t.Fatalf("after external change = %+v, %v", c, err)
	}
	if got, _ := os.ReadFile(e.path); !strings.Contains(string(got), `"router":"ro"`) {
		t.Fatalf("file changed on conflict: %s", got)
	}
	// no-op: nothing written
	st, _ := os.Stat(e.path)
	if c, err := d.Update("agent-gate-scope-a", "router", RO, RO); err != nil || !c.NoOp() {
		t.Fatalf("no-op = %+v, %v", c, err)
	}
	if c, err := d.Update("agent-gate-scope-a", "ha", None, None); err != nil || !c.NoOp() {
		t.Fatalf("no-op remove = %+v, %v", c, err)
	}
	if st2, _ := os.Stat(e.path); !st2.ModTime().Equal(st.ModTime()) || st2.Size() != st.Size() {
		t.Fatal("no-op rewrote the file")
	}
	// a dangling entry can be removed (but not set)
	if _, err := d.Update("agent-gate-scope-a", "gone", RO, RW); !errors.Is(err, ErrInvalid) {
		t.Fatalf("set on unknown target = %v", err)
	}
	if c, err := d.Update("agent-gate-scope-a", "gone", None, RW); err != nil || c.Old != RW || c.New != None {
		t.Fatalf("remove dangling = %+v, %v", c, err)
	}
	if len(d.Dangling()) != 0 {
		t.Fatal("dangling entry still there")
	}
	// validation comes before the conflict check
	for _, c := range []struct {
		role, target string
		r, expect    Right
	}{
		{RoleAdmin, "router", RO, None},
		{RoleMember, "router", RO, None},
		{"ops", "router", RO, None},
		{"agent-gate-scope-A", "router", RO, None},
		{"agent-gate-scope-a", "Bad Target", RO, None},
		{"agent-gate-scope-a", "nope", RO, None},
		{"agent-gate-scope-a", "cam", RW, None},
		{"agent-gate-scope-a", "router", Right(7), RO},
		{"agent-gate-scope-a", "router", RO, Right(7)},
		{RoleAdmin, "router", None, None},
	} {
		if _, err := d.Update(c.role, c.target, c.r, c.expect); !errors.Is(err, ErrInvalid) {
			t.Errorf("Update(%q, %q, %s, %s) = %v, want ErrInvalid", c.role, c.target, c.r, c.expect, err)
		}
	}
	// the file matches memory
	s2, err := Open(e.path)
	if err != nil || !slices.Equal(s2.Snapshot(), e.s.Snapshot()) {
		t.Fatalf("file and memory differ: %v", err)
	}
}

// Readers decide while the file is replaced from outside – valid states and
// broken ones – and reloaded. A reader sees one whole state at a time: both
// assignments of state X or both of state Y, never a mix, never a broken
// file's content, never nothing. Run with -count=20.
func TestReloadConcurrentReaders(t *testing.T) {
	const x = `{"roles":{"agent-gate-scope-a":{"router":"ro","ha":"ro"}}}`
	const y = `{"roles":{"agent-gate-scope-a":{"router":"rw","ha":"rw"}}}`
	e := newReloadEnv(t, x)
	// every decision is due for a check
	var tick atomic.Int64
	e.s.now = func() time.Time { return time.Unix(0, tick.Add(int64(RefreshInterval))) }
	p := member("agent-gate-scope-a")
	stop := make(chan struct{})
	errs := make(chan string, 16)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				a := e.s.Assignments()
				if t, h := a.Get("agent-gate-scope-a", "router"), a.Get("agent-gate-scope-a", "ha"); t != h || t == None {
					errs <- fmt.Sprintf("torn state: router %s, ha %s", t, h)
					return
				}
				if r := e.d.Effective(p, "router"); r == None {
					errs <- "decision fell back to none"
					return
				}
				if vis := e.d.VisibleTargets(p); !slices.Equal(vis, []string{"ha", "router"}) {
					errs <- "visible: " + strings.Join(vis, ",")
					return
				}
			}
		}()
	}
	for i := 0; i < 40; i++ {
		switch i % 4 {
		case 0:
			external(t, e.path, y)
		case 1:
			external(t, e.path, `{"roles":{"agent-gate-scope-a":{"router":"rw"`)
		case 2:
			external(t, e.path, x)
		case 3:
			external(t, e.path, `{"roles":{"agent-gate-admin":{"router":"rw","ha":"rw"}}}`)
		}
		e.s.Refresh()
	}
	external(t, e.path, y)
	close(stop)
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Error(msg)
	}
	if err := e.s.Refresh(); err != nil || e.s.Assignments().Get("agent-gate-scope-a", "router") != RW {
		t.Fatalf("final state: %v", err)
	}
}

// The decision path never waits for the store's lock: while a mutation (or a
// reload) holds it, decisions still answer from the current state.
func TestDecisionDoesNotWaitForLock(t *testing.T) {
	e := newReloadEnv(t, fileRO)
	e.s.mu.Lock()
	done := make(chan Right, 1)
	go func() {
		e.clock.add(RefreshInterval) // a check is due
		done <- e.d.Effective(member("agent-gate-scope-a"), "router")
	}()
	select {
	case r := <-done:
		if r != RO {
			t.Errorf("Effective = %s", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("decision blocked on the store lock")
	}
	e.s.mu.Unlock()
}

func TestReloadFilePathInProblem(t *testing.T) {
	e := newReloadEnv(t, fileRO)
	external(t, e.path, `{`)
	e.s.Refresh()
	if pr := e.s.Problem(); pr == nil || !strings.Contains(pr.Message, filepath.Base(e.path)) || pr.Since.IsZero() {
		t.Fatalf("%+v", pr)
	}
}
