package approval

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newQ() (*Queue, *clock) {
	c := &clock{t: time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)}
	q := NewQueue()
	q.now = c.now
	return q, c
}

func req(requester string) Request {
	return Request{Requester: requester, RequesterName: "Name " + requester, Target: "box", Kind: "ssh", Steps: []Step{{Exec: "systemctl restart x"}}, Reason: "test"}
}

func TestApproveOnce(t *testing.T) {
	q, _ := newQ()
	r, err := q.Add(req("p"))
	if err != nil || r.State != Pending || r.Hash != Hash("box", r.Steps) || len(r.ID) != 24 {
		t.Fatalf("add: %+v %v", r, err)
	}
	if _, err := q.Approve(r.ID, "wrong", P); !errors.Is(err, ErrHash) {
		t.Errorf("wrong hash: %v", err)
	}
	got, err := q.Approve(r.ID, r.Hash, P)
	if err != nil || got.State != Running || got.DecidedBy != "Name p" || got.DecidedByOID != "p" {
		t.Fatalf("approve: %+v %v", got, err)
	}
	if _, err := q.Approve(r.ID, r.Hash, P); !errors.Is(err, ErrNotPending) {
		t.Errorf("second approve: %v", err)
	}
	if _, err := q.Reject(r.ID, P, false, ""); !errors.Is(err, ErrNotPending) {
		t.Errorf("reject after approve: %v", err)
	}
	code := 0
	done, err := q.Finish(r.ID, []StepResult{{ExitCode: &code, OK: true}})
	if err != nil || done.State != Done {
		t.Fatalf("finish: %+v %v", done, err)
	}
	if _, err := q.Finish(r.ID, nil); !errors.Is(err, ErrNotApproved) {
		t.Errorf("finish twice: %v", err)
	}
}

func TestSnapshotsAreCopies(t *testing.T) {
	q, _ := newQ()
	in := Request{Requester: "p", Target: "api", Kind: "http", Reason: "x",
		Steps: []Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/a", Headers: map[string]string{"X": "1"}}}}}
	r, _ := q.Add(in)
	in.Steps[0].HTTP.Path = "/evil" // caller keeps a reference to its input
	r.Steps[0].HTTP.Path = "/evil"  // … and to the snapshot
	r.Steps[0].HTTP.Headers["X"] = "2"
	got, _ := q.Get("p", r.ID)
	if got.Steps[0].HTTP.Path != "/a" || got.Steps[0].HTTP.Headers["X"] != "1" {
		t.Fatalf("stored request changed: %+v", got.Steps[0].HTTP)
	}
	if _, err := q.Approve(r.ID, r.Hash, P); err != nil {
		t.Fatalf("approve after outside mutation: %v", err)
	}
}

func TestFailedAndPartial(t *testing.T) {
	q, _ := newQ()
	in := req("p")
	in.Steps = append(in.Steps, Step{Exec: "second"})
	r, _ := q.Add(in)
	q.Approve(r.ID, r.Hash, P)
	got, _ := q.Finish(r.ID, []StepResult{{OK: false, Error: "boom"}}) // stopped after the first step
	if got.State != Failed {
		t.Errorf("state %s", got.State)
	}
}

func TestRejectAndOwner(t *testing.T) {
	q, _ := newQ()
	r, _ := q.Add(req("p"))
	if _, err := q.Get("other", r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("other person sees request: %v", err)
	}
	got, err := q.Reject(r.ID, P, false, "no")
	if err != nil || got.State != Rejected || got.Note != "no" {
		t.Fatalf("reject: %+v %v", got, err)
	}
	if _, err := q.Approve(r.ID, r.Hash, P); !errors.Is(err, ErrNotPending) {
		t.Errorf("approve after reject: %v", err)
	}
}

func TestExpiry(t *testing.T) {
	q, c := newQ()
	q.TTL = time.Minute
	r, _ := q.Add(req("p"))
	c.add(2 * time.Minute)
	if got, _ := q.Get("p", r.ID); got.State != Expired {
		t.Fatalf("state %s", got.State)
	}
	if _, err := q.Approve(r.ID, r.Hash, P); !errors.Is(err, ErrNotPending) {
		t.Errorf("approve expired: %v", err)
	}
}

func TestQueueLimitAndList(t *testing.T) {
	q, c := newQ()
	q.MaxPending = 2
	a, _ := q.Add(req("p"))
	c.add(time.Second)
	b, _ := q.Add(req("p"))
	if _, err := q.Add(req("p")); !errors.Is(err, ErrQueueFull) {
		t.Errorf("limit: %v", err)
	}
	if _, err := q.Add(req("other")); err != nil {
		t.Errorf("limit is per person: %v", err)
	}
	q.Reject(a.ID, P, false, "")
	l := q.ListAll()
	if len(l) != 3 || l[0].ID != b.ID || l[len(l)-1].ID != a.ID {
		t.Errorf("order: %v %v %v", l[0].ID, l[1].ID, l[2].ID)
	}
}

func TestPrune(t *testing.T) {
	q, _ := newQ()
	q.Keep = 2
	var ids []string
	for i := 0; i < 4; i++ {
		r, _ := q.Add(req("p"))
		q.Reject(r.ID, P, false, "")
		ids = append(ids, r.ID)
	}
	if _, err := q.Get("p", ids[0]); !errors.Is(err, ErrNotFound) {
		t.Error("oldest finished request not pruned")
	}
	if _, err := q.Get("p", ids[3]); err != nil {
		t.Error("newest pruned")
	}
}

func TestWait(t *testing.T) {
	q := NewQueue()
	r, _ := q.Add(req("p"))
	go func() {
		time.Sleep(50 * time.Millisecond)
		q.Approve(r.ID, r.Hash, P)
	}()
	start := time.Now()
	got, err := q.Wait(context.Background(), "p", r.ID, 5*time.Second)
	if err != nil || got.State != Running || time.Since(start) > 2*time.Second {
		t.Fatalf("wait: %+v %v after %s", got, err, time.Since(start))
	}
	// timeout without a change
	got, _ = q.Wait(context.Background(), "p", r.ID, 20*time.Millisecond)
	if got.State != Running {
		t.Errorf("state %s", got.State)
	}
	if _, err := q.Wait(context.Background(), "other", r.ID, time.Millisecond); !errors.Is(err, ErrNotFound) {
		t.Errorf("other person: %v", err)
	}
	q.mu.Lock()
	n := len(q.waiters[r.ID])
	q.mu.Unlock()
	if n != 0 {
		t.Errorf("%d waiters left behind", n)
	}
}

// P is the requester "p" of req("p") deciding on their own request.
var P = Person{OID: "p", Name: "Name p"}

func TestOwnership(t *testing.T) {
	q, _ := newQ()
	r, _ := q.Add(req("p"))
	other := Person{OID: "other", Name: "Other"}

	if _, err := q.Get("other", r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("other person Get: %v", err)
	}
	if _, err := q.Get("", r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty requester Get: %v", err)
	}
	if _, err := q.Wait(context.Background(), "", r.ID, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty requester Wait: %v", err)
	}
	if l := q.List("other"); len(l) != 0 {
		t.Errorf("other person List: %d", len(l))
	}
	if l := q.List(""); len(l) != 0 {
		t.Errorf("empty requester List: %d", len(l))
	}
	if l := q.List("p"); len(l) != 1 {
		t.Errorf("own List: %d", len(l))
	}
	// only the requester approves – not another person, not an admin
	if _, err := q.Approve(r.ID, r.Hash, other); !errors.Is(err, ErrNotFound) {
		t.Errorf("other person Approve: %v", err)
	}
	if _, err := q.Approve(r.ID, r.Hash, Person{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty person Approve: %v", err)
	}
	// rejecting: another person no, an admin yes
	if _, err := q.Reject(r.ID, other, false, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("other person Reject: %v", err)
	}
	if _, err := q.Reject(r.ID, Person{}, true, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("admin flag without a person: %v", err)
	}
	if got, err := q.GetAny(r.ID); err != nil || got.ID != r.ID {
		t.Errorf("GetAny: %v", err)
	}
	got, err := q.Reject(r.ID, other, true, "admin says no")
	if err != nil || got.State != Rejected || got.DecidedByOID != "other" {
		t.Fatalf("admin Reject: %+v %v", got, err)
	}
}

func TestAddNeedsRequester(t *testing.T) {
	q, _ := newQ()
	if _, err := q.Add(req("")); err == nil {
		t.Fatal("request without requester accepted")
	}
}

func putReq(requester string) Request {
	r := req(requester)
	r.Steps = []Step{{Put: &PutFile{Source: "infra", Repo: "o/r", Commit: "c", Path: "a", Dest: "/x", NewSHA256: "h", NewSize: 3, Mode: "0644",
		Content: []byte("new"), OldText: "old", OldShown: true, SourceDescription: "d"}}}
	return r
}

// put_file content is held while the request can still run and dropped when
// it is final; snapshots do not share the step.
func TestPutContentLifetime(t *testing.T) {
	q, c := newQ()
	r, _ := q.Add(putReq("p"))
	got, _ := q.Get("p", r.ID)
	if string(got.Steps[0].Put.Content) != "new" || got.Steps[0].Put.OldText != "old" || got.Steps[0].Put.Released() {
		t.Fatal("content not held while pending")
	}
	got.Steps[0].Put.Dest = "/changed"
	if again, _ := q.Get("p", r.ID); again.Steps[0].Put.Dest != "/x" {
		t.Fatal("snapshot shares the put step")
	}
	run, _ := q.Approve(r.ID, r.Hash, P)
	q.Finish(r.ID, []StepResult{{OK: true}})
	if string(run.Steps[0].Put.Content) != "new" {
		t.Fatal("the executor's copy lost its content")
	}
	if done, _ := q.Get("p", r.ID); !done.Steps[0].Put.Released() || done.Steps[0].Put.OldText != "" || done.Steps[0].Put.NewSHA256 != "h" {
		t.Fatalf("content kept after finish: %+v", done.Steps[0].Put)
	}
	r2, _ := q.Add(putReq("p"))
	q.Reject(r2.ID, P, false, "no")
	if x, _ := q.Get("p", r2.ID); !x.Steps[0].Put.Released() {
		t.Fatal("content kept after reject")
	}
	r3, _ := q.Add(putReq("p"))
	c.add(31 * time.Minute)
	if x, _ := q.Get("p", r3.ID); x.State != Expired || !x.Steps[0].Put.Released() {
		t.Fatal("content kept after expiry")
	}
	// the hash ignores what is not serialized
	a, b := putReq("p"), putReq("p")
	b.Steps[0].Put.Content, b.Steps[0].Put.OldText = []byte("other"), "x"
	if Hash("box", a.Steps) != Hash("box", b.Steps) {
		t.Fatal("hash covers display fields")
	}
	b.Steps[0].Put.NewSHA256 = "other"
	if Hash("box", a.Steps) == Hash("box", b.Steps) {
		t.Fatal("hash ignores the content hash")
	}
}

// Watch: every change is reported – added, approved, a step result,
// finished, rejected, expired – with id, requester and state only, after the
// lock is released (a watcher may call the queue); stop ends the calls.
func TestWatch(t *testing.T) {
	q, c := newQ()
	var mu sync.Mutex
	var got []Change
	stop := q.Watch(func(ch Change) {
		q.List(ch.Requester) // not under the queue's lock: no deadlock
		mu.Lock()
		got = append(got, ch)
		mu.Unlock()
	})
	a, _ := q.Add(req("p"))
	q.Approve(a.ID, a.Hash, Person{OID: "p"})
	if err := q.Progress(a.ID, []StepResult{{OK: true, Output: "one"}}); err != nil {
		t.Fatal(err)
	}
	if r, _ := q.Get("p", a.ID); r.State != Running || len(r.Results) != 1 {
		t.Fatalf("progress not visible: %+v", r)
	}
	q.Finish(a.ID, []StepResult{{OK: true}})
	b, _ := q.Add(req("p"))
	q.Reject(b.ID, Person{OID: "admin"}, true, "no")
	x, _ := q.Add(req("o"))
	c.add(31 * time.Minute)
	q.Expire()
	if err := q.Progress(b.ID, nil); err == nil {
		t.Error("progress of a request that is not running")
	}
	want := []Change{{a.ID, "p", Pending}, {a.ID, "p", Running}, {a.ID, "p", Running}, {a.ID, "p", Done},
		{b.ID, "p", Pending}, {b.ID, "p", Rejected}, {x.ID, "o", Pending}, {x.ID, "o", Expired}}
	mu.Lock()
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, got[i], want[i])
		}
	}
	mu.Unlock()
	stop()
	q.Add(req("p"))
	mu.Lock()
	defer mu.Unlock()
	if len(got) != len(want) {
		t.Error("called after stop")
	}
}
