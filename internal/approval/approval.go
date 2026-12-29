// Package approval is the queue of rw requests: an agent submits the verbatim
// content of a write, a human approves or rejects it in the UI, and an approved
// request is handed out for execution exactly once.
//
// A request belongs to the person (Entra oid) whose agent submitted it; the
// queue hands a request only to its requester, and only the requester can
// approve it (an administrator may see and reject any request through the
// explicit *Any / admin variants). The content of a request never changes
// after it is submitted; the approval is bound to its ID and to the SHA-256 of
// its canonical content. The queue lives in
// memory only – a restart drops pending requests (the audit log keeps them).
package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

// States of a request.
const (
	Pending  = "pending"  // waiting for a human
	Running  = "running"  // approved, being executed
	Done     = "done"     // every step succeeded
	Failed   = "failed"   // a step failed; later steps were not run
	Unknown  = "unknown"  // a step's result is unknown (connection lost after it was sent); later steps were not run
	Rejected = "rejected" // a human said no
	Expired  = "expired"  // nobody decided in time
)

// OutcomeUnknown is StepResult.Outcome of a step that was sent to the target
// but whose result did not arrive: it may have run.
const OutcomeUnknown = "unknown"

// Step is one write: an SSH command (sent as is) or an HTTP request.
//
// Prefix is set only by the gate, from the ssh_prefix of the rw filter that
// admitted an ssh step (never from the agent); what is sent to the target is
// Prefix + " " + Exec. It is part of the stored content and therefore of the
// hash, so the approval covers exactly the executed bytes; the MCP server
// clears it in the copy it returns to the agent. PrefixFilter names
// that filter, for display only (not hashed, not serialized).
//
// Put is a put_file step (ssh targets): the gate itself fetched a file from a
// git repository at an exact commit – or took the content sent inline in the
// request – and writes it to a path on the target.
type Step struct {
	Exec         string            `json:"exec,omitempty"`
	Prefix       string            `json:"prefix,omitempty"`
	PrefixFilter string            `json:"-"`
	HTTP         *httpexec.Request `json:"http,omitempty"`
	Put          *PutFile          `json:"put_file,omitempty"`
}

// PutFile is a put_file step. Its serialized (hashed) form pins what is
// written – source, repository, commit, path, the content's SHA-256 and size,
// the mode applied – and what it replaces (Old). The content itself and the
// display fields are not serialized: they never reach the agent (rw_request /
// rw_status return the request as JSON) and the hash covers the content
// through NewSHA256, which execution verifies against Content.
//
// An inline step (Inline true) carries its content in the request itself:
// Source, Repo, Commit and Path are empty, and Content is set by the caller
// at submission (the agent's bytes) instead of being fetched from git.
type PutFile struct {
	Inline    bool    `json:"inline,omitempty"`
	Source    string  `json:"source,omitempty"`
	Repo      string  `json:"repo,omitempty"`
	Commit    string  `json:"commit,omitempty"`
	Path      string  `json:"path,omitempty"`
	Dest      string  `json:"dest"`
	NewSHA256 string  `json:"new_sha256"`
	NewSize   int     `json:"new_size"`
	Mode      string  `json:"mode"` // applied to the written file: the existing file's mode, or put.mode for a new one
	Old       OldFile `json:"old"`

	// In memory only, with the request; dropped when the request is final.
	Content           []byte `json:"-"` // the bytes that will be written
	SourceDescription string `json:"-"` // for the approval page
	OldText           string `json:"-"` // the current file as text, masked ("" when not shown)
	OldShown          bool   `json:"-"` // OldText is the whole current file (text within the size cap)
	OldMasked         bool   `json:"-"` // masking changed OldText (the diff is approximate there)
}

// OldFile is the state of the destination when the request was submitted.
type OldFile struct {
	Exists bool   `json:"exists"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int    `json:"size,omitempty"`
	Mode   string `json:"mode,omitempty"`  // four octal digits
	Owner  string `json:"owner,omitempty"` // numeric "uid:gid"
}

// NewFile reports whether the step creates the file.
func (p *PutFile) NewFile() bool { return !p.Old.Exists }

// Released reports whether the content was dropped (the request is final).
// (The gate stores an empty file's content as an empty, non-nil slice.)
func (p *PutFile) Released() bool { return p.Content == nil }

// Command returns what an ssh step sends to the target: Exec, preceded by
// Prefix and one space when a prefix is set.
func (s Step) Command() string {
	if s.Prefix == "" {
		return s.Exec
	}
	return s.Prefix + " " + s.Exec
}

// StepResult is the outcome of one executed step (already masked).
type StepResult struct {
	ExitCode  *int   `json:"exit_code,omitempty"` // exec
	Status    int    `json:"status,omitempty"`    // http
	Output    string `json:"output"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
	OK        bool   `json:"ok"`
	// Outcome is OutcomeUnknown when the step was sent but its result did
	// not arrive (OK is false then, and Error says so); "" otherwise.
	Outcome string `json:"outcome,omitempty"`
}

// Request is a snapshot of a request; the queue hands out copies only.
type Request struct {
	ID            string       `json:"id"`
	Requester     string       `json:"requester"`      // Entra oid of the person whose agent submitted it
	RequesterName string       `json:"requester_name"` // display label
	Session       string       `json:"session,omitempty"`
	Source        string       `json:"source,omitempty"` // client address of the submission, single-user gates only (0008)
	Target        string       `json:"target"`
	Kind          string       `json:"kind"` // ssh | http
	Steps         []Step       `json:"steps"`
	Reason        string       `json:"reason"`
	Hash          string       `json:"hash"`
	State         string       `json:"state"`
	Created       time.Time    `json:"created"`
	Expires       time.Time    `json:"expires"`
	DecidedBy     string       `json:"decided_by,omitempty"` // display label
	DecidedByOID  string       `json:"decided_by_oid,omitempty"`
	DecidedAt     *time.Time   `json:"decided_at,omitempty"`
	DecidedWith   string       `json:"-"`              // how it was approved (passkey or click), for the UI and the audit log only
	Note          string       `json:"note,omitempty"` // rejection note
	Results       []StepResult `json:"results,omitempty"`
}

// Final reports whether the request can no longer change.
func (r *Request) Final() bool {
	return r.State == Done || r.State == Failed || r.State == Unknown || r.State == Rejected || r.State == Expired
}

var (
	ErrNotFound    = errors.New("no such request")
	ErrNotPending  = errors.New("request is no longer pending")
	ErrHash        = errors.New("request content does not match the approved hash")
	ErrQueueFull   = errors.New("too many pending requests for this person")
	ErrNotApproved = errors.New("request is not running")
)

// Hash is the SHA-256 of the canonical JSON of what gets executed.
func Hash(target string, steps []Step) string {
	b, _ := json.Marshal(struct {
		Target string `json:"target"`
		Steps  []Step `json:"steps"`
	}{target, steps})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type Queue struct {
	TTL        time.Duration // how long a request waits for a decision; 0 = 30 min
	MaxPending int           // per person; 0 = 20
	Keep       int           // finished requests kept in memory; 0 = 200

	now func() time.Time

	mu      sync.Mutex
	reqs    map[string]*Request
	order   []string // IDs, oldest first
	waiters map[string][]chan struct{}

	// watchers are told about every change (Watch); changes collects the
	// changes made under mu, delivered by unlock after mu is released.
	watchers  map[int]func(Change)
	nextWatch int
	changes   []Change
}

// Change says that a request was added or changed (state or results). It
// carries no content – only which request, whose, and its state now.
type Change struct {
	ID        string
	Requester string // oid of the requester
	State     string
}

func NewQueue() *Queue {
	return &Queue{now: time.Now, reqs: map[string]*Request{}, waiters: map[string][]chan struct{}{}, watchers: map[int]func(Change){}}
}

// Watch calls f after every change of a request: added, approved, rejected,
// expired, a step result stored, finished. f is called after the queue's lock
// is released, possibly from several goroutines at once; it must not block.
// The returned func stops the calls.
func (q *Queue) Watch(f func(Change)) (stop func()) {
	q.mu.Lock()
	id := q.nextWatch
	q.nextWatch++
	q.watchers[id] = f
	q.mu.Unlock()
	return func() {
		q.mu.Lock()
		delete(q.watchers, id)
		q.mu.Unlock()
	}
}

// changed notes a change for the watchers; caller holds q.mu.
func (q *Queue) changed(r *Request) {
	if len(q.watchers) > 0 {
		q.changes = append(q.changes, Change{ID: r.ID, Requester: r.Requester, State: r.State})
	}
}

// unlock releases q.mu and then tells the watchers about the changes made
// while it was held (never under the lock).
func (q *Queue) unlock() {
	changes := q.changes
	q.changes = nil
	var fs []func(Change)
	if len(changes) > 0 {
		for _, f := range q.watchers {
			fs = append(fs, f)
		}
	}
	q.mu.Unlock()
	for _, c := range changes {
		for _, f := range fs {
			f(c)
		}
	}
}

// Expire marks overdue pending requests as expired now (otherwise that
// happens at the next call that touches the queue), so watchers learn of it.
func (q *Queue) Expire() {
	q.mu.Lock()
	defer q.unlock()
	q.expire()
}

// Progress stores the results of the steps of a running request executed so
// far (the request stays running; Finish stores the final results).
func (q *Queue) Progress(id string, results []StepResult) error {
	q.mu.Lock()
	defer q.unlock()
	r := q.reqs[id]
	if r == nil {
		return ErrNotFound
	}
	if r.State != Running {
		return ErrNotApproved
	}
	r.Results = slices.Clone(results)
	q.changed(r)
	return nil
}

// Defaults of Queue.TTL and Queue.MaxPending.
const (
	DefaultTTL        = 30 * time.Minute
	DefaultMaxPending = 20
)

func (q *Queue) ttl() time.Duration {
	if q.TTL > 0 {
		return q.TTL
	}
	return DefaultTTL
}

// EffectiveTTL is how long a request waits for a decision.
func (q *Queue) EffectiveTTL() time.Duration { return q.ttl() }

// EffectiveMaxPending is how many pending requests a person may have at once.
func (q *Queue) EffectiveMaxPending() int {
	if q.MaxPending > 0 {
		return q.MaxPending
	}
	return DefaultMaxPending
}

func newID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func clone(r *Request) *Request {
	c := *r
	c.Steps = slices.Clone(r.Steps)
	for i, s := range c.Steps {
		if s.HTTP != nil {
			h := *s.HTTP
			if s.HTTP.Headers != nil {
				h.Headers = map[string]string{}
				for k, v := range s.HTTP.Headers {
					h.Headers[k] = v
				}
			}
			c.Steps[i].HTTP = &h
		}
		if s.Put != nil {
			p := *s.Put // Content is never modified in place, only dropped
			c.Steps[i].Put = &p
		}
	}
	c.Results = slices.Clone(r.Results)
	if r.DecidedAt != nil {
		t := *r.DecidedAt
		c.DecidedAt = &t
	}
	return &c
}

// expire marks overdue pending requests; caller holds q.mu.
func (q *Queue) expire() {
	now := q.now()
	for _, id := range q.order {
		r := q.reqs[id]
		if r.State == Pending && now.After(r.Expires) {
			r.State = Expired
			release(r)
			q.notify(id)
			q.changed(r)
		}
	}
}

// release drops what a final request holds in memory only (the content of
// put_file steps and the current file shown for review); caller holds q.mu.
// A running request keeps its content: the executor has its own copy.
func release(r *Request) {
	for i, s := range r.Steps {
		if s.Put != nil {
			p := *s.Put
			p.Content, p.OldText = nil, ""
			r.Steps[i].Put = &p
		}
	}
}

// prune drops the oldest finished requests above Keep; caller holds q.mu.
func (q *Queue) prune() {
	keep := q.Keep
	if keep <= 0 {
		keep = 200
	}
	finished := 0
	for _, id := range q.order {
		if q.reqs[id].Final() {
			finished++
		}
	}
	for i := 0; finished > keep && i < len(q.order); {
		id := q.order[i]
		if q.reqs[id].Final() {
			delete(q.reqs, id)
			q.order = slices.Delete(q.order, i, i+1)
			finished--
			continue
		}
		i++
	}
}

func (q *Queue) notify(id string) {
	for _, ch := range q.waiters[id] {
		close(ch)
	}
	delete(q.waiters, id)
}

// Person identifies who decides on a request.
type Person struct {
	OID  string
	Name string
	With string // Approve: how they approved, in words (Request.DecidedWith)
}

// Targets returns every target the request touches (today one per request;
// callers check rights on each of them, so a multi-target batch stays safe).
func (r *Request) Targets() []string { return []string{r.Target} }

// Add stores a new pending request of r.Requester (required). ID, hash, state
// and times are set here.
func (q *Queue) Add(r Request) (*Request, error) {
	if r.Requester == "" {
		return nil, errors.New("request without a requester")
	}
	q.mu.Lock()
	defer q.unlock()
	q.expire()
	max := q.EffectiveMaxPending()
	n := 0
	for _, x := range q.reqs {
		if x.Requester == r.Requester && x.State == Pending {
			n++
		}
	}
	if n >= max {
		return nil, ErrQueueFull
	}
	r.ID = newID()
	r.Hash = Hash(r.Target, r.Steps)
	r.State = Pending
	r.Created = q.now()
	r.Expires = r.Created.Add(q.ttl())
	r.DecidedBy, r.DecidedByOID, r.DecidedAt, r.Note, r.Results = "", "", nil, "", nil
	stored := clone(&r)
	q.reqs[r.ID] = stored
	q.order = append(q.order, r.ID)
	q.changed(stored)
	q.prune()
	return clone(stored), nil
}

// owned returns the request if requester owns it; caller holds q.mu. An empty
// requester owns nothing.
func (q *Queue) owned(requester, id string) *Request {
	r := q.reqs[id]
	if r == nil || requester == "" || r.Requester != requester {
		return nil
	}
	return r
}

// Get returns a request of requester; anybody else's request (and an empty
// requester) is reported as not found.
func (q *Queue) Get(requester, id string) (*Request, error) {
	q.mu.Lock()
	defer q.unlock()
	q.expire()
	r := q.owned(requester, id)
	if r == nil {
		return nil, ErrNotFound
	}
	return clone(r), nil
}

// GetAny returns any request – for administrators only; the caller decides.
func (q *Queue) GetAny(id string) (*Request, error) {
	q.mu.Lock()
	defer q.unlock()
	q.expire()
	r := q.reqs[id]
	if r == nil {
		return nil, ErrNotFound
	}
	return clone(r), nil
}

// List returns the requests of requester, pending first (oldest first), then
// the rest newest first. An empty requester gets nothing.
func (q *Queue) List(requester string) []*Request {
	if requester == "" {
		return nil
	}
	return q.list(func(r *Request) bool { return r.Requester == requester })
}

// ListAll returns every request (administrators only), ordered like List.
func (q *Queue) ListAll() []*Request {
	return q.list(func(*Request) bool { return true })
}

func (q *Queue) list(keep func(*Request) bool) []*Request {
	q.mu.Lock()
	defer q.unlock()
	q.expire()
	var pending, rest []*Request
	for _, id := range q.order {
		if !keep(q.reqs[id]) {
			continue
		}
		r := clone(q.reqs[id])
		if r.State == Pending {
			pending = append(pending, r)
		} else {
			rest = append(rest, r)
		}
	}
	slices.Reverse(rest)
	return append(pending, rest...)
}

// Approve moves a pending request with the given hash to running and returns
// it for execution. Only the requester can approve: for anybody else the
// request does not exist. It succeeds at most once per request.
func (q *Queue) Approve(id, hash string, by Person) (*Request, error) {
	q.mu.Lock()
	defer q.unlock()
	q.expire()
	r := q.owned(by.OID, id)
	if r == nil {
		return nil, ErrNotFound
	}
	if r.State != Pending {
		return nil, ErrNotPending
	}
	if hash != r.Hash || Hash(r.Target, r.Steps) != r.Hash {
		return nil, ErrHash
	}
	now := q.now()
	r.State, r.DecidedBy, r.DecidedByOID, r.DecidedAt, r.DecidedWith = Running, by.Name, by.OID, &now, by.With
	q.notify(id)
	q.changed(r)
	return clone(r), nil
}

// Reject closes a pending request. The requester can reject their own
// request; with admin set (the caller has checked the role) any request.
func (q *Queue) Reject(id string, by Person, admin bool, note string) (*Request, error) {
	q.mu.Lock()
	defer q.unlock()
	q.expire()
	r := q.owned(by.OID, id)
	if r == nil && admin && by.OID != "" {
		r = q.reqs[id]
	}
	if r == nil {
		return nil, ErrNotFound
	}
	if r.State != Pending {
		return nil, ErrNotPending
	}
	now := q.now()
	r.State, r.DecidedBy, r.DecidedByOID, r.DecidedAt, r.Note = Rejected, by.Name, by.OID, &now, note
	release(r)
	q.notify(id)
	q.changed(r)
	q.prune()
	return clone(r), nil
}

// Finish stores the results of a running request: Done if every step is OK,
// Failed otherwise.
func (q *Queue) Finish(id string, results []StepResult) (*Request, error) {
	q.mu.Lock()
	defer q.unlock()
	r := q.reqs[id]
	if r == nil {
		return nil, ErrNotFound
	}
	if r.State != Running {
		return nil, ErrNotApproved
	}
	r.Results = slices.Clone(results)
	r.State = Done
	if len(results) < len(r.Steps) {
		r.State = Failed
	}
	for _, res := range results {
		if !res.OK {
			r.State = Failed
			if res.Outcome == OutcomeUnknown {
				r.State = Unknown
			}
		}
	}
	release(r)
	q.notify(id)
	q.changed(r)
	q.prune()
	return clone(r), nil
}

// Wait blocks until a request of requester leaves the state it has now
// (pending or running), d passes or ctx ends, then returns its current
// snapshot. Anybody else's request is reported as not found.
func (q *Queue) Wait(ctx context.Context, requester, id string, d time.Duration) (*Request, error) {
	q.mu.Lock()
	q.expire()
	r := q.owned(requester, id)
	if r == nil {
		q.unlock()
		return nil, ErrNotFound
	}
	if r.Final() || d <= 0 {
		c := clone(r)
		q.unlock()
		return c, nil
	}
	ch := make(chan struct{})
	q.waiters[id] = append(q.waiters[id], ch)
	// a pending request may expire while we wait
	if r.State == Pending {
		if left := r.Expires.Sub(q.now()); left < d {
			d = left + time.Millisecond
		}
	}
	q.unlock()

	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	case <-ctx.Done():
	}
	q.mu.Lock()
	defer q.unlock()
	// drop our channel if nobody closed it
	ws := q.waiters[id]
	if i := slices.Index(ws, ch); i >= 0 {
		q.waiters[id] = slices.Delete(ws, i, i+1)
	}
	q.expire()
	r = q.reqs[id]
	if r == nil {
		return nil, ErrNotFound
	}
	return clone(r), nil
}
