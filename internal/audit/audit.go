// Package audit records every gate event as one JSON line per event, in a
// file per day, and keeps the most recent events in memory for the UI.
//
// Everything recorded here has already been masked by the gate.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Event types.
const (
	TypeActivate = "activate" // a person activated their access with the OTP
	TypeLock     = "lock"     // a person locked their access (or an admin locked all)
	TypeRO       = "ro"
	TypeDenied   = "denied"
	TypeError    = "error"
	TypeLogin    = "ui_login"

	// The records of one write carry its id in Request and together are the
	// whole of it: what was asked for and why, who decided it, when and how,
	// and what every executed step answered.
	TypeRWRequest  = "rw_request"  // an agent submitted a write: the reason (Message) and the whole content (Steps)
	TypeRWDecision = "rw_decision" // a human approved / rejected it (code approved | rejected)
	TypeRWExpired  = "rw_expired"  // nobody decided it in time
	TypeRWResult   = "rw_result"   // one executed step, with its whole output (up to the gate's output limit)

	TypeAssignment = "assignment" // a role → target assignment changed (actor, target, old and new right)
	TypeTarget     = "target"     // a target defined in the UI was created, changed or removed (actor, operation, new definition)
	TypePolicy     = "policy"     // the policy (0006) changed: an item, an assignment, an import, a re-seal (actor, operation, old → new)

	TypePasskeyRegistered = "passkey_registered" // a person registered a passkey (label, short credential id, backup flags)
	TypePasskeyRemoved    = "passkey_removed"    // a passkey was removed (who removed whose)
	// TypeVault: the gate's own secret store changed hands (code enrolled |
	// granted | removed): a passkey was enrolled for unlocking, the store was
	// granted to a person's passkeys, a person was removed from it.
	TypeVault = "vault"

	TypeMint    = "mint"    // a new short-lived token was minted (once per token, never the token itself)
	TypeRunner  = "runner"  // a runner (0006 §7): pending, connected, disconnected, replaced, approved, dismissed
	TypeWarning = "warning" // something needs the operator's attention soon (e.g. a certificate about to expire)
)

type Event struct {
	Time time.Time `json:"time"`
	Type string    `json:"type"`
	// Principal is the Entra oid of the person who acted: the agent's user for
	// ro and rw_request, the decider for rw_decision, the requester (who is
	// also the approver) for rw_result and rw_expired, the signed-in person
	// for UI events.
	Principal     string `json:"principal,omitempty"`
	PrincipalName string `json:"principal_name,omitempty"` // display label
	Session       string `json:"session,omitempty"`        // MCP session
	Source        string `json:"source,omitempty"`         // remote address (MCP rejections without a person)
	Request       string `json:"request,omitempty"`        // rw request ID
	Step          int    `json:"step,omitempty"`           // rw_result: step number from 1
	Target        string `json:"target,omitempty"`
	// Via is the runner a call went through (0006 §7.3); empty for the
	// gate's own dial.
	Via     string `json:"via,omitempty"`
	Command string `json:"command,omitempty"` // ro_exec / rw exec: as requested by the agent
	Method  string `json:"method,omitempty"`  // ro_http / rw http
	Path    string `json:"path,omitempty"`
	// Rule and Match: on an http-rules target, the read rule that decided and
	// what the body named in its fields ("method=getX"), also of a refusal.
	Rule       string `json:"rule,omitempty"`
	Match      string `json:"match,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	Status     int    `json:"status,omitempty"`
	Code       string `json:"code,omitempty"`    // gate error code
	Message    string `json:"message,omitempty"` // error / denial reason
	Output     string `json:"output,omitempty"`  // beginning of the output
	Truncated  bool   `json:"truncated,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`

	// rw records.
	Kind      string `json:"kind,omitempty"`      // rw_request: ssh | http
	Hash      string `json:"hash,omitempty"`      // rw_request, rw_decision: the SHA-256 the approval is bound to (approval.Hash)
	Approval  string `json:"approval,omitempty"`  // rw_decision approved: ApprovalPasskey | ApprovalClick (Message has the details)
	Requester string `json:"requester,omitempty"` // rw_decision: oid of the person whose request it is (an administrator may reject others')
	Steps     []Step `json:"steps,omitempty"`     // rw_request: the whole content, masked

	// Set only in the copy sent to a remote sink without the content
	// (ForwardOptions.Content): the record had steps or output that were
	// left out, and the SHA-256 of its line in the local file.
	ContentOmitted bool   `json:"content_omitted,omitempty"`
	RecordSHA256   string `json:"record_sha256,omitempty"`
}

// How a write was approved (Event.Approval).
const (
	ApprovalPasskey = "passkey"
	ApprovalClick   = "click"
)

// Step is one step of an rw_request as submitted (masked): an ssh command
// (Exec, after the Prefix fixed by the rw filter PrefixFilter), an HTTP
// request, or a file to write.
type Step struct {
	Exec         string   `json:"exec,omitempty"`
	Prefix       string   `json:"prefix,omitempty"`
	PrefixFilter string   `json:"prefix_filter,omitempty"`
	HTTP         *HTTP    `json:"http,omitempty"`
	Put          *PutFile `json:"put_file,omitempty"`
}

type HTTP struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// PutFile is a put_file step: where the content came from, where it goes,
// what it replaces, and the new content itself.
type PutFile struct {
	Inline    bool   `json:"inline,omitempty"`
	Source    string `json:"source,omitempty"`
	Repo      string `json:"repo,omitempty"`
	Commit    string `json:"commit,omitempty"`
	Path      string `json:"path,omitempty"`
	Dest      string `json:"dest"`
	NewSHA256 string `json:"new_sha256"`
	NewSize   int    `json:"new_size"`
	Mode      string `json:"mode,omitempty"`
	OldExists bool   `json:"old_exists,omitempty"`
	OldSHA256 string `json:"old_sha256,omitempty"`
	OldSize   int    `json:"old_size,omitempty"`
	OldMode   string `json:"old_mode,omitempty"`
	OldOwner  string `json:"old_owner,omitempty"`
	Content   string `json:"content"`
}

// Brief is e as a list shows it: without the steps, with the beginning of
// the output only.
func (e Event) Brief() Event {
	e.Steps = nil
	if len(e.Output) > MaxOutput {
		e.Output, e.Truncated = cut(e.Output, MaxOutput), true
	}
	return e
}

// withoutContent is e without what a write sent and what a target answered:
// the copy for a remote sink that should not hold it. line is e's line in
// the local file.
func (e Event) withoutContent(line []byte) Event {
	if len(e.Steps) == 0 && e.Output == "" {
		return e
	}
	sum := sha256.Sum256(line)
	e.Steps, e.Output = nil, ""
	e.ContentOmitted, e.RecordSHA256 = true, hex.EncodeToString(sum[:])
	return e
}

// MaxOutput is how much output an audit record keeps, except an rw_result:
// that one keeps what the gate kept.
const MaxOutput = 4 << 10

// MaxRecord is the hard limit of one serialized record. The gate bounds the
// fields it writes already; this is the backstop for any writer: a larger
// record has its text fields cut (shorter and shorter until it fits) and is
// flagged Truncated.
const MaxRecord = 64 << 10

// MaxContentRecord is MaxRecord for the records that hold the whole of a
// write (rw_request, rw_result). The gate's own limits – 16 MiB for a call,
// 1 MiB of files – keep every such record below it, JSON escaping included,
// so none is cut in practice.
const MaxContentRecord = 64 << 20

// maxRecord is the hard limit of a record of type typ.
func maxRecord(typ string) int {
	if typ == TypeRWRequest || typ == TypeRWResult {
		return MaxContentRecord
	}
	return MaxRecord
}

// marshal serializes e within its limit and returns the event as written.
func marshal(e Event) ([]byte, Event, error) { return marshalWithin(e, maxRecord(e.Type)) }

// encode is json.Marshal without the HTML escaping, which would make a body
// of markup up to six times as long.
func encode(e Event) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte{'\n'}), nil
}

// marshalWithin serializes e in at most max bytes: if it is longer, its text
// fields are cut (shorter and shorter) and it is flagged Truncated. It
// returns the event as serialized.
func marshalWithin(e Event, max int) ([]byte, Event, error) {
	line, err := encode(e)
	if err != nil || len(line) <= max {
		return line, e, err
	}
	e.Truncated = true
	for limit := max / 16; ; limit /= 2 {
		for _, f := range []*string{&e.Principal, &e.PrincipalName, &e.Session, &e.Source, &e.Request, &e.Target,
			&e.Command, &e.Method, &e.Path, &e.Rule, &e.Match, &e.Code, &e.Message, &e.Output, &e.Kind, &e.Hash, &e.Requester} {
			*f = cut(*f, limit)
		}
		e.Steps = cutSteps(e.Steps, limit)
		if line, err = encode(e); err != nil || len(line) <= max || limit == 0 {
			return line, e, err
		}
	}
}

// cutSteps returns copies of steps with every text cut to n bytes (no steps
// at all for 0).
func cutSteps(steps []Step, n int) []Step {
	if n == 0 {
		return nil
	}
	steps = slices.Clone(steps)
	for i := range steps {
		s := &steps[i]
		s.Exec, s.Prefix = cut(s.Exec, n), cut(s.Prefix, n)
		if s.HTTP != nil {
			h := *s.HTTP
			h.Path, h.Body = cut(h.Path, n), cut(h.Body, n)
			h.Headers = make(map[string]string, len(s.HTTP.Headers))
			for k, v := range s.HTTP.Headers {
				h.Headers[cut(k, n)] = cut(v, n)
			}
			s.HTTP = &h
		}
		if s.Put != nil {
			p := *s.Put
			p.Content, p.Path, p.Dest = cut(p.Content, n), cut(p.Path, n), cut(p.Dest, n)
			s.Put = &p
		}
	}
	return steps
}

// cut shortens s to at most n bytes at a rune boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Recorder is what the gate needs; Log implements it, tests use fakes.
type Recorder interface {
	Record(Event)
}

// Log writes events to <dir>/<prefix>-YYYY-MM-DD.jsonl (prefix "audit" for the
// service) and keeps a ring buffer.
type Log struct {
	dir    string
	prefix string
	now    func() time.Time
	keep   int

	mu     sync.Mutex
	day    string
	file   *os.File
	recent []Event
	subs   map[chan Event]struct{}
	fwd    *Forwarder // optional remote sink (SetForwarder)

	observers    map[int]func(Event) // Observe
	nextObserver int
}

// SetForwarder makes every record written from now on also queued for f
// (nil stops forwarding). Records are queued after the local write, in file
// order; f never blocks Write.
func (l *Log) SetForwarder(f *Forwarder) {
	l.mu.Lock()
	l.fwd = f
	l.mu.Unlock()
}

// Open creates the directory if needed. keep is the size of the in-memory
// buffer of recent events (0 = 500).
func Open(dir string, keep int) (*Log, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit dir: %w", err)
	}
	if keep <= 0 {
		keep = 500
	}
	return &Log{dir: dir, prefix: "audit", now: time.Now, keep: keep, subs: map[chan Event]struct{}{}}, nil
}

// OpenNamed opens <dir>/<prefix>-YYYY-MM-DD.jsonl for a separate writer such
// as the CLI (prefix "audit-cli"), so that it never creates the service's
// daily file (which, created by another user, the service could not write).
// It does not create dir and opens today's file at once, so a missing or
// unwritable audit log is reported before anything is changed.
func OpenNamed(dir, prefix string) (*Log, error) {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("audit dir %s does not exist (it is created by the service)", dir)
	}
	l := &Log{dir: dir, prefix: prefix, now: time.Now, keep: 1, subs: map[chan Event]struct{}{}}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.rotate(l.now()); err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	return l, nil
}

// Record writes one event. Write errors are reported on stderr and never
// block the gate (the event stays in the in-memory buffer).
func (l *Log) Record(e Event) {
	if err := l.Write(e); err != nil {
		fmt.Fprintln(os.Stderr, "audit:", err)
	}
}

// Write is Record that returns the write error (for callers that must not
// proceed without an audit record, e.g. the CLI).
func (l *Log) Write(e Event) error {
	if e.Time.IsZero() {
		e.Time = l.now()
	}
	if e.Type != TypeRWResult && len(e.Output) > MaxOutput {
		e.Output, e.Truncated = e.Output[:MaxOutput], true
	}
	line, e, err := marshal(e) // e as written: possibly cut
	if err != nil {
		return err
	}

	brief := e.Brief() // in memory and for watchers: never the whole content
	l.mu.Lock()
	var observers []func(Event)
	for _, f := range l.observers {
		observers = append(observers, f)
	}
	defer func() {
		l.mu.Unlock()
		// after the lock: an observer never delays another writer's record
		for _, f := range observers {
			f(brief)
		}
	}()
	werr := l.rotate(e.Time)
	if werr == nil {
		_, werr = l.file.Write(append(line, '\n'))
	}
	// The local file is written first; forwarding only queues (never blocks)
	// and happens under l.mu, so the sink gets the records in file order.
	if l.fwd != nil {
		l.fwd.Enqueue(e, line)
	}
	l.recent = append(l.recent, brief)
	if len(l.recent) > l.keep {
		l.recent = l.recent[len(l.recent)-l.keep:]
	}
	for ch := range l.subs {
		select {
		case ch <- brief:
		default: // slow subscriber loses events, the file has them all
		}
	}
	return werr
}

func (l *Log) rotate(t time.Time) error {
	day := t.Format("2006-01-02")
	if l.file != nil && day == l.day {
		return nil
	}
	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
	f, err := os.OpenFile(filepath.Join(l.dir, l.prefix+"-"+day+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	l.file, l.day = f, day
	return nil
}

// Recent returns up to n most recent events, newest first (Brief: the whole
// content of a write is only in the files – History).
func (l *Log) Recent(n int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.recent) {
		n = len(l.recent)
	}
	out := make([]Event, 0, n)
	for i := len(l.recent) - 1; i >= len(l.recent)-n; i-- {
		out = append(out, l.recent[i])
	}
	return out
}

// History calls f with the records of every daily file in the log's
// directory – the service's and the CLI's (<prefix>-YYYY-MM-DD.jsonl) –
// newest first, until f returns false. It reads the files as they are on
// disk (what survives a restart); a line that does not decode (the end of a
// record being written right now) is skipped. Within a day the records of
// all writers are merged by time.
func (l *Log) History(f func(Event) bool) error { return l.HistoryOf("", f) }

// HistoryOf is History for the records whose line contains the text sub (as
// serialized; "": all). It saves decoding every other record; f still has to
// check the field it means.
func (l *Log) HistoryOf(sub string, f func(Event) bool) error {
	names, err := filepath.Glob(filepath.Join(l.dir, "*.jsonl"))
	if err != nil {
		return err
	}
	days := map[string][]string{}
	for _, n := range names {
		base := strings.TrimSuffix(filepath.Base(n), ".jsonl")
		if len(base) < 11 || base[len(base)-11] != '-' {
			continue
		}
		day := base[len(base)-10:]
		if _, err := time.Parse("2006-01-02", day); err != nil {
			continue
		}
		days[day] = append(days[day], n)
	}
	order := make([]string, 0, len(days))
	for d := range days {
		order = append(order, d)
	}
	slices.Sort(order)
	for i := len(order) - 1; i >= 0; i-- {
		var evs []Event
		for _, n := range days[order[i]] {
			b, err := os.ReadFile(n)
			if err != nil {
				return err
			}
			for _, line := range bytes.Split(b, []byte{'\n'}) {
				var e Event
				if len(line) == 0 || !bytes.Contains(line, []byte(sub)) || json.Unmarshal(line, &e) != nil {
					continue
				}
				evs = append(evs, e)
			}
		}
		// oldest first, stable: records of one writer keep their file order
		slices.SortStableFunc(evs, func(a, b Event) int { return a.Time.Compare(b.Time) })
		for j := len(evs) - 1; j >= 0; j-- {
			if !f(evs[j]) {
				return nil
			}
		}
	}
	return nil
}

// Subscribe returns a channel of new events; call the returned func to stop.
func (l *Log) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	l.mu.Lock()
	l.subs[ch] = struct{}{}
	l.mu.Unlock()
	return ch, func() {
		l.mu.Lock()
		delete(l.subs, ch)
		l.mu.Unlock()
	}
}

// Observe calls f with every event written from now on (as written: masked,
// Brief), after the write and outside the log's lock, possibly from
// several goroutines at once. Unlike Subscribe it loses nothing; f must not
// block (the UI's live updates only mark what changed). The returned func
// stops the calls.
func (l *Log) Observe(f func(Event)) (stop func()) {
	l.mu.Lock()
	if l.observers == nil {
		l.observers = map[int]func(Event){}
	}
	id := l.nextObserver
	l.nextObserver++
	l.observers[id] = f
	l.mu.Unlock()
	return func() {
		l.mu.Lock()
		delete(l.observers, id)
		l.mu.Unlock()
	}
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}
