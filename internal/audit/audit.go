// Package audit records every gate event as one JSON line per event, in a
// file per day, and keeps the most recent events in memory for the UI.
//
// Everything recorded here has already been masked by the gate.
package audit

import (
	"bytes"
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

	TypeRWRequest  = "rw_request"  // an agent submitted a write
	TypeRWDecision = "rw_decision" // a human approved / rejected it (code approved | rejected)
	TypeRWResult   = "rw_result"   // one executed step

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
	// also the approver) for rw_result, the signed-in person for UI events.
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
}

// MaxOutput is how much output an audit record keeps.
const MaxOutput = 4 << 10

// MaxRecord is the hard limit of one serialized record. The gate bounds the
// fields it writes already; this is the backstop for any writer: a larger
// record has its text fields cut (shorter and shorter until it fits) and is
// flagged Truncated.
const MaxRecord = 64 << 10

// marshal serializes e within MaxRecord and returns the event as written.
func marshal(e Event) ([]byte, Event, error) { return marshalWithin(e, MaxRecord) }

// marshalWithin serializes e in at most max bytes: if it is longer, its text
// fields are cut (shorter and shorter) and it is flagged Truncated. It
// returns the event as serialized.
func marshalWithin(e Event, max int) ([]byte, Event, error) {
	line, err := json.Marshal(e)
	if err != nil || len(line) <= max {
		return line, e, err
	}
	e.Truncated = true
	for limit := max / 16; ; limit /= 2 {
		for _, f := range []*string{&e.Principal, &e.PrincipalName, &e.Session, &e.Source, &e.Request, &e.Target,
			&e.Command, &e.Method, &e.Path, &e.Rule, &e.Match, &e.Code, &e.Message, &e.Output} {
			*f = cut(*f, limit)
		}
		if line, err = json.Marshal(e); err != nil || len(line) <= max || limit == 0 {
			return line, e, err
		}
	}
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
	if len(e.Output) > MaxOutput {
		e.Output, e.Truncated = e.Output[:MaxOutput], true
	}
	line, e, err := marshal(e) // e as written: possibly cut
	if err != nil {
		return err
	}

	l.mu.Lock()
	var observers []func(Event)
	for _, f := range l.observers {
		observers = append(observers, f)
	}
	defer func() {
		l.mu.Unlock()
		// after the lock: an observer never delays another writer's record
		for _, f := range observers {
			f(e)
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
	l.recent = append(l.recent, e)
	if len(l.recent) > l.keep {
		l.recent = l.recent[len(l.recent)-l.keep:]
	}
	for ch := range l.subs {
		select {
		case ch <- e:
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

// Recent returns up to n most recent events, newest first.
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
func (l *Log) History(f func(Event) bool) error {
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
				if len(line) == 0 || json.Unmarshal(line, &e) != nil {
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
// possibly cut), after the write and outside the log's lock, possibly from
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
