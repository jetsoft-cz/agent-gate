package ui

// Requests from the audit log. The records of one write (rw_request,
// rw_decision or rw_expired, one rw_result per step) carry its id; History
// and a request's own page put them together again into one request, so what
// was asked for, why, who decided it, when and how, and what came back is one
// row – also for requests from before the gate's last restart, which the
// queue in memory no longer has. The events list then leaves those records
// out (groupedEvent) unless the raw records are asked for (?raw=1).

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// stateUndecided is a request of the log that has no decision and that the
// queue no longer has: the gate stopped while it was waiting (or it expired
// before expiry was recorded). Only the UI knows this state.
const stateUndecided = "undecided"

// histRequest is a request as History shows it.
type histRequest struct {
	*approval.Request
	FromLog bool // put together from the audit log
	Partial bool // its record is from before the log held the whole content
}

// groupedEvent reports whether e is a record of a write that the request
// lists show as part of its request. A rejection is left in the list when
// the request is – or may be, for records without the requester – somebody
// else's: the person who rejected it does not have it among their own.
func groupedEvent(e audit.Event, all bool) bool {
	if e.Request == "" {
		return false
	}
	switch e.Type {
	case audit.TypeRWRequest, audit.TypeRWExpired, audit.TypeRWResult:
		return true
	case audit.TypeRWDecision:
		return all || e.Code == "approved" || e.Requester == e.Principal
	}
	return false
}

// rwRecord is in the line of every record groupedEvent can mean.
const rwRecord = `"type":"rw_`

// loggedRequests reads the newest limit requests keep accepts from the audit
// files, newest first. The person's own only – everybody's for all. more:
// there are older ones; ok: there are files, and they could be read. sub
// narrows the lines read (audit.Log.HistoryOf).
func (s *Server) loggedRequests(ss *session, all bool, sub string, limit int, keep func(histRequest) bool) (out []histRequest, more, ok bool) {
	lf, isLog := s.events.(eventFiles)
	if !isLog {
		return nil, false, false
	}
	// newest first: everything that happened to a request comes before the
	// record of its submission
	later := map[string][]audit.Event{}
	err := lf.HistoryOf(sub, func(e audit.Event) bool {
		if e.Request == "" {
			return true
		}
		switch e.Type {
		case audit.TypeRWDecision, audit.TypeRWExpired, audit.TypeRWResult:
			later[e.Request] = append(later[e.Request], e)
		case audit.TypeRWRequest:
			evs := later[e.Request]
			delete(later, e.Request)
			if !all && e.Principal != ss.p.OID {
				return true
			}
			h := requestFromLog(e, evs)
			if !keep(h) {
				return true
			}
			if len(out) == limit {
				more = true
				return false
			}
			out = append(out, h)
		}
		return true
	})
	if err != nil {
		return nil, false, false
	}
	return out, more, true
}

// historyRequests is the request list of History: the audit log's, with the
// queue's own copy where that one knows better (a request that is running, or
// whose latest record is just being written). mem are the queue's requests
// the person may see. Without files it is the queue's finished ones.
func (s *Server) historyRequests(ss *session, all bool, mem []*approval.Request, limit int, terms []string) (out []histRequest, more, fromLog bool) {
	byID := map[string]*approval.Request{}
	for _, r := range mem {
		byID[r.ID] = r
	}
	match := func(r *approval.Request) bool { return len(terms) == 0 || matchAll(requestText(r), terms) }
	out, more, fromLog = s.loggedRequests(ss, all, rwRecord, limit, func(h histRequest) bool {
		m := byID[h.ID]
		if m == nil {
			return match(h.Request)
		}
		return m.State != approval.Pending && match(m)
	})
	seen := map[string]bool{}
	for i, h := range out {
		seen[h.ID] = true
		if m := byID[h.ID]; m != nil && !sameInLog(h, m) {
			out[i] = histRequest{Request: m}
		}
	}
	for _, m := range mem { // not in the log: no files, or a write error
		if m.State == approval.Pending || seen[m.ID] || !match(m) {
			continue
		}
		if more && len(out) > 0 && m.Created.Before(out[len(out)-1].Created) {
			continue // older than what is listed
		}
		out = append(out, histRequest{Request: m})
	}
	slices.SortStableFunc(out, func(a, b histRequest) int { return b.Created.Compare(a.Created) })
	if len(out) > limit {
		out, more = out[:limit], true
	}
	return out, more, fromLog
}

// sameInLog reports whether the log's copy h of the queue's request m is
// complete: it then has more than the queue (which drops the files of a
// finished request).
func sameInLog(h histRequest, m *approval.Request) bool {
	return m.Final() && h.State == m.State && !h.Partial
}

// findRequest returns a request for its own page: the queue's while it is
// not finished, otherwise the audit log's. A request the person may not see
// is not found, by the gate's own check (which audits it).
func (s *Server) findRequest(ss *session, id string) (histRequest, error) {
	admin := access.IsAdmin(ss.p)
	mem := s.gate.RWList(ss.p)
	if admin {
		if all, err := s.gate.RWListAll(ss.p); err == nil {
			mem = all
		}
	}
	var m *approval.Request
	for _, r := range mem {
		if r.ID == id {
			m = r
		}
	}
	if m == nil || m.Final() {
		found, _, _ := s.loggedRequests(ss, admin, id, 1, func(h histRequest) bool { return h.ID == id })
		if len(found) == 1 && (m == nil || sameInLog(found[0], m)) {
			return found[0], nil
		}
	}
	r, err := s.gate.RWGet(ss.p, id)
	return histRequest{Request: r}, err
}

// requestFromLog puts a request together from the record of its submission
// and the later ones (newest first).
func requestFromLog(e audit.Event, later []audit.Event) histRequest {
	r := &approval.Request{ID: e.Request, Requester: e.Principal, RequesterName: e.PrincipalName, Session: e.Session, Source: e.Source,
		Target: e.Target, Kind: e.Kind, Reason: e.Message, Hash: e.Hash, Created: e.Time, State: stateUndecided}
	h := histRequest{Request: r, FromLog: true, Partial: len(e.Steps) == 0}
	var results []audit.Event
	for i := len(later) - 1; i >= 0; i-- {
		switch d := later[i]; d.Type {
		case audit.TypeRWExpired:
			r.State, r.Expires = approval.Expired, d.Time
		case audit.TypeRWDecision:
			t := d.Time
			r.DecidedBy, r.DecidedByOID, r.DecidedAt = d.PrincipalName, d.Principal, &t
			if d.Code == "approved" {
				r.State, r.DecidedWith = approval.Running, d.Message
			} else {
				r.State, r.Note = approval.Rejected, d.Message
			}
		case audit.TypeRWResult:
			results = append(results, d)
			res := approval.StepResult{ExitCode: d.ExitCode, Status: d.Status, Output: d.Output, Truncated: d.Truncated, Error: d.Message, OK: d.Code == ""}
			if d.Code == gate.CodeOutcomeUnknown {
				res.Outcome = approval.OutcomeUnknown
			}
			r.Results = append(r.Results, res)
		}
	}
	complete := false
	if h.Partial {
		r.Steps, complete = stepsFromSummary(e.Command, results)
		r.Kind = "ssh"
		if len(r.Steps) > 0 && r.Steps[0].HTTP != nil {
			r.Kind = "http"
		}
	} else {
		r.Steps = stepsFromLog(e.Steps)
		complete = len(r.Results) >= len(r.Steps)
	}
	if r.State == approval.Running {
		// approved, and no longer in the queue: finished – or the gate
		// stopped while it ran, and the next step may have run
		r.State = approval.Unknown
		if complete {
			r.State = approval.Done
		}
		for _, res := range r.Results {
			if !res.OK && res.Outcome == "" {
				r.State = approval.Failed
			} else if !res.OK {
				r.State = approval.Unknown
			}
		}
	}
	return h
}

func stepsFromLog(steps []audit.Step) []approval.Step {
	out := make([]approval.Step, len(steps))
	for i, s := range steps {
		out[i] = approval.Step{Exec: s.Exec, Prefix: s.Prefix, PrefixFilter: s.PrefixFilter}
		if h := s.HTTP; h != nil {
			out[i].HTTP = &httpexec.Request{Method: h.Method, Path: h.Path, Headers: h.Headers, Body: h.Body}
		}
		if p := s.Put; p != nil {
			out[i].Put = &approval.PutFile{Inline: p.Inline, Source: p.Source, Repo: p.Repo, Commit: p.Commit, Path: p.Path, Dest: p.Dest,
				NewSHA256: p.NewSHA256, NewSize: p.NewSize, Mode: p.Mode, Content: []byte(p.Content),
				Old: approval.OldFile{Exists: p.OldExists, SHA256: p.OldSHA256, Size: p.OldSize, Mode: p.OldMode, Owner: p.OldOwner}}
		}
	}
	return out
}

var httpLine = regexp.MustCompile(`^([A-Z]+) (/\S*)$`)

// stepsFromSummary is what an older rw_request record – without the steps,
// only their summary, one after another – still says about them: the executed
// ones as their results name them, the rest of the summary as one more.
// complete: every step has a result.
func stepsFromSummary(summary string, results []audit.Event) (steps []approval.Step, complete bool) {
	add := func(text string) {
		if m := httpLine.FindStringSubmatch(text); m != nil {
			steps = append(steps, approval.Step{HTTP: &httpexec.Request{Method: m[1], Path: m[2]}})
			return
		}
		steps = append(steps, approval.Step{Exec: text})
	}
	var ran []string
	for _, e := range results {
		text := e.Command
		if e.Method != "" {
			text = e.Method + " " + e.Path
		}
		if text == "" { // not executed: its record names no command
			break
		}
		ran = append(ran, text)
	}
	joined := strings.Join(ran, "\n")
	rest, more := summary, len(ran) == 0
	if !more {
		rest, more = strings.CutPrefix(summary, joined+"\n")
	}
	for _, t := range ran {
		add(t)
	}
	if !more {
		return steps, true
	}
	lines := strings.Split(rest, "\n")
	if slices.ContainsFunc(lines, func(l string) bool { return !httpLine.MatchString(l) }) {
		lines = []string{rest} // commands may have several lines: not told apart
	}
	for _, l := range lines {
		add(l)
	}
	return steps, len(results) >= len(steps)
}

// histView is the card of a request that is not from the queue alone.
func (s *Server) histView(ss *session, h histRequest) rwView {
	v := s.view(ss, h.Request)
	v.Partial = h.Partial
	if h.FromLog {
		for i := range v.Steps {
			if p := v.Steps[i].Put; p != nil {
				p.FromLog = true
			}
		}
	}
	return v
}

// listClip is how much of one text (a step's content, an output) a card in a
// list shows; the request's own page always has all of it.
const listClip = 16 << 10

// clipLong shortens the long texts of a finished request's card in a list,
// each with a note that links to the whole.
func (v *rwView) clipLong() {
	whole := path("/rw/" + v.ID)
	short := func(s *string) string {
		if len(*s) <= listClip {
			return ""
		}
		*s = strings.ToValidUTF8((*s)[:listClip], "")
		return whole
	}
	for i := range v.Steps {
		st := &v.Steps[i]
		if st.Put != nil {
			if len(st.Text) > listClip { // a file: the diff and the content go together
				st.Put.Full, st.Put.Hunks, st.Put.FullOpen = st.Text, nil, true
				st.Whole = short(&st.Put.Full)
			}
		} else {
			st.Whole = short(&st.Text)
		}
		if st.Result != nil {
			st.Result.Whole = short(&st.Result.Output)
		}
	}
}

// resultText is what a step answered, for the search.
func resultText(res approval.StepResult) string {
	t := res.Output + "\n" + res.Error
	if res.ExitCode != nil {
		t += "\nexit " + strconv.Itoa(*res.ExitCode)
	}
	if res.Status != 0 {
		t += "\nhttp " + strconv.Itoa(res.Status)
	}
	return t
}
