package ui

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// rw requests: what the human sees is exactly what runs. The request content
// is never masked – a request containing its target's stored credential
// cannot be approved instead (the gate refuses it at approval, shown here
// without an approve button, and before every step) – so nothing the
// approver approves is hidden. Results are masked by the gate.

type resultView struct {
	OK        bool
	Unknown   bool // sent, but its result did not arrive (it may have run)
	Summary   string
	Output    string
	Error     string
	Truncated bool
	Whole     string // the page with the whole output, when Output is only its beginning (lists)
}

type stepView struct {
	N, Total     int
	HTTP         bool
	Prefix       string // fixed by policy (an rw filter's ssh_prefix), sent before Text
	PrefixFilter string // the filter that fixed it
	Text         string
	Lines        int      // lines of the block as shown (prefix included)
	Long         bool     // more than longLines: a scroll box with a note above it
	Put          *putView // a put_file step (Text is then its full new content)
	Result       *resultView
	Open         bool   // the card is shown expanded (its own page): disclosures open
	Whole        string // the page with the whole content, when Text is only its beginning (lists)
}

// longLines is the long-content rule of the approval card: a block of up to
// longLines lines is shown in full; a longer one in a scroll box about
// longLines lines high, with a note above it saying how many lines it has.
// Nothing is ever cut: the whole text is in the page either way.
const longLines = 15

// lineCount is the number of lines of s as a <pre> shows them.
func lineCount(s string) int { return strings.Count(s, "\n") + 1 }

type rwView struct {
	ID, Requester, Target, Kind, Session, Reason, Hash, State string
	Source                                                    string // the submitting client's address (single-user gates only, 0008)
	Created, Expires, DecidedBy, DecidedAt, Note              string
	CSRF                                                      string // of the viewing session, for the forms
	Detail                                                    bool   // shown on its own page (heading level, everything expanded)
	Open                                                      bool   // the details disclosure starts open (own page, history row)
	Own                                                       bool   // the viewer is the requester
	HasPut                                                    bool   // a step writes a file (put_file)
	When, WhenLabel                                           string // history: when it was decided / expired, and which
	FirstLine                                                 string // history: the first line of the first step (clipped)
	MoreLines, MoreSteps                                      int    // history: what the first line leaves out
	ReasonLine                                                string // history: the reason on one line (clipped)
	WhenBy                                                    string // history: who decided it, when not the requester
	DecidedWith                                               string // how it was approved
	Partial                                                   bool   // from an older audit record: headers, bodies and files are missing
	Pending, Running                                          bool
	CanApprove, CanReject                                     bool   // for the viewing person
	Blocked                                                   string // why the requester cannot approve now
	NeedsPasskey                                              bool   // Blocked because the person has no passkey (link to register)
	Passkey                                                   bool   // approving needs a passkey (the passkey form instead of the plain one)
	ReadOnly                                                  bool   // Blocked because the requester is unlocked read-only (offer the unlock for writing)
	NeedsOTP                                                  bool   // approving also takes an OTP of the gate's Passbolt account (0007)
	Filters                                                   []string
	Steps                                                     []stepView
	ResultCount                                               int // steps with a result (live updates)
}

func stepText(s approval.Step) string {
	if s.Put != nil {
		return string(s.Put.Content)
	}
	if s.HTTP == nil {
		return s.Exec
	}
	var b strings.Builder
	b.WriteString(s.HTTP.Method + " " + s.HTTP.Path)
	keys := make([]string, 0, len(s.HTTP.Headers))
	for k := range s.HTTP.Headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		b.WriteString("\n" + k + ": " + s.HTTP.Headers[k])
	}
	if s.HTTP.Body != "" {
		b.WriteString("\n\n" + s.HTTP.Body)
	}
	return b.String()
}

func (s *Server) view(ss *session, r *approval.Request) rwView {
	v := rwView{
		ID: r.ID, Requester: r.RequesterName, Target: r.Target, Kind: r.Kind, Session: r.Session, Source: r.Source, CSRF: ss.csrf,
		Reason: r.Reason, Hash: r.Hash, State: r.State, Note: r.Note, DecidedBy: r.DecidedBy, DecidedWith: r.DecidedWith,
		Created: ts(r.Created), Expires: ts(r.Expires),
		Pending: r.State == approval.Pending, Running: r.State == approval.Running,
	}
	v.Own = r.Requester == ss.p.OID
	if v.Pending {
		v.CanReject = v.Own || access.IsAdmin(ss.p)
		if v.Own {
			if err := s.gate.MayApprove(ss.p, r); err != nil {
				v.Blocked = errMsg(err)
				v.ReadOnly = errors.Is(err, gate.ErrReadOnly)
			} else if need, err := s.gate.PasskeyNeeded(ss.p, r); err != nil {
				v.Blocked = errMsg(err)
				var ge *gate.Error
				v.NeedsPasskey = errors.As(err, &ge) && ge.Code == gate.CodePasskeyRequired
			} else {
				v.CanApprove, v.Passkey = true, need
				v.NeedsOTP = need && s.gate.ApprovalNeedsOTP(ss.p, r)
			}
		}
	}
	v.DecidedAt = ts(r.DecidedAt)
	for i, st := range r.Steps {
		sv := stepView{N: i + 1, Total: len(r.Steps), HTTP: st.HTTP != nil, Text: stepText(st), Prefix: st.Prefix, PrefixFilter: st.PrefixFilter}
		shown := sv.Text
		if sv.Prefix != "" {
			shown = sv.Prefix + " " + shown
		}
		sv.Lines = lineCount(shown)
		sv.Long = sv.Lines > longLines
		if st.Put != nil {
			sv.Put = putStepView(st.Put, s.gate.Mask)
			v.HasPut = true
		}
		if st.PrefixFilter != "" && !slices.Contains(v.Filters, st.PrefixFilter) {
			v.Filters = append(v.Filters, st.PrefixFilter)
		}
		if i < len(r.Results) {
			res := r.Results[i]
			rv := &resultView{OK: res.OK, Unknown: res.Outcome == approval.OutcomeUnknown, Output: res.Output, Error: res.Error, Truncated: res.Truncated}
			switch {
			case res.ExitCode != nil:
				rv.Summary = fmt.Sprintf("exit %d", *res.ExitCode)
			case res.Status != 0:
				rv.Summary = fmt.Sprintf("HTTP %d", res.Status)
			}
			sv.Result = rv
		}
		if sv.Result != nil {
			v.ResultCount++
		}
		v.Steps = append(v.Steps, sv)
	}
	v.history(r)
	return v
}

// historyClip bounds the first line shown in a history row (runes).
const historyClip = 160

// history fills the fields of the row in "recent requests". That is a
// history list, not an approval surface, so the content may be shortened
// there – always with an explicit marker of what was left out; the row's
// disclosure holds the full card.
func (v *rwView) history(r *approval.Request) {
	switch {
	case r.State == approval.Expired:
		v.When, v.WhenLabel = ts(r.Expires), "expired"
	case r.DecidedAt != nil && r.State == approval.Rejected:
		v.When, v.WhenLabel = ts(r.DecidedAt), "rejected"
	case r.DecidedAt != nil:
		v.When, v.WhenLabel = ts(r.DecidedAt), "approved"
	default:
		v.When, v.WhenLabel = ts(r.Created), "created"
	}
	if r.DecidedAt != nil && r.DecidedByOID != r.Requester && r.DecidedByOID != "" {
		v.WhenBy = r.DecidedBy
	}
	v.ReasonLine = clip(historyClip, strings.Join(strings.Fields(r.Reason), " "))
	if len(r.Steps) == 0 {
		return
	}
	v.MoreSteps = len(r.Steps) - 1
	first := stepText(r.Steps[0])
	if pf := r.Steps[0].Put; pf != nil {
		first = "put_file → " + pf.Dest
	}
	line, rest, cut := strings.Cut(first, "\n")
	if cut {
		v.MoreLines = lineCount(rest)
	}
	v.FirstLine = clip(historyClip, line)
}

var idPattern = regexp.MustCompile(`^[0-9a-f]{24}$`)

func (s *Server) rwDetail(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		errorPage(w, http.StatusNotFound, "no such request")
		return
	}
	since := s.live.cursor(ss.p) // before the data (live.go)
	// only the person's own requests (any for an admin), also from the audit
	// log; anything else is "not found"
	req, err := s.findRequest(ss, id)
	if err != nil {
		errorPage(w, http.StatusNotFound, "no such request")
		return
	}
	v := s.histView(ss, req)
	v.Detail, v.Open = true, true
	for i := range v.Steps {
		v.Steps[i].Open = true
	}
	d := struct {
		header
		R rwView
	}{s.liveHeader(r, ss, "Write request", "", "request"), v}
	d.LiveSince = since
	// while it runs: without JavaScript the page reloads itself every 2 s
	// (<noscript> refresh); with JavaScript it updates live
	d.NoJSRefresh = req.State == approval.Running
	render(w, r, detailPage, d, detailRegions)
}

func (s *Server) rwApprove(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	// every finish attempt takes the approval ceremony out of the session,
	// whatever happens next (one use)
	c := s.takeApproval(ss)
	// where a target requires the passkey, the gate refuses an approval
	// without its response (passkey_required); elsewhere the plain form is
	// enough
	var proof *gate.PasskeyProof
	if resp := r.PostFormValue("passkey"); resp != "" {
		proof = &gate.PasskeyProof{Response: []byte(resp), PRF: r.PostFormValue("prf"), OTP: strings.TrimSpace(r.PostFormValue("otp"))}
		if c != nil {
			proof.Pending = c.pending // the gate checks it is bound to this request
		}
	}
	_, err := s.gate.ApproveWithPasskey(r.Context(), ss.p, id, r.PostFormValue("hash"), proof)
	if err != nil {
		s.setFlash(ss, toneDanger, "not approved: "+errMsg(err))
	} else {
		s.setFlash(ss, toneSuccess, "approved – running")
	}
	http.Redirect(w, r, decisionBack(r, id), http.StatusSeeOther)
}

// decisionBack is where an approve or reject returns to: the dashboard when
// the card was on it (form field back=dash – a fixed value, never a URL, so
// nothing can redirect elsewhere), otherwise the request's own page.
func decisionBack(r *http.Request, id string) string {
	if r.PostFormValue("back") == "dash" {
		return path("/")
	}
	return path("/rw/" + id)
}

func (s *Server) rwReject(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if err := s.gate.Reject(r.Context(), ss.p, id, r.PostFormValue("note")); err != nil {
		s.setFlash(ss, toneDanger, "not rejected: "+errMsg(err))
	} else {
		s.setFlash(ss, toneSuccess, "rejected")
	}
	http.Redirect(w, r, decisionBack(r, id), http.StatusSeeOther)
}

// rwLists splits requests for a page: every pending one in full, the most
// recent others (at most max) as a history.
func (s *Server) rwLists(ss *session, reqs []*approval.Request, max int) (pending, history []rwView) {
	for _, r := range reqs {
		switch {
		case r.State == approval.Pending:
			pending = append(pending, s.view(ss, r))
		case len(history) < max:
			v := s.view(ss, r)
			v.Open = true // inside the row's own disclosure: the whole card at once
			v.clipLong()
			history = append(history, v)
		}
	}
	return
}
