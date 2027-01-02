package gate

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshexec"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// Limits of an rw request.
const (
	MaxSteps      = 20
	MaxCommandLen = 16 << 10
	MaxBodyLen    = 256 << 10
	MaxReasonLen  = 2000
	MaxWait       = 50 * time.Second // rw_status long poll (below common MCP client timeouts)

	// Limits of HTTP input, in ro and rw alike.
	MaxPathLen    = MaxCommandLen
	MaxMethodLen  = 16
	MaxHeaders    = 32
	MaxHeaderName = 256
	MaxHeaderLen  = 8 << 10
)

// checkHTTPSizes bounds an HTTP request from a caller before anything else
// looks at it (ro_http and rw http steps).
func checkHTTPSizes(method, path, body string, headers map[string]string) error {
	switch {
	case len(method) > MaxMethodLen:
		return errors.New("method is too long")
	case len(path) > MaxPathLen:
		return fmt.Errorf("path is longer than %d bytes", MaxPathLen)
	case len(body) > MaxBodyLen:
		return fmt.Errorf("body is longer than %d bytes", MaxBodyLen)
	case len(headers) > MaxHeaders:
		return fmt.Errorf("more than %d headers", MaxHeaders)
	}
	for k, v := range headers {
		if len(k) > MaxHeaderName || len(v) > MaxHeaderLen {
			return fmt.Errorf("a header name is longer than %d bytes or a value longer than %d bytes", MaxHeaderName, MaxHeaderLen)
		}
	}
	return nil
}

func errNoRequest(id string) *Error { return errf(CodeNotFound, "no rw request %q", Clip(id)) }

// Secrets in requests. Submitting never looks at secret values: a check at
// submission would be an oracle – an agent could test thousands of candidate
// values per call against every secret in memory. The check runs only where
// a human or an approved request is involved: when the requester's UI
// decides whether to offer approval (MayApprove) and before every executed
// step. It compares the request with the credentials of the request's own
// target only (its ro and rw credential values and the password part of a
// "user:password" value), and only values of at least minSecretMatch bytes –
// shorter credentials are not matched (a known limitation).
//
// errSecretInRequest is shown only to the human in the UI; the agent sees the
// request stay pending until the human rejects it or it expires. At execution
// (possible only if credentials changed after approval) the agent gets
// errRefusedByPolicy. Neither says which secret matched.
var (
	errSecretInRequest = &Error{Code: CodeDenied, Msg: "this request contains a value matching the target's stored credential and cannot be approved – reject it"}
	errRefusedByPolicy = &Error{Code: CodeDenied, Msg: "refused by policy"}
)

// minSecretMatch is the shortest credential value (or password part) that
// the request check matches.
const minSecretMatch = 8

// requestTexts is every piece of an rw request the approver reads.
func requestTexts(steps []approval.Step, reason string) []string {
	out := []string{reason}
	for _, s := range steps {
		out = append(out, s.Prefix, s.Exec)
		if pf := s.Put; pf != nil {
			// the new content (from git) is what would be written; the old
			// content on the target is not part of the request
			out = append(out, pf.Source, pf.Path, pf.Dest, string(pf.Content))
		}
		if h := s.HTTP; h != nil {
			out = append(out, h.Method, h.Path, h.Body)
			for k, v := range h.Headers {
				out = append(out, k, v)
			}
		}
	}
	return out
}

// RWRequest validates and queues a write of person p. Nothing is executed
// until p approves it in the UI. p needs rw on the target; an activation is
// not needed to submit (it is needed to approve).
func (g *Gate) RWRequest(ctx context.Context, p access.Principal, targetName string, steps []approval.Step, reason string) (*approval.Request, error) {
	r, err := g.rwRequest(ctx, p, targetName, steps, reason)
	e := audit.Event{Type: audit.TypeRWRequest, Target: targetName, Command: g.mask(summary(steps)), Message: g.mask(reason)}
	if r != nil {
		e.Request = r.ID
		e.Command = g.mask(summary(r.Steps)) // as stored (canonical under an rw filter)
		e.Kind, e.Hash, e.Steps = r.Kind, r.Hash, g.auditSteps(r.Steps)
	}
	if err != nil {
		var ge *Error
		e.Type = audit.TypeError
		if errors.As(err, &ge) {
			e.Code, e.Message = ge.Code, ge.Msg
			if refusal(ge.Code) {
				e.Type = audit.TypeDenied
			}
		} else {
			e.Message = err.Error()
		}
	}
	g.record(ctx, p, e)
	return r, err
}

func (g *Gate) rwRequest(ctx context.Context, p access.Principal, targetName string, steps []approval.Step, reason string) (*approval.Request, error) {
	// the checks are made for the target's definition of this revision; the
	// lock is not held across preparePuts (network), the revision is
	// checked again under it before queuing – a change rejects the pending
	// requests on its target (targets.go), so none may slip in after it
	g.defMu.RLock()
	revs := g.revisionsLocked([]string{targetName})
	t, clean, reason, err := g.checkRW(p, targetName, steps, reason)
	g.defMu.RUnlock()
	if err != nil {
		return nil, err
	}
	// put_file: the gate fetches the content and reads the destination now,
	// so that the human reviews (and the hash pins) exactly those bytes
	if err := g.preparePuts(ctx, p, targetName, clean); err != nil {
		return nil, err
	}
	g.defMu.RLock()
	defer g.defMu.RUnlock()
	if err := g.sameRevisionsLocked(revs); err != nil {
		return nil, errf(CodeConflict, "the definition of target %q was changed while the request was prepared – submit it again", targetName)
	}
	r, err := g.Queue.Add(approval.Request{
		Requester: p.OID, RequesterName: p.Name, Session: CallerFrom(ctx).Session, Source: CallerFrom(ctx).Source,
		Target: targetName, Kind: t.Kind, Steps: clean, Reason: reason,
	})
	if errors.Is(err, approval.ErrQueueFull) {
		return nil, errf(CodeQueueFull, "you have %d pending rw requests, the most allowed. Ask the user to approve or reject them (unanswered ones expire after %s), then submit again – do not resubmit duplicates", g.Queue.EffectiveMaxPending(), g.Queue.EffectiveTTL()).see("writing")
	}
	return r, err
}

// checkRW is everything rwRequest checks before queuing: authorization, the
// reason, every step and the rw filters. It returns the target, the steps as
// they would be stored (canonical under a filter) and the trimmed reason.
// It touches no credential (the examples of the target sheets are checked
// with it).
func (g *Gate) checkRW(p access.Principal, targetName string, steps []approval.Step, reason string) (config.Target, []approval.Step, string, error) {
	t, err := g.authorize(p, targetName, access.RW)
	if err != nil {
		return t, nil, "", err
	}
	if t.RW == nil { // the decider caps rw on such targets; defence in depth
		return t, nil, "", errf(CodeForbidden, "target %q has no rw access", targetName)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > MaxReasonLen {
		return t, nil, "", errf(CodeBadRequest, "reason is required (up to %d bytes): say for the user what the write does and why", MaxReasonLen).see("writing")
	}
	if err := checkText("reason", reason, true); err != nil {
		return t, nil, "", errf(CodeBadRequest, "%v", err).see("writing")
	}
	if len(steps) == 0 || len(steps) > MaxSteps {
		return t, nil, "", errf(CodeBadRequest, "a request has 1 to %d steps", MaxSteps).see("limits")
	}
	bad := func(format string, a ...any) (config.Target, []approval.Step, string, error) {
		return t, nil, "", errf(CodeBadRequest, format, a...).see("writing")
	}
	clean := make([]approval.Step, len(steps))
	for i, s := range steps {
		n := i + 1
		switch t.Kind {
		case "ssh":
			if s.HTTP != nil {
				return bad("step %d: target %q is an ssh target – use exec or put_file steps", n, targetName)
			}
			if s.Put != nil {
				if s.Exec != "" || s.Prefix != "" {
					return bad("step %d: a step is either exec or put_file, not both", n)
				}
				pf, err := g.checkPutStep(p, n, targetName, t, *s.Put)
				if err != nil {
					return t, nil, "", err
				}
				for _, prev := range clean[:i] {
					if prev.Put != nil && prev.Put.Dest == pf.Dest {
						return bad("step %d: dest %q is written by an earlier step of this request – one put_file step per file", n, pf.Dest)
					}
				}
				clean[i] = approval.Step{Put: pf}
				continue
			}
			if err := checkCommand(s.Exec); err != nil {
				return bad("step %d: %v", n, err)
			}
			clean[i] = approval.Step{Exec: s.Exec}
		case "http":
			if s.Put != nil {
				return bad("step %d: put_file writes files on ssh targets; target %q is an http target – use http steps", n, targetName)
			}
			if s.HTTP == nil || s.Exec != "" {
				return bad("step %d: target %q is an http target – use http steps", n, targetName)
			}
			h := *s.HTTP
			if err := checkHTTPSizes(h.Method, h.Path, h.Body, h.Headers); err != nil {
				return bad("step %d: %v", n, err)
			}
			if err := httpexec.CheckMethod(h.Method); err != nil {
				return bad("step %d: %v", n, err)
			}
			h.Method = strings.ToUpper(h.Method)
			if err := checkText("path", h.Path, false); err != nil {
				return bad("step %d: %v", n, err)
			}
			if _, err := httpexec.ResolvePath(t.BaseURL, h.Path); err != nil {
				return bad("step %d: %v", n, err)
			}
			if err := httpexec.CheckHeaders(h.Headers); err != nil {
				return bad("step %d: %v", n, err)
			}
			for k, v := range h.Headers {
				if err := checkText("header name", k, false); err != nil {
					return bad("step %d: %v", n, err)
				}
				if err := checkText("header "+k, v, false); err != nil {
					return bad("step %d: %v", n, err)
				}
			}
			if err := checkText("body", h.Body, true); err != nil {
				return bad("step %d: %v", n, err)
			}
			if strings.HasPrefix(t.RW.Auth, "header:") {
				for k := range h.Headers {
					if strings.EqualFold(k, strings.TrimPrefix(t.RW.Auth, "header:")) {
						return bad("step %d: header %q carries the credential", n, k)
					}
				}
			}
			if len(h.Body) > MaxBodyLen {
				return bad("step %d: body is longer than %d bytes", n, MaxBodyLen)
			}
			clean[i] = approval.Step{HTTP: &h}
		default: // the config allows only ssh and http; defence in depth
			return bad("step %d: target %q has a kind rw requests do not support", n, targetName)
		}
	}
	// rw filters of the person's roles: every step must satisfy one; under a
	// filter the steps are stored in canonical form (rwfilter.go).
	clean, err = g.applyFilters(p, targetName, t, clean, true, 1)
	if err != nil {
		return t, nil, "", err
	}
	return t, clean, reason, nil
}

// checkCommand allows any shell text the target will interpret, but only
// printable characters, tabs and newlines – what the UI shows is what runs.
func checkCommand(c string) error {
	if strings.TrimSpace(c) == "" {
		return errors.New("exec must not be empty")
	}
	if len(c) > MaxCommandLen {
		return fmt.Errorf("exec is longer than %d bytes", MaxCommandLen)
	}
	return checkText("exec", c, true)
}

// checkText is the one character check of everything an approver reads in an
// rw request (exec, reason, HTTP path and query, header names and values,
// body), so that what is shown is what is executed: valid UTF-8, and only
// printable characters (letters, marks, numbers, punctuation, symbols, the
// ASCII space) plus tab, and newline where multiline is set. This rejects
// control characters (Cc, including CR and C1 controls), format characters
// (Cf: bidirectional overrides, zero-width characters, BOM, tags), surrogates
// (Cs), private use (Co), unassigned code points (Cn), the line and paragraph
// separators U+2028/U+2029 and non-ASCII spaces such as no-break space.
// Binary content cannot be submitted.
//
// Printable is not the same as visible, so additionally refused: code points
// with the Unicode property Default_Ignorable_Code_Point (variation
// selectors, fillers, invisible operators, …; this also refuses emoji ZWJ
// sequences, which need U+200D), the blank Braille pattern U+2800, more than
// maxCombining combining marks (Mn, Mc, Me) in a row, and a combining mark at
// the start of the field or of a line (nothing to combine with).
func checkText(field, s string, multiline bool) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8 – rw requests carry text only, binary content is not supported", field)
	}
	marks, lineStart := 0, true
	for _, r := range s {
		isMark := unicode.In(r, unicode.Mn, unicode.Mc, unicode.Me)
		switch {
		case r == '\t' || (multiline && r == '\n'):
		case !unicode.IsPrint(r) || unicode.Is(defaultIgnorable, r) || r == 0x2800:
			return fmt.Errorf("%s contains an invisible or formatting character %U – invisible or formatting characters are not allowed (the approver could not see them); use an escape sequence the target understands (e.g. in JSON), binary content is not supported", field, r)
		case isMark && lineStart:
			return fmt.Errorf("%s has a combining mark %U at the start of the field or of a line", field, r)
		case isMark && marks >= maxCombining:
			return fmt.Errorf("%s has more than %d combining marks in a row", field, maxCombining)
		}
		if isMark {
			marks++
		} else {
			marks = 0
		}
		lineStart = r == '\n'
	}
	return nil
}

// maxCombining is how many combining marks may follow one base character
// (enough for any language, too few to stack marks over other text).
const maxCombining = 3

// MaxCombining is maxCombining, for the help.
const MaxCombining = maxCombining

// defaultIgnorable is the Unicode property Default_Ignorable_Code_Point, from
// DerivedCoreProperties.txt of Unicode 16.0 (the standard library has no
// table for it). Many of these are also caught by !unicode.IsPrint; the rest
// are letters or marks that render as nothing (fillers, variation selectors).
var defaultIgnorable = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x00ad, Hi: 0x00ad, Stride: 1},
		{Lo: 0x034f, Hi: 0x034f, Stride: 1},
		{Lo: 0x061c, Hi: 0x061c, Stride: 1},
		{Lo: 0x115f, Hi: 0x1160, Stride: 1},
		{Lo: 0x17b4, Hi: 0x17b5, Stride: 1},
		{Lo: 0x180b, Hi: 0x180f, Stride: 1},
		{Lo: 0x200b, Hi: 0x200f, Stride: 1},
		{Lo: 0x202a, Hi: 0x202e, Stride: 1},
		{Lo: 0x2060, Hi: 0x206f, Stride: 1},
		{Lo: 0x3164, Hi: 0x3164, Stride: 1},
		{Lo: 0xfe00, Hi: 0xfe0f, Stride: 1},
		{Lo: 0xfeff, Hi: 0xfeff, Stride: 1},
		{Lo: 0xffa0, Hi: 0xffa0, Stride: 1},
		{Lo: 0xfff0, Hi: 0xfff8, Stride: 1},
	},
	R32: []unicode.Range32{
		{Lo: 0x1bca0, Hi: 0x1bca3, Stride: 1},
		{Lo: 0x1d173, Hi: 0x1d17a, Stride: 1},
		{Lo: 0xe0000, Hi: 0xe0fff, Stride: 1},
	},
	LatinOffset: 1,
}

func summary(steps []approval.Step) string {
	var b strings.Builder
	for i, s := range steps {
		if i > 0 {
			b.WriteString("\n")
		}
		switch {
		case s.Put != nil:
			b.WriteString(putSummary(s.Put))
		case s.HTTP != nil:
			b.WriteString(strings.ToUpper(s.HTTP.Method) + " " + s.HTTP.Path)
		default:
			b.WriteString(s.Command())
		}
	}
	return b.String()
}

// auditSteps is the whole content of a write for its rw_request record,
// masked. (The current file a put_file step replaces is not part of the
// request; the record has its hash.)
func (g *Gate) auditSteps(steps []approval.Step) []audit.Step {
	out := make([]audit.Step, len(steps))
	for i, s := range steps {
		a := audit.Step{Exec: g.mask(s.Exec), Prefix: g.mask(s.Prefix), PrefixFilter: s.PrefixFilter}
		if h := s.HTTP; h != nil {
			a.HTTP = &audit.HTTP{Method: h.Method, Path: g.mask(h.Path), Body: g.mask(h.Body)}
			for k, v := range h.Headers {
				if a.HTTP.Headers == nil {
					a.HTTP.Headers = map[string]string{}
				}
				a.HTTP.Headers[g.mask(k)] = g.mask(v)
			}
		}
		if pf := s.Put; pf != nil {
			a.Put = &audit.PutFile{Inline: pf.Inline, Source: pf.Source, Repo: pf.Repo, Commit: pf.Commit, Path: g.mask(pf.Path), Dest: g.mask(pf.Dest),
				NewSHA256: pf.NewSHA256, NewSize: pf.NewSize, Mode: pf.Mode, Content: g.mask(string(pf.Content)),
				OldExists: pf.Old.Exists, OldSHA256: pf.Old.SHA256, OldSize: pf.Old.Size, OldMode: pf.Old.Mode, OldOwner: pf.Old.Owner}
		}
		out[i] = a
	}
	return out
}

// requestExpired records that nobody decided a request in time, under the
// person whose request it was (a Queue watcher: no lock of the queue is held).
func (g *Gate) requestExpired(c approval.Change) {
	if c.State != approval.Expired {
		return
	}
	r, err := g.Queue.GetAny(c.ID)
	if err != nil {
		return
	}
	g.record(WithCaller(context.Background(), Caller{Session: r.Session, Source: r.Source}), access.Principal{OID: r.Requester, Name: r.RequesterName},
		audit.Event{Type: audit.TypeRWExpired, Target: r.Target, Request: r.ID, Message: "nobody decided it before " + r.Expires.Format(time.RFC3339)})
}

// RWStatus returns a request of p, waiting up to wait (max MaxWait) while it
// is pending or running. Anybody else's request answers not_found.
func (g *Gate) RWStatus(ctx context.Context, p access.Principal, id string, wait time.Duration) (*approval.Request, error) {
	if !access.MaySignIn(p) {
		g.denied(ctx, p, "rw_status", "", id, CodeForbidden)
		return nil, errSignIn()
	}
	if wait > MaxWait {
		wait = MaxWait
	}
	r, err := g.Queue.Wait(ctx, p.OID, id, wait)
	if err != nil {
		g.denied(ctx, p, "rw_status", "", id, CodeNotFound)
		return nil, errNoRequest(id)
	}
	return r, nil
}

// RWList returns p's own requests (UI: My requests).
func (g *Gate) RWList(p access.Principal) []*approval.Request {
	if !access.MaySignIn(p) {
		return nil
	}
	return g.Queue.List(p.OID)
}

// RWListAll returns every request (administrators only).
func (g *Gate) RWListAll(p access.Principal) ([]*approval.Request, error) {
	if !access.IsAdmin(p) {
		g.denied(context.Background(), p, "rw_list_all", "", "", CodeForbidden)
		return nil, errf(CodeForbidden, "administrators only")
	}
	return g.Queue.ListAll(), nil
}

// RWGet returns one request for the UI: p's own, or any for an administrator.
func (g *Gate) RWGet(p access.Principal, id string) (*approval.Request, error) {
	if !access.MaySignIn(p) {
		g.denied(context.Background(), p, "rw_get", "", id, CodeForbidden)
		return nil, errSignIn()
	}
	r, err := g.Queue.Get(p.OID, id)
	if err != nil && access.IsAdmin(p) {
		r, err = g.Queue.GetAny(id)
	}
	if err != nil {
		g.denied(context.Background(), p, "rw_get", "", id, CodeNotFound)
		return nil, errNoRequest(id)
	}
	return r, nil
}

// MayApprove reports whether p could approve r right now: p is the requester,
// has rw on every target of r and a live activation for each (for the UI;
// Approve calls it again).
func (g *Gate) MayApprove(p access.Principal, r *approval.Request) error {
	if !access.MaySignIn(p) {
		return errSignIn()
	}
	if r.Requester != p.OID {
		return errf(CodeForbidden, "only the person who submitted a request can approve it")
	}
	var leases []*lease
	for _, t := range r.Targets() {
		l, err := g.admit(p, t, access.RW)
		if err != nil {
			var ge *Error
			if errors.Is(err, ErrReadOnly) {
				return ReadOnlyError() // unlocked, but read-only (0007 §3.1)
			}
			var k *keyProblem
			if errors.As(err, &k) {
				return errf(k.code, "target %q cannot be written to: %s", t, k.text)
			}
			if errors.As(err, &ge) && ge.Code == CodeLocked {
				return errf(CodeLocked, "your access to target %q is not active – activate it first, then approve", t)
			}
			return err
		}
		// a write key the approval would load: said before the gesture
		if k := g.keyCheck(p).writing(t, l.target); k != nil {
			return errf(k.code, "target %q cannot be written to: %s", t, k.text)
		}
		leases = append(leases, l)
	}
	// the rw filters as they are now: a request that no longer fits cannot
	// be approved (before the secret check, which audits)
	for _, l := range leases {
		if _, err := g.applyFilters(p, l.name, l.target, r.Steps, false, 1); err != nil {
			return err
		}
	}
	// put_file: the source must still be visible to p (ro on its target – no
	// activation, the content is already held) and the put policy as it is now
	if err := g.putApprovable(p, r); err != nil {
		return err
	}
	for _, l := range leases {
		if l.ownSecretIn(requestTexts(r.Steps, r.Reason)...) {
			g.flagSecret(p, r)
			return errSecretInRequest
		}
	}
	return nil
}

// flagSecret audits, once per request, that r contains its target's
// credential (the UI asks MayApprove on every page view). Neither the secret
// nor the matching text is recorded.
func (g *Gate) flagSecret(p access.Principal, r *approval.Request) {
	g.flagMu.Lock()
	if g.flagged == nil || len(g.flagged) > 10000 {
		g.flagged = map[string]bool{}
	}
	seen := g.flagged[r.ID]
	g.flagged[r.ID] = true
	g.flagMu.Unlock()
	if !seen {
		g.denied(context.Background(), p, "approve", r.Target, r.ID, "secret_in_request")
	}
}

// ApproveWithPasskey starts a pending request of p whose content hash
// matches what p saw. Only the requester approves (an administrator gets
// forbidden, anybody else not_found), with rw on every target of the
// request at this moment and a live activation for each. Where a target of
// the request sets approval_passkey = "required", also with the material of
// a passkey ceremony (BeginPasskeyApproval): the assertion is verified
// against the stored request's id and hash and p, after every other check
// and before the request leaves pending (passkeys.go). Elsewhere approving
// is the click of the signed-in requester; material handed over anyway is
// verified all the same (a failed passkey is never ignored).
// Execution runs in the background and checks rights and activation again
// before every step; done is closed when it ends.
func (g *Gate) ApproveWithPasskey(ctx context.Context, p access.Principal, id, hash string, proof *PasskeyProof) (done <-chan struct{}, err error) {
	done, target, err := g.approve(ctx, p, id, hash, proof)
	if err != nil && err != errSecretInRequest { // that one is audited once per request by MayApprove
		e := audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: "approve", Target: Clip(target), Request: Clip(id)}
		if d := passkeyDetail(err); d != "" {
			e.Message = "approve: " + d
		}
		g.record(ctx, p, e)
	}
	return done, err
}

var errHashMismatch = &Error{Code: CodeBadRequest, Msg: "the request differs from what was shown – reload and review it again"}

// denialCode is the reason code of a refusal in the audit log.
func denialCode(err error) string {
	var ge *Error
	switch {
	case err == errSecretInRequest:
		return "secret_in_request"
	case err == errHashMismatch:
		return "hash_mismatch"
	case errors.As(err, &ge):
		return ge.Code
	}
	return "error"
}

func (g *Gate) approve(ctx context.Context, p access.Principal, id, hash string, proof *PasskeyProof) (<-chan struct{}, string, error) {
	r, target, err := g.ownRequest(p, id)
	if err != nil {
		return nil, target, err
	}
	if err := g.policyRefusal(); err != nil {
		return nil, r.Target, err
	}
	// the definitions approved are those in effect now: hold them until the
	// approval is recorded and note their revisions for executeAt
	g.defMu.RLock()
	unlock := sync.OnceFunc(g.defMu.RUnlock)
	defer func() { unlock() }() // unlock is replaced when the lock is taken again below
	revs := g.revisionsLocked(r.Targets())
	// everything that can refuse without a key, before any key is loaded
	if err := g.approvable(p, r, hash); err != nil {
		return nil, r.Target, err
	}
	// the targets' approval_passkey as in effect now (defMu is held)
	withPasskey := g.passkeyAtApproval(r) || (proof != nil && len(proof.Response) > 0)
	var use passkey.CredentialUse
	// The write keys of passkey targets come with the gesture, for this
	// request only (0007 §3.3): loaded after every other check, wiped on
	// every way out below that does not hand them to the execution.
	var h *reqHolder
	keep := false
	defer func() {
		if h != nil && !keep {
			h.wipe()
		}
	}()
	from := ""
	if jit := g.jitNeeds(p, r); len(jit) > 0 {
		// The gesture and the loading (with Passbolt: a login, a list and a
		// fetch over the network) run without defMu, so that unlocks and
		// policy changes do not wait for them. Afterwards everything is
		// checked again under the lock; if anything changed meanwhile –
		// a definition, the rights, the request, what the approval would
		// load – what was loaded is wiped and the approval refused.
		unlock()
		h, from, use, err = g.approveJIT(ctx, p, r, proof, jit)
		g.defMu.RLock()
		unlock = sync.OnceFunc(g.defMu.RUnlock)
		if err != nil {
			return nil, r.Target, err
		}
		if err := g.stillApprovable(p, id, hash, revs, jit); err != nil {
			return nil, r.Target, err
		}
	} else if withPasskey {
		if use, err = g.verifyPasskey(ctx, p, r, proof); err != nil {
			return nil, r.Target, err
		}
	}
	if h == nil && g.lv != nil && slices.ContainsFunc(r.Targets(), func(name string) bool {
		t, ok := g.conf().Targets[name]
		return ok && jitWrite(t)
	}) {
		// a passkey target whose write key the activation already serves
		// (its ro side shares it – 0007 D3): the request still gets its own
		// holder, so that a token minted for the rw side goes into the
		// request's cache and is wiped with it, never into the gate's
		h = newHolder(p, r, r.ID)
	}
	if from != "" {
		// the secret-in-request check for a key that was not loaded when the
		// page was viewed (MayApprove could not compare it)
		for _, t := range r.Targets() {
			l, err := g.admit(p, t, access.RW)
			if err != nil {
				return nil, r.Target, err
			}
			l.jit = h
			if l.ownSecretIn(requestTexts(r.Steps, r.Reason)...) {
				g.flagSecret(p, r)
				return nil, r.Target, errSecretInRequest
			}
		}
	}
	how, with := audit.ApprovalClick, "with a click, without a passkey (not required by the target)"
	if withPasskey {
		how, with = audit.ApprovalPasskey, fmt.Sprintf("with passkey %q (credential %s)", use.Label, shortID(use.CredentialID))
	}
	if from != "" {
		with += "; the write key was loaded for this request only, " + from
	}
	r, err = g.Queue.Approve(id, hash, approval.Person{OID: p.OID, Name: p.Name, With: with})
	switch {
	case errors.Is(err, approval.ErrHash):
		return nil, "", errHashMismatch
	case errors.Is(err, approval.ErrNotPending):
		return nil, "", errf(CodeNotPending, "request %s is no longer pending", Clip(id))
	case err != nil:
		return nil, "", errNoRequest(id)
	}
	if h != nil {
		h.request = r.ID
		g.addHolder(h) // before the execution starts: a lock from now on wipes it
		keep = true
		g.armHolder(h, p)
	}
	unlock()
	g.record(ctx, p, audit.Event{Type: audit.TypeRWDecision, Target: r.Target, Request: r.ID, Code: "approved",
		Hash: r.Hash, Requester: r.Requester, Approval: how, Message: with})

	ch := make(chan struct{})
	go func() {
		defer close(ch)
		if h != nil {
			defer g.dropHolder(r.ID) // finished, failed or panicked: the key goes
		}
		g.executeAt(WithCaller(context.Background(), Caller{Session: r.Session, Source: r.Source}), p, r, revs, h)
	}()
	return ch, r.Target, nil
}

// armHolder makes h end with p's access to the first of its request's
// targets to end – also when nobody ends the activation (a target's TTL
// shorter than the activation's): h is wiped then (scope.go, expireAt). Call
// it after addHolder.
func (g *Gate) armHolder(h *reqHolder, p access.Principal) {
	var until time.Time
	for _, t := range h.targets {
		u, live := g.vault.Until(p.OID, g.conf().TargetTTL(t))
		if !live {
			u = g.now()
		}
		if until.IsZero() || u.Before(until) {
			until = u
		}
	}
	if until.IsZero() || g.vault.Level(p.OID) != LevelRW {
		// a lock or Back to read-only between the approval's checks and
		// addHolder found no holder to wipe: it ends here instead
		until = g.now()
	}
	h.expireAt(until, g.now)
}

// approvable is everything that can refuse approving r as p without a key
// (0007 §3.3: nothing is loaded for an approval that is refused anyway):
// MayApprove, the request's state and the hash of what p saw. Hold defMu
// for reading.
func (g *Gate) approvable(p access.Principal, r *approval.Request, hash string) error {
	if err := g.MayApprove(p, r); err != nil {
		return err
	}
	if r.State != approval.Pending {
		return errf(CodeNotPending, "request %s is no longer pending", Clip(r.ID))
	}
	if hash != r.Hash {
		return errHashMismatch
	}
	return nil
}

// stillApprovable checks again, with defMu re-taken after the write keys
// were loaded outside it, that the approval is the one that was checked:
// the policy is usable, the targets' definitions are those of revs, the
// request (fetched again) is approvable by p with hash, and the approval
// would load the same keys. Hold defMu for reading.
func (g *Gate) stillApprovable(p access.Principal, id, hash string, revs map[string]uint64, jit []jitKey) error {
	if err := g.policyRefusal(); err != nil {
		return err
	}
	if err := g.sameRevisionsLocked(revs); err != nil {
		return errf(CodeConflict, "a target of the request was changed while it was being approved – review it again")
	}
	r, _, err := g.ownRequest(p, id)
	if err != nil {
		return err
	}
	if err := g.approvable(p, r, hash); err != nil {
		return err
	}
	if !slices.Equal(g.jitNeeds(p, r), jit) {
		return errf(CodeConflict, "the access changed while the request was being approved – review it again")
	}
	return nil
}

// approveJIT verifies the approval gesture of r and loads with it the write
// keys jit names (0007 §3.3): the gesture opens the store key; only these
// records are decrypted. A key that is not a record of the store but
// Passbolt is configured comes from Passbolt: the same gesture opens the
// Passbolt account key, proof.OTP (under the OTP limits) logs in once, only
// these resources are read, and the session is logged out. On any error
// nothing stays loaded. from says where the keys came from, for the audit.
func (g *Gate) approveJIT(ctx context.Context, p access.Principal, r *approval.Request, proof *PasskeyProof, jit []jitKey) (h *reqHolder, from string, use passkey.CredentialUse, err error) {
	if g.lv == nil {
		return nil, "", use, errf(CodeUnavailable, "the write key of this target is loaded by the approval from the gate's secret store, which this gate does not have")
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return nil, "", use, g.vaultError(err)
	}
	var inStore []string
	for _, rec := range info.Records {
		inStore = append(inStore, rec.Name)
	}
	names := map[string]bool{}
	viaPB := false
	for _, k := range jit {
		names[k.name] = true
		if !slices.Contains(inStore, k.name) {
			viaPB = true
		}
	}
	pb := g.lv.pb()
	if viaPB && pb == nil {
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Target: r.Target, Request: r.ID, Code: "credential_missing",
			Message: "the write key of the request's target is not a record of the secret store"})
		return nil, "", use, errf(CodeTarget, "the write key of this target is not in the gate's secret store – tell the operator")
	}
	var fetchErr error
	if viaPB {
		done, err := g.otpAttempt(ctx, p, proofOTP(proof))
		if err != nil {
			return nil, "", use, err
		}
		defer func() { done(fetchErr) }()
	}
	use, recs, broken, err := g.verifyHolderOpen(ctx, p, passkey.Binding{RequestID: r.ID, ContentHash: r.Hash}, r.Target, r.ID, proof,
		func(name string) bool { return names[name] || (viaPB && name == vault.PassboltRecord) })
	if err != nil {
		return nil, "", use, err
	}
	opened := slices.Sorted(maps.Keys(recs))
	from = "from the secret store"
	if viaPB {
		from = "from the secret store and Passbolt (with an OTP of the gate's Passbolt account)"
		recs, _, fetchErr = pb.Merge(ctx, recs, inStore, proofOTP(proof), func(name string) bool { return names[name] })
		if fetchErr != nil {
			return nil, "", use, g.vaultError(fetchErr)
		}
		for name := range recs {
			if !slices.Contains(opened, name) {
				opened = append(opened, name)
			}
		}
	}
	vault.DropAccountKey(recs)
	g.lv.opened(broken, opened, nil, g.now())
	g.auditBroken(ctx, p, broken)
	h = newHolder(p, r, r.ID)
	for _, k := range jit {
		rec, ok := recs[k.name]
		if !ok || len(rec.Value) == 0 {
			h.wipe()
			for _, rr := range recs {
				vault.Wipe(rr.Value)
			}
			g.record(ctx, p, audit.Event{Type: audit.TypeError, Target: k.target, Request: r.ID, Code: "credential_missing",
				Message: fmt.Sprintf("resource %q of the secret store did not open for the approval", k.name)})
			return nil, "", use, errf(CodeTarget, "the write key of target %q is not available – tell the operator; the request is still pending", k.target)
		}
		h.secrets[k.name], h.meta[k.name], h.target[k.name] = rec.Value, vault.MetaOf(rec), k.target
		delete(recs, k.name)
	}
	for _, rr := range recs { // nothing else was wanted; defence in depth
		vault.Wipe(rr.Value)
	}
	return h, from, use, nil
}

func proofOTP(proof *PasskeyProof) string {
	if proof == nil {
		return ""
	}
	return proof.OTP
}

// ApprovalNeedsOTP reports, for display, whether approving r takes an OTP of
// the gate's Passbolt account as well: a write key that the approval loads
// (0007 §3.3) is a Passbolt resource, not a record of the store. Record
// names are not secret, so this is known before the gesture.
// ApproveWithPasskey decides again by itself.
func (g *Gate) ApprovalNeedsOTP(p access.Principal, r *approval.Request) bool {
	if g.lv == nil || g.lv.pb() == nil {
		return false
	}
	jit := g.jitNeeds(p, r)
	if len(jit) == 0 {
		return false
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return false
	}
	for _, k := range jit {
		if !hasRecord(info, k.name) {
			return true
		}
	}
	return false
}

// Reject closes a pending request: p's own, or any for an administrator.
func (g *Gate) Reject(ctx context.Context, p access.Principal, id, note string) error {
	if !access.MaySignIn(p) {
		g.denied(ctx, p, "reject", "", id, CodeForbidden)
		return errSignIn()
	}
	if len(note) > MaxReasonLen {
		note = note[:MaxReasonLen]
	}
	r, err := g.Queue.Reject(id, approval.Person{OID: p.OID, Name: p.Name}, access.IsAdmin(p), strings.TrimSpace(note))
	switch {
	case errors.Is(err, approval.ErrNotPending):
		g.denied(ctx, p, "reject", "", id, CodeNotPending)
		return errf(CodeNotPending, "request %s is no longer pending", Clip(id))
	case err != nil:
		g.denied(ctx, p, "reject", "", id, CodeNotFound)
		return errNoRequest(id)
	}
	g.record(ctx, p, audit.Event{Type: audit.TypeRWDecision, Target: r.Target, Request: r.ID, Code: "rejected",
		Hash: r.Hash, Requester: r.Requester, Message: g.mask(r.Note)})
	return nil
}

func (g *Gate) rwTimeout() time.Duration {
	if g.RWTimeout > 0 {
		return g.RWTimeout
	}
	return 2 * time.Minute
}

// executeAt runs the approved steps in order as p (the requester, with the
// roles of the approving session) and stops at the first failure. Before
// each step, rights and activation are checked again (admit), and the
// target definitions must still be those of revisions revs (taken at
// approval): a step that finds one changed is not run. The check and admit
// hold defMu for reading; the step then runs on the lease it got, without
// the lock (a target change never waits for a write's network I/O). h, if
// not nil, holds the write keys the approval gesture loaded for this request;
// the caller wipes it when the execution ends.
func (g *Gate) executeAt(ctx context.Context, p access.Principal, r *approval.Request, revs map[string]uint64, h *reqHolder) {
	var results []approval.StepResult
	for i, s := range r.Steps {
		start := time.Now()
		var res approval.StepResult
		e := audit.Event{Type: audit.TypeRWResult, Target: r.Target, Request: r.ID, Step: i + 1}
		g.defMu.RLock()
		var l *lease
		err := g.sameRevisionsLocked(revs)
		if err == nil {
			l, err = g.admit(p, r.Target, access.RW)
		}
		if err == nil {
			l.jit = h // the write key the approval loaded, if any (0007 §3.3)
		}
		if err == nil {
			// the rw filters as they are now, for this step
			if _, ferr := g.applyFilters(p, r.Target, l.target, []approval.Step{s}, false, i+1); ferr != nil {
				g.denied(ctx, p, "execute", r.Target, r.ID, CodeRWFilter)
				err = ferr
			}
		}
		if err == nil && s.Put != nil {
			// the put policy as configured now; the source is not needed any
			// more (the content was fetched at submission and approved)
			err = g.putPolicy(p, i+1, r.Target, l.target, s.Put)
		}
		if err == nil && l.ownSecretIn(requestTexts(r.Steps, r.Reason)...) {
			// only possible if the credentials changed after approval; the
			// agent learns nothing beyond "refused by policy"
			g.denied(ctx, p, "execute", r.Target, r.ID, "secret_in_request")
			err = errRefusedByPolicy
		}
		g.defMu.RUnlock()
		switch {
		case err == errRefusedByPolicy:
			res = approval.StepResult{Error: errRefusedByPolicy.Msg}
		case err != nil:
			res = approval.StepResult{Error: "not executed: " + err.Error()}
		case s.Put != nil:
			res = g.rwPut(ctx, l, s.Put)
			e.Command = g.mask(putSummary(s.Put))
		case s.HTTP != nil:
			res = g.rwHTTP(ctx, l, *s.HTTP)
			e.Method, e.Path, e.Status = s.HTTP.Method, s.HTTP.Path, res.Status
		default:
			res = g.rwExec(ctx, l, s.Command()) // the fixed prefix of an rw filter, if any, is part of the approved content
			e.Command, e.ExitCode = g.mask(s.Command()), res.ExitCode
		}
		e.Output, e.Truncated, e.DurationMS = res.Output, res.Truncated, time.Since(start).Milliseconds()
		if !res.OK {
			e.Code, e.Message = "failed", res.Error
			if res.Outcome == approval.OutcomeUnknown {
				e.Code = CodeOutcomeUnknown
			}
		}
		g.record(ctx, p, e)
		results = append(results, res)
		if !res.OK {
			break
		}
		if i < len(r.Steps)-1 {
			// the results so far are visible while the batch runs (the UI's
			// request page updates live; rw_status shows them too)
			g.Queue.Progress(r.ID, results)
		}
	}
	g.Queue.Finish(r.ID, results)
}

// WatchRequests calls f after every change of any request (added, decided,
// expired, a step result, finished) – for the UI's live updates, which
// decide per person what may be told. f must not block; it is called
// without any lock of the gate held. The returned func stops the calls.
func (g *Gate) WatchRequests(f func(approval.Change)) (stop func()) { return g.Queue.Watch(f) }

// ExpireRequests marks overdue pending requests as expired now, so that
// watchers learn of it without waiting for the next call touching the queue.
func (g *Gate) ExpireRequests() { g.Queue.Expire() }

func (g *Gate) rwExec(ctx context.Context, l *lease, command string) approval.StepResult {
	t := l.target
	key, err := l.sshSecret(ctx, t.RW)
	if err != nil {
		return approval.StepResult{Error: err.Error()}
	}
	defer vault.Wipe(key)
	m := g.outMask()
	spec := l.sshSpec(ctx, t.RW, key)
	spec.Timeout, spec.MaxOutput = g.rwTimeout(), g.MaxOutput
	res, err := sshexec.Run(ctx, spec, command)
	if err != nil {
		return stepFailure(err, m)
	}
	code := res.ExitCode
	out := approval.StepResult{ExitCode: &code, Output: m.mask(res.Stdout + res.Stderr), Truncated: res.Truncated, OK: code == 0}
	if !out.OK {
		out.Error = fmt.Sprintf("exit code %d", code)
	}
	return out
}

func (g *Gate) rwHTTP(ctx context.Context, l *lease, req httpexec.Request) approval.StepResult {
	t := l.target
	// Minting runs within the step's deadline too.
	ctx, cancel := context.WithTimeout(ctx, g.rwTimeout())
	defer cancel()
	secret, auth, mintKey, err := l.httpCredential(ctx, t.RW, sideRW)
	if err != nil {
		return approval.StepResult{Error: err.Error()}
	}
	defer vault.Wipe(secret)
	m := g.outMask(secret)
	res, err := httpexec.Do(ctx, httpexec.Spec{
		BaseURL: t.BaseURL, Auth: auth, Secret: secret, TLSFingerprint: t.TLSFingerprint, TLSServerName: t.TLSServerName, TLSLegacyRSA: t.TLSLegacyRSA,
		Timeout: g.rwTimeout(), MaxBody: g.MaxOutput, Dial: l.dialer(ctx),
	}, req)
	if err != nil {
		return stepFailure(err, m)
	}
	out := approval.StepResult{Status: res.Status, Output: m.mask(res.Body), Truncated: res.Truncated, OK: res.Status < 400}
	if !out.OK {
		out.Error = fmt.Sprintf("HTTP %d", res.Status)
	} else if note := rpcErrorNote(res); note != "" && byRules(t) {
		out.OK, out.Error = false, note // the following steps do not run
	}
	if g.dropRejected(ctx, l, mintKey, res.Status) {
		out.Error += " – " + tokenRejectedNote
	}
	return out
}
