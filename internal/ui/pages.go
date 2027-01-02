package ui

import (
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// The dashboard (access, requests, events) and the sign-in page.

// header returns the shell data of a signed-in page (and takes the flash).
func (s *Server) header(ss *session, title, nav string) header {
	h := header{Title: title, Nav: nav, Name: ss.p.Name, CSRF: ss.csrf, Admin: access.IsAdmin(ss.p), SingleUser: s.singleUser}
	h.Flash, h.FlashTone = s.takeFlash(ss)
	return h
}

// liveHeader is header for a page with live updates (live.go): it carries
// the cursor the page is rendered at – taken before the page's data, so a
// change in between is announced again rather than missed. A fragment
// request leaves the flash for the next full page.
func (s *Server) liveHeader(r *http.Request, ss *session, title, nav, live string) header {
	h := header{Title: title, Nav: nav, Name: ss.p.Name, CSRF: ss.csrf, Admin: access.IsAdmin(ss.p), SingleUser: s.singleUser,
		Live: live, LiveSince: s.live.cursor(ss.p)}
	if !isFragment(r) {
		h.Flash, h.FlashTone = s.takeFlash(ss)
	}
	return h
}

// isFragment reports whether r asks for one region of a page
// (?fragment=<region>) – what the live script fetches.
func isFragment(r *http.Request) bool { return r.URL.Query().Has("fragment") }

// render writes the page t with d – or, for ?fragment=<region>, only that
// region: a named template of the same page, executed with the same data,
// after the same authorization in the same handler. There is no second
// rendering path: the region in the page and the fragment are one template.
// An unknown region is 404.
func render(w http.ResponseWriter, r *http.Request, t *template.Template, d any, regions map[string]string) {
	if !isFragment(r) {
		t.Execute(w, d)
		return
	}
	name, ok := regions[r.URL.Query().Get("fragment")]
	if !ok {
		errorPage(w, http.StatusNotFound, "no such fragment")
		return
	}
	t.ExecuteTemplate(w, name, d)
}

// The regions of each live page: fragment name → template.
var (
	dashboardRegions = map[string]string{"access": "access", "pending": "pendingsec", "history": "history", "forward": "forward", "events": "eventsec"}
	historyRegions   = map[string]string{"history": "history", "events": "eventsec"}
	detailRegions    = map[string]string{"card": "detailcard"}
)

// eventKey identifies an audit record in the rendered list (the script
// finds where new records start); it is derived from the record, so the
// same record has the same key in the page and in a fragment.
func eventKey(e audit.Event) string {
	sum := sha256.Sum256([]byte(strconv.FormatInt(e.Time.UnixNano(), 10) + "\x00" + e.Type + "\x00" + e.Principal + "\x00" +
		e.Request + "\x00" + strconv.Itoa(e.Step) + "\x00" + e.Code + "\x00" + e.Target + "\x00" + e.Message))
	return hex.EncodeToString(sum[:8])
}

type pageData struct {
	header
	Status      *gate.Status
	Vault       gate.VaultAccess // the gate's own secret store: UNLOCK is a passkey ceremony (and an OTP with Passbolt)
	TTLs        []string
	Pending     []rwView
	History     []rwView
	ViewAll     bool // an administrator with "View all" on: everybody's requests and events
	Events      []audit.Event
	EventsCap   int                 // at most this many events are listed (the page's ?events=)
	EventsStep  int                 // the first step of events and of each "Show older events"
	EventsOlder int                 // ?events= of the "Show older events" link; 0: nothing older
	ReqOlder    int                 // History: ?requests= of the "Show older requests" link; 0: nothing older
	Forward     *audit.ForwardState // "View all": the audit forwarder, nil when off
	HistoryCap  int                 // at most this many finished requests are listed
	Page        string              // the page's own path ("/" or "/history"), for the events links
	OnHistory   bool                // the History page (full lists) rather than the dashboard
	Query       string              // History: the search (?q=), "" for none
	FromLog     bool                // History: the events come from the audit files on disk
	ReqFromLog  bool                // History: the requests come from the audit files on disk
	Raw         bool                // History: the events include the records of the requests above (?raw=1)
}

// EventsExpanded reports whether older events than the first step are shown.
func (d pageData) EventsExpanded() bool { return d.EventsCap > d.EventsStep }

// RequestsExpanded reports whether History lists older requests than its
// first step.
func (d pageData) RequestsExpanded() bool { return d.OnHistory && d.HistoryCap > historyStep }

// EventsURL is the page's own URL listing n events (0: the first step), the
// search and the number of requests kept, anchored at the events.
func (d pageData) EventsURL(n int) string {
	reqs := 0
	if d.RequestsExpanded() {
		reqs = d.HistoryCap
	}
	return d.pageURL(n, reqs) + "#events"
}

// RequestsURL is History's own URL listing n finished requests (0: the
// first step), the search and the number of events kept, anchored at the
// requests.
func (d pageData) RequestsURL(n int) string {
	events := 0
	if d.EventsExpanded() {
		events = d.EventsCap
	}
	return d.pageURL(events, n) + "#requests"
}

// RawURL is History's own URL with the raw records of requests among the
// events switched on or off, the rest kept, anchored at the events.
func (d pageData) RawURL() string {
	d.Raw = !d.Raw
	n := 0
	if d.EventsExpanded() {
		n = d.EventsCap
	}
	return d.EventsURL(n)
}

func (d pageData) pageURL(events, requests int) string {
	v := url.Values{}
	if events > 0 {
		v.Set("events", strconv.Itoa(events))
	}
	if requests > 0 {
		v.Set("requests", strconv.Itoa(requests))
	}
	if d.Query != "" {
		v.Set("q", d.Query)
	}
	if d.Raw {
		v.Set("raw", "1")
	}
	u := path(d.Page)
	if q := v.Encode(); q != "" {
		u += "?" + q
	}
	return u
}

// TargetsOpen counts the targets whose access is open now.
func (d pageData) TargetsOpen() int {
	n := 0
	if d.Status != nil {
		for _, t := range d.Status.Targets {
			if t.Active {
				n++
			}
		}
	}
	return n
}

// TargetsClosed reports whether any target is not open within a live
// activation – closed by the person, or without a usable key – or not usable
// for writes (the target list is then shown open).
func (d pageData) TargetsClosed() bool {
	if d.Status != nil {
		for _, t := range d.Status.Targets {
			if t.Closed || t.NoKey || t.WriteProblem != "" {
				return true
			}
		}
	}
	return false
}

// The dashboard: the person's access, the requests waiting for them, their
// recent requests, for administrators the emergency stop, and at the bottom
// the person's recent events. With "View all" on (administrators only,
// remembered in the session; it counts only when the gate's administrator
// check RWListAll passes) the request lists and the events are everybody's
// and the audit forwarder's state is shown; other people's requests can only
// be rejected, as everywhere. For anybody else the switch does not exist:
// a member gets their own requests and events only, in the page and in every
// fragment of it.
func (s *Server) index(w http.ResponseWriter, r *http.Request, ss *session) {
	st, err := s.gate.Status(ss.p)
	if err != nil {
		errorPage(w, http.StatusForbidden, errMsg(err))
		return
	}
	d := pageData{header: s.liveHeader(r, ss, "Dashboard", "dashboard", "dashboard")}
	d.Status = st
	d.Vault = s.gate.VaultAccess(ss.p)
	s.live.noteAccess(ss.p.OID, accessFingerprint(st))
	for _, t := range ttlChoices {
		if t <= s.gate.MaxTTL() {
			d.TTLs = append(d.TTLs, shortDuration(t))
		}
	}
	d.HistoryCap, d.Page = dashHistory, "/"
	s.lists(r, ss, &d)
	if d.ViewAll {
		d.Forward, _ = s.gate.AuditForwardState(ss.p)
	}
	render(w, r, dashboard, d, dashboardRegions)
}

// History is the page with the whole record, read from the audit log's daily
// files on disk – also from before the last restart: every request that is no
// longer pending, put together from its records (history.go), and all the
// other records as events; ?raw=1 lists the requests' own records there too.
// Both lists are one long page without scroll
// boxes, historyStep rows at first and historyStep more with each "Show
// older …" link (?requests=N, ?events=N); finding something old is the
// full-text search (?q=), which narrows both lists. The same "View all"
// rules and live regions as the dashboard.
func (s *Server) historyPage(w http.ResponseWriter, r *http.Request, ss *session) {
	d := pageData{header: s.liveHeader(r, ss, "History", "history", "history")}
	d.HistoryCap, d.Page, d.OnHistory = stepLimit(r, "requests", historyStep, fullHistory), "/history", true
	d.Query, d.Raw = searchQuery(r), r.URL.Query().Get("raw") == "1"
	s.lists(r, ss, &d)
	d.Pending = nil // the History page lists only finished requests
	render(w, r, historyTmpl, d, historyRegions)
}

// lists fills the requests and events of the dashboard or History: the
// person's own; everybody's for an administrator with "View all" on (it
// counts only when the gate's administrator check RWListAll passes).
func (s *Server) lists(r *http.Request, ss *session, d *pageData) {
	s.mu.Lock()
	viewAll := ss.viewAll
	s.mu.Unlock()
	reqs := s.gate.RWList(ss.p)
	if viewAll && d.Admin {
		if all, err := s.gate.RWListAll(ss.p); err == nil {
			reqs, d.ViewAll = all, true
		}
	}
	if d.OnHistory {
		terms := searchTerms(d.Query)
		hist, more, fromLog := s.historyRequests(ss, d.ViewAll, reqs, d.HistoryCap, terms)
		d.ReqFromLog = fromLog
		for _, h := range hist {
			v := s.histView(ss, h)
			v.Open = true
			v.clipLong()
			d.History = append(d.History, v)
		}
		if more && d.HistoryCap < fullHistory {
			d.ReqOlder = min(d.HistoryCap+historyStep, fullHistory)
		}
		d.EventsStep = historyStep
		d.EventsCap = stepLimit(r, "events", historyStep, historyEventsMax)
		d.Events, d.EventsOlder, d.FromLog = s.loggedEvents(ss, d.ViewAll, d.Raw, d.EventsCap, terms)
		return
	}
	d.Pending, d.History = s.rwLists(ss, reqs, d.HistoryCap)
	d.EventsStep = eventsStep
	d.EventsCap = eventsLimit(r, eventsMax)
	d.Events, d.EventsOlder = s.recentEvents(ss, d.ViewAll, d.EventsCap)
}

// How many finished requests are listed: the most recent on the dashboard;
// on the History page historyStep at first and historyStep more with each
// "Show older requests" (?requests=N), up to all the gate keeps (fullHistory).
const (
	dashHistory = 20
	fullHistory = 500
)

// How many audit records are listed: eventsStep at first, and eventsStep
// more with each "Show older events" (?events=N) – on the dashboard at most
// eventsMax (the records the audit log keeps in memory), on History
// historyStep at a time, at most historyEventsMax (read from the files on
// disk).
const (
	eventsStep       = 50
	eventsMax        = 500
	historyStep      = 100
	historyEventsMax = 5000
)

// eventsLimit is the number of dashboard events asked for with ?events=N.
func eventsLimit(r *http.Request, max int) int { return stepLimit(r, "events", eventsStep, max) }

// stepLimit is the number of rows asked for with ?<param>=N, rounded up to
// a whole step and kept within step … max.
func stepLimit(r *http.Request, param string, step, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(param))
	if err != nil || n <= step {
		return step
	}
	if n >= max {
		return max
	}
	return (n + step - 1) / step * step
}

// recentEvents returns the newest limit records of the recent audit log the
// person may see – their own; everybody's only for all (an administrator
// with "View all" on), without those the request list shows as requests
// (groupedEvent) – and the ?events= value that shows older ones (0 when
// there are none).
func (s *Server) recentEvents(ss *session, all bool, limit int) ([]audit.Event, int) {
	var out []audit.Event
	for _, e := range s.events.Recent(eventsMax) {
		if (!all && e.Principal != ss.p.OID) || groupedEvent(e, all) {
			continue
		}
		if len(out) == limit {
			return out, min(limit+eventsStep, eventsMax)
		}
		out = append(out, e)
	}
	return out, 0
}

// eventFiles is an audit log that can read its records back from disk
// (audit.Log): what History lists, including the records written before
// the gate's last restart.
type eventFiles interface {
	History(f func(audit.Event) bool) error
	HistoryOf(sub string, f func(audit.Event) bool) error
}

// loggedEvents is recentEvents for History: the records the person may see
// (the same rule; with raw also the records of the listed requests) that match every search term, newest first, read from the
// audit files on disk; it stops reading at the first record past limit. An
// audit log without files – or one that cannot be read – gives the records
// kept in memory instead (fromLog false).
func (s *Server) loggedEvents(ss *session, all, raw bool, limit int, terms []string) (out []audit.Event, older int, fromLog bool) {
	keep := func(e audit.Event) bool {
		return (all || e.Principal == ss.p.OID) && (raw || !groupedEvent(e, all)) && matchAll(eventText(e), terms)
	}
	more := false
	if lf, ok := s.events.(eventFiles); ok {
		err := lf.History(func(e audit.Event) bool {
			if !keep(e) {
				return true
			}
			if len(out) == limit {
				more = true
				return false
			}
			out = append(out, e.Brief())
			return true
		})
		if err == nil {
			fromLog = true
		} else {
			out, more = nil, false
		}
	}
	if !fromLog {
		for _, e := range s.events.Recent(eventsMax) {
			if !keep(e) {
				continue
			}
			if len(out) == limit {
				more = true
				break
			}
			out = append(out, e)
		}
	}
	if more && limit < historyEventsMax {
		older = min(limit+historyStep, historyEventsMax)
	}
	return out, older, fromLog
}

// ── search ──────────────────────────────────────────────────────────────────

// searchMax bounds the search text (runes) and searchTermsMax the words.
const (
	searchMax      = 200
	searchTermsMax = 10
)

// searchQuery is the History search (?q=), trimmed and bounded.
func searchQuery(r *http.Request) string {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if rs := []rune(q); len(rs) > searchMax {
		q = string(rs[:searchMax])
	}
	return q
}

// searchTerms splits a search into lower-case words; a record matches when
// it contains every one of them (in any field, in any order).
func searchTerms(q string) []string {
	t := strings.Fields(strings.ToLower(q))
	if len(t) > searchTermsMax {
		t = t[:searchTermsMax]
	}
	return t
}

func matchAll(text string, terms []string) bool {
	for _, t := range terms {
		if !strings.Contains(text, t) {
			return false
		}
	}
	return true
}

// eventText is what the search looks in: every text field of the record,
// its time as shown, the exit code and HTTP status – lower-cased.
func eventText(e audit.Event) string {
	f := []string{ts(e.Time), e.Type, e.Principal, e.PrincipalName, e.Session, e.Source, e.Request, e.Target,
		e.Command, e.Method, e.Path, e.Rule, e.Match, e.Code, e.Message, e.Output}
	if e.ExitCode != nil {
		f = append(f, "exit "+strconv.Itoa(*e.ExitCode))
	}
	if e.Status != 0 {
		f = append(f, "http "+strconv.Itoa(e.Status))
	}
	return strings.ToLower(strings.Join(f, "\n"))
}

// requestText is what the search looks in for a request: id, state, target,
// kind, requester, reason, the decision, every step as shown and what it
// answered – lower-cased.
func requestText(r *approval.Request) string {
	f := []string{r.ID, r.State, r.Target, r.Kind, r.Requester, r.RequesterName, r.Session, r.Source, r.Hash, r.Reason,
		r.DecidedBy, r.DecidedWith, r.Note, ts(r.Created), ts(r.DecidedAt)}
	for _, st := range r.Steps {
		f = append(f, st.Prefix, stepText(st))
		if st.Put != nil {
			f = append(f, st.Put.Source, st.Put.Commit, st.Put.Path, st.Put.Dest)
		}
	}
	for _, res := range r.Results {
		f = append(f, resultText(res))
	}
	return strings.ToLower(strings.Join(f, "\n"))
}

// viewAllToggle switches "View all" on the dashboard (administrators only).
// The gate decides who is an administrator, with the same call the list
// itself uses: a refusal is audited by the gate like every other refused
// administrator action. The choice lives only in the server-side session.
func (s *Server) viewAllToggle(w http.ResponseWriter, r *http.Request, ss *session) {
	if _, err := s.gate.RWListAll(ss.p); err != nil {
		errorPage(w, http.StatusForbidden, "administrators only")
		return
	}
	s.mu.Lock()
	ss.viewAll = r.PostFormValue("all") == "1"
	s.mu.Unlock()
	// back=history is a fixed value, never a URL
	if r.PostFormValue("back") == "history" {
		http.Redirect(w, r, path("/history"), http.StatusSeeOther)
		return
	}
	s.back(w, r)
}

// shortDuration formats whole hours as "2h" and anything else in minutes
// ("30m", "90m"); both parse with time.ParseDuration.
func shortDuration(d time.Duration) string {
	if d%time.Hour == 0 {
		return strconv.Itoa(int(d/time.Hour)) + "h"
	}
	return strconv.Itoa(int(d/time.Minute)) + "m"
}

var loginPage = parse("login", `{{template "bare" "Sign in"}}
<section class="card center-card" aria-labelledby="signin-h">
<h1 id="signin-h">{{icon "logo"}}agent-gate</h1>
<p>The gate between AI agents and your infrastructure: agents never hold a secret, and a write runs only after the person who asked for it has approved exactly what will run.</p>
<p><a class="btn btn-primary btn-block" href="{{path "/login"}}">{{icon "log-in"}}Sign in with Microsoft</a></p>
<p class="help">Use your work account. Access is granted by an administrator in Microsoft Entra.</p>
</section>{{template "end"}}`)

// refusedMessage is the page for a valid sign-in without an agent-gate role
// (it says nothing about targets).
var refusedMessage = messageData{Title: "Not allowed", Icon: "ban", Tone: toneWarning,
	Message: "Your account is not allowed to use agent-gate.",
	Hint:    "Ask an administrator to assign you the agent-gate-member role.", Back: "/", BackLabel: "Back to the sign-in page"}

// historyTable lists the requests that are no longer pending, one row each:
// state, target, requester (when somebody else), the agent's reason and the
// first line of the content – shortened with an explicit marker: this is a history list, not
// an approval surface – and when it was decided; the row's disclosure holds
// the full card (content, results, facts).
const historyTable = `{{define "history"}}<div class="live-region" id="requests" data-region="history" data-cap="{{.HistoryCap}}">{{if .History}}<section class="card" aria-labelledby="hist-h">
<div class="card-head"><h2 id="hist-h">{{icon "list"}}{{if .OnHistory}}{{if .ViewAll}}Request history – all people{{else}}Your request history{{end}}{{else}}{{if .ViewAll}}Recent requests – all people{{else}}Your recent requests{{end}}{{end}}</h2><span class="muted small">{{if .Query}}matching the search; {{end}}newest first; open a row for the whole request{{if .OnHistory}}{{if .ReqFromLog}} · from the audit log on disk{{else}} · since the gate last started{{end}}{{else}} · <a href="{{path "/history"}}">all in History</a>{{end}}</span></div>
<ul class="hist">
{{range .History}}<li class="hist-row" data-rid="{{.ID}}" data-state="{{.State}}"><details class="hist-item"><summary class="hist-sum">
<span class="hist-state">{{template "badge" (badge "state" .State)}}</span><span class="tname">{{.Target}}</span>{{if not .Own}}<span class="requester">{{icon "user"}}<span class="vh">requested by </span>{{.Requester}}</span>{{end}}
<span class="hist-what">{{if .ReasonLine}}<span class="hist-reason"><span class="vh">reason: </span>{{.ReasonLine}}</span>{{end}}<span class="hist-cmd"><code class="hist-line">{{.FirstLine}}</code>{{if .MoreLines}}<span class="hist-more">…(+{{.MoreLines}} lines)</span>{{end}}{{if .MoreSteps}}<span class="hist-more">(+{{.MoreSteps}} {{if eq .MoreSteps 1}}step{{else}}steps{{end}})</span>{{end}}</span></span>
<span class="hist-when">{{.WhenLabel}}{{if .WhenBy}} by {{.WhenBy}}{{end}} <span class="time">{{lt .When}}</span></span></summary>
{{template "rwcard" .}}</details><a class="hist-link" href="{{path "/rw/"}}{{.ID}}">{{icon "arrow-right"}}<span class="vh">Request {{.ID}} on its own page</span></a></li>
{{end}}</ul>
{{if or .ReqOlder .RequestsExpanded}}<p class="events-more small">{{if .ReqOlder}}<a href="{{.RequestsURL .ReqOlder}}">{{icon "arrow-down"}}Show older requests</a>{{end}}{{if .RequestsExpanded}}<a href="{{.RequestsURL 0}}">Newest only</a>{{end}}</p>{{end}}
</section>{{else if .OnHistory}}<p class="empty">{{icon "info"}}{{if .Query}}No request since the gate last started matches the search.{{else if .ViewAll}}No requests since the gate last started.{{else}}No requests of yours since the gate last started.{{end}} Older requests are in the events below.</p>{{end}}</div>{{end}}`

// accessCard is the person's activation. Locked: a prominent panel with the
// time and UNLOCK (the passkey, then an OTP where Passbolt is used). Active:
// one line – state and "Lock mine" – with activating again (to extend) and
// the targets behind a disclosure. For
// administrators the emergency stop sits next to it: "Lock all", what it
// does in its tooltip (and for screen readers in the button's own text).
const accessCard = `{{define "lockall"}}{{if .Admin}}<form class="access-lock lockall" method="post" action="{{path "/lock-all"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-danger btn-small" title="Emergency stop: locks the access of every person at once – loaded secrets are dropped and everybody has to activate again.">{{icon "power"}}Lock all<span class="vh"> – emergency stop: locks the access of every person</span></button></form>{{end}}{{end}}
{{- define "unlockform"}}{{if .Vault.Problem}}<div class="alert alert-danger" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>The secret store cannot be used</strong><p>{{.Vault.Problem}}</p></div></div>
{{- else if .Vault.CanUnlock}}{{if .Vault.PassboltKeyMissing}}<div class="alert alert-warning" role="alert">{{icon "alert-triangle"}}<div class="alert-body"><strong>Unlocking is possible only without Passbolt</strong><p>This gate also loads credentials from Passbolt, but the Passbolt account key is not in its secret store.{{if .Admin}} Add it on <a href="{{path "/settings/secrets"}}">Settings → Secrets</a> (Passbolt account key).{{else}} An administrator has to add it.{{end}}</p></div></div>{{end}}<form id="pk-unlock" class="form-row unlock-form" method="post" action="{{path "/activate/passkey"}}" data-progress="{{path "/activate/progress"}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="response" value=""><input type="hidden" name="prf" value=""><input type="hidden" name="open" value="{{if .Status.Active}}keep{{else}}all{{end}}"><input type="hidden" name="level" value="{{if eq .Status.Level "read-only"}}ro{{else}}rw{{end}}">
<div class="field"><label for="ttl">Open for</label>
<select id="ttl" name="ttl"><option value="">each target its own time</option>{{range .TTLs}}<option value="{{.}}">at most {{.}}</option>{{end}}</select></div>
{{if .Vault.Passbolt}}<div class="field" data-otp-step hidden><label for="otp">One-time password</label>
<input id="otp" class="otp" name="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6,8}" maxlength="8" size="8" required disabled aria-describedby="otp-help"></div>
<button class="btn-primary" data-otp-step hidden disabled>{{icon "unlock"}}Continue</button>{{end}}
{{if .Status.Active}}<button type="button" class="btn-primary" data-passkey-unlock data-form="pk-unlock" data-begin="{{path "/activate/begin"}}">{{icon "unlock"}}Activate again{{if eq .Status.Level "read-only"}} (read-only){{end}}</button>{{if eq .Status.Level "read-only"}}
<button type="button" class="btn-primary" data-passkey-unlock data-form="pk-unlock" data-begin="{{path "/activate/begin"}}" data-level="rw" title="Load the write keys too, so that you can approve writes">{{icon "unlock"}}UNLOCK – READ + WRITE</button>{{end}}{{else}}<div class="unlock-buttons" data-unlock-step><button type="button" class="btn-primary btn-unlock" data-passkey-unlock data-form="pk-unlock" data-begin="{{path "/activate/begin"}}" data-level="ro" title="Load only the read keys: the agent can read; no write can be approved until you unlock for writing">{{icon "lock"}}UNLOCK – READ ONLY</button>
<button type="button" class="btn-primary btn-unlock" data-passkey-unlock data-form="pk-unlock" data-begin="{{path "/activate/begin"}}" data-level="rw" title="Load the read and the write keys: you can approve writes">{{icon "lock"}}UNLOCK – READ + WRITE</button>
</div>
<span class="unlock-closed" data-unlock-step><input type="checkbox" id="unlock-closed" name="closed" value="1"><label for="unlock-closed">start with every target closed</label></span>{{end}}
{{if .Vault.Passbolt}}
<span class="unlock-closed" data-unlock-step><input type="checkbox" id="unlock-store-only" name="store_only" value="1"{{if .Vault.PassboltKeyMissing}} checked{{end}} aria-describedby="store-only-help"><label for="unlock-store-only">unlock without Passbolt</label> <span id="store-only-help" class="muted">– no one-time password; loads only the keys kept in the gate, e.g. when Passbolt is down</span></span>{{end}}
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Unlocking with a passkey needs JavaScript – enable it for this page.</span></noscript>
<p id="otp-help" class="help">Unlocking asks for your passkey{{if .Vault.Passbolt}}, then for the 6–8 digit code from your own Passbolt (this gate also loads credentials from Passbolt){{end}}. It loads the secrets of your targets into the gate for the chosen time; the agent never sees them.{{if not .Status.Active}} <b>READ ONLY</b> loads only what reading needs – no write can be approved; <b>READ + WRITE</b> also loads the write keys. With <i>start with every target closed</i>, unlock afterwards only the targets the agent may use.{{else}} Activating again keeps your level and your choice of open targets.{{end}}</p></form>
<div class="busy-dialog" data-unlock-dialog hidden role="alertdialog" aria-modal="true" aria-labelledby="busy-h" aria-describedby="busy-msg"><div class="busy-box">
<span class="busy-spin" aria-hidden="true"></span><h2 id="busy-h">Unlocking</h2>
<p id="busy-msg" class="busy-msg" aria-live="polite">Opening the secret store…</p>
<div class="busy-bar" aria-hidden="true"><span data-bar></span></div>
<p class="help">Opening the gate's secret store with your passkey{{if .Vault.Passbolt}}, signing in to Passbolt with your one-time password (unless you unlock without it){{end}} and loading the keys of your targets. Keep this page open.</p></div></div>
{{- else if .Vault.Waiting}}<p class="help">{{icon "clock"}}Your passkey is enrolled for unlocking and waits for an administrator to grant it the secret store (<a href="{{path "/passkeys"}}">My passkeys</a>).</p>
{{- else if .Vault.MayCreate}}<p class="help">{{icon "info"}}This gate is unlocked with a passkey, and its secret store does not exist yet. You are an administrator: enrol a passkey on <a href="{{path "/passkeys"}}">My passkeys</a> and that creates the store, held by your passkey.</p>
{{- else if .Vault.NoStore}}<p class="help">{{icon "info"}}This gate is unlocked with a passkey, and its secret store does not exist yet: an administrator creates it first. Then enrol one of your passkeys on <a href="{{path "/passkeys"}}">My passkeys</a>.</p>
{{- else}}<p class="help">{{icon "info"}}This gate is unlocked with a passkey. Enrol one of your passkeys for unlocking on <a href="{{path "/passkeys"}}">My passkeys</a>; an administrator then grants it the secret store.</p>{{end}}{{end}}
{{- define "targets"}}{{if .Status.Targets}}<div class="table-wrap"><table><thead><tr><th scope="col">Target</th><th scope="col">Kind</th><th scope="col">Read mode</th><th scope="col">Write</th><th scope="col">Access</th></tr></thead><tbody>
{{range .Status.Targets}}<tr{{if or .Closed .NoKey}} class="t-closed"{{end}}><th scope="row"><span class="tname">{{.Name}}</span>{{if .Description}}<span class="desc">{{.Description}}</span>{{end}}{{if .KeyProblem}}<span class="desc t-problem">Not opened: {{.KeyProblem}}.</span>{{else if .WriteProblem}}<span class="desc t-problem">Writes will not work: {{.WriteProblem}}.</span>{{end}}</th>
<td>{{template "badge" (badge "kind" .Kind)}}</td><td>{{template "badge" (badge "mode" .ROMode)}}</td>
<td>{{if .RW}}{{if eq .RWScope "filtered"}}{{template "badge" (badge "right" "rw-filtered")}}<span class="desc">{{range $i, $f := .RWFilters}}{{if $i}}, {{end}}{{$f.Name}}{{end}}</span>{{else}}{{template "badge" (badge "right" "rw")}}{{end}}{{else}}{{template "badge" (badge "right" "ro")}}{{end}}</td>
<td><div class="t-access">{{if .Active}}<span class="badge badge-success">{{icon "unlock"}}until {{lthm .Until}}</span>{{else if .NoKey}}{{template "badge" (badge "access" "no-key")}}{{else if .Closed}}{{template "badge" (badge "access" "closed")}}{{else}}{{template "badge" (badge "access" "locked")}}{{end}}
{{- if .Active}}<form class="t-toggle" method="post" action="{{path "/target-access"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="target" value="{{.Name}}"><input type="hidden" name="open" value="0"><button class="btn-danger-outline btn-tiny" title="Lock this target: the agent cannot use it until you unlock it again; your keys stay loaded">{{icon "lock"}}Lock<span class="vh"> {{.Name}}</span></button></form>
{{- else if .Closed}}<form class="t-toggle" method="post" action="{{path "/target-access"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="target" value="{{.Name}}"><input type="hidden" name="open" value="1"><button class="btn-info btn-tiny" title="Unlock this target for the agent (until your activation ends)">{{icon "unlock"}}Unlock<span class="vh"> {{.Name}}</span></button></form>{{end}}</div></td></tr>{{end}}
</tbody></table></div>
{{else}}<p class="empty">{{icon "info"}}No targets are assigned to you. An administrator assigns targets to your roles.</p>{{end}}{{end}}
{{- define "access"}}{{if .Status.Active}}<section class="card access access-on" aria-labelledby="access-h" data-region="access">
<div class="access-line"><h2 id="access-h">{{icon "key"}}Your access</h2>
<span class="badge badge-success">{{icon "unlock"}}active until {{lt .Status.Until}}</span>
{{if eq .Status.Level "read-only"}}{{template "badge" (badgeText "info" "eye" "read-only")}}{{else}}{{template "badge" (badgeText "warning" "pencil" "read + write")}}
<form class="access-lock" method="post" action="{{path "/read-only"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-danger-outline btn-small" title="Drop the write keys now; your read access stays">{{icon "lock"}}Back to read-only</button></form>{{end}}
<form class="access-lock" method="post" action="{{path "/lock"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-danger-outline btn-small">{{icon "lock"}}Lock mine</button></form>{{template "lockall" .}}
<details class="extend"><summary class="disclosure">{{icon "clock"}}Extend</summary>
<div class="extend-body">{{template "unlockform" .}}</div></details></div>
<details class="extend targets-open"{{if .TargetsClosed}} open{{end}}><summary class="disclosure">{{icon "server"}}Targets ({{.TargetsOpen}} of {{len .Status.Targets}} open)</summary>
<div class="extend-body"><p class="help">Lock a target and the agent cannot use it – reads and approvals on it fail with “locked” – while your keys stay loaded; unlock it again any time before your access ends.</p>{{template "targets" .}}</div></details>
</section>{{else}}<section class="card access access-off" aria-labelledby="access-h" data-region="access">
<div class="card-head"><h2 id="access-h">{{icon "key"}}Your access</h2>{{template "badge" (badge "access" "inactive")}}{{template "lockall" .}}</div>
<div class="unlock-panel"><span class="unlock-mark">{{icon "lock"}}</span>{{template "unlockform" .}}</div>
{{if .Status.Targets}}<details class="extend"><summary class="disclosure">{{icon "server"}}Your targets ({{len .Status.Targets}})</summary><div class="extend-body">{{template "targets" .}}</div></details>{{else}}{{template "targets" .}}{{end}}
</section>{{end}}{{end}}`

// viewAllSwitch is the administrators' "View all" switch of the dashboard: a
// small CSRF-protected POST that flips the choice kept in the session.
const viewAllSwitch = `{{define "viewall"}}{{if .Admin}}<form class="viewall" method="post" action="{{path "/view-all"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="all" value="{{if .ViewAll}}0{{else}}1{{end}}">{{if .OnHistory}}<input type="hidden" name="back" value="history">{{end}}
<button class="switch" role="switch" aria-checked="{{if .ViewAll}}true{{else}}false{{end}}" title="Show the requests and events of all people, not only yours"><span class="switch-track" aria-hidden="true"><span class="switch-knob"></span></span>{{icon "users"}}View all<span class="switch-state">{{if .ViewAll}}on{{else}}off{{end}}</span></button></form>{{end}}{{end}}`

var dashboard = parse("dash", `{{template "start" .}}
<div class="page-head"><h1>Dashboard</h1>{{template "viewall" .}}</div>
{{template "access" .}}
{{template "pendingsec" .}}
{{template "history" .}}
{{template "forward" .}}
{{template "eventsec" .}}
{{scripts}}{{template "end"}}`+pendingSection+rwCard+historyTable+accessCard+viewAllSwitch+forwardCard+eventsSection)

// historyTmpl is the History page: a search over both lists (a plain GET
// form, ?q=), the finished requests and the events.
var historyTmpl = parse("historypage", `{{template "start" .}}
<div class="page-head"><h1>History</h1>{{template "viewall" .}}</div>
<form class="search" method="get" action="{{path "/history"}}" role="search">
<label class="vh" for="q">Search requests and events</label><input id="q" type="search" name="q" value="{{.Query}}" maxlength="200" autocomplete="off" spellcheck="false" placeholder="Search: target, command, reason, person, code, output…">
<button class="btn-primary">{{icon "search"}}Search</button>{{if .Query}}<a class="btn" href="{{path "/history"}}">{{icon "x"}}Clear</a>{{end}}
<p class="help">Every word must appear (in any field, upper or lower case). Searches the requests below and the whole audit log, also from before the last restart.</p></form>
{{template "history" .}}
{{template "eventsec" .}}
{{scripts}}{{template "end"}}`+rwCard+historyTable+viewAllSwitch+eventsSection)

// pendingSection is the dashboard's list of requests waiting for approval –
// a live region (live.go): new requests are appended below the ones shown,
// a card is never moved or replaced while the page is open.
const pendingSection = `{{define "pendingsec"}}<div class="live-region" data-region="pending" data-count="{{len .Pending}}">{{if .Pending}}<div class="section-head"><h2>{{icon "clock"}}{{if .ViewAll}}Waiting for approval – all people{{else}}Waiting for your approval{{end}} ({{len .Pending}})</h2>{{if .ViewAll}}<span class="muted small">other people's requests can only be rejected here</span>{{end}}</div>{{range .Pending}}{{template "rwcard" .}}{{end}}
{{else if .ViewAll}}<p class="empty">{{icon "check-circle"}}Nothing is waiting for approval.</p>{{end}}</div>{{end}}`

// forwardCard is the state of the audit forwarder, shown to administrators
// with "View all" on (Forward is nil otherwise, and when forwarding is off).
const forwardCard = `{{define "forward"}}<div class="live-region" data-region="forward">{{with .Forward}}<section class="card" aria-labelledby="fwd-h">
<div class="card-head"><h2 id="fwd-h">{{icon "send"}}Audit forwarding</h2>
{{if .Connected}}{{template "badge" (badge "forward" "connected")}}{{else if .DownSince}}<span class="badge badge-danger">{{icon "plug-off"}}down since {{lt .DownSince}}</span>{{else}}{{template "badge" (badge "forward" "idle")}}{{end}}</div>
<dl class="facts"><div><dt>Receiver</dt><dd class="mono">{{.URL}}</dd></div>
<div><dt>Records</dt><dd>{{.Queued}} queued, {{.Sent}} sent, {{.Dropped}} dropped in total</dd></div>
{{if .LastError}}<div class="full"><dt>Last error</dt><dd class="mono">{{.LastError}}</dd></div>{{end}}</dl>
</section>{{end}}</div>{{end}}`

// eventsSection is the bottom of the dashboard: the recent audit records the
// person may see (their own; everybody's with "View all"), newest first, a
// live region – new records are inserted at the top. "Show older events" is
// a plain link (?events=N, no JavaScript needed); denials and errors stand
// out (badge and a tinted row), routine events stay quiet.
const eventsSection = `{{define "eventsec"}}<div class="live-region" id="events" data-region="events" data-cap="{{.EventsCap}}">{{if .Events}}<section class="card" aria-labelledby="events-h">
<div class="card-head"><h2 id="events-h">{{icon "file-text"}}{{if .ViewAll}}{{if .OnHistory}}Events{{else}}Recent events{{end}} – all people{{else}}Your {{if .OnHistory}}events{{else}}recent events{{end}}{{end}}</h2><span class="muted small">{{if .Query}}matching the search; {{end}}newest first; click a row to see all of it{{if .FromLog}} · from the audit log on disk{{end}}{{if .OnHistory}} · {{if .Raw}}with the raw records of the requests above – <a href="{{.RawURL}}">hide them</a>{{else}}requests are listed above – <a href="{{.RawURL}}">show their raw records too</a>{{end}}{{else}} · <a href="{{path "/history"}}#events">all in History</a>{{end}}</span></div>
<div class="table-wrap{{if not .OnHistory}} scroll{{end}}"><table class="ev-table"><thead><tr><th scope="col">Time</th><th scope="col">Type</th><th scope="col">Person</th><th scope="col">Session</th><th scope="col">Target</th><th scope="col">Request</th><th scope="col">Result</th></tr></thead><tbody>
{{range .Events}}<tr data-key="{{evkey .}}" class="ev-row{{if or (eq .Type "denied") (eq .Type "error")}} row-danger{{else if eq .Type "warning"}} row-warning{{end}}" tabindex="0" aria-expanded="false"><td class="time ev-time">{{lt .Time}}</td><td>{{template "badge" (badge "event" .Type)}}</td><td>{{.PrincipalName}}</td>
<td class="mono">{{printf "%.8s" .Session}}</td><td>{{if .Target}}<span class="tname">{{.Target}}</span>{{end}}</td>
<td class="mono ev-clip">{{if .Command}}{{.Command}}{{else}}{{.Method}} {{.Path}}{{if .Match}} · {{.Match}}{{end}}{{end}}{{if and (reqid .Request) (ne .Type "denied")}} <a class="ev-req" href="{{path "/rw/"}}{{.Request}}">request</a>{{end}}</td>
<td class="ev-clip">{{if .ExitCode}}exit {{.ExitCode}} {{end}}{{if .Status}}HTTP {{.Status}} {{end}}{{if .Code}}<span class="mono">{{.Code}}</span> {{end}}<span class="muted">{{.Message}}</span>{{if .Output}}<span class="ev-out mono">{{.Output}}{{if .Truncated}} …{{end}}</span>{{end}}</td></tr>{{end}}
</tbody></table></div>
{{if or .EventsOlder .EventsExpanded}}<p class="events-more small">{{if .EventsOlder}}<a href="{{.EventsURL .EventsOlder}}">{{icon "arrow-down"}}Show older events</a>{{end}}{{if .EventsExpanded}}<a href="{{.EventsURL 0}}">Newest only</a>{{end}}</p>{{end}}
</section>{{else}}<p class="empty">{{icon "info"}}{{if .Query}}No event matches the search.{{if and .OnHistory (not .Raw)}} (<a href="{{.RawURL}}">Search the raw records of requests too</a>){{end}}{{else if .ViewAll}}No events yet.{{else}}No events of yours yet.{{end}}</p>{{end}}</div>{{end}}`
