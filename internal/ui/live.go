package ui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// Live updates: an open page learns that something it shows has changed
// and fetches the affected region again.
//
// GET /admin/live is a Server-Sent Events stream of NOTIFICATIONS only:
// which kind of thing changed for the signed-in person (liveKinds) and, for
// requests, which request ids – never rendered HTML, never request content.
// The page's script (live.js) then fetches the affected regions as HTML
// fragments through the normal page routes (?fragment=<region>): the same
// handler, the same authorization and the same templates as the full page.
// Authorization therefore stays in one place; the stream would leak nothing
// even if a notification were mis-addressed – and it is addressed per
// person anyway: a member hears only of their own requests, events and
// activation; an administrator additionally of everybody's requests and
// events (what the dashboard shows them with "View all" on). Whether the
// switch is on is decided by the dashboard's handler when the fragment is
// fetched, never by the stream.
//
// The stream protocol:
//
//	retry: <ms>                      reconnect delay for EventSource
//	id: <cursor>                     on every event: what the person has been told up to here
//	event: hello   data: {}          first event (sets the cursor)
//	event: change  data: {"kinds":[…],"ids":[…],"all":bool,"resync":bool}
//	event: end     data: {"reason":"signed-out"|"superseded"|"shutdown"}
//	: hb                             heartbeat comment
//
// The cursor is "<epoch>.<person counter>" (administrators:
// "<epoch>.<person counter>.<admin counter>"): the person counter counts the
// changes concerning that person only, so a member's cursor reveals nothing
// about anybody else's activity. A page embeds the cursor it was rendered at
// (data-live-since), the script passes it on the first connection, and
// EventSource sends the last one back as Last-Event-ID when it reconnects:
// if it differs from the current cursor, the stream starts with a change
// "resync" and the script fetches every live region once – a change in a
// gap is never missed.
//
// Bounds: only a valid UI session opens a stream (others get the usual 401,
// nothing retained); at most livePerSession streams per session and
// livePerPerson per person (one more ends the oldest, which is told
// "superseded" so that it does not reconnect), at most liveGlobal in total
// (then 503). Publishing from the gate only sets bits and adds ids to a
// bounded set per stream (coalesced, never a queue) and never blocks; each
// stream writes from its own handler goroutine with a write deadline per
// send and is dropped when a send fails. A stream ends itself after
// liveLife – well before the UI's write deadline (router.UIWriteTimeout) –
// and EventSource reconnects; heartbeats detect dead connections.

// Live kinds: what may have changed. The script has the same list (tested).
const (
	kindRequests    = "requests"     // a request of yours was added or changed (ids)
	kindEvents      = "events"       // new audit records of yours
	kindAccess      = "access"       // your activation changed (activated, locked, expired)
	kindAllRequests = "all-requests" // administrators: anybody's request was added or changed (ids)
	kindAllEvents   = "all-events"   // administrators: new audit records of anybody
)

// liveKinds in bit order.
var liveKinds = []string{kindRequests, kindEvents, kindAccess, kindAllRequests, kindAllEvents}

func kindBit(k string) uint32 { return 1 << slices.Index(liveKinds, k) }

// viewerKinds is every kind a viewer can be told.
func viewerKinds(admin bool) uint32 {
	b := kindBit(kindRequests) | kindBit(kindEvents) | kindBit(kindAccess)
	if admin {
		b |= kindBit(kindAllRequests) | kindBit(kindAllEvents)
	}
	return b
}

// Bounds and timing of the live streams.
const (
	livePerSession = 4   // streams per session (browser tabs); below a browser's 6 connections per host on HTTP/1.1
	livePerPerson  = 8   // streams per person
	liveGlobal     = 128 // streams in total (a backstop; then 503)
	liveMaxIDs     = 32  // request ids remembered per stream between two sends; more → "all"
	livePersons    = 10000

	liveLife        = 150 * time.Second // a stream ends itself after this (UI write deadline: 3 min)
	liveHeartbeat   = 20 * time.Second
	liveTick        = 5 * time.Second // activation check and request expiry
	liveSendTimeout = 10 * time.Second
	liveRetry       = 3 * time.Second
	liveMaxSince    = 128 // longest cursor accepted from the client
)

// End reasons sent in "end" events.
const (
	endSignedOut  = "signed-out"
	endSuperseded = "superseded"
	endShutdown   = "shutdown"
)

// liveTiming can be shortened by tests.
type liveTiming struct {
	life, heartbeat, tick, send, retry time.Duration
}

var defaultLiveTiming = liveTiming{liveLife, liveHeartbeat, liveTick, liveSendTimeout, liveRetry}

var (
	errLiveFull   = errors.New("too many live connections")
	errLiveClosed = errors.New("shutting down")
)

// hub routes changes to the open streams.
type hub struct {
	timing liveTiming

	mu       sync.Mutex
	epoch    string
	adminSeq uint64
	persons  map[string]*personState
	streams  []*stream // oldest first
	closed   bool
	wg       sync.WaitGroup // open streams (their handlers)
}

// personState is what the hub knows per person: how many changes concerned
// them, and the fingerprint of their activation last seen.
type personState struct {
	seq    uint64
	access string
}

type stream struct {
	ss    *session
	oid   string
	admin bool

	// guarded by hub.mu
	dirty    uint32
	ids      map[string]struct{}
	overflow bool // more than liveMaxIDs ids: "all"
	resync   bool
	check    bool // check the activation now
	ended    bool
	reason   string

	wake  chan struct{} // capacity 1: something is dirty
	endCh chan struct{} // closed when the hub ends the stream
}

func newHub(t liveTiming) *hub {
	return &hub{timing: t, epoch: newEpoch(), persons: map[string]*personState{}}
}

func newEpoch() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// person returns the state of oid (caller holds h.mu). The table is bounded:
// when it is full it starts over with a new epoch, which makes every stream
// and page resynchronise once (never a missed change).
func (h *hub) person(oid string) *personState {
	ps := h.persons[oid]
	if ps == nil {
		if len(h.persons) >= livePersons {
			h.persons = map[string]*personState{}
			h.epoch = newEpoch()
			for _, st := range h.streams {
				h.markLocked(st, viewerKinds(st.admin), "")
				st.resync = true
			}
		}
		ps = &personState{}
		h.persons[oid] = ps
	}
	return ps
}

// cursorLocked is what the person has been told up to now.
func (h *hub) cursorLocked(oid string, admin bool) string {
	c := h.epoch + "." + strconv.FormatUint(h.person(oid).seq, 10)
	if admin {
		c += "." + strconv.FormatUint(h.adminSeq, 10)
	}
	return c
}

// cursor is the cursor a page is rendered at (data-live-since).
func (h *hub) cursor(p access.Principal) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cursorLocked(p.OID, access.IsAdmin(p))
}

// markLocked sets kinds (and a request id) dirty on st and wakes it.
func (h *hub) markLocked(st *stream, kinds uint32, id string) {
	if st.ended {
		return
	}
	st.dirty |= kinds
	if id != "" && !st.overflow {
		if _, ok := st.ids[id]; !ok {
			if len(st.ids) >= liveMaxIDs {
				st.overflow, st.ids = true, map[string]struct{}{}
			} else {
				st.ids[id] = struct{}{}
			}
		}
	}
	select {
	case st.wake <- struct{}{}:
	default:
	}
}

// requestChanged is the gate's request watcher: the requester hears of it,
// administrators hear of everybody's. Never blocks.
func (h *hub) requestChanged(c approval.Change) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if c.Requester != "" {
		h.person(c.Requester).seq++
	}
	h.adminSeq++
	for _, st := range h.streams {
		if c.Requester != "" && st.oid == c.Requester {
			h.markLocked(st, kindBit(kindRequests), c.ID)
		}
		if st.admin {
			h.markLocked(st, kindBit(kindAllRequests), c.ID)
		}
	}
}

// eventRecorded is the audit log's observer: the person who acted hears of
// it, administrators hear of every record. An activation or lock (also an
// administrator's "Lock all") makes every stream check its person's
// activation – each stream tells only its own person, and only if that
// person's state changed. Never blocks.
func (h *hub) eventRecorded(e audit.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	if e.Principal != "" {
		h.person(e.Principal).seq++
	}
	h.adminSeq++
	accessChange := e.Type == audit.TypeActivate || e.Type == audit.TypeLock
	for _, st := range h.streams {
		var k uint32
		if e.Principal != "" && st.oid == e.Principal {
			k |= kindBit(kindEvents)
		}
		if st.admin {
			k |= kindBit(kindAllEvents)
		}
		if accessChange && !st.ended {
			st.check = true
			select {
			case st.wake <- struct{}{}:
			default:
			}
		}
		if k != 0 {
			h.markLocked(st, k, "")
		}
	}
}

// noteAccess records the fingerprint of oid's activation as seen now (by a
// page render or a stream's check); a change from the last one seen counts
// as a change concerning oid and tells their streams.
func (h *hub) noteAccess(oid, fp string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ps := h.person(oid)
	if ps.access == fp {
		return
	}
	if ps.access != "" {
		ps.seq++
		for _, st := range h.streams {
			if st.oid == oid {
				h.markLocked(st, kindBit(kindAccess), "")
			}
		}
	}
	ps.access = fp
}

// open registers a stream of ss. A since that is not the current cursor
// makes the stream start with a resync. It returns the cursor to send first.
func (h *hub) open(ss *session, since string) (*stream, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, "", errLiveClosed
	}
	if len(h.streams) >= liveGlobal {
		return nil, "", errLiveFull
	}
	st := &stream{ss: ss, oid: ss.p.OID, admin: access.IsAdmin(ss.p), ids: map[string]struct{}{},
		wake: make(chan struct{}, 1), endCh: make(chan struct{})}
	// tabs: one more than allowed ends the oldest of the session / person
	var ofSession, ofPerson []*stream
	for _, o := range h.streams {
		if o.ss == ss {
			ofSession = append(ofSession, o)
		}
		if o.oid == st.oid {
			ofPerson = append(ofPerson, o)
		}
	}
	if len(ofSession) >= livePerSession {
		h.endLocked(ofSession[0], endSuperseded)
		ofPerson = slices.DeleteFunc(ofPerson, func(o *stream) bool { return o == ofSession[0] })
	}
	if len(ofPerson) >= livePerPerson {
		h.endLocked(ofPerson[0], endSuperseded)
	}
	h.streams = append(h.streams, st)
	h.wg.Add(1)
	cur := h.cursorLocked(st.oid, st.admin)
	if since != cur {
		st.resync = true
		h.markLocked(st, viewerKinds(st.admin), "")
	}
	return st, cur, nil
}

// endLocked ends st with reason (its handler sends "end" and returns) and
// takes it out of the counts at once.
func (h *hub) endLocked(st *stream, reason string) {
	if st.ended {
		return
	}
	st.ended, st.reason = true, reason
	close(st.endCh)
	h.streams = slices.DeleteFunc(h.streams, func(o *stream) bool { return o == st })
}

// release is called when st's handler returns.
func (h *hub) release(st *stream) {
	h.mu.Lock()
	if !st.ended {
		st.ended = true
		close(st.endCh)
		h.streams = slices.DeleteFunc(h.streams, func(o *stream) bool { return o == st })
	}
	h.mu.Unlock()
	h.wg.Done()
}

// endSession ends every stream of ss (sign-out, expiry).
func (h *hub) endSession(ss *session, reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, st := range slices.Clone(h.streams) {
		if st.ss == ss {
			h.endLocked(st, reason)
		}
	}
}

// liveNote is one take of a stream's dirty state.
type liveNote struct {
	kinds  []string
	ids    []string
	all    bool
	resync bool
	check  bool
	cursor string
}

func (n liveNote) empty() bool { return len(n.kinds) == 0 }

// take returns and clears what is dirty on st, with the cursor it brings the
// person to.
func (h *hub) take(st *stream) liveNote {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := liveNote{all: st.overflow, resync: st.resync, check: st.check, cursor: h.cursorLocked(st.oid, st.admin)}
	for i, k := range liveKinds {
		if st.dirty&(1<<i) != 0 {
			n.kinds = append(n.kinds, k)
		}
	}
	for id := range st.ids {
		n.ids = append(n.ids, id)
	}
	slices.Sort(n.ids)
	st.dirty, st.overflow, st.resync, st.check = 0, false, false, false
	st.ids = map[string]struct{}{}
	return n
}

// count is the number of open streams (tests).
func (h *hub) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.streams)
}

// shutdown ends every stream and waits for their handlers to return.
func (h *hub) shutdown() {
	h.mu.Lock()
	h.closed = true
	for _, st := range slices.Clone(h.streams) {
		h.endLocked(st, endShutdown)
	}
	h.mu.Unlock()
	h.wg.Wait()
}

// accessFingerprint is what the dashboard's access card shows of a status.
func accessFingerprint(st *gate.Status) string {
	var b strings.Builder
	f := func(active bool, until *time.Time) {
		b.WriteString(strconv.FormatBool(active))
		if until != nil {
			b.WriteString("@" + strconv.FormatInt(until.Unix(), 10))
		}
		b.WriteByte(';')
	}
	f(st.Active, st.Until)
	for _, t := range st.Targets {
		b.WriteString(t.Name + "=")
		if t.Closed {
			b.WriteString("closed")
		}
		b.WriteString(t.KeyProblem + "|" + t.WriteProblem)
		f(t.Active, t.Until)
	}
	return b.String()
}

// sameOrigin refuses what a browser marks as coming from elsewhere: an
// Origin that is not the gate's own, or Sec-Fetch-Site other than
// same-origin. There is no CORS: nothing else can read the stream anyway.
func sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" && o != "https://"+r.Host {
		return false
	}
	if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" {
		return false
	}
	return true
}

// liveStream serves GET /admin/live.
func (s *Server) liveStream(w http.ResponseWriter, r *http.Request) {
	ss := s.currentSession(r)
	if ss == nil {
		errorPage(w, http.StatusUnauthorized, "not signed in")
		return
	}
	if !sameOrigin(r) {
		errorPage(w, http.StatusForbidden, "cross-origin request")
		return
	}
	since := r.Header.Get("Last-Event-ID")
	if since == "" {
		since = r.URL.Query().Get("since")
	}
	if len(since) > liveMaxSince {
		since = ""
	}
	st, cur, err := s.live.open(ss, since)
	if err != nil {
		w.Header().Set("Retry-After", "30")
		errorPage(w, http.StatusServiceUnavailable, "live updates are not available right now – reload the page later")
		return
	}
	defer s.live.release(st)

	t := s.live.timing
	start := time.Now()
	end := start.Add(t.life)
	rc := http.NewResponseController(w)
	// HTTP/1.1: the server's ReadTimeout would cancel the request (and end
	// the stream) while it runs; the stream is bounded by end instead.
	_ = rc.SetReadDeadline(end.Add(10 * time.Second))
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // a reverse proxy must not buffer the stream
	w.WriteHeader(http.StatusOK)

	send := func(b string) bool {
		d := time.Now().Add(t.send)
		if last := end.Add(5 * time.Second); d.After(last) {
			d = last
		}
		_ = rc.SetWriteDeadline(d)
		if _, err := w.Write([]byte(b)); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("retry: " + strconv.FormatInt(t.retry.Milliseconds(), 10) + "\nid: " + cur + "\nevent: hello\ndata: {}\n\n") {
		return
	}

	lifeT := time.NewTimer(t.life)
	defer lifeT.Stop()
	hb := time.NewTicker(t.heartbeat)
	defer hb.Stop()
	tick := time.NewTicker(t.tick)
	defer tick.Stop()
	sessionOver := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !s.now().Before(ss.expires)
	}
	for {
		check := false
		select {
		case <-st.endCh:
			s.live.mu.Lock()
			reason := st.reason
			s.live.mu.Unlock()
			if reason != "" {
				send("event: end\ndata: {\"reason\":\"" + reason + "\"}\n\n")
			}
			return
		case <-r.Context().Done():
			return
		case <-lifeT.C:
			return // graceful: EventSource reconnects after retry
		case <-hb.C:
			if !send(": hb\n\n") {
				return
			}
			continue
		case <-tick.C:
			if sessionOver() {
				send("event: end\ndata: {\"reason\":\"" + endSignedOut + "\"}\n\n")
				return
			}
			s.gate.ExpireRequests()
			check = true
		case <-st.wake:
		}
		n := s.live.take(st)
		if check || n.check {
			if status, err := s.gate.Status(ss.p); err == nil {
				s.live.noteAccess(st.oid, accessFingerprint(status))
			}
			n2 := s.live.take(st)
			n = mergeNotes(n, n2)
		}
		if n.empty() {
			continue
		}
		data, _ := json.Marshal(struct {
			Kinds  []string `json:"kinds"`
			IDs    []string `json:"ids,omitempty"`
			All    bool     `json:"all,omitempty"`
			Resync bool     `json:"resync,omitempty"`
		}{n.kinds, n.ids, n.all, n.resync})
		if !send("id: " + n.cursor + "\nevent: change\ndata: " + string(data) + "\n\n") {
			return
		}
	}
}

func mergeNotes(a, b liveNote) liveNote {
	for _, k := range b.kinds {
		if !slices.Contains(a.kinds, k) {
			a.kinds = append(a.kinds, k)
		}
	}
	slices.SortFunc(a.kinds, func(x, y string) int { return slices.Index(liveKinds, x) - slices.Index(liveKinds, y) })
	for _, id := range b.ids {
		if !slices.Contains(a.ids, id) {
			a.ids = append(a.ids, id)
		}
	}
	slices.Sort(a.ids)
	if len(a.ids) > liveMaxIDs {
		a.ids, a.all = nil, true
	}
	if a.all {
		a.ids = nil
	}
	a.all = a.all || b.all
	if a.all {
		a.ids = nil
	}
	a.resync = a.resync || b.resync
	a.cursor = b.cursor
	return a
}
