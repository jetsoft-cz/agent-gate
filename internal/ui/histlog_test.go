package ui

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

// toBoth writes the gate's records to the memory of the test and to files.
type toBoth struct{ a, b audit.Recorder }

func (t toBoth) Record(e audit.Event) { t.a.Record(e); t.b.Record(e) }

func withLog(t *testing.T, e *env) *audit.Log {
	t.Helper()
	l, err := audit.Open(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	e.ui.events = withFiles{e.events, l}
	e.Gate.Audit = toBoth{e.events, l}
	return l
}

// A request survives a restart as one row of History: why, everything that
// was sent, who approved it, when and how, and what came back. Its records
// are not listed a second time among the events, unless asked for.
func TestHistoryRequestAfterRestart(t *testing.T) {
	e := setup(t)
	withLog(t, e)
	ctx := context.Background()
	e.Activate(t, principalOf(alice))
	a := e.signedIn(t, alice)
	r, err := e.Gate.RWRequest(ctx, principalOf(alice), "api", []approval.Step{{HTTP: &httpexec.Request{Method: "PUT", Path: "/dns/first",
		Headers: map[string]string{"If-None-Match": "*"}, Body: `{"TTL":300,"ip":"192.0.2.98"}`}}}, "New DNS name for the invoices")
	if err != nil {
		t.Fatal(err)
	}
	a.approve(t, r.ID, url.Values{"hash": {r.Hash}})
	waitFinal(t, e, alice, r.ID)
	// a second one, waiting when the gate stops
	w, err := e.Gate.RWRequest(ctx, principalOf(alice), "api", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/later"}}}, "never answered")
	if err != nil {
		t.Fatal(err)
	}
	if _, page := a.get(t, "/history"); strings.Contains(page, w.ID) {
		t.Error("History lists a pending request")
	}

	e.Gate.Queue = approval.NewQueue() // the restart
	_, page := a.get(t, "/history")
	page = html.UnescapeString(page)
	for _, want := range []string{`data-rid="` + r.ID + `" data-state="done"`, "New DNS name for the invoices</span>", "If-None-Match: *", `{"TTL":300,"ip":"192.0.2.98"}`,
		"Approved by <strong>Alice</strong>", `with passkey "test"`, "HTTP 200", r.Hash, `data-rid="` + w.ID + `" data-state="undecided"`, "from the audit log on disk"} {
		if !strings.Contains(page, want) {
			t.Errorf("History after a restart lacks %q", want)
		}
	}
	events := func(q string) string { _, f := a.get(t, "/history?fragment=events"+q); return f }
	if f := events(""); strings.Contains(f, "rw_request") || strings.Contains(f, "rw_decision") || strings.Contains(f, "rw_result") || !strings.Contains(f, "raw=1") {
		t.Error("the request's records are listed as events too")
	}
	if f := events("&raw=1"); !strings.Contains(f, "rw_request") || !strings.Contains(f, "rw_decision") || !strings.Contains(f, "rw_result") {
		t.Error("raw records missing")
	}
	// the search finds the whole request by any of its records
	for q, want := range map[string]bool{"192.0.2.98": true, "invoices passkey": true, "invoices nothing": false} {
		if _, f := a.get(t, "/history?fragment=history&q="+url.QueryEscape(q)); strings.Contains(f, r.ID) != want {
			t.Errorf("search %q", q)
		}
	}
	// its own page, for the person and an administrator only
	if resp, page := a.get(t, "/rw/"+r.ID); resp.StatusCode != http.StatusOK || !strings.Contains(html.UnescapeString(page), `"ip":"192.0.2.98"`) {
		t.Error("no own page after a restart")
	}
	if resp, _ := e.signedIn(t, admin).get(t, "/rw/"+r.ID); resp.StatusCode != http.StatusOK {
		t.Error("administrator: no page")
	}
	b := e.signedIn(t, bob)
	if resp, _ := b.get(t, "/rw/"+r.ID); resp.StatusCode != http.StatusNotFound {
		t.Error("bob opens alice's request")
	}
	if _, page := b.get(t, "/history?q=invoices"); strings.Contains(page, r.ID) {
		t.Error("bob's History lists alice's request")
	}
}

// A rejection by an administrator is part of the requester's request, and an
// event of the administrator, whose request it is not.
func TestHistoryRejectedByAdmin(t *testing.T) {
	e := setup(t)
	withLog(t, e)
	r := e.request(t, alice, "api", "x")
	ad := e.signedIn(t, admin)
	ad.action(t, "/rw/"+r.ID+"/reject", url.Values{"note": {"not today"}})
	e.Gate.Queue = approval.NewQueue()
	_, page := e.signedIn(t, alice).get(t, "/history")
	if !strings.Contains(page, `data-state="rejected"`) || !strings.Contains(page, "rejected by "+admin.Name) || !strings.Contains(page, "not today") {
		t.Error("alice does not see the rejection")
	}
	if _, f := ad.get(t, "/history?fragment=events"); !strings.Contains(f, "not today") {
		t.Error("the administrator does not see their own rejection")
	}
}

// Expiry is recorded, once.
func TestHistoryExpired(t *testing.T) {
	e := setup(t)
	withLog(t, e)
	e.Gate.Queue.TTL = time.Millisecond
	r := e.request(t, alice, "api", "x")
	time.Sleep(5 * time.Millisecond)
	e.Gate.ExpireRequests()
	e.Gate.ExpireRequests()
	n := 0
	for _, ev := range e.events.Recent(100) {
		if ev.Type == audit.TypeRWExpired && ev.Request == r.ID && ev.Principal == alice.OID {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d expiry records", n)
	}
	e.Gate.Queue = approval.NewQueue()
	if _, page := e.signedIn(t, alice).get(t, "/history"); !strings.Contains(page, `data-state="expired"`) {
		t.Error("not shown as expired")
	}
}

// What requests look like that were recorded before the log held the steps,
// and how the state follows from the records.
func TestRequestFromLog(t *testing.T) {
	res := func(step int, m, p, code string) audit.Event {
		return audit.Event{Type: audit.TypeRWResult, Step: step, Method: m, Path: p, Status: 200, Code: code}
	}
	ok := audit.Event{Type: audit.TypeRWDecision, Code: "approved", PrincipalName: "Alice", Message: "with a click"}
	old := audit.Event{Type: audit.TypeRWRequest, Request: "r", Message: "why", Command: "PUT /a\nPUT /b"}
	whole := audit.Event{Type: audit.TypeRWRequest, Request: "r", Kind: "ssh", Steps: []audit.Step{{Exec: "a"}, {Exec: "b"}}}
	for _, tt := range []struct {
		name  string
		e     audit.Event
		later []audit.Event // newest first
		state string
		steps int
	}{
		{"old, all ran", old, []audit.Event{res(2, "PUT", "/b", ""), res(1, "PUT", "/a", ""), ok}, approval.Done, 2},
		{"old, one ran", old, []audit.Event{res(1, "PUT", "/a", ""), ok}, approval.Unknown, 2},
		{"old, failed", old, []audit.Event{res(1, "PUT", "/a", "failed"), ok}, approval.Failed, 2},
		{"old, no decision", old, nil, stateUndecided, 2},
		{"old, several lines", audit.Event{Type: audit.TypeRWRequest, Command: "cat <<X\nhi\nX"}, nil, stateUndecided, 1},
		{"stopped while running", whole, []audit.Event{ok}, approval.Unknown, 2},
		{"done", whole, []audit.Event{{Type: audit.TypeRWResult, Step: 2}, {Type: audit.TypeRWResult, Step: 1}, ok}, approval.Done, 2},
		{"result unknown", whole, []audit.Event{{Type: audit.TypeRWResult, Step: 1, Code: "outcome_unknown"}, ok}, approval.Unknown, 2},
	} {
		h := requestFromLog(tt.e, tt.later)
		if h.State != tt.state || len(h.Steps) != tt.steps || h.Partial != (len(tt.e.Steps) == 0) {
			t.Errorf("%s: state %s, %d steps, partial %v", tt.name, h.State, len(h.Steps), h.Partial)
		}
	}
}

// A long text is cut in a list, with a link to the page that has all of it.
func TestHistoryLongContent(t *testing.T) {
	e := setup(t)
	withLog(t, e)
	body := strings.Repeat("b", 100<<10) + "THE-END"
	e.request(t, alice, "api", "x") // not listed: pending
	r, err := e.Gate.RWRequest(context.Background(), principalOf(alice), "api", []approval.Step{{HTTP: &httpexec.Request{Method: "PUT", Path: "/x", Body: body}}}, "long")
	if err != nil {
		t.Fatal(err)
	}
	e.Gate.Reject(context.Background(), principalOf(alice), r.ID, "")
	a := e.signedIn(t, alice)
	if _, page := a.get(t, "/history"); strings.Contains(page, "THE-END") || !strings.Contains(page, "Only the beginning is shown here") {
		t.Error("list")
	}
	if _, page := a.get(t, "/rw/"+r.ID); !strings.Contains(page, "THE-END") || strings.Contains(page, "Only the beginning is shown here") {
		t.Error("own page")
	}
}
