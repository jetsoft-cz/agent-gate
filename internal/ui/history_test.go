package ui

import (
	"fmt"
	"html"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
)

// withFiles is the test's audit log: the in-memory records of setup for the
// rest of the UI, and a real audit log on disk for History.
type withFiles struct {
	*memEvents
	files *audit.Log
}

func (w withFiles) History(f func(audit.Event) bool) error { return w.files.History(f) }
func (w withFiles) HistoryOf(sub string, f func(audit.Event) bool) error {
	return w.files.HistoryOf(sub, f)
}

// History lists the audit records from the files on disk – also those from
// before a restart, which the in-memory buffer no longer has – 100 at a time
// with "Show older events", in one long page (no scroll box), only the
// person's own (everybody's with "View all"), and the search narrows them:
// every word, any field, any case, the search kept by the paging links.
func TestHistoryEventsFromDiskAndSearch(t *testing.T) {
	e := setup(t)
	dir := t.TempDir()
	l, err := audit.Open(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	old := time.Date(2026, 10, 1, 9, 0, 0, 0, time.Local)
	for i := range 120 {
		l.Record(audit.Event{Time: old.Add(time.Duration(i) * time.Minute), Type: audit.TypeRO, Principal: alice.OID, PrincipalName: "Alice", Target: "box", Command: fmt.Sprintf("uptime-%03d", i)})
	}
	l.Record(audit.Event{Time: old.Add(-24 * time.Hour), Type: audit.TypeRWRequest, Principal: alice.OID, PrincipalName: "Alice", Target: "box",
		Command: "systemctl restart Kafka", Message: "the broker hangs"})
	l.Record(audit.Event{Time: old.Add(-25 * time.Hour), Type: audit.TypeDenied, Principal: alice.OID, PrincipalName: "Alice", Target: "inv",
		Method: "POST", Path: "/rpc", Rule: "POST /rpc", Match: "method=<b>dropDevice"})
	l.Record(audit.Event{Time: old.Add(-24 * time.Hour), Type: audit.TypeRO, Principal: bob.OID, PrincipalName: "Bob", Target: "box", Command: "cat bobs-only-file"})
	e.ui.events = withFiles{e.events, l}

	a := e.signedIn(t, alice)
	_, page := a.get(t, "/history")
	if !strings.Contains(page, "from the audit log on disk") || strings.Count(page, `class="ev-row`) != 100 ||
		!strings.Contains(page, "uptime-119") || strings.Contains(page, "uptime-019") {
		t.Fatalf("first page: %d rows", strings.Count(page, `class="ev-row`))
	}
	if strings.Contains(page, "table-wrap scroll") {
		t.Error("History lists events in a scroll box")
	}
	if !strings.Contains(page, `href="`+path("/history")+`?events=200#events"`) {
		t.Error("no Show older events link")
	}
	_, page = a.get(t, "/history?events=200")
	if strings.Count(page, `class="ev-row`) != 122 || !strings.Contains(page, "POST /rpc · method=&lt;b&gt;dropDevice") || !strings.Contains(page, "Kafka") || strings.Contains(page, "bobs-only-file") {
		t.Errorf("all of Alice's records: %d rows", strings.Count(page, `class="ev-row`))
	}
	if strings.Contains(page, "Show older events") {
		t.Error("Show older events with nothing older")
	}

	// the search: every word, any case, any field (command and reason)
	for q, want := range map[string]int{"kafka": 1, "RESTART broker": 1, "kafka nothing": 0, "method= dropdevice": 1, "uptime-05": 10} {
		_, page := a.get(t, "/history?q="+url.QueryEscape(q))
		if n := strings.Count(page, `class="ev-row`); n != want {
			t.Errorf("search %q: %d rows, want %d", q, n, want)
		}
		if !strings.Contains(html.UnescapeString(page), `value="`+q+`"`) {
			t.Errorf("search %q not kept in the field", q)
		}
	}
	if _, page := a.get(t, "/history?q=bobs-only-file"); strings.Contains(page, "bobs-only-file</td>") || !strings.Contains(page, "No event matches the search.") {
		t.Error("search shows somebody else's record to a member")
	}
	// paging keeps the search; the fragment is the page's region
	_, page = a.get(t, "/history?q=uptime")
	if !strings.Contains(page, `href="`+path("/history")+`?events=200&amp;q=uptime#events"`) {
		t.Error("Show older events drops the search")
	}
	if _, frag := a.get(t, "/history?q=kafka&fragment=events"); strings.Count(frag, `class="ev-row`) != 1 || !strings.Contains(page+frag, frag) {
		t.Error("fragment does not keep the search")
	}

	// an administrator with View all sees everybody's records
	ad := e.signedIn(t, admin)
	ad.action(t, "/view-all", url.Values{"all": {"1"}})
	if _, page := ad.get(t, "/history?q=bobs-only-file"); strings.Count(page, `class="ev-row`) != 1 {
		t.Error("View all: Bob's record not found")
	}
}
