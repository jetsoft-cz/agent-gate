package ui

import (
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
)

type fakeForward struct{ st audit.ForwardState }

func (f fakeForward) State() audit.ForwardState { return f.st }

// The audit forwarder's state is shown read-only on the dashboard of an
// administrator with "View all" on; nothing is shown when forwarding is off,
// with the switch off, or to anybody else.
func TestAuditForwardStateOnDashboard(t *testing.T) {
	e := setup(t)
	a := e.signedIn(t, admin)
	a.action(t, "/view-all", url.Values{"all": {"1"}})
	if _, page := a.get(t, "/"); strings.Contains(page, "Audit forwarding") {
		t.Fatal("shown while forwarding is off")
	}
	since := time.Date(2026, 12, 5, 9, 30, 0, 0, time.Local)
	e.Gate.AuditForward = fakeForward{audit.ForwardState{URL: "syslog+tls://logs.test:6514", DownSince: &since, Queued: 42, Dropped: 7, Sent: 1000, LastError: "dial tcp: connection refused"}}
	_, page := a.get(t, "/")
	for _, want := range []string{"Audit forwarding", "syslog+tls://logs.test:6514", "down since <time class=\"lt\"", ">2026-12-05 09:30:00</time>", "42 queued", "1000 sent", "7 dropped in total", "connection refused"} {
		if !strings.Contains(html.UnescapeString(page), want) {
			t.Errorf("missing %q", want)
		}
	}
	if _, frag := a.get(t, "/?fragment=forward"); !strings.Contains(frag, "Audit forwarding") || !strings.Contains(page, frag) {
		t.Error("forward fragment")
	}
	e.Gate.AuditForward = fakeForward{audit.ForwardState{URL: "syslog+tcp://logs.test:514", Connected: true}}
	if _, page := a.get(t, "/"); !regexp.MustCompile(`<span class="badge badge-success"><svg [^>]*>(?:<[^>]*>)*</svg>connected</span>`).MatchString(page) {
		t.Error("connected state not shown")
	}
	// the switch off: not shown
	a.action(t, "/view-all", url.Values{"all": {"0"}})
	if _, page := a.get(t, "/"); strings.Contains(page, "Audit forwarding") {
		t.Error("shown with the switch off")
	}
	// not for anybody else, not even with the flag forced into the session
	b := e.signedIn(t, alice)
	bs := b.session(t)
	e.ui.mu.Lock()
	bs.viewAll = true
	e.ui.mu.Unlock()
	if _, page := b.get(t, "/"); strings.Contains(page, "Audit forwarding") || strings.Contains(page, "logs.test") {
		t.Error("non-admin sees the forwarder")
	}
	if _, frag := b.get(t, "/?fragment=forward"); strings.Contains(frag, "logs.test") {
		t.Error("non-admin forward fragment")
	}
	if st, err := e.Gate.AuditForwardState(principalOf(alice)); err == nil || st != nil {
		t.Error("AuditForwardState for a non-admin")
	}
}
