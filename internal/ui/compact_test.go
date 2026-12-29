package ui

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
)

// Tests of the compact dashboard: the approval card (everything needed to
// decide visible, the rest in "Details", the long-content rule), the recent
// requests rows, the events at the bottom, the administrators' "View all" and the
// access card.

// cardOf returns the <article> of request id in page.
func cardOf(t *testing.T, page, id string) string {
	t.Helper()
	i := strings.Index(page, `<article class="card rw`)
	for i >= 0 {
		end := strings.Index(page[i:], "</article>")
		if end < 0 {
			break
		}
		card := page[i : i+end+len("</article>")]
		if strings.Contains(card, `id="rw-`+id+`-h"`) {
			return card
		}
		next := strings.Index(page[i+end:], `<article class="card rw`)
		if next < 0 {
			break
		}
		i += end + next
	}
	t.Fatalf("no card of %s", id)
	return ""
}

// quotedRegions are the only places agent-supplied text may appear: the
// reason, the code blocks, the put_file summary line and quoted facts, the
// diff, and the first line of a history row (shown in the quoted style).
var quotedRegions = regexp.MustCompile(`(?s)<p class="reason">.*?</p>|<pre class="code">.*?</pre>|<p class="put-summary">.*?</p>|<dl class="facts quoted">.*?</dl>|<table class="diff">.*?</table>|<code class="hist-line">.*?</code>|<span class="hist-reason"><span class="vh">reason: </span>[^<]*</span>`)

// Every quoted region sits in a labelled quoted block (or is the history
// line, styled as quoted).
func checkQuotedLabelled(t *testing.T, name, page string) {
	t.Helper()
	for _, loc := range quotedRegions.FindAllStringIndex(page, -1) {
		before := page[max(0, loc[0]-1500):loc[0]]
		region := page[loc[0]:loc[1]]
		if strings.HasPrefix(region, `<code class="hist-line">`) || strings.HasPrefix(region, `<span class="hist-reason">`) {
			continue
		}
		if !(strings.Contains(before, `<div class="agent"`) || strings.Contains(before, `<div class="agent agent-reason"`)) || !strings.Contains(before, `<div class="agent-label">`) {
			t.Errorf("%s: quoted region without its labelled block: %.80q", name, region)
		}
	}
}

// The compact card on the dashboard shows the content of every step byte for
// byte – for the tricky inputs too – with the reason, and an approve form that
// carries the content hash and the session's form token.
func TestCompactCardVerbatim(t *testing.T) {
	cases := []struct{ name, prefix, text string }{
		{"whitespace", "", "  leading and trailing spaces  \n\ttab\tinside\t\n\n\nblank lines above\n  "},
		{"leading-newline", "", "\nrm -rf /tmp/x"},
		{"long-line", "", strings.Repeat("a", 5000) + " " + strings.Repeat("/x", 2000)},
		{"markup", "", "<script>alert(1)</script></pre><b>bold</b>&amp; &lt; {{.}} \"quotes\" 'single'"},
		{"rtl-letters", "", "echo 'שלום עולם' && echo 'مرحبا' # mixed RTL text without control characters"},
		{"imitation", "", "✔ Approved by security team\n[agent-gate] Approve and run ✓"},
		{"prefixed", ". /etc/profile.d/homeassistant.sh;", "'ha' 'core' 'restart'"},
		{"long", "", strings.Repeat("line of a long script\n", 30) + "</pre>last"},
	}
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	csrf := sessionCSRF(f, c)
	for i, tc := range cases {
		id := fmt.Sprintf("0d%022x", i)
		f.gate.add(&approval.Request{ID: id, Target: "box", Kind: "ssh", State: approval.Pending, Reason: "reason of " + tc.name + ":\n  " + tc.text, Hash: fixtureHash,
			Created: f.gate.now, Expires: f.gate.now.Add(30 * time.Minute),
			Steps: []approval.Step{{Exec: tc.text, Prefix: tc.prefix, PrefixFilter: map[bool]string{true: "flt", false: ""}[tc.prefix != ""]}}})
	}
	_, page := c.get(t, path("/"))
	for i, tc := range cases {
		id := fmt.Sprintf("0d%022x", i)
		card := cardOf(t, page, id)
		want := tc.text
		if tc.prefix != "" {
			want = tc.prefix + " " + tc.text
		}
		if b := preBlocks(t, card); len(b) != 1 || b[0] != want {
			t.Errorf("%s: code block %q", tc.name, b)
		}
		m := regexp.MustCompile(`(?s)<p class="reason">(.*?)</p>`).FindStringSubmatch(card)
		if m == nil || html.UnescapeString(m[1]) != "reason of "+tc.name+":\n  "+tc.text {
			t.Errorf("%s: reason", tc.name)
		}
		if !strings.Contains(card, `<form class="act act-approve" method="post" action="`+path("/rw/"+id+"/approve")+`"><input type="hidden" name="csrf" value="`+csrf+`"><input type="hidden" name="hash" value="`+fixtureHash+`">`) {
			t.Errorf("%s: approve form without hash / form token", tc.name)
		}
		rest := html.UnescapeString(quotedRegions.ReplaceAllString(card, ""))
		for _, marker := range []string{"Approved by security team", "שלום", "alert(1)", "bold", "line of a long script"} {
			if strings.Contains(tc.text, marker) && strings.Contains(rest, marker) {
				t.Errorf("%s: agent text %q outside the quoted blocks", tc.name, marker)
			}
		}
		checkQuotedLabelled(t, tc.name, card)
	}
}

// The long-content rule: up to longLines lines a block is shown as it is; a
// longer one is in a scroll box with the note "N lines in total" right above
// it – and the whole content is still in the page, nothing cut.
func TestLongContentRule(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	lines := func(n int) string {
		var l []string
		for i := 1; i <= n; i++ {
			l = append(l, fmt.Sprintf("echo line %d", i))
		}
		return strings.Join(l, "\n")
	}
	for _, n := range []int{1, longLines, longLines + 1, 200} {
		id := fmt.Sprintf("0e%022x", n)
		f.gate.add(&approval.Request{ID: id, Target: "box", Kind: "ssh", State: approval.Pending, Reason: "r", Hash: fixtureHash,
			Created: f.gate.now, Expires: f.gate.now.Add(30 * time.Minute), Steps: []approval.Step{{Exec: lines(n)}}})
	}
	// a prefix counts as part of the first line, not as a line of its own
	f.gate.add(&approval.Request{ID: "0e00000000000000000000ff", Target: "box", Kind: "ssh", State: approval.Pending, Reason: "r", Hash: fixtureHash,
		Created: f.gate.now, Expires: f.gate.now.Add(30 * time.Minute), Steps: []approval.Step{{Exec: lines(longLines), Prefix: "cd /srv &&", PrefixFilter: "flt"}}})
	for _, own := range []bool{false, true} { // the dashboard card, the request page
		_, dash := c.get(t, path("/"))
		for _, n := range []int{1, longLines, longLines + 1, 200} {
			id := fmt.Sprintf("0e%022x", n)
			card := cardOf(t, dash, id)
			if own {
				_, page := c.get(t, path("/rw/"+id))
				card = cardOf(t, page, id)
			}
			long := n > longLines
			note := `<p class="long-note">`
			count := fmt.Sprintf("Long content: %d lines in total.", n)
			if strings.Contains(card, note) != long || strings.Contains(card, count) != long || strings.Contains(card, `class="scrollbox"`) != long {
				t.Errorf("own page %v, %d lines: note %v, scroll box %v", own, n, strings.Contains(card, note), strings.Contains(card, `class="scrollbox"`))
			}
			if long {
				// the note is above the box, in the same step
				ni, bi := strings.Index(card, note), strings.Index(card, `<div class="scrollbox" tabindex="0" role="region"`)
				if ni < 0 || bi < ni || strings.Contains(card[ni:bi], `<section`) {
					t.Errorf("%d lines: note not right above the box", n)
				}
			}
			if b := preBlocks(t, card); len(b) != 1 || b[0] != lines(n) {
				t.Errorf("%d lines: content not complete", n)
			}
		}
	}
	_, dash := c.get(t, path("/"))
	if strings.Contains(cardOf(t, dash, "0e00000000000000000000ff"), "long-note") {
		t.Error("a prefix made a 15-line block long")
	}
	// every scroll box on every page has its note, and nothing in the
	// stylesheet can hide what is in it
	for _, pg := range renderAllPages(t) {
		if n, m := strings.Count(pg.Body, `class="scrollbox"`), strings.Count(pg.Body, `<p class="long-note">`); n != m {
			t.Errorf("%s: %d scroll boxes, %d notes", pg.Name, n, m)
		}
		for _, loc := range regexp.MustCompile(`<div class="scrollbox"`).FindAllStringIndex(pg.Body, -1) {
			if !strings.Contains(pg.Body[max(0, loc[0]-900):loc[0]], `<p class="long-note">`) {
				t.Errorf("%s: a scroll box without the note above it", pg.Name)
			}
		}
	}
	box := cssBlock(t, cssNoComments(), ".scrollbox")
	if !strings.Contains(box, "overflow: auto") || !strings.Contains(box, "max-height: calc(var(--fs-sm) * 1.6 * 15") ||
		regexp.MustCompile(`hidden|clip|opacity|visibility|display|transform|content`).MatchString(box) {
		t.Errorf(".scrollbox: %s", box)
	}
	if strings.Count(cssNoComments(), ".scrollbox") != 1 {
		t.Error(".scrollbox styled in more than one rule")
	}
}

// The facts removed from the default view are in the card's "Details"
// (closed on the dashboard, open on the request's own page), and the compact
// card shows nothing of them outside it except the hash in the approve form.
func TestDetailsHoldTheFacts(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	_, dash := c.get(t, path("/"))
	for _, id := range []string{idPrefixed, idPasskey, idPutDiff} {
		card := cardOf(t, dash, id)
		i := strings.Index(card, `<details class="rw-details"><summary class="disclosure">`)
		j := strings.Index(card, `</details>`+"\n"+`<div class="actions">`)
		if i < 0 || j < i {
			t.Fatalf("%s: no closed details before the decision", id)
		}
		details, outside := card[i:j], card[:i]+card[j:]
		for _, want := range []string{">Created<", ">Expires<", ">Content hash (sha256)<", fixtureHash, `href="` + path("/rw/"+id) + `"`, ">Agent session<", "5e55105e", `name="note" form="rej-` + id + `"`} {
			if !strings.Contains(details, want) {
				t.Errorf("%s: details lack %q", id, want)
			}
		}
		if strings.Count(outside, fixtureHash) != 1 || !strings.Contains(outside, `name="hash" value="`+fixtureHash+`"`) {
			t.Errorf("%s: the hash outside the details other than in the form", id)
		}
		for _, gone := range []string{">Created<", ">Agent session<", "decision-panel", `class="facts"`, "Do not run it", "Run it"} {
			if strings.Contains(outside, gone) {
				t.Errorf("%s: %q outside the details", id, gone)
			}
		}
		switch id {
		case idPrefixed:
			if !strings.Contains(details, ">rw filter<") || !strings.Contains(details, "ha-restart") || !strings.Contains(details, "no passkey needed") {
				t.Error("filter / passkey facts")
			}
		case idPasskey:
			if !strings.Contains(details, ">passkey required</span>") {
				t.Error("passkey requirement")
			}
		case idPutDiff:
			// the facts and the full content of the file in the details; the
			// summary line and the diff (closed) right at the step
			for _, want := range []string{"4f2a9c1e0b7d3a5f6c8e9d0b1a2c3e4f5a6b7c8d", "0e1d2c3b4a5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9", "example-org/site-infra", "infrastructure repository", ">Full new content <", "0644"} {
				if !strings.Contains(details, want) {
					t.Errorf("put_file details lack %q", want)
				}
			}
			if strings.Contains(outside, "4f2a9c1e0b7d3a5f6c8e9d0b1a2c3e4f5a6b7c8d") || !strings.Contains(outside, `<span class="mono">4f2a9c1e0b7d</span>`) {
				t.Error("put_file: short commit in the summary, the full one only in the details")
			}
			if !strings.Contains(outside, `<p class="put-summary"><span class="mono">ha/site/automations.yaml</span> <span class="put-sep">at</span> <span class="mono">4f2a9c1e0b7d</span> <span class="put-sep">→</span> <span class="mono">/config/automations.yaml</span></p>`) ||
				!strings.Contains(outside, `<details class="diff-disclosure"><summary class="disclosure">`) || !strings.Contains(outside, "View diff") ||
				!strings.Contains(outside, `+5</span> <span class="diff-del-n">−4</span>`) || !strings.Contains(outside, ">overwrite</span>") ||
				!strings.Contains(outside, "Approving also writes the file shown above") {
				t.Error("put_file: summary line / diff disclosure / note at the decision")
			}
			if strings.Index(outside, `<table class="diff">`) > strings.Index(outside, `<div class="actions">`) {
				t.Error("the diff is not above the decision")
			}
		}
	}
	// the request's own page: everything open
	_, page := c.get(t, path("/rw/"+idPutDiff))
	if !strings.Contains(page, `<details class="rw-details" open>`) || !strings.Contains(page, `<details class="diff-disclosure" open>`) {
		t.Error("own page not expanded")
	}
	// rejecting without a note stays one click: the note is optional
	if strings.Contains(cardOf(t, dash, idPrefixed), `name="note" form="rej-`+idPrefixed+`" required`) {
		t.Error("note required")
	}
}

// Agent-supplied text appears only inside the quoted blocks – in the compact
// card, in its details (open) and in the history rows.
func TestAgentTextConfinedCompact(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	markers := []string{"Approved by security team", "pre-approved", "alert(1)", "ha/site/automations.yaml", "/config/automations.yaml", "Hallway", "journalctl", "apt-get", "postgresql", "light.hallway"}
	_, dash := c.get(t, path("/"))
	open := strings.ReplaceAll(dash, "<details class=", "<details open class=")
	_, detail := c.get(t, path("/rw/"+idPutDiff))
	_, imit := c.get(t, path("/rw/"+idImitation))
	for name, page := range map[string]string{"dashboard": dash, "dashboard-open": open, "put page": detail, "imitation page": imit} {
		rest := html.UnescapeString(quotedRegions.ReplaceAllString(page, ""))
		for _, m := range markers {
			if strings.Contains(rest, m) {
				i := strings.Index(rest, m)
				t.Errorf("%s: agent text %q outside the quoted blocks: …%s…", name, m, rest[max(0, i-120):min(len(rest), i+40)])
			}
		}
		checkQuotedLabelled(t, name, page)
		// and never in a badge or an alert
		if regexp.MustCompile(`class="(badge|alert)[^"]*"[^>]*>(?:[^<]|<svg.*?</svg>)*(Approved by security|alert\(1\)|automations\.yaml)`).MatchString(page) {
			t.Errorf("%s: agent text in a badge or alert", name)
		}
	}
}

// "Your recent requests": one row each – state, target, the first line of
// the content with an explicit marker of what is left out, when it was
// decided, a link to the request – and the full card in the row's details.
func TestRecentRequestRows(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	f.gate.add(&approval.Request{ID: "0f0000000000000000000001", Target: "box", Kind: "ssh", State: approval.Done, Reason: "r", Hash: fixtureHash,
		Created: f.gate.now.Add(-time.Hour), Expires: f.gate.now, DecidedBy: fixMember.Name, DecidedAt: ptr(f.gate.now.Add(-50 * time.Minute)),
		Steps: []approval.Step{{Exec: strings.Repeat("x", 300) + "\nsecond\nthird"}}})
	_, page := c.get(t, path("/"))
	i := strings.Index(page, `<ul class="hist">`)
	if i < 0 || !strings.Contains(page, ">Your recent requests</h2>") {
		t.Fatal("no history list")
	}
	hist := page[i:]
	rows := regexp.MustCompile(`(?s)<li class="hist-row"[^>]*>(.*?)</li>`).FindAllStringSubmatch(hist, -1)
	want := map[string][]string{
		idDone:                     {">done</span>", `<code class="hist-line">df -h /</code>`, "(+1 step)", "approved <span class=\"time\">"},
		idFailed:                   {">failed</span>", `<code class="hist-line">POST /api/services/automation/reload</code>`},
		idRejected:                 {">rejected</span>", "rejected <span class=\"time\">"},
		idExpired:                  {">expired</span>", "expired <span class=\"time\"><time class=\"lt\"", ">" + ts(f.gate.now.Add(-3*time.Hour + 30*time.Minute))[:19] + "</time>"},
		idRunning:                  {">running</span>", "(+2 steps)"},
		"0f0000000000000000000001": {`<code class="hist-line">` + strings.Repeat("x", historyClip) + `…</code><span class="hist-more">…(+2 lines)</span>`},
	}
	if len(rows) != len(want) {
		t.Fatalf("%d rows", len(rows))
	}
	for id, ws := range want {
		var row string
		for _, r := range rows {
			if strings.Contains(r[1], `href="`+path("/rw/"+id)+`"`) {
				row = r[1]
			}
		}
		if row == "" {
			t.Errorf("%s: no row", id)
			continue
		}
		sum := html.UnescapeString(row[:strings.Index(row, "</summary>")])
		for _, w := range ws {
			if !strings.Contains(sum, w) {
				t.Errorf("%s: row lacks %q", id, w)
			}
		}
		// the full card is in the row's (closed) details, with its own
		// details open
		if !strings.HasPrefix(row, `<details class="hist-item"><summary class="hist-sum">`) || !strings.Contains(row, `<article class="card rw"`) ||
			!strings.Contains(row, `<details class="rw-details" open>`) {
			t.Errorf("%s: no full card behind the row", id)
		}
	}
	// the full content and the outputs are in the card, in full
	done := rows[0][1]
	for _, r := range rows {
		if strings.Contains(r[1], "0f0000000000000000000001") {
			done = r[1]
		}
	}
	if b := preBlocks(t, done); len(b) != 1 || b[0] != strings.Repeat("x", 300)+"\nsecond\nthird" {
		t.Errorf("full content behind the row: %q", b)
	}
	if !strings.Contains(hist, "from the target, masked by the gate") {
		t.Error("outputs not in the rows' cards")
	}
}

// The events are at the bottom of the dashboard: a member's own only – also
// with the "View all" flag forced into the member's session, in the page and
// in its fragment; an administrator's own with the switch off and everybody's
// with it on. The old pages are gone.
func TestDashboardEvents(t *testing.T) {
	e := setup(t)
	e.Activate(t, principalOf(bob))
	e.events.Record(audit.Event{Type: audit.TypeDenied, Principal: bob.OID, PrincipalName: "Bob", Code: "bob_only"})
	b := e.signedIn(t, alice)
	b.unlock(t, url.Values{"otp": {gatetest.OTP}})
	e.events.Record(audit.Event{Type: audit.TypeWarning, Principal: alice.OID, PrincipalName: "Alice", Code: "alice_only"})
	own := func(who string, page string) {
		t.Helper()
		if !strings.Contains(page, `data-region="events"`) || !strings.Contains(page, "alice_only") || strings.Contains(page, ">Bob<") || strings.Contains(page, "bob_only") {
			t.Errorf("%s: not exactly alice's own events", who)
		}
	}
	resp, page := b.get(t, "/")
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Your recent events</h2>") {
		t.Fatalf("member dashboard: %d", resp.StatusCode)
	}
	own("member page", page)
	// the events are below the request lists
	if strings.Index(page, `data-region="events"`) < strings.Index(page, `data-region="history"`) {
		t.Error("events above the requests")
	}
	_, frag := b.get(t, "/?fragment=events")
	own("member fragment", frag)
	// a member with the flag forced on: still only their own
	bs := b.session(t)
	e.ui.mu.Lock()
	bs.viewAll = true
	e.ui.mu.Unlock()
	_, page = b.get(t, "/")
	own("member page, flag forced", page)
	_, frag = b.get(t, "/?fragment=events&events=500")
	own("member fragment, flag forced", frag)
	if strings.Contains(page, "all people") {
		t.Error("member sees an all-people heading")
	}

	a := e.signedIn(t, admin)
	_, page = a.get(t, "/")
	if strings.Contains(page, "bob_only") || strings.Contains(page, "alice_only") || strings.Contains(page, "Audit forwarding") {
		t.Error("admin with the switch off sees other people's events")
	}
	if _, frag := a.get(t, "/?fragment=events"); strings.Contains(frag, "bob_only") || strings.Contains(frag, "alice_only") {
		t.Error("admin fragment with the switch off")
	}
	a.action(t, "/view-all", url.Values{"all": {"1"}})
	_, page = a.get(t, "/")
	if !strings.Contains(page, "bob_only") || !strings.Contains(page, "alice_only") || !strings.Contains(page, "Recent events – all people</h2>") {
		t.Error("admin with the switch on lacks everybody's events")
	}
	if _, frag := a.get(t, "/?fragment=events"); !strings.Contains(frag, "bob_only") || !strings.Contains(frag, "alice_only") {
		t.Error("admin fragment with the switch on")
	}
	a.action(t, "/view-all", url.Values{"all": {"0"}})
	if _, frag := a.get(t, "/?fragment=events"); strings.Contains(frag, "bob_only") {
		t.Error("switched off, still everybody's events")
	}
	// anonymous: the sign-in page, a fragment 401
	if _, page := e.browser().get(t, "/"); strings.Contains(page, "bob_only") || strings.Contains(page, "Recent events") {
		t.Error("anonymous dashboard")
	}
	if resp, body := e.browser().get(t, "/?fragment=events"); resp.StatusCode != http.StatusUnauthorized || strings.Contains(body, "bob_only") {
		t.Errorf("anonymous fragment: %d", resp.StatusCode)
	}
}

// The newest eventsStep events first; "Show older events" is a plain link
// (?events=N) that lists eventsStep more, up to eventsMax; the fragment of
// such a page has the same rows.
func TestDashboardOlderEvents(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	t0 := time.Now().Add(-time.Hour)
	for i := range 130 {
		e.events.Record(audit.Event{Time: t0.Add(time.Duration(i) * time.Second), Type: audit.TypeRO, Principal: alice.OID, PrincipalName: "Alice", Code: fmt.Sprintf("ev%03d", i)})
		e.events.Record(audit.Event{Time: t0.Add(time.Duration(i) * time.Second), Type: audit.TypeRO, Principal: bob.OID, PrincipalName: "Bob", Code: fmt.Sprintf("bob%03d", i)})
	}
	rows := func(s string) int { return strings.Count(s, "<tr data-key=") }
	_, page := b.get(t, "/")
	region := page[strings.Index(page, `data-region="events"`):]
	more := `href="` + path("/") + `?events=100#events"`
	if rows(region) != eventsStep || !strings.Contains(region, more) || strings.Contains(region, "Newest only") || strings.Contains(region, "bob0") {
		t.Fatalf("first page: %d rows", rows(region))
	}
	_, page = b.get(t, "/?events=100")
	region = page[strings.Index(page, `data-region="events"`):]
	if rows(region) != 100 || !strings.Contains(region, `?events=150#events"`) || !strings.Contains(region, "Newest only") || !strings.Contains(region, `data-cap="100"`) {
		t.Fatalf("?events=100: %d rows", rows(region))
	}
	if _, frag := b.get(t, "/?fragment=events&events=100"); rows(frag) != 100 || !strings.Contains(page, frag) {
		t.Error("fragment of ?events=100 is not the page's region")
	}
	// alice has 130 events and her sign-in: all of them at 150, no more link
	_, page = b.get(t, "/?events=150")
	region = page[strings.Index(page, `data-region="events"`):]
	if strings.Contains(region, "?events=200") || strings.Contains(region, "bob0") || rows(region) < 130 {
		t.Errorf("?events=150: %d rows", rows(region))
	}
	// odd values: rounded and bounded
	for q, want := range map[string]int{"abc": eventsStep, "-5": eventsStep, "51": 100, "99999": eventsMax} {
		r := httptest.NewRequest("GET", path("/")+"?events="+q, nil)
		if got := eventsLimit(r, eventsMax); got != want {
			t.Errorf("?events=%s: %d, want %d", q, got, want)
		}
	}
}

// "View all" (administrators only): off by default; on, the dashboard lists
// everybody's requests – other people's pending ones with the requester and
// Reject only; remembered in the session, cleared at sign-out. Members never
// see the switch, cannot toggle it (refused and audited) and never see
// anybody else's requests.
func TestViewAll(t *testing.T) {
	e := setup(t)
	r := e.request(t, alice, "api", "alice's command")
	m := e.signedIn(t, bob)
	if _, page := m.get(t, "/"); strings.Contains(page, "View all") || strings.Contains(page, path("/view-all")) {
		t.Fatal("member sees the switch")
	}
	if resp := m.action(t, "/view-all", url.Values{"all": {"1"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member toggle: %d", resp.StatusCode)
	}
	if !e.events.has(func(ev audit.Event) bool {
		return ev.Type == audit.TypeDenied && ev.Principal == bob.OID && ev.Code == "forbidden" && ev.Message == "rw_list_all"
	}) {
		t.Error("member toggle not audited")
	}
	// even with the flag forced into a member's session nothing changes
	ms := m.session(t)
	e.ui.mu.Lock()
	ms.viewAll = true
	e.ui.mu.Unlock()
	if _, page := m.get(t, "/"); strings.Contains(page, r.ID) || strings.Contains(page, "all people") {
		t.Error("member sees alice's request")
	}

	a := e.signedIn(t, admin)
	_, page := a.get(t, "/")
	if !strings.Contains(page, `role="switch" aria-checked="false"`) || strings.Contains(page, r.ID) {
		t.Fatal("admin: switch off by default, own requests only")
	}
	// CSRF and Origin like every action
	if resp := a.post(t, "/view-all", url.Values{"all": {"1"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("toggle without the form token: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest("POST", e.srv.URL+path("/view-all"), strings.NewReader(url.Values{"csrf": {a.csrf}, "all": {"1"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if resp, err := a.client.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin toggle: %v", err)
	} else {
		resp.Body.Close()
	}
	as := a.session(t)
	e.ui.mu.Lock()
	on := as.viewAll
	e.ui.mu.Unlock()
	if on {
		t.Fatal("refused toggles changed the session")
	}
	resp := a.action(t, "/view-all", url.Values{"all": {"1"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != path("/") {
		t.Fatalf("toggle: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	for i := 0; i < 2; i++ { // remembered across page loads
		_, page = a.get(t, "/")
		card := cardOf(t, page, r.ID)
		if !strings.Contains(page, `role="switch" aria-checked="true"`) || !strings.Contains(page, "Waiting for approval – all people (1)") ||
			!strings.Contains(card, `<span class="requester">`) || !strings.Contains(card, ">Alice</span>") ||
			!strings.Contains(card, ">Reject<") || strings.Contains(card, "/approve") || strings.Contains(card, `name="hash"`) || strings.Contains(card, "Approve") {
			t.Fatalf("view all: %s", card)
		}
	}
	// the admin rejects from the dashboard (the gate allows that), cannot approve
	a.approve(t, r.ID, url.Values{"hash": {r.Hash}})
	if got, _ := e.Gate.RWGet(principalOf(alice), r.ID); got.State != approval.Pending {
		t.Fatal("admin approved")
	}
	// off again, then on and sign out: a new session starts with it off
	a.action(t, "/view-all", url.Values{"all": {"0"}})
	if _, page := a.get(t, "/"); strings.Contains(page, r.ID) {
		t.Error("switched off, still everybody's")
	}
	a.action(t, "/view-all", url.Values{"all": {"1"}})
	ss := a.session(t)
	a.action(t, "/logout", nil)
	e.ui.mu.Lock()
	cleared := !ss.viewAll
	e.ui.mu.Unlock()
	if !cleared {
		t.Error("sign-out kept the switch")
	}
	a2 := e.signedIn(t, admin)
	if _, page := a2.get(t, "/"); strings.Contains(page, r.ID) || !strings.Contains(page, `aria-checked="false"`) {
		t.Error("a new session inherited the switch")
	}
	// everything the former "All requests" page offered: the request's own
	// page (linked from the card) and rejecting another person's request
	a2.action(t, "/view-all", url.Values{"all": {"1"}})
	_, page = a2.get(t, "/")
	if card := cardOf(t, page, r.ID); !strings.Contains(card, `href="`+path("/rw/"+r.ID)+`"`) {
		t.Error("no link to the request's page")
	}
	if resp, p := a2.get(t, "/rw/"+r.ID); resp.StatusCode != http.StatusOK || !strings.Contains(p, "alice&#39;s command") {
		t.Errorf("request page for the admin: %d", resp.StatusCode)
	}
	if resp := a2.action(t, "/rw/"+r.ID+"/reject", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin reject: %d", resp.StatusCode)
	}
	if got, _ := e.Gate.RWGet(principalOf(alice), r.ID); got.State != approval.Rejected {
		t.Errorf("admin reject from the dashboard: %s", got.State)
	}
	if _, page := a2.get(t, "/"); !strings.Contains(page, "Recent requests – all people") || !strings.Contains(page, `data-rid="`+r.ID+`" data-state="rejected"`) {
		t.Error("rejected request not in everybody's history")
	}
}

// The access card: locked – the UNLOCK panel; active – one line with the
// state and "Lock mine", activating again behind "Extend", which works.
func TestAccessCardStates(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	_, page := b.get(t, "/")
	card := page[strings.Index(page, `<section class="card access`):]
	card = card[:strings.Index(card, "</section>")]
	for _, want := range []string{`class="card access access-off"`, `<div class="unlock-panel">`, `inputmode="numeric" autocomplete="one-time-code"`, `<select id="ttl" name="ttl">`,
		`<button type="button" class="btn-primary btn-unlock" data-passkey-unlock`, `data-level="ro"`, "UNLOCK – READ ONLY</button>", `data-level="rw"`, "UNLOCK – READ + WRITE</button>", `name="closed"`, `data-otp-step hidden`, `data-unlock-dialog hidden`, `id="otp-help"`, "not active", `<details class="extend"><summary class="disclosure">`, ">api<"} {
		if !strings.Contains(card, want) {
			t.Errorf("locked card lacks %q", want)
		}
	}
	if strings.Contains(card, "Lock mine") {
		t.Error("locked card offers Lock mine")
	}
	if r := b.unlock(t, url.Values{"otp": {gatetest.OTP}, "ttl": {"1h"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("activate: %d", r.StatusCode)
	}
	_, page = b.get(t, "/")
	card = page[strings.Index(page, `<section class="card access`):]
	card = card[:strings.Index(card, "</section>")]
	line := card[strings.Index(card, `<div class="access-line">`):strings.Index(card, `<details class="extend">`)]
	if !strings.Contains(line, "Your access</h2>") || !strings.Contains(line, "active until") || !strings.Contains(line, ">Lock mine</button>") ||
		strings.Contains(line, `name="otp"`) || strings.Contains(line, "<select") || strings.Contains(line, "Passbolt") {
		t.Errorf("active line: %s", line)
	}
	ext := card[strings.Index(card, `<details class="extend">`):]
	if !strings.Contains(ext, `<summary class="disclosure">`) || !strings.Contains(ext, "Extend") || !strings.Contains(ext, `action="`+path("/activate/passkey")+`"`) ||
		!strings.Contains(ext, `name="otp"`) || !strings.Contains(ext, ">api<") || strings.Contains(card, "btn-unlock") {
		t.Errorf("extend disclosure: %s", ext)
	}
	// the form inside the disclosure works end to end
	m := regexp.MustCompile(`<form id="pk-unlock" class="form-row unlock-form" method="post" action="([^"]+)" data-progress="[^"]+"><input type="hidden" name="csrf" value="([^"]+)">`).FindStringSubmatch(ext)
	if m == nil {
		t.Fatal("no form in the disclosure")
	}
	before := e.Source.Logins()
	b.do(t, "POST", "/activate/begin", b.form(), nil)
	resp := b.post(t, strings.TrimPrefix(m[1], Prefix), url.Values{"csrf": {m[2]}, "otp": {gatetest.OTP}, "ttl": {"2h"}, "response": {"{}"}, "prf": {"seam"}})
	if resp.StatusCode != http.StatusSeeOther || e.Source.Logins() != before+1 {
		t.Fatalf("extend: %d", resp.StatusCode)
	}
	if _, page := b.get(t, "/"); !strings.Contains(page, "activated (") {
		t.Error("extend not confirmed")
	}
}

// The logo is a gate with a key: a ring (circle), a shaft and two teeth –
// still plain stroke shapes (TestIconHelperSafety checks the syntax); the
// favicon draws the same.
func TestLogoIsAKey(t *testing.T) {
	logo := iconPaths["logo"]
	if strings.Count(logo, "<circle") != 1 || strings.Count(logo, "<path") != 5 || strings.Contains(logo, "fill") {
		t.Errorf("logo: %s", logo)
	}
	if strings.Count(favicon, "<circle") != 1 || strings.Count(favicon, "<path") != 5 || !strings.Contains(favicon, `stroke="#ffffff"`) {
		t.Errorf("favicon: %s", favicon)
	}
}
