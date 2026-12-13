package ui

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

func putRequest(id string, pf *approval.PutFile) *approval.Request {
	now := time.Date(2026, 12, 6, 10, 30, 0, 0, time.Local)
	return &approval.Request{ID: id, Target: "box", Kind: "ssh", State: approval.Pending, Reason: "deploy", Hash: fixtureHash,
		Created: now, Expires: now.Add(30 * time.Minute), Steps: []approval.Step{{Put: pf}}}
}

func basePut(old, new string) *approval.PutFile {
	return &approval.PutFile{Source: "infra", SourceDescription: "infrastructure repository", Repo: "o/r",
		Commit: "4f2a9c1e0b7d3a5f6c8e9d0b1a2c3e4f5a6b7c8d", Path: "ha/a.yaml", Dest: "/config/a.yaml",
		NewSHA256: fixtureHash, NewSize: len(new), Mode: "0644", Content: []byte(new),
		Old: approval.OldFile{Exists: true, SHA256: fixtureHash, Size: len(old), Mode: "0644", Owner: "0:0"}, OldText: old, OldShown: true}
}

// diffRows returns the rows of the diff table: class, old number, new
// number, sign and the text (unescaped, masking spans marked as [[…]]).
func diffRows(t *testing.T, page string) [][5]string {
	t.Helper()
	re := regexp.MustCompile(`<tr class="diff-(ctx|del|add)"><td class="diff-num">([0-9]*)</td><td class="diff-num">([0-9]*)</td><td class="diff-sign">([^<]*)(?:<span class="vh">[^<]*</span>)?</td><td class="diff-text">(.*?)</td></tr>`)
	var out [][5]string
	for _, m := range re.FindAllStringSubmatch(page, -1) {
		text := regexp.MustCompile(`<span class="diff-masked">([^<]*)</span>`).ReplaceAllString(m[5], "[[$1]]")
		if strings.ContainsAny(text, "<>") {
			t.Fatalf("markup in a diff line: %q", m[5])
		}
		out = append(out, [5]string{m[1], m[2], m[3], html.UnescapeString(m[4]), html.UnescapeString(text)})
	}
	return out
}

func TestPutDiffPage(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	long := strings.Repeat("x", 3000)
	old := "a: 1\n<script>alert('old')</script>\nkeep\ntoken: " + gate.Masked + "\n"
	new := "a: 1\n<script>alert('new')</script> & </td></tr>\nkeep\ntoken: !secret t\n" + long // no newline at the end
	pf := basePut(old, new)
	pf.OldMasked = true
	f.gate.add(putRequest("0c0000000000000000000001", pf))
	_, page := c.get(t, path("/rw/0c0000000000000000000001"))

	rows := diffRows(t, page)
	want := [][5]string{
		{"ctx", "1", "1", " ", "a: 1"},
		{"del", "2", "", "-", "<script>alert('old')</script>"},
		{"add", "", "2", "+", "<script>alert('new')</script> & </td></tr>"},
		{"ctx", "3", "3", " ", "keep"},
		{"del", "4", "", "-", "token: [[" + gate.Masked + "]]"},
		{"add", "", "4", "+", "token: !secret t"},
		{"add", "", "5", "+", long},
	}
	if fmt.Sprint(rows) != fmt.Sprint(want) {
		t.Fatalf("diff rows\n got %q\nwant %q", rows, want)
	}
	if !strings.Contains(page, `<tr class="diff-note">`) || !strings.Contains(page, `\ No newline at end of file`) {
		t.Error("no marker for the missing newline")
	}
	if !strings.Contains(page, "on those lines the difference is approximate") {
		t.Error("masking note missing")
	}
	// the full new content, byte-exact, in the card's details (the
	// diff right at the step, behind "View diff")
	blocks := preBlocks(t, page)
	if len(blocks) != 1 || blocks[0] != new {
		t.Fatalf("full content block %q", blocks)
	}
	if d, full := strings.Index(page, `<details class="rw-details"`), strings.Index(page, `<pre class="code">`); d < 0 || full < d ||
		!strings.Contains(page, `<details class="diff-disclosure" open><summary class="disclosure">`) {
		t.Error("the full content is not an expandable block")
	}
	// nothing from either file outside the quoted blocks
	rest := regexp.MustCompile(`(?s)<table class="diff">.*?</table>|<pre class="code">.*?</pre>`).ReplaceAllString(page, "")
	for _, s := range []string{"alert(", "!secret", long[:50]} {
		if strings.Contains(html.UnescapeString(rest), s) {
			t.Errorf("file content %q outside the quoted blocks", s)
		}
	}
	// labelled by origin, gate facts present
	for _, s := range []string{"lines marked - are on the target now (masked)", "lines marked + come from git, commit 4f2a9c1e0b7d", "named by the agent; the gate fetched the content itself",
		"4f2a9c1e0b7d3a5f6c8e9d0b1a2c3e4f5a6b7c8d", "/config/a.yaml", "ha/a.yaml", "infrastructure repository", "overwrite", "2 removed, 3 added"} {
		if !strings.Contains(html.UnescapeString(page), s) {
			t.Errorf("page lacks %q", s)
		}
	}
	// the badge and alert styles are never used for file content
	if regexp.MustCompile(`class="(badge|alert)[^"]*"[^>]*>[^<]*(alert\(|keep|token)`).MatchString(page) {
		t.Error("file content in a badge or alert")
	}
}

func TestPutNewFileAndSpecialCases(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)

	// a new file: every line added, starting with a newline (kept by the <pre>)
	pf := basePut("", "\nfirst\n<b>x</b>\n")
	pf.Old, pf.OldText, pf.OldShown = approval.OldFile{}, "", false
	f.gate.add(putRequest("0c0000000000000000000002", pf))
	_, page := c.get(t, path("/rw/0c0000000000000000000002"))
	rows := diffRows(t, page)
	if len(rows) != 3 || rows[0][0] != "add" || rows[0][4] != "" || rows[2][4] != "<b>x</b>" || !strings.Contains(page, "@@ -0,0 &#43;1,3 @@") {
		t.Fatalf("new file rows %q", rows)
	}
	if blocks := preBlocks(t, page); len(blocks) != 1 || blocks[0] != "\nfirst\n<b>x</b>\n" {
		t.Fatalf("blocks %q", blocks)
	}
	if !strings.Contains(page, "new file") || strings.Contains(page, "Current file on the target") {
		t.Error("new file facts")
	}

	// the current file is binary / oversized: no diff, the full content open
	pf = basePut("", "replacement\n")
	pf.OldText, pf.OldShown = "", false
	pf.Old.Size = 300000
	f.gate.add(putRequest("0c0000000000000000000003", pf))
	_, page = c.get(t, path("/rw/0c0000000000000000000003"))
	if len(diffRows(t, page)) != 0 || !strings.Contains(page, "is binary or too large to show as text") || !strings.Contains(page, `<details class="full-content" open>`) {
		t.Fatalf("binary old file page")
	}

	// too many changes to diff
	var a, b strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&a, "a%d\n", i)
		fmt.Fprintf(&b, "b%d\n", i)
	}
	pf = basePut(a.String(), b.String())
	f.gate.add(putRequest("0c0000000000000000000004", pf))
	_, page = c.get(t, path("/rw/0c0000000000000000000004"))
	if len(diffRows(t, page)) != 0 || !strings.Contains(page, "Too many changes to show a difference") || !strings.Contains(page, `<details class="full-content" open>`) {
		t.Fatal("too large")
	}
	if blocks := preBlocks(t, page); len(blocks) != 1 || blocks[0] != b.String() {
		t.Fatal("full content of a large file")
	}

	// whitespace-only change is visible
	pf = basePut("a: 1\n", "a: 1 \n")
	f.gate.add(putRequest("0c0000000000000000000005", pf))
	_, page = c.get(t, path("/rw/0c0000000000000000000005"))
	if rows := diffRows(t, page); len(rows) != 2 || rows[0][4] != "a: 1" || rows[1][4] != "a: 1 " {
		t.Fatalf("whitespace %q", rows)
	}

	// released content (the request ended)
	pf = basePut("x\n", "y\n")
	pf.Content, pf.OldText = nil, ""
	r := putRequest("0c0000000000000000000006", pf)
	r.State = approval.Done
	f.gate.add(r)
	_, page = c.get(t, path("/rw/0c0000000000000000000006"))
	if len(preBlocks(t, page)) != 0 || !strings.Contains(page, "no longer held by the gate") {
		t.Fatal("released content")
	}

	// a blocked approval: the reason instead of the approve button
	pf = basePut("x\n", "password: hunter2-secret\n")
	f.gate.add(putRequest("0c0000000000000000000007", pf))
	f.gate.mu.Lock()
	f.gate.blocked = map[string]error{"0c0000000000000000000007": &gate.Error{Code: gate.CodeDenied, Msg: "this request contains a value matching the target's stored credential and cannot be approved – reject it"}}
	f.gate.mu.Unlock()
	_, page = c.get(t, path("/rw/0c0000000000000000000007"))
	if strings.Contains(page, "Approve and run") || !strings.Contains(page, "cannot be approved") || !strings.Contains(page, "act-reject") {
		t.Fatal("blocked put request")
	}
}

// The view masks the current file again at render time: a secret loaded
// after submission is hidden too, and flagged.
func TestPutViewMasksAgain(t *testing.T) {
	pf := basePut("pass: late-secret\n", "pass: !secret p\n")
	v := putStepView(pf, func(s string) string { return strings.ReplaceAll(s, "late-secret", gate.Masked) })
	if !v.OldMasked || len(v.Hunks) != 1 || v.Hunks[0].Lines[0].Segs[1].Text != gate.Masked || !v.Hunks[0].Lines[0].Segs[1].Masked {
		t.Fatalf("%+v", v.Hunks)
	}
	// the new side is never marked, even if it contains the marker text
	pf = basePut("a\n", "x "+gate.Masked+"\n")
	pf.OldMasked = true
	v = putStepView(pf, func(s string) string { return s })
	for _, l := range v.Hunks[0].Lines {
		for _, s := range l.Segs {
			if s.Masked && l.Class == "add" {
				t.Error("new content marked as masked")
			}
		}
	}
}

// An inline step: the page says the content was sent by the agent, and shows
// no source, repository, commit or repository path.
func TestPutInlinePage(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	pf := basePut("a: 1\n", "a: 2\n")
	pf.Inline, pf.Source, pf.SourceDescription, pf.Repo, pf.Commit, pf.Path = true, "", "", "", "", ""
	f.gate.add(putRequest("0c0000000000000000000009", pf))
	_, page := c.get(t, path("/rw/0c0000000000000000000009"))
	rows := diffRows(t, page)
	if len(rows) != 2 || rows[0][4] != "a: 1" || rows[1][4] != "a: 2" {
		t.Fatalf("rows %q", rows)
	}
	for _, w := range []string{"inline – sent by the agent", "were sent by the agent (not from git)", "/config/a.yaml"} {
		if !strings.Contains(page, w) {
			t.Errorf("page lacks %q", w)
		}
	}
	for _, bad := range []string{"Path in the repository", "<dt>Commit</dt>", "<dt>Repository</dt>", "from git, commit"} {
		if strings.Contains(page, bad) {
			t.Errorf("page shows %q for an inline step", bad)
		}
	}
}
