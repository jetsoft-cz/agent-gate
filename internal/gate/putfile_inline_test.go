package gate

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
)

// inlineStep is a put_file step with its content in the request.
func inlineStep(content, dest string) approval.Step {
	return approval.Step{Put: &approval.PutFile{Inline: true, Dest: dest, Content: []byte(content)}}
}

// enableInline sets put.inline on target ha of the test configuration.
func enableInline(e *putEnv) {
	tg := e.g.conf().Targets["ha"]
	p := *tg.Put
	p.Inline = true
	tg.Put = &p
	e.g.conf().Targets["ha"] = tg
}

// The whole flow with inline content: the current file is read and pinned,
// the agent sees metadata only, the source is never contacted, approval
// writes exactly the sent bytes.
func TestPutInlineOverwrite(t *testing.T) {
	e := newPutEnv(t)
	enableInline(e)
	e.fs.root = true
	e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0)
	activate(t, e.g, deployer)
	newContent := "- id: a\n  alias: Inline\n"
	r, err := e.submit(t, deployer, "ha", inlineStep(newContent, "/config/automations.yaml"), approval.Step{Exec: "ha core check"})
	if err != nil {
		t.Fatal(err)
	}
	pf := r.Steps[0].Put
	if !pf.Inline || pf.Source != "" || pf.Repo != "" || pf.Commit != "" || pf.Path != "" ||
		pf.NewSHA256 != sum(newContent) || pf.NewSize != len(newContent) || pf.Mode != "0640" ||
		!pf.Old.Exists || pf.Old.SHA256 != sum(oldAutomations) || pf.OldText != oldAutomations || !pf.OldShown ||
		string(pf.Content) != newContent {
		t.Fatalf("stored step %+v", pf)
	}
	if r.Hash != approval.Hash("ha", r.Steps) {
		t.Fatal("hash")
	}
	if e.gh.hitCount() != 0 {
		t.Fatal("the source was contacted for an inline step")
	}
	js, _ := json.Marshal(r)
	if strings.Contains(string(js), "Inline\\n") || strings.Contains(string(js), "alias") || !strings.Contains(string(js), `"put_file":{"inline":true`) {
		t.Errorf("agent result: %s", js)
	}
	st := e.approveAndWait(t, deployer, r)
	if st.State != approval.Done || !st.Results[0].OK {
		t.Fatalf("status %+v", st)
	}
	if got := e.fs.get("/config/automations.yaml"); string(got.content) != newContent || got.mode != 0o640 {
		t.Fatalf("file on the target %+v", got)
	}
	if all := e.g.RWList(deployer); all[0].Steps[0].Put.Content != nil {
		t.Error("content kept after the request finished")
	}
	if e.gh.hitCount() != 0 {
		t.Error("the source was contacted")
	}
}

// The hash covers the inline content: a request with other bytes has another
// hash, and the stored content is what execution checks.
func TestPutInlineHash(t *testing.T) {
	a := []approval.Step{inlineStep("a: 1\n", "/config/x.yaml")}
	b := []approval.Step{inlineStep("a: 2\n", "/config/x.yaml")}
	a[0].Put.NewSHA256, b[0].Put.NewSHA256 = sum("a: 1\n"), sum("a: 2\n")
	if approval.Hash("ha", a) == approval.Hash("ha", b) {
		t.Fatal("hash does not cover the content")
	}
}

// What an inline step is refused for.
func TestPutInlineRules(t *testing.T) {
	e := newPutEnv(t)
	activate(t, e.g, deployer)
	// the target does not allow inline content
	if _, err := e.submit(t, deployer, "ha", inlineStep("a: 1\n", "/config/a.yaml")); code(err) != CodeForbidden {
		t.Fatalf("inline without put.inline: %v", err)
	}
	enableInline(e)
	e.fs.put("/config/same.yaml", "same: 1\n", 0o640, 1000, 1000)
	both := inlineStep("a: 1\n", "/config/a.yaml")
	both.Put.Source, both.Put.Commit, both.Put.Path = "infra", commitA, "ha/site/new.yaml"
	noContent := approval.Step{Put: &approval.PutFile{Inline: true, Dest: "/config/a.yaml"}}
	for _, c := range []struct {
		name string
		step approval.Step
		code string
	}{
		{"content and source", both, CodeBadRequest},
		{"no content", noContent, CodeBadRequest},
		{"outside the roots", inlineStep("a: 1\n", "/etc/passwd"), CodeDenied},
		{"denied path", inlineStep("a: 1\n", "/config/secrets.yaml"), CodeDenied},
		{"relative dest", inlineStep("a: 1\n", "config/a.yaml"), CodeBadRequest},
		{"CR line endings", inlineStep("a: 1\r\n", "/config/a.yaml"), CodeBadRequest},
		{"not UTF-8", inlineStep("a: \xff\n", "/config/a.yaml"), CodeBadRequest},
		{"invisible character", inlineStep("a: 1​\n", "/config/a.yaml"), CodeBadRequest},
		{"too large", inlineStep(strings.Repeat("a", MaxPutFile+1), "/config/a.yaml"), CodeBadRequest},
		{"unchanged", inlineStep("same: 1\n", "/config/same.yaml"), CodeUnchanged},
	} {
		if _, err := e.submit(t, deployer, "ha", c.step); code(err) != c.code {
			t.Errorf("%s: want %s, got %v", c.name, c.code, err)
		}
	}
	if e.fs.count("write") != 0 {
		t.Error("written")
	}
	// an empty file is content too
	r, err := e.submit(t, deployer, "ha", inlineStep("", "/config/empty.yaml"))
	if err != nil {
		t.Fatalf("empty content: %v", err)
	}
	if st := e.approveAndWait(t, deployer, r); st.State != approval.Done {
		t.Fatalf("empty content: %+v", st)
	}
	if got := e.fs.get("/config/empty.yaml"); got == nil || len(got.content) != 0 {
		t.Fatalf("empty file %+v", got)
	}
}

// Inline content carrying the destination's credential cannot be approved.
func TestPutInlineSecret(t *testing.T) {
	e := newPutEnv(t)
	enableInline(e)
	activate(t, e.g, deployer)
	r, err := e.submit(t, deployer, "ha", inlineStep("password: "+haROCred+"\n", "/config/leak.yaml"))
	if err != nil {
		t.Fatalf("submission must not look at secrets: %v", err)
	}
	if err := e.g.MayApprove(deployer, r); err != errSecretInRequest {
		t.Fatalf("own credential in inline content: %v", err)
	}
	if _, err := approveT(t, e.g, context.Background(), deployer, r.ID, r.Hash); err != errSecretInRequest {
		t.Fatalf("approve: %v", err)
	}
	if e.fs.count("write") != 0 {
		t.Error("written")
	}
}

// Under rw filters an inline step needs a filter whose put rules admit dest,
// as a step from git does.
func TestPutInlineRWFilters(t *testing.T) {
	e := newPutEnv(t)
	enableInline(e)
	frank := access.Principal{OID: "oid-frank", Name: "Frank", Roles: []string{access.RoleMember, "agent-gate-scope-auto"}}
	grant(t, e.g, "agent-gate-scope-auto", "ha", access.Grant{Right: access.RW, Filter: "deploy-auto"})
	activate(t, e.g, frank)
	if _, err := e.submit(t, frank, "ha", inlineStep("a: 1\n", "/config/automations/a.yaml")); err != nil {
		t.Fatalf("admitted by the filter: %v", err)
	}
	if _, err := e.submit(t, frank, "ha", inlineStep("a: 1\n", "/config/configuration.yaml")); code(err) != CodeRWFilter {
		t.Fatalf("outside the filter: %v", err)
	}
}

// The target sheet describes inline content, also without any readable source.
func TestPutInlineSheet(t *testing.T) {
	e := newPutEnv(t)
	enableInline(e)
	sh, err := e.g.TargetSheet(context.Background(), deployer, "ha")
	if err != nil {
		t.Fatal(err)
	}
	md := sh.Markdown()
	if sh.Write.Put == nil || !sh.Write.Put.Inline || !strings.Contains(md, `{"put_file": {"content": "<whole file>"`) || !strings.Contains(md, "`infra`") {
		t.Fatalf("sheet:\n%s", md)
	}
	if s := sh.WriteSummary(); !strings.Contains(s, "put_file from source(s) infra or with inline content into /config") {
		t.Errorf("summary %q", s)
	}
	// no readable source: inline only
	grant(t, e.g, "agent-gate-scope-deploy", "gh", access.Grant{})
	sh, _ = e.g.TargetSheet(context.Background(), deployer, "ha")
	md = sh.Markdown()
	if sh.Write.Put == nil || len(sh.Write.Put.Sources) != 0 || strings.Contains(md, "Sources you may deploy from") || !strings.Contains(md, "Inline –") {
		t.Errorf("inline only:\n%s", md)
	}
	if s := sh.WriteSummary(); !strings.Contains(s, "put_file with inline content into /config") {
		t.Errorf("summary %q", s)
	}
}

// At read-only a put_file is refused at submission (0007 D4): reading the
// destination takes the write key, which a read-only unlock does not load.
// The agent is told to have its human unlock for writing.
func TestPutAtReadOnly(t *testing.T) {
	e := newPutEnv(t)
	enableInline(e)
	e.fs.root = true
	e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0)
	if _, err := e.g.ActivateLevel(context.Background(), deployer, goodOTP, 0, OpenAll, LevelRO); err != nil {
		t.Fatal(err)
	}
	_, err := e.submit(t, deployer, "ha", inlineStep("x\n", "/config/automations.yaml"))
	if !errors.Is(err, ErrReadOnly) || code(err) != CodeLocked || !strings.Contains(err.Error(), "READ + WRITE") {
		t.Fatalf("put_file at read-only: %v", err)
	}
	if len(e.g.Queue.ListAll()) != 0 {
		t.Fatal("queued")
	}
}
