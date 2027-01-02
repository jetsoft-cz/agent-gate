package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
)

// putExtra: an http target serving the fake GitHub API (gh), one nobody may
// use (gh-hidden), an ssh target with put (ha), one without (ha2), sources
// and rw filters.
const putExtra = `
[targets.gh]
kind = "http"
base_url = "GHBASE"
allow_plain_http = true
ro = { mode = "http-trusted", credential = "gh", auth = "bearer", why = "read-only token" }

[targets.gh-hidden]
kind = "http"
base_url = "GHBASE"
allow_plain_http = true
ro = { mode = "http-trusted", credential = "gh", auth = "bearer", why = "read-only token" }

[targets.ha]
kind = "ssh"
host = "127.0.0.1"
port = 1
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample"
unlock_ttl = "20m"
ro = { mode = "ssh-trusted", user = "reader", credential = "ha", why = "test account" }
rw = { user = "root", credential = "ha-rw" }

[targets.ha.put]
sources = ["infra", "other"]
roots = ["/config"]
deny_paths = ["**/secrets.yaml", "**/.storage/**", "**/*.pem", "**/id_*"]
mode = "0640"

[targets.ha2]
kind = "ssh"
host = "127.0.0.1"
port = 1
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample"
ro = { mode = "ssh-trusted", user = "reader", credential = "ha", why = "test account" }
rw = { user = "root", credential = "ha-rw" }

[sources.infra]
description = "infrastructure repository"
target = "gh"
repo = "owner/infra"
paths = ["ha/site/**"]

[sources.other]
description = "a repository on a target nobody may read"
target = "gh-hidden"
repo = "owner/infra"
paths = ["**"]

[sources.unlisted]
description = "a source not allowed on ha"
target = "gh"
repo = "owner/infra"
paths = ["**"]

[allowlists.ha-cmd]
[allowlists.ha-cmd.programs]
ha = { args_pattern = 'core (restart|check)' }

[rw_filters.deploy-auto]
description = "deploy automations"
put = ["/config/automations/**"]

[rw_filters.ha-cmd]
description = "restart or check the core"
ssh_allowlist = "ha-cmd"
`

const (
	ghToken   = "GH-TOKEN-SECRET-123"
	haROCred  = "HA-RO-CREDENTIAL-VALUE-777"
	commitA   = "1111111111111111111111111111111111111111"
	commitB   = "2222222222222222222222222222222222222222"
	commitBig = "3333333333333333333333333333333333333333"
)

// deployer deploys: rw on ha and ha2, ro on gh.
var deployer = access.Principal{OID: "oid-deployer", Name: "Deployer", Roles: []string{access.RoleMember, "agent-gate-scope-deploy"}}

type putEnv struct {
	*env
	gh  *fakeGitHub
	fs  *fakeFS
	ssh *sshtest.Server
}

func newPutEnv(t *testing.T) *putEnv {
	t.Helper()
	gh := newFakeGitHub(t, ghToken)
	e := newEnvWith(t, "http://127.0.0.1:1", strings.ReplaceAll(putExtra, "GHBASE", gh.srv.URL))
	key, pub := sshtest.ClientKey(t)
	fs := newFakeFS(t)
	srv := sshtest.StartWith(t, pub, fs.handle)
	host, port := srv.HostPort()
	for _, name := range []string{"ha", "ha2"} {
		tg := e.g.conf().Targets[name]
		tg.Host, tg.Port, tg.HostKey = host, port, srv.HostKeyLine()
		e.g.conf().Targets[name] = tg
	}
	e.src.data["token:gh"] = []byte(ghToken)
	e.src.data["ssh:ha-rw"] = key
	e.src.data["ssh:ha"] = []byte(haROCred)
	grant(t, e.g, "agent-gate-scope-deploy", "ha", access.Grant{Right: access.RW})
	grant(t, e.g, "agent-gate-scope-deploy", "ha2", access.Grant{Right: access.RW})
	grant(t, e.g, "agent-gate-scope-deploy", "gh", access.Grant{Right: access.RO})
	gh.commit(commitA, map[string]string{
		"ha/site/automations.yaml": "- id: a\n  alias: B\n- id: c\n",
		"ha/site/new.yaml":         "new: file\n",
		"ha/farm/x.yaml":           "x: 1\n",
	})
	gh.commit(commitB, map[string]string{"ha/site/automations.yaml": "changed later\n"})
	e.g.UIURL = "https://gate.test/admin"
	return &putEnv{env: e, gh: gh, fs: fs, ssh: srv}
}

func putStep(source, commit, path, dest string) approval.Step {
	return approval.Step{Put: &approval.PutFile{Source: source, Commit: commit, Path: path, Dest: dest}}
}

func (e *putEnv) submit(t *testing.T, p access.Principal, target string, steps ...approval.Step) (*approval.Request, error) {
	t.Helper()
	return e.g.RWRequest(context.Background(), p, target, steps, "deploy the automations")
}

// approveAndWait approves r as p and waits for the execution.
func (e *putEnv) approveAndWait(t *testing.T, p access.Principal, r *approval.Request) *approval.Request {
	t.Helper()
	done, err := approveT(t, e.g, context.Background(), p, r.ID, r.Hash)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	<-done
	st, err := e.g.RWStatus(context.Background(), p, r.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

const oldAutomations = "- id: a\n  alias: A\n"

// The whole flow for an existing file: the request pins old and new, the
// agent sees metadata only, approval writes exactly the fetched bytes
// without contacting the source again, mode and owner are kept.
func TestPutOverwrite(t *testing.T) {
	e := newPutEnv(t)
	e.fs.root = true
	e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0)
	activate(t, e.g, deployer)
	r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"), approval.Step{Exec: "ha core check"})
	if err != nil {
		t.Fatal(err)
	}
	newContent := "- id: a\n  alias: B\n- id: c\n"
	pf := r.Steps[0].Put
	if pf.Repo != "owner/infra" || pf.NewSHA256 != sum(newContent) || pf.NewSize != len(newContent) || pf.Mode != "0640" ||
		!pf.Old.Exists || pf.Old.SHA256 != sum(oldAutomations) || pf.Old.Mode != "0640" || pf.Old.Owner != "0:0" || pf.Old.Size != len(oldAutomations) ||
		string(pf.Content) != newContent || pf.OldText != oldAutomations || !pf.OldShown || pf.OldMasked || pf.SourceDescription != "infrastructure repository" {
		t.Fatalf("stored step %+v", pf)
	}
	if r.Hash != approval.Hash("ha", r.Steps) {
		t.Fatal("hash")
	}
	// the agent's view: metadata only
	js, _ := json.Marshal(r)
	for _, leak := range []string{"alias", "id: c", "Content", "old_text"} {
		if strings.Contains(string(js), leak) {
			t.Errorf("agent result contains %q: %s", leak, js)
		}
	}
	if !strings.Contains(string(js), `"put_file":{"source":"infra"`) || !strings.Contains(string(js), pf.NewSHA256) {
		t.Errorf("agent result lacks the metadata: %s", js)
	}
	hits := e.gh.hitCount()
	if hits != 2 {
		t.Fatalf("source contacted %d times at submit", hits)
	}

	st := e.approveAndWait(t, deployer, r)
	if st.State != approval.Done || len(st.Results) != 2 || !st.Results[0].OK {
		t.Fatalf("status %+v", st)
	}
	if e.gh.hitCount() != hits {
		t.Error("the source was contacted again at execution")
	}
	got := e.fs.get("/config/automations.yaml")
	if string(got.content) != newContent || got.mode != 0o640 || got.uid != 0 || got.gid != 0 {
		t.Fatalf("file on the target %+v", got)
	}
	if tmp := e.fs.temps(); len(tmp) != 0 {
		t.Errorf("temporary files left: %v", tmp)
	}
	// the bytes received by the sshd for the write are the fixture bytes
	var wrote []byte
	for i, c := range e.ssh.Received() {
		if strings.Contains(c, "cat >") {
			wrote = e.ssh.Stdins()[i]
		}
	}
	if string(wrote) != newContent {
		t.Errorf("sshd received %q", wrote)
	}
	if res := st.Results[0].Output; strings.Contains(res, "alias") || !strings.Contains(res, "replaced /config/automations.yaml") || !strings.Contains(res, pf.NewSHA256) || !strings.Contains(res, "owner 0:0 kept") {
		t.Errorf("result %q", res)
	}
	js, _ = json.Marshal(st)
	if strings.Contains(string(js), "alias") {
		t.Errorf("status leaks content: %s", js)
	}
	// the content is released with the final request
	if all := e.g.RWList(deployer); all[0].Steps[0].Put.Content != nil || all[0].Steps[0].Put.OldText != "" {
		t.Error("content kept after the request finished")
	}
	if e.fs.other[0] != "ha core check" {
		t.Errorf("exec step: %q", e.fs.other)
	}
}

func TestPutNewFile(t *testing.T) {
	e := newPutEnv(t)
	activate(t, e.g, deployer)
	r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/automations/new.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pf := r.Steps[0].Put
	if pf.Old.Exists || pf.Mode != "0640" || !pf.NewFile() || pf.OldText != "" {
		t.Fatalf("%+v", pf)
	}
	st := e.approveAndWait(t, deployer, r)
	if st.State != approval.Done || !strings.HasPrefix(st.Results[0].Output, "created /config/automations/new.yaml") {
		t.Fatalf("%+v", st.Results)
	}
	got := e.fs.get("/config/automations/new.yaml")
	if string(got.content) != "new: file\n" || got.mode != 0o640 || got.uid != 1000 {
		t.Fatalf("%+v", got)
	}
	// the install command of a new file does not chown, and refuses an existing dest
	for _, c := range e.fs.received() {
		if strings.Contains(c, "mv -f") && (strings.Contains(c, "chown") || !strings.Contains(c, "if test -e '")) {
			t.Errorf("install of a new file: %q", c)
		}
	}
}

// Who may submit and approve a put_file step.
func TestPutAuthorization(t *testing.T) {
	step := putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml")
	ctx := context.Background()
	t.Run("no right on the destination", func(t *testing.T) {
		e := newPutEnv(t)
		activate(t, e.g, deployer)
		grant(t, e.g, "agent-gate-scope-deploy", "ha", access.Grant{})
		_, err := e.submit(t, deployer, "ha", step)
		if code(err) != CodeNotFound || err.Error() != errNotFound("ha").Error() {
			t.Fatalf("%v", err)
		}
		if e.gh.hitCount() != 0 || len(e.fs.received()) != 0 {
			t.Error("contacted the source or target")
		}
	})
	t.Run("only ro on the destination", func(t *testing.T) {
		e := newPutEnv(t)
		activate(t, e.g, deployer)
		grant(t, e.g, "agent-gate-scope-deploy", "ha", access.Grant{Right: access.RO})
		if _, err := e.submit(t, deployer, "ha", step); code(err) != CodeForbidden {
			t.Fatalf("%v", err)
		}
	})
	t.Run("no right on the source target", func(t *testing.T) {
		e := newPutEnv(t)
		activate(t, e.g, deployer)
		// "other" lives on gh-hidden, which deployer cannot see: identical to a missing source
		_, err1 := e.submit(t, deployer, "ha", putStep("other", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
		_, err2 := e.submit(t, deployer, "ha", putStep("nosuch", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
		if code(err1) != CodeNotFound || code(err2) != CodeNotFound ||
			strings.Replace(err1.Error(), `"other"`, `"X"`, 1) != strings.Replace(err2.Error(), `"nosuch"`, `"X"`, 1) {
			t.Fatalf("invisible %v / unknown %v", err1, err2)
		}
		// and losing ro on gh makes infra invisible too
		grant(t, e.g, "agent-gate-scope-deploy", "gh", access.Grant{})
		_, err3 := e.submit(t, deployer, "ha", step)
		if code(err3) != CodeNotFound || !strings.Contains(err3.Error(), `source "infra" not found`) {
			t.Fatalf("%v", err3)
		}
		if e.gh.hitCount() != 0 {
			t.Error("source contacted")
		}
	})
	t.Run("not activated", func(t *testing.T) {
		e := newPutEnv(t)
		_, err := e.submit(t, deployer, "ha", step)
		if code(err) != CodeLocked || !strings.Contains(err.Error(), `"gh"`) {
			t.Fatalf("%v", err)
		}
		if e.gh.hitCount() != 0 {
			t.Error("source contacted while locked")
		}
	})
	t.Run("destination expired, source live", func(t *testing.T) {
		e := newPutEnv(t)
		e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0)
		activate(t, e.g, deployer)
		e.clock.add(21 * time.Minute) // ha closes after 20m, gh after 1h
		_, err := e.submit(t, deployer, "ha", step)
		if code(err) != CodeLocked || !strings.Contains(err.Error(), `"ha"`) {
			t.Fatalf("%v", err)
		}
		if len(e.fs.received()) != 0 {
			t.Error("target read while locked")
		}
	})
	t.Run("source expired", func(t *testing.T) {
		e := newPutEnv(t)
		activate(t, e.g, deployer)
		e.clock.add(61 * time.Minute)
		if _, err := e.submit(t, deployer, "ha", step); code(err) != CodeLocked {
			t.Fatalf("%v", err)
		}
	})
	t.Run("another person", func(t *testing.T) {
		e := newPutEnv(t)
		e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0)
		activate(t, e.g, deployer)
		r, err := e.submit(t, deployer, "ha", step)
		if err != nil {
			t.Fatal(err)
		}
		erin := access.Principal{OID: "oid-erin", Name: "Erin", Roles: deployer.Roles}
		activate(t, e.g, erin)
		if _, err := approveT(t, e.g, ctx, erin, r.ID, r.Hash); code(err) != CodeNotFound {
			t.Fatalf("%v", err)
		}
		if _, err := e.g.RWStatus(ctx, erin, r.ID, 0); code(err) != CodeNotFound {
			t.Fatalf("%v", err)
		}
	})
	t.Run("roles changed before approval", func(t *testing.T) {
		e := newPutEnv(t)
		e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0)
		activate(t, e.g, deployer)
		r, err := e.submit(t, deployer, "ha", step)
		if err != nil {
			t.Fatal(err)
		}
		// ro on the source's target is needed at approval
		grant(t, e.g, "agent-gate-scope-deploy", "gh", access.Grant{})
		if _, err := approveT(t, e.g, ctx, deployer, r.ID, r.Hash); code(err) != CodeNotFound || !strings.Contains(err.Error(), "can no longer read the source") {
			t.Fatalf("%v", err)
		}
		grant(t, e.g, "agent-gate-scope-deploy", "gh", access.Grant{Right: access.RO})
		// rw on the destination too
		grant(t, e.g, "agent-gate-scope-deploy", "ha", access.Grant{Right: access.RO})
		if _, err := approveT(t, e.g, ctx, deployer, r.ID, r.Hash); code(err) != CodeForbidden {
			t.Fatalf("%v", err)
		}
		grant(t, e.g, "agent-gate-scope-deploy", "ha", access.Grant{Right: access.RW})
		// a lapsed activation for the source does not matter at approval
		e.clock.add(15 * time.Minute)
		if st := e.approveAndWait(t, deployer, r); st.State != approval.Done {
			t.Fatalf("%+v", st.Results)
		}
		if e.fs.get("/config/automations.yaml") == nil || string(e.fs.get("/config/automations.yaml").content) == oldAutomations {
			t.Error("not written")
		}
	})
}

// Policy refusals happen before anything is fetched or read.
func TestPutPolicy(t *testing.T) {
	e := newPutEnv(t)
	activate(t, e.g, deployer)
	for _, c := range []struct {
		name   string
		target string
		step   approval.Step
		code   string
		want   string
	}{
		{"path outside paths", "ha", putStep("infra", commitA, "ha/farm/x.yaml", "/config/x.yaml"), CodeDenied, "not deployable from source"},
		{"path absolute", "ha", putStep("infra", commitA, "/ha/site/a.yaml", "/config/x.yaml"), CodeBadRequest, "relative"},
		{"path dotdot", "ha", putStep("infra", commitA, "ha/site/../farm/x.yaml", "/config/x.yaml"), CodeBadRequest, `".."`},
		{"dest outside roots", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/etc/passwd"), CodeDenied, "outside the directories"},
		{"dest dotdot", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/../etc/passwd"), CodeBadRequest, `".."`},
		{"dest sibling prefix", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/configX/a.yaml"), CodeDenied, "outside the directories"},
		{"dest is a root", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config"), CodeDenied, "outside the directories"},
		{"dest trailing slash", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/a/"), CodeBadRequest, `end with "/"`},
		{"dest double slash", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config//a.yaml"), CodeBadRequest, `"//"`},
		{"dest relative", "ha", putStep("infra", commitA, "ha/site/new.yaml", "config/a.yaml"), CodeBadRequest, "absolute"},
		{"dest leading dash", "ha", putStep("infra", commitA, "ha/site/new.yaml", "-config/a.yaml"), CodeBadRequest, "absolute"},
		{"dest newline", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/a\nb.yaml"), CodeBadRequest, "invisible or formatting"},
		{"dest trailing space", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/a.yaml "), CodeBadRequest, "trailing whitespace"},
		{"dest leading space", "ha", putStep("infra", commitA, "ha/site/new.yaml", " /config/a.yaml"), CodeBadRequest, "trailing whitespace"},
		{"dest two spaces", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/a  b.yaml"), CodeBadRequest, "two spaces"},
		{"dest tab", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/a\tb.yaml"), CodeBadRequest, "a tab"},
		{"path trailing space", "ha", putStep("infra", commitA, "ha/site/new.yaml ", "/config/a.yaml"), CodeBadRequest, "trailing whitespace"},
		{"path two spaces", "ha", putStep("infra", commitA, "ha/site/new  x.yaml", "/config/a.yaml"), CodeBadRequest, "two spaces"},
		{"dest symlink-looking", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/./a.yaml"), CodeBadRequest, `"."`},
		{"deny secrets", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/secrets.yaml"), CodeDenied, "never writable"},
		{"deny storage", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/.storage/auth"), CodeDenied, "never writable"},
		{"deny pem", "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/ssl/key.pem"), CodeDenied, "never writable"},
		{"source not allowed here", "ha", putStep("unlisted", commitA, "ha/site/new.yaml", "/config/a.yaml"), CodeDenied, "may not be deployed to target"},
		{"target without put", "ha2", putStep("infra", commitA, "ha/site/new.yaml", "/config/a.yaml"), CodeForbidden, "does not accept put_file"},
		{"http target", "api", putStep("infra", commitA, "ha/site/new.yaml", "/config/a.yaml"), CodeBadRequest, "ssh targets"},
		{"same dest twice", "ha", approval.Step{Put: &approval.PutFile{Source: "infra", Commit: commitA, Path: "ha/site/new.yaml", Dest: "/config/a.yaml"}}, CodeBadRequest, "earlier step"},
		{"exec and put", "ha", approval.Step{Exec: "ls", Put: &approval.PutFile{Source: "infra", Commit: commitA, Path: "ha/site/new.yaml", Dest: "/config/a.yaml"}}, CodeBadRequest, "either exec or put_file"},
	} {
		grant(t, e.g, "agent-gate-scope-ops", "api", access.Grant{Right: access.RW})
		p := deployer
		if c.target == "api" {
			p = alice
			activate(t, e.g, alice)
		}
		steps := []approval.Step{c.step}
		if c.name == "same dest twice" {
			steps = append(steps, c.step)
		}
		_, err := e.g.RWRequest(context.Background(), p, c.target, steps, "deploy")
		if code(err) != c.code || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %s %q, got %v", c.name, c.code, c.want, err)
		}
	}
	if e.gh.hitCount() != 0 || len(e.fs.received()) != 0 {
		t.Errorf("refusals contacted the source (%d) or the target (%d)", e.gh.hitCount(), len(e.fs.received()))
	}
	if n := len(e.g.RWList(deployer)); n != 0 {
		t.Errorf("%d requests queued", n)
	}
}

// The refusal of a source not allowed on the target lists only the target's
// sources the person may use ("other" lives on a target deployer cannot read).
func TestPutSourceRefusalListsUsableSources(t *testing.T) {
	e := newPutEnv(t)
	activate(t, e.g, deployer)
	_, err := e.submit(t, deployer, "ha", putStep("unlisted", commitA, "ha/site/new.yaml", "/config/a.yaml"))
	if code(err) != CodeDenied || !strings.Contains(err.Error(), "(allowed: infra)") || strings.Contains(err.Error(), "other") {
		t.Fatalf("%v", err)
	}
	e.g.conf().Targets["ha"].Put.Sources = []string{"other"}
	_, err = e.submit(t, deployer, "ha", putStep("unlisted", commitA, "ha/site/new.yaml", "/config/a.yaml"))
	if code(err) != CodeDenied || !strings.Contains(err.Error(), "(allowed: none you can read)") {
		t.Fatalf("%v", err)
	}
}

// rw filters: a filtered rw admits put_file only through a filter with a
// matching put rule; checked again at approval.
func TestPutRWFilters(t *testing.T) {
	e := newPutEnv(t)
	frank := access.Principal{OID: "oid-frank", Name: "Frank", Roles: []string{access.RoleMember, "agent-gate-scope-auto", "agent-gate-scope-src"}}
	grant(t, e.g, "agent-gate-scope-src", "gh", access.Grant{Right: access.RO})
	grant(t, e.g, "agent-gate-scope-auto", "ha", access.Grant{Right: access.RW, Filter: "deploy-auto"})
	activate(t, e.g, frank)
	ok := putStep("infra", commitA, "ha/site/new.yaml", "/config/automations/new.yaml")
	if _, err := e.submit(t, frank, "ha", ok); err != nil {
		t.Fatalf("matching put rule: %v", err)
	}
	_, err := e.submit(t, frank, "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/new.yaml"))
	if code(err) != CodeRWFilter || !strings.Contains(err.Error(), "put rules") {
		t.Fatalf("outside the put rule: %v", err)
	}
	// an exec step does not fit a put-only filter
	if _, err := e.submit(t, frank, "ha", approval.Step{Exec: "ha core check"}); code(err) != CodeRWFilter {
		t.Fatalf("exec under a put-only filter: %v", err)
	}
	// a filter without put rules admits no put_file
	grant(t, e.g, "agent-gate-scope-auto", "ha", access.Grant{Right: access.RW, Filter: "ha-cmd"})
	if _, err := e.submit(t, frank, "ha", ok); code(err) != CodeRWFilter {
		t.Fatalf("filter without put: %v", err)
	}
	// filter added after submission: submitted unfiltered, a filter added later blocks approval
	grant(t, e.g, "agent-gate-scope-auto", "ha", access.Grant{Right: access.RW})
	r, err := e.submit(t, frank, "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/new.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	grant(t, e.g, "agent-gate-scope-auto", "ha", access.Grant{Right: access.RW, Filter: "deploy-auto"})
	if err := e.g.MayApprove(frank, r); code(err) != CodeRWFilter {
		t.Fatalf("approval after a filter was added: %v", err)
	}
	// and the filter removed again makes it approvable
	grant(t, e.g, "agent-gate-scope-auto", "ha", access.Grant{Right: access.RW})
	if err := e.g.MayApprove(frank, r); err != nil {
		t.Fatalf("approval after the filter was removed: %v", err)
	}
}

// Only full commit SHAs, verified by the source.
func TestPutCommitPinning(t *testing.T) {
	e := newPutEnv(t)
	activate(t, e.g, deployer)
	for _, c := range []string{"main", "v1.0", "1111111", strings.ToUpper(strings.Repeat("ab", 20)), commitA[:39], commitA + "1", "g" + commitA[1:], ""} {
		_, err := e.submit(t, deployer, "ha", putStep("infra", c, "ha/site/new.yaml", "/config/a.yaml"))
		if code(err) != CodeBadRequest || !strings.Contains(err.Error(), "full commit SHA") {
			t.Errorf("commit %q: %v", c, err)
		}
	}
	if e.gh.hitCount() != 0 {
		t.Fatalf("source contacted for malformed commits: %v", e.gh.hits)
	}
	// SHA-256 repositories: 64 hex digits are well-formed (here unknown to the source)
	if _, err := e.submit(t, deployer, "ha", putStep("infra", strings.Repeat("ab", 32), "ha/site/new.yaml", "/config/a.yaml")); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "is not a commit of owner/infra") {
		t.Errorf("unknown commit: %v", err)
	}
	// the API resolves to another commit
	e.gh.mu.Lock()
	e.gh.commits["4444444444444444444444444444444444444444"] = commitA
	e.gh.mu.Unlock()
	if _, err := e.submit(t, deployer, "ha", putStep("infra", "4444444444444444444444444444444444444444", "ha/site/new.yaml", "/config/a.yaml")); code(err) != CodeDenied || !strings.Contains(err.Error(), "different commit") {
		t.Errorf("different sha: %v", err)
	}
	// a file missing at the commit, a directory
	if _, err := e.submit(t, deployer, "ha", putStep("infra", commitB, "ha/site/new.yaml", "/config/a.yaml")); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "does not exist at commit "+commitB) {
		t.Errorf("missing file: %v", err)
	}
	e.gh.mu.Lock()
	e.gh.dirs[commitA+":ha/site/dir"] = true
	e.gh.mu.Unlock()
	if _, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/dir", "/config/a.yaml")); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "not a file") {
		t.Errorf("directory: %v", err)
	}
	// a later commit changing the file does not matter: commitA's bytes are deployed
	r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if st := e.approveAndWait(t, deployer, r); st.State != approval.Done || string(e.fs.get("/config/automations.yaml").content) != "- id: a\n  alias: B\n- id: c\n" {
		t.Fatalf("%+v", st.Results)
	}
	if len(e.g.RWList(deployer)) != 1 {
		t.Error("refused requests were queued")
	}
}

// Content the human could not review is refused at submission.
func TestPutContentRules(t *testing.T) {
	e := newPutEnv(t)
	activate(t, e.g, deployer)
	files := map[string]string{
		"ha/site/cr.yaml":     "a: 1\r\nb: 2\r\n",
		"ha/site/nul.yaml":    "a\x00b\n",
		"ha/site/bell.yaml":   "a\x07\n",
		"ha/site/utf8.yaml":   "a\xff\xfe\n",
		"ha/site/bidi.yaml":   "name: \u202eevil\n",
		"ha/site/zw.yaml":     "na\u200bme: x\n",
		"ha/site/big.yaml":    strings.Repeat("x", MaxPutFile) + "\n",
		"ha/site/max.yaml":    strings.Repeat("y", MaxPutFile-1) + "\n",
		"ha/site/max2.yaml":   strings.Repeat("z", MaxPutFile-1) + "\n",
		"ha/site/max3.yaml":   strings.Repeat("w", MaxPutFile-1) + "\n",
		"ha/site/max4.yaml":   strings.Repeat("v", MaxPutFile-1) + "\n",
		"ha/site/max5.yaml":   strings.Repeat("u", MaxPutFile-1) + "\n",
		"ha/site/emoji.yaml":  "ok: 👍 ✔\n",
		"ha/site/nonl.yaml":   "no newline at the end",
		"ha/site/empty.yaml":  "",
		"ha/site/tabs.yaml":   "a:\tb\n",
		"ha/site/marks.yaml":  "e\u0301\u0301\u0301\u0301\n",
		"ha/site/nbsp.yaml":   "a:\u00a0b\n",
		"ha/site/start.yaml":  "\u0301x\n",
		"ha/site/vsel.yaml":   "x\ufe0f\n",
		"ha/site/ls.yaml":     "a\u2028b\n",
		"ha/site/escape.yaml": "a\x1b[31mred\n",
	}
	e.gh.commit(commitBig, files)
	for _, c := range []struct{ path, want string }{
		{"cr.yaml", "convert it to LF"}, {"nul.yaml", "invisible or formatting"}, {"bell.yaml", "invisible or formatting"},
		{"utf8.yaml", "not valid UTF-8"}, {"bidi.yaml", "invisible or formatting"}, {"zw.yaml", "invisible or formatting"},
		{"big.yaml", "larger than 256 KiB"}, {"marks.yaml", "combining marks"}, {"nbsp.yaml", "invisible or formatting"},
		{"start.yaml", "combining mark"}, {"vsel.yaml", "invisible or formatting"}, {"ls.yaml", "invisible or formatting"},
		{"escape.yaml", "invisible or formatting"},
	} {
		_, err := e.submit(t, deployer, "ha", putStep("infra", commitBig, "ha/site/"+c.path, "/config/a.yaml"))
		if code(err) != CodeBadRequest || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", c.path, c.want, err)
		}
	}
	// the total of one request
	var steps []approval.Step
	for i, p := range []string{"max", "max2", "max3", "max4", "max5"} {
		steps = append(steps, putStep("infra", commitBig, "ha/site/"+p+".yaml", "/config/m"+string(rune('a'+i))+".yaml"))
	}
	if _, err := e.submit(t, deployer, "ha", steps...); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "larger than 1 MiB") {
		t.Errorf("total: %v", err)
	}
	if n := len(e.g.RWList(deployer)); n != 0 {
		t.Fatalf("%d requests queued", n)
	}
	// accepted: emoji, no trailing newline, empty, tabs, exactly at the cap
	for _, p := range []string{"emoji", "nonl", "empty", "tabs", "max"} {
		if _, err := e.submit(t, deployer, "ha", putStep("infra", commitBig, "ha/site/"+p+".yaml", "/config/"+p+".yaml")); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// The current file decides what may be replaced and what the human sees.
func TestPutOldFile(t *testing.T) {
	e := newPutEnv(t)
	activate(t, e.g, deployer)
	step := putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml")
	// identical content: refused, nothing queued
	e.fs.put("/config/automations.yaml", "- id: a\n  alias: B\n- id: c\n", 0o644, 0, 0)
	if _, err := e.submit(t, deployer, "ha", step); code(err) != CodeUnchanged || !strings.Contains(err.Error(), "already has this content") {
		t.Fatalf("unchanged: %v", err)
	}
	// binary old file: replaceable, pinned by hash, not shown
	e.fs.put("/config/automations.yaml", "bin\x00ary", 0o644, 0, 0)
	r, err := e.submit(t, deployer, "ha", step)
	if err != nil {
		t.Fatal(err)
	}
	if pf := r.Steps[0].Put; pf.OldShown || pf.OldText != "" || pf.Old.SHA256 != sum("bin\x00ary") {
		t.Fatalf("binary old %+v", pf)
	}
	// larger than shown, within what is read: pinned, not shown
	big := strings.Repeat("a", MaxPutFile+10)
	e.fs.put("/config/automations.yaml", big, 0o644, 0, 0)
	if r, err = e.submit(t, deployer, "ha", step); err != nil || r.Steps[0].Put.OldShown || r.Steps[0].Put.Old.Size != len(big) {
		t.Fatalf("oversized old: %v", err)
	}
	// larger than the gate reads: refused
	e.fs.put("/config/automations.yaml", strings.Repeat("a", MaxPutOld+1), 0o644, 0, 0)
	if _, err := e.submit(t, deployer, "ha", step); code(err) != CodeDenied || !strings.Contains(err.Error(), "cannot replace it") {
		t.Fatalf("too large old: %v", err)
	}
	// not a regular file
	for _, kind := range []string{fileSymlink, fileDirectory, fileOther} {
		e.fs.mu.Lock()
		e.fs.files["/config/automations.yaml"] = &ffile{kind: kind}
		e.fs.mu.Unlock()
		if _, err := e.submit(t, deployer, "ha", step); code(err) != CodeDenied || !strings.Contains(err.Error(), "only regular files") {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

// The request hash pins everything that is written and what it replaces.
func TestPutHashCoversEverything(t *testing.T) {
	base := approval.PutFile{Source: "infra", Repo: "owner/infra", Commit: commitA, Path: "a", Dest: "/config/a", NewSHA256: sum("x"), NewSize: 1, Mode: "0644",
		Old: approval.OldFile{Exists: true, SHA256: sum("y"), Size: 1, Mode: "0644", Owner: "0:0"}}
	h0 := approval.Hash("ha", []approval.Step{{Put: &base}})
	for name, mod := range map[string]func(p *approval.PutFile){
		"source": func(p *approval.PutFile) { p.Source = "other" }, "repo": func(p *approval.PutFile) { p.Repo = "o/x" },
		"commit": func(p *approval.PutFile) { p.Commit = commitB }, "path": func(p *approval.PutFile) { p.Path = "b" },
		"dest": func(p *approval.PutFile) { p.Dest = "/config/b" }, "content": func(p *approval.PutFile) { p.NewSHA256 = sum("z") },
		"size": func(p *approval.PutFile) { p.NewSize = 2 }, "mode": func(p *approval.PutFile) { p.Mode = "0600" },
		"old content": func(p *approval.PutFile) { p.Old.SHA256 = sum("w") }, "old absent": func(p *approval.PutFile) { p.Old = approval.OldFile{} },
		"old mode": func(p *approval.PutFile) { p.Old.Mode = "0600" }, "old owner": func(p *approval.PutFile) { p.Old.Owner = "1:1" },
		"old size": func(p *approval.PutFile) { p.Old.Size = 9 },
	} {
		c := base
		mod(&c)
		if approval.Hash("ha", []approval.Step{{Put: &c}}) == h0 {
			t.Errorf("hash does not cover %s", name)
		}
	}
	// display fields and the content itself are not serialized (the hash covers the content through new_sha256)
	c := base
	c.Content, c.OldText, c.SourceDescription, c.OldShown, c.OldMasked = []byte("x"), "y", "d", true, true
	if approval.Hash("ha", []approval.Step{{Put: &c}}) != h0 {
		t.Error("display fields change the hash")
	}
}

// Execution writes nothing when the content in memory does not match the
// approved hash (defence in depth).
func TestPutStoredContentChecked(t *testing.T) {
	e := newPutEnv(t)
	activate(t, e.g, deployer)
	l, err := e.g.admit(deployer, "ha", access.RW)
	if err != nil {
		t.Fatal(err)
	}
	pf := &approval.PutFile{Dest: "/config/x.yaml", Content: []byte("tampered"), NewSize: 8, NewSHA256: sum("original"), Mode: "0644"}
	res := e.g.rwPut(context.Background(), l, pf)
	if res.OK || !strings.Contains(res.Error, "does not match the approved hash") || len(e.fs.received()) != 0 {
		t.Fatalf("%+v", res)
	}
}

// The destination changed between approval and execution: the step fails,
// nothing is written, no temporary file is left.
func TestPutTOCTOU(t *testing.T) {
	cases := []struct {
		name   string
		exists bool
		change func(fs *fakeFS)
		what   string
	}{
		{"modified", true, func(fs *fakeFS) { fs.put("/config/automations.yaml", "edited by hand\n", 0o640, 0, 0) }, "content changed"},
		{"mode changed", true, func(fs *fakeFS) { fs.put("/config/automations.yaml", oldAutomations, 0o600, 0, 0) }, "mode changed"},
		{"owner changed", true, func(fs *fakeFS) { fs.put("/config/automations.yaml", oldAutomations, 0o640, 5, 5) }, "owner changed"},
		{"deleted", true, func(fs *fakeFS) { fs.mu.Lock(); delete(fs.files, "/config/automations.yaml"); fs.mu.Unlock() }, "deleted"},
		{"replaced by a symlink", true, func(fs *fakeFS) {
			fs.mu.Lock()
			fs.files["/config/automations.yaml"] = &ffile{kind: fileSymlink}
			fs.mu.Unlock()
		}, "now a symlink"},
		{"created", false, func(fs *fakeFS) { fs.put("/config/automations.yaml", "someone else\n", 0o644, 0, 0) }, "created"},
		{"directory created", false, func(fs *fakeFS) {
			fs.mu.Lock()
			fs.files["/config/automations.yaml"] = &ffile{kind: fileDirectory}
			fs.mu.Unlock()
		}, "now a directory"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newPutEnv(t)
			if c.exists {
				e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0)
			}
			activate(t, e.g, deployer)
			r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"), approval.Step{Exec: "ha core check"})
			if err != nil {
				t.Fatal(err)
			}
			c.change(e.fs)
			before := e.fs.get("/config/automations.yaml")
			st := e.approveAndWait(t, deployer, r)
			if st.State != approval.Failed || len(st.Results) != 1 || !strings.HasPrefix(st.Results[0].Error, "target_changed: ") || !strings.Contains(st.Results[0].Error, c.what) {
				t.Fatalf("%+v", st.Results)
			}
			if after := e.fs.get("/config/automations.yaml"); (before == nil) != (after == nil) || (before != nil && (string(before.content) != string(after.content) || before.kind != after.kind)) {
				t.Errorf("file changed: %+v → %+v", before, after)
			}
			if e.fs.count("write") != 0 || len(e.fs.temps()) != 0 || len(e.fs.other) != 0 {
				t.Errorf("wrote %d, temps %v, later steps %v", e.fs.count("write"), e.fs.temps(), e.fs.other)
			}
		})
	}
	// changed while it is written (between the check and the rename): the
	// install command refuses, the temporary file is removed
	for _, c := range []struct {
		name   string
		exists bool
		change func(files map[string]*ffile)
	}{
		{"became a directory", true, func(files map[string]*ffile) { files["/config/automations.yaml"] = &ffile{kind: fileDirectory} }},
		{"became a symlink", true, func(files map[string]*ffile) { files["/config/automations.yaml"] = &ffile{kind: fileSymlink} }},
		{"disappeared", true, func(files map[string]*ffile) { delete(files, "/config/automations.yaml") }},
		{"appeared", false, func(files map[string]*ffile) {
			files["/config/automations.yaml"] = &ffile{kind: fileRegular, content: []byte("x"), mode: 0o644}
		}},
	} {
		t.Run("during: "+c.name, func(t *testing.T) {
			e := newPutEnv(t)
			if c.exists {
				e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0)
			}
			activate(t, e.g, deployer)
			r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			e.fs.mu.Lock()
			e.fs.before = func(kind string, n int, files map[string]*ffile) {
				if kind == "install" {
					c.change(files)
				}
			}
			e.fs.mu.Unlock()
			st := e.approveAndWait(t, deployer, r)
			if st.State != approval.Failed || !strings.HasPrefix(st.Results[0].Error, "target_changed: ") {
				t.Fatalf("%+v", st.Results)
			}
			if len(e.fs.temps()) != 0 || e.fs.count("cleanup") != 1 {
				t.Errorf("temps %v", e.fs.temps())
			}
			if got := e.fs.get("/config/automations.yaml"); got != nil && string(got.content) == "- id: a\n  alias: B\n- id: c\n" {
				t.Error("written although the destination changed")
			}
		})
	}
}

// Concurrent approvals execute the request once.
func TestPutConcurrentApprove(t *testing.T) {
	e := newPutEnv(t)
	e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 1000, 1000)
	activate(t, e.g, deployer)
	r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var oks int
	var dones []<-chan struct{}
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done, err := approveT(t, e.g, context.Background(), deployer, r.ID, r.Hash)
			if err == nil {
				mu.Lock()
				oks++
				dones = append(dones, done)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if oks != 1 {
		t.Fatalf("%d approvals succeeded", oks)
	}
	<-dones[0]
	if e.fs.count("write") != 1 || e.fs.count("install") != 1 {
		t.Fatalf("written %d times", e.fs.count("write"))
	}
}

// A failure at each remote command leaves either the old file intact or the
// new one complete – never a partial file – and no temporary file.
func TestPutFailureInjection(t *testing.T) {
	newContent := "- id: a\n  alias: B\n- id: c\n"
	for _, c := range []struct {
		name     string
		fail     string
		code     int
		wantFile string
		wantErr  string
	}{
		{"state read before writing", "state#2", 1, oldAutomations, "nothing was written"},
		{"write (partial temporary file)", "write#1", 1, oldAutomations, "the file on the target is unchanged"},
		{"install before the rename", "install#1", installMove, oldAutomations, "the file on the target is unchanged"},
		{"chmod", "install#1", installChmod, oldAutomations, "the file on the target is unchanged"},
		{"read back", "state#3", 1, newContent, "reading it back failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPutEnv(t)
			e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 1000, 1000)
			e.fs.fail[c.fail] = c.code
			activate(t, e.g, deployer)
			r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"), approval.Step{Exec: "ha core check"})
			if err != nil {
				t.Fatal(err)
			}
			st := e.approveAndWait(t, deployer, r)
			if st.State != approval.Failed || len(st.Results) != 1 || !strings.Contains(st.Results[0].Error, c.wantErr) {
				t.Fatalf("%+v", st.Results)
			}
			if got := e.fs.get("/config/automations.yaml"); string(got.content) != c.wantFile || got.kind != fileRegular {
				t.Errorf("file %q", got.content)
			}
			if tmp := e.fs.temps(); len(tmp) != 0 {
				t.Errorf("temporary files left: %v", tmp)
			}
			if len(e.fs.other) != 0 {
				t.Error("later step ran")
			}
		})
	}
	t.Run("cleanup fails too", func(t *testing.T) {
		e := newPutEnv(t)
		e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 1000, 1000)
		e.fs.fail["write#1"] = 1
		e.fs.rmFails = true
		activate(t, e.g, deployer)
		r, _ := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
		st := e.approveAndWait(t, deployer, r)
		tmp := e.fs.temps()
		if len(tmp) != 1 || !strings.Contains(st.Results[0].Error, tmp[0]+" could not be removed") {
			t.Fatalf("%v %+v", tmp, st.Results)
		}
	})
	t.Run("verification mismatch", func(t *testing.T) {
		e := newPutEnv(t)
		e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 1000, 1000)
		activate(t, e.g, deployer)
		r, _ := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
		e.fs.mu.Lock()
		e.fs.before = func(kind string, n int, files map[string]*ffile) {
			if kind == "state" && n == 3 {
				files["/config/automations.yaml"].content = []byte("something else\n")
			}
		}
		e.fs.mu.Unlock()
		st := e.approveAndWait(t, deployer, r)
		if st.State != approval.Failed || !strings.Contains(st.Results[0].Error, "verification failed") {
			t.Fatalf("%+v", st.Results)
		}
	})
	t.Run("parent directory missing", func(t *testing.T) {
		e := newPutEnv(t)
		activate(t, e.g, deployer)
		r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/nodir/new.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		st := e.approveAndWait(t, deployer, r)
		if st.State != approval.Failed || !strings.Contains(st.Results[0].Error, "Directory nonexistent") || e.fs.get("/config/nodir/new.yaml") != nil {
			t.Fatalf("%+v", st.Results)
		}
	})
	t.Run("owner cannot be kept", func(t *testing.T) {
		e := newPutEnv(t)
		e.fs.put("/config/automations.yaml", oldAutomations, 0o640, 0, 0) // root's file, the account is not root
		activate(t, e.g, deployer)
		r, _ := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
		st := e.approveAndWait(t, deployer, r)
		if st.State != approval.Done || !strings.Contains(st.Results[0].Output, "owner 0:0 NOT kept") {
			t.Fatalf("%+v", st.Results)
		}
		if got := e.fs.get("/config/automations.yaml"); got.mode != 0o640 || got.uid != 1000 {
			t.Errorf("%+v", got)
		}
	})
}

// dest with shell metacharacters reaches the target as literal arguments:
// the exact command strings (the random part of the temporary name aside).
func TestPutQuoting(t *testing.T) {
	e := newPutEnv(t)
	e.fs.root = true
	dest := "/config/it's a $HOME `id` ; x.yaml"
	e.fs.put(dest, "old\n", 0o644, 0, 0)
	activate(t, e.g, deployer)
	r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/new.yaml", dest))
	if err != nil {
		t.Fatal(err)
	}
	if st := e.approveAndWait(t, deployer, r); st.State != approval.Done {
		t.Fatalf("%+v", st.Results)
	}
	if got := e.fs.get(dest); string(got.content) != "new: file\n" {
		t.Fatalf("%+v", got)
	}
	rnd := regexp.MustCompile(`\.agent-gate-[0-9a-f]{32}\.tmp`)
	var got []string
	for _, c := range e.ssh.Received() {
		got = append(got, rnd.ReplaceAllString(c, ".agent-gate-R.tmp"))
	}
	// D is dest quoted for the inner script, then the script quoted for the login shell
	const state = `sh -c 'if test -L '\''/config/it'\''\'\'''\''s a $HOME ` + "`id`" + ` ; x.yaml'\''; then echo agent-gate-state symlink; elif test -d '\''/config/it'\''\'\'''\''s a $HOME ` + "`id`" + ` ; x.yaml'\''; then echo agent-gate-state directory; elif test -f '\''/config/it'\''\'\'''\''s a $HOME ` + "`id`" + ` ; x.yaml'\''; then echo agent-gate-state file && ls -ldn '\''/config/it'\''\'\'''\''s a $HOME ` + "`id`" + ` ; x.yaml'\'' && n=$(wc -c <'\''/config/it'\''\'\'''\''s a $HOME ` + "`id`" + ` ; x.yaml'\'') && echo $n && if test $n -le 1048576; then cat '\''/config/it'\''\'\'''\''s a $HOME ` + "`id`" + ` ; x.yaml'\''; fi; elif test -e '\''/config/it'\''\'\'''\''s a $HOME ` + "`id`" + ` ; x.yaml'\''; then echo agent-gate-state other; else echo agent-gate-state absent; fi'`
	// the temporary directory and dest as quoted for the inner script, then
	// the script quoted for the login shell
	const (
		qT    = `'\''/config/.agent-gate-R.tmp'\''`
		qD    = `'\''/config/it'\''\'\'''\''s a $HOME ` + "`id`" + ` ; x.yaml'\''`
		enter = `cd -P ` + qT + ` && test -O . && case "$(ls -ldn .)" in drwx------*) true;; *) false;; esac`
	)
	want := []string{
		state, // at submission
		state, // before writing
		`sh -c 'umask 077 && mkdir ` + qT + ` && ` + enter + ` && set -C && cat >f'`,
		`sh -c '` + enter + ` || exit 6; if test -L f || ! test -f f; then exit 6; fi; chown -h 0:0 f 2>/dev/null || echo agent-gate-chown-failed; chmod 0644 f || exit 4; if test -L ` + qD + ` || test -d ` + qD + `; then exit 3; fi; test -f ` + qD + ` || exit 3; mv -f f ` + qD + ` || exit 5; cd / && rmdir ` + qT + ` 2>/dev/null; exit 0'`,
		state, // read back
	}
	if len(got) != len(want) {
		t.Fatalf("commands:\n%s", strings.Join(got, "\n"))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("command %d:\n got %s\nwant %s", i, got[i], want[i])
		}
	}
	// the cleanup command
	if c := putCleanupCmd("/config/a b'c.tmp"); c != `sh -c 'if cd -P '\''/config/a b'\''\'\'''\''c.tmp'\'' && test -O . && case "$(ls -ldn .)" in drwx------*) true;; *) false;; esac; then rm -f f && cd / && rmdir '\''/config/a b'\''\'\'''\''c.tmp'\''; fi'` {
		t.Errorf("cleanup %s", c)
	}
	// a leading dash inside the path is an ordinary character (paths start with "/")
	if _, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/-rf x.yaml")); err != nil {
		t.Errorf("dash in a file name: %v", err)
	}
}

// The old content is masked for the human, never sent to the agent; new
// content containing the destination's own credential blocks approval.
func TestPutMaskingAndSecrets(t *testing.T) {
	e := newPutEnv(t)
	e.fs.put("/config/automations.yaml", "token: "+ghToken+"\nkeep: 1\n", 0o640, 0, 0)
	activate(t, e.g, deployer)
	r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/automations.yaml", "/config/automations.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	pf := r.Steps[0].Put
	if strings.Contains(pf.OldText, ghToken) || !strings.Contains(pf.OldText, Masked) || !pf.OldMasked || !pf.OldShown {
		t.Fatalf("old text %q", pf.OldText)
	}
	if pf.Old.SHA256 != sum("token: "+ghToken+"\nkeep: 1\n") {
		t.Error("the pin is of the real content, not the masked text")
	}
	js, _ := json.Marshal(r)
	if strings.Contains(string(js), ghToken) || strings.Contains(string(js), Masked) || strings.Contains(string(js), "keep: 1") {
		t.Errorf("agent result: %s", js)
	}
	if err := e.g.MayApprove(deployer, r); err != nil {
		t.Errorf("a secret in the old file does not block approval: %v", err)
	}
	// the new file carries the destination's ro credential
	e.gh.commit(commitBig, map[string]string{"ha/site/leak.yaml": "password: " + haROCred + "\n"})
	r2, err := e.submit(t, deployer, "ha", putStep("infra", commitBig, "ha/site/leak.yaml", "/config/leak.yaml"))
	if err != nil {
		t.Fatalf("submission must not look at secrets: %v", err)
	}
	if err := e.g.MayApprove(deployer, r2); err != errSecretInRequest {
		t.Fatalf("own credential in the new file: %v", err)
	}
	if _, err := approveT(t, e.g, context.Background(), deployer, r2.ID, r2.Hash); err != errSecretInRequest {
		t.Fatalf("approve: %v", err)
	}
	if e.fs.count("write") != 0 {
		t.Error("written")
	}
	// audit: hashes and names; the content only in the steps of the rw_request
	rec := &memAudit{}
	e.g.Audit = rec
	if _, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/automations/n.yaml")); err != nil {
		t.Fatal(err)
	}
	for _, ev := range rec.all() {
		if ev.Type == audit.TypeRWRequest {
			if len(ev.Steps) != 1 || ev.Steps[0].Put == nil || ev.Steps[0].Put.Content != "new: file\n" {
				t.Errorf("rw_request record lacks the file: %+v", ev.Steps)
			}
			ev.Steps = nil
		}
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), "new: file") || strings.Contains(string(b), ghToken) {
			t.Errorf("audit record carries content: %s", b)
		}
		if ev.Type == audit.TypeRWRequest && !strings.Contains(ev.Command, sum("new: file\n")) {
			t.Errorf("rw_request record lacks the hash: %s", b)
		}
	}
}

// What the target sheet tells the agent about put_file.
func TestPutSheet(t *testing.T) {
	e := newPutEnv(t)
	sh, err := e.g.TargetSheet(context.Background(), deployer, "ha")
	if err != nil {
		t.Fatal(err)
	}
	md := sh.Markdown()
	if sh.Write.Put == nil || len(sh.Write.Put.Sources) != 1 || sh.Write.Put.Sources[0].Name != "infra" {
		t.Fatalf("put sheet %+v", sh.Write.Put)
	}
	for _, w := range []string{"put_file", "`infra`", "owner/infra", "`ha/site/**`", "`/config`", "`**/secrets.yaml`", "0640"} {
		if !strings.Contains(md, w) {
			t.Errorf("sheet lacks %q:\n%s", w, md)
		}
	}
	for _, leak := range []string{"other", "gh-hidden", "unlisted"} {
		if strings.Contains(md, "`"+leak+"`") {
			t.Errorf("sheet names %q", leak)
		}
	}
	if !strings.Contains(sh.WriteSummary(), "put_file from source(s) infra into /config") {
		t.Errorf("summary %q", sh.WriteSummary())
	}
	// without ro on the source's target: not available
	grant(t, e.g, "agent-gate-scope-deploy", "gh", access.Grant{})
	sh, _ = e.g.TargetSheet(context.Background(), deployer, "ha")
	if sh.Write.Put != nil || !strings.Contains(sh.Markdown(), "Not available to you") || strings.Contains(sh.WriteSummary(), "put_file") {
		t.Errorf("put without a readable source: %+v", sh.Write.Put)
	}
	// ha2 has no put section
	sh, _ = e.g.TargetSheet(context.Background(), deployer, "ha2")
	if sh.Write.Put != nil {
		t.Error("put on ha2")
	}
	// under a filter without put rules: not available; with: listed
	frank := access.Principal{OID: "oid-frank", Name: "Frank", Roles: []string{access.RoleMember, "agent-gate-scope-auto", "agent-gate-scope-src"}}
	grant(t, e.g, "agent-gate-scope-src", "gh", access.Grant{Right: access.RO})
	grant(t, e.g, "agent-gate-scope-auto", "ha", access.Grant{Right: access.RW, Filter: "ha-cmd"})
	if sh, _ = e.g.TargetSheet(context.Background(), frank, "ha"); sh.Write.Put != nil {
		t.Error("put under a filter without put rules")
	}
	grant(t, e.g, "agent-gate-scope-auto", "ha", access.Grant{Right: access.RW, Filter: "deploy-auto"})
	sh, _ = e.g.TargetSheet(context.Background(), frank, "ha")
	if sh.Write.Put == nil || !sh.Write.Put.Filtered || !strings.Contains(sh.Markdown(), "put_file into: `/config/automations/**`") {
		t.Errorf("put under a put filter:\n%s", sh.Markdown())
	}
	// list_targets carries the summary
	st, _ := e.g.Status(frank)
	for _, ti := range st.Targets {
		if ti.Name == "ha" && !strings.Contains(ti.WriteSummary, "put_file") {
			t.Errorf("list_targets: %q", ti.WriteSummary)
		}
	}
}
