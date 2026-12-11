package gate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

type uiEnv struct {
	*pkEnv
	stateDir string
	base     string // URL of the recording target server
	key      *passkeytest.Authenticator
}

// newUIEnv is a passkey environment with UI targets loaded from an empty
// state directory and a passkey registered for admin. The credential
// token:api2 has the recording server as its URI.
func newUIEnv(t *testing.T) *uiEnv {
	t.Helper()
	e := newPasskeyEnv(t, config.PasskeyOff)
	dir := t.TempDir()
	if probs, err := e.g.LoadUITargets(dir); err != nil || len(probs) != 0 {
		t.Fatalf("load: %v %v", probs, err)
	}
	base := e.g.conf().Targets["api"].BaseURL
	e.src.mu.Lock()
	e.src.data["token:api2"] = []byte("SECOND-SECRET")
	e.src.data["token:ro-trusted"] = []byte("TRUSTED-SECRET")
	e.src.meta = map[string]vault.Resource{
		"token:api2":       {URI: base + "/"},
		"token:ro-trusted": {URI: base},
	}
	e.src.mu.Unlock()
	activate(t, e.g, alice) // reload the secrets with their metadata
	u := &uiEnv{pkEnv: e, stateDir: dir, base: base, key: passkeytest.New(t, true)}
	e.register(t, admin, u.key, "Admin key")
	return u
}

func (u *uiEnv) httpDef(base, cred, mode string) string {
	def := "kind = \"http\"\ndescription = \"second API\"\nbase_url = \"" + base + "\"\nallow_plain_http = true\n"
	switch mode {
	case config.ModeHTTPTrusted:
		def += "ro = { mode = \"http-trusted\", credential = \"" + cred + "\", auth = \"bearer\", why = \"read token\" }\n"
	default:
		def += "ro = { mode = \"http-get\", credential = \"" + cred + "\", auth = \"bearer\" }\nrw = { credential = \"" + cred + "\", auth = \"bearer\" }\n"
	}
	return def
}

// change prepares and confirms a change as admin.
func (u *uiEnv) change(t *testing.T, name, def, expect string, remove bool) error {
	t.Helper()
	c, err := u.g.PrepareTargetChange(context.Background(), admin, name, def, expect, remove)
	if err != nil {
		return err
	}
	opts, pend, err := u.g.BeginTargetChange(context.Background(), admin, c.ID)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	proof := &PasskeyProof{Pending: pend, Response: u.key.Assert(t, opts, []byte(admin.OID), passkeytest.Tweak{})}
	return u.g.ApplyTargetChange(context.Background(), admin, c.ID, c.Hash, proof)
}

func (u *uiEnv) grant(t *testing.T, target string, r access.Right) {
	t.Helper()
	if _, err := u.store.Set(u.g.access.Targets(), "agent-gate-scope-ops", target, r); err != nil {
		t.Fatal(err)
	}
}

func (u *uiEnv) records(typ, code string) []audit.Event {
	var out []audit.Event
	for _, ev := range u.rec.all() {
		if ev.Type == typ && (code == "" || ev.Code == code) {
			out = append(out, ev)
		}
	}
	return out
}

// A target defined in the UI: prepared, refused without the passkey, put
// into effect with it (no restart), used with its bound credential, stored,
// audited; it survives a restart.
func TestUITargetLifecycle(t *testing.T) {
	u := newUIEnv(t)
	ctx := context.Background()
	def := u.httpDef(u.base, "api2", config.ModeHTTPGet)

	c, err := u.g.PrepareTargetChange(ctx, admin, "api2", def, "", false)
	if err != nil || c.Op != TargetCreate || c.New != def {
		t.Fatalf("prepare: %+v %v", c, err)
	}
	if _, ok := u.g.conf().Targets["api2"]; ok {
		t.Fatal("in effect before the confirmation")
	}
	// approvals need a passkey here, so target changes do too
	u.g.conf().Approval.Passkey = config.PasskeyRequired
	if got, _ := u.g.TargetChangeGet(admin, c.ID); got == nil || !got.NeedsPasskey {
		t.Fatalf("needs passkey: %+v", got)
	}
	// no passkey material: refused, and the prepared change is gone (one attempt)
	if err := u.g.ApplyTargetChange(ctx, admin, c.ID, c.Hash, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("apply without passkey: %v", err)
	}
	if err := u.g.ApplyTargetChange(ctx, admin, c.ID, c.Hash, nil); code(err) != CodeNotFound {
		t.Fatalf("second attempt: %v", err)
	}

	if err := u.change(t, "api2", def, "", false); err != nil {
		t.Fatalf("change: %v", err)
	}
	tg, ok := u.g.conf().Targets["api2"]
	if !ok || tg.Origin != config.OriginUI || u.g.conf().Targets["api"].Origin != config.OriginConfig {
		t.Fatalf("not in effect: %+v", tg)
	}
	if _, ok := u.g.access.Targets()["api2"]; !ok {
		t.Fatal("not in the decider's catalogue")
	}
	defs, _, _ := u.g.Catalogue(admin)
	for _, d := range defs {
		if d.Name == "api2" && d.Origin != config.OriginUI {
			t.Fatalf("catalogue: %+v", d)
		}
	}
	recs := u.records(audit.TypeTarget, TargetCreate)
	if len(recs) != 1 || recs[0].Principal != admin.OID || recs[0].Target != "api2" || !strings.Contains(recs[0].Message, "second API") {
		t.Fatalf("audit: %+v", recs)
	}

	// used with the bound credential, without a new activation
	u.grant(t, "api2", access.RW)
	before := len(u.hits())
	if _, err := u.g.ROHTTP(ctx, alice, "api2", httpexec.Request{Method: "GET", Path: "/api/states"}); err != nil {
		t.Fatalf("read: %v", err)
	}
	if h := u.hits(); len(h) != before+1 || h[len(h)-1].auth != "Bearer SECOND-SECRET" {
		t.Fatalf("hits: %+v", h)
	}

	// stored; a new gate on the same state directory has it
	b, err := os.ReadFile(filepath.Join(u.stateDir, TargetsFileName))
	if err != nil || !strings.Contains(string(b), `"version": 1`) || !strings.Contains(string(b), "second API") || strings.Contains(string(b), "SECOND-SECRET") {
		t.Fatalf("file: %s %v", b, err)
	}
	g2 := newEnv(t, u.base).g
	if probs, err := g2.LoadUITargets(u.stateDir); err != nil || len(probs) != 0 {
		t.Fatalf("reload: %v %v", probs, err)
	}
	if tg, ok := g2.conf().Targets["api2"]; !ok || tg.Origin != config.OriginUI {
		t.Fatal("not loaded after a restart")
	}

	// listed for administrators with its definition and hash
	list, err := u.g.UITargets(admin)
	if err != nil || len(list) != 1 || list[0].Definition != def || list[0].Hash != defHash(def) || list[0].ChangedBy != admin.Name {
		t.Fatalf("list: %+v %v", list, err)
	}
	if _, err := u.g.UITargets(alice); code(err) != CodeForbidden {
		t.Fatalf("member lists UI targets: %v", err)
	}

	// removal: gone at once; the assignment stays as a dangling one
	if err := u.change(t, "api2", "", defHash(def), true); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, ok := u.g.conf().Targets["api2"]; ok {
		t.Fatal("still in effect")
	}
	if _, err := u.g.ROHTTP(ctx, alice, "api2", httpexec.Request{Method: "GET", Path: "/api/states"}); code(err) != CodeNotFound {
		t.Fatalf("read after removal: %v", err)
	}
	if len(u.records(audit.TypeTarget, TargetDelete)) != 1 {
		t.Fatal("removal not audited")
	}
}

// A UI target gets a credential only where its Passbolt resource allows it:
// another address, a missing URI or a trusted read without the read-only
// marker get nothing – nothing is sent, the refusal is audited.
func TestUITargetCredentialBinding(t *testing.T) {
	u := newUIEnv(t)
	ctx := context.Background()
	read := func(target string) error {
		_, err := u.g.ROHTTP(ctx, alice, target, httpexec.Request{Method: "GET", Path: "/x"})
		return err
	}

	// the config's credential token:api (no URI in Passbolt) pointed at the server through a UI target
	if err := u.change(t, "steal", u.httpDef(u.base, "api", config.ModeHTTPGet), "", false); err != nil {
		t.Fatal(err)
	}
	// token:api2 (URI = the server) pointed at another address
	if err := u.change(t, "elsewhere", u.httpDef("http://127.0.0.2:9", "api2", config.ModeHTTPGet), "", false); err != nil {
		t.Fatal(err)
	}
	// a trusted read with a credential not marked read-only
	if err := u.change(t, "trusted", u.httpDef(u.base, "ro-trusted", config.ModeHTTPTrusted), "", false); err != nil {
		t.Fatal(err)
	}
	for _, tg := range []string{"steal", "elsewhere", "trusted"} {
		u.grant(t, tg, access.RO)
	}
	before := len(u.hits())
	for _, tg := range []string{"steal", "elsewhere", "trusted"} {
		if err := read(tg); code(err) != CodeTarget {
			t.Errorf("%s: %v", tg, err)
		}
	}
	if len(u.hits()) != before {
		t.Fatal("a request was sent")
	}
	if n := len(u.records(audit.TypeError, "credential_binding")); n != 3 {
		t.Fatalf("%d binding records", n)
	}
	for _, ev := range u.records(audit.TypeError, "credential_binding") {
		if strings.Contains(ev.Message, "SECRET") {
			t.Fatalf("secret in the record: %s", ev.Message)
		}
	}

	// marked read-only in Passbolt (after a new activation): the trusted read works
	u.src.mu.Lock()
	u.src.meta["token:ro-trusted"] = vault.Resource{URI: u.base, Description: "Viewer token.\nagent-gate: read-only"}
	u.src.mu.Unlock()
	activate(t, u.g, alice)
	if err := read("trusted"); err != nil {
		t.Fatalf("trusted with marker: %v", err)
	}
	// targets of the configuration file are not bound (deployed by a human)
	if err := read("api"); err != nil {
		t.Fatalf("config target: %v", err)
	}
}

// Prepare refuses what may not be changed in the UI; a stale editor is a
// conflict; nobody but administrators gets anywhere.
func TestUITargetRefusals(t *testing.T) {
	u := newUIEnv(t)
	ctx := context.Background()
	def := u.httpDef(u.base, "api2", config.ModeHTTPGet)
	for _, c := range []struct {
		what, name, def, expect string
		remove                  bool
		want                    string
	}{
		{"config target", "api", def, "", false, CodeBadRequest},
		{"bad name", "Bad_Name", def, "", false, CodeBadRequest},
		{"not toml", "x", "kind = ", "", false, CodeBadRequest},
		{"unknown key", "x", def + "colour = \"red\"\n", "", false, CodeBadRequest},
		{"invalid", "x", "kind = \"ssh\"\n", "", false, CodeBadRequest},
		{"unknown allowlist", "x", "kind = \"ssh\"\nhost = \"10.0.0.1\"\nhost_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample\"\nro = { mode = \"ssh-allowlist\", user = \"root\", credential = \"box\", allowlist = \"nope\" }\n", "", false, CodeBadRequest},
		{"minted", "x", "kind = \"http\"\nbase_url = \"https://api.github.com\"\n[ro]\nmode = \"http-get\"\nauth = \"github-app\"\ncredential = \"gh\"\napp_id = \"1\"\ninstallation_id = \"2\"\npermissions = { contents = \"read\" }\n", "", false, CodeBadRequest},
		{"stale expect", "x", def, "abc", false, CodeConflict},
		{"remove missing", "x", "", "", true, CodeBadRequest},
	} {
		if _, err := u.g.PrepareTargetChange(ctx, admin, c.name, c.def, c.expect, c.remove); code(err) != c.want {
			t.Errorf("%s: want %s, got %v", c.what, c.want, err)
		}
	}
	for _, p := range []access.Principal{alice, mallory, outsider} {
		if _, err := u.g.PrepareTargetChange(ctx, p, "x", def, "", false); code(err) != CodeForbidden {
			t.Errorf("%s prepares: %v", p.Name, err)
		}
	}

	// a change prepared by admin is not anybody else's – not even another administrator's
	c, err := u.g.PrepareTargetChange(ctx, admin, "x", def, "", false)
	if err != nil {
		t.Fatal(err)
	}
	admin2 := access.Principal{OID: "oid-admin2", Name: "Admin 2", Roles: []string{access.RoleAdmin}}
	if _, err := u.g.TargetChangeGet(admin2, c.ID); code(err) != CodeNotFound {
		t.Fatalf("other admin sees the change: %v", err)
	}
	if _, _, err := u.g.BeginTargetChange(ctx, admin2, c.ID); code(err) != CodeNotFound {
		t.Fatalf("other admin begins: %v", err)
	}
	// a wrong hash is refused before any ceremony
	if err := u.g.ApplyTargetChange(ctx, admin, c.ID, "deadbeef", nil); code(err) != CodeConflict {
		t.Fatalf("wrong hash: %v", err)
	}

	// two editors: the second one's change, prepared against the old state, is a conflict
	if err := u.change(t, "x", def, "", false); err != nil {
		t.Fatal(err)
	}
	stale, err := u.g.PrepareTargetChange(ctx, admin, "x", strings.Replace(def, "second API", "edited", 1), defHash(def), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.change(t, "x", strings.Replace(def, "second API", "first edit", 1), defHash(def), false); err != nil {
		t.Fatal(err)
	}
	opts, pend, err := u.g.BeginTargetChange(ctx, admin, stale.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof := &PasskeyProof{Pending: pend, Response: u.key.Assert(t, opts, []byte(admin.OID), passkeytest.Tweak{})}
	if err := u.g.ApplyTargetChange(ctx, admin, stale.ID, stale.Hash, proof); code(err) != CodeConflict {
		t.Fatalf("stale change: %v", err)
	}
	if !strings.Contains(u.g.conf().Targets["x"].Description, "first edit") {
		t.Fatal("stale change applied")
	}
	if _, err := u.g.PrepareTargetChange(ctx, admin, "x", strings.Replace(def, "second API", "first edit", 1), defHash(strings.Replace(def, "second API", "first edit", 1)), false); code(err) != CodeBadRequest {
		t.Fatalf("unchanged definition: %v", err)
	}
}

// A changed definition rejects the target's pending writes: they were
// submitted for the old one.
func TestUITargetChangeRejectsPending(t *testing.T) {
	u := newUIEnv(t)
	ctx := context.Background()
	def := u.httpDef(u.base, "api2", config.ModeHTTPGet)
	if err := u.change(t, "api2", def, "", false); err != nil {
		t.Fatal(err)
	}
	u.grant(t, "api2", access.RW)
	r, err := u.g.RWRequest(ctx, alice, "api2", []approval.Step{httpStep("POST", "/api/services/x", "{}")}, "x")
	if err != nil {
		t.Fatal(err)
	}
	other := u.submit(t, alice, "1") // on api: untouched
	newDef := strings.Replace(def, "second API", "moved", 1)
	if err := u.change(t, "api2", newDef, defHash(def), false); err != nil {
		t.Fatal(err)
	}
	if u.state(t, r.ID) != approval.Rejected || u.state(t, other.ID) != approval.Pending {
		t.Fatalf("states: %s %s", u.state(t, r.ID), u.state(t, other.ID))
	}
}

// A stored UI target that no longer validates against the file is left out
// and reported; a broken file stops the load.
func TestUITargetLoadProblems(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	dir := t.TempDir()
	write := func(v any) {
		b, _ := json.Marshal(v)
		os.WriteFile(filepath.Join(dir, TargetsFileName), b, 0o600)
	}
	write(map[string]any{"version": 1, "targets": map[string]any{
		"good": map[string]any{"definition": "kind = \"http\"\nbase_url = \"https://example.test\"\nro = { mode = \"http-get\", credential = \"x\", auth = \"bearer\" }\n"},
		"bad":  map[string]any{"definition": "kind = \"ssh\"\n"},
		"api":  map[string]any{"definition": "kind = \"http\"\nbase_url = \"https://example.test\"\nro = { mode = \"http-get\", credential = \"x\", auth = \"bearer\" }\n"},
	}})
	probs, err := e.g.LoadUITargets(dir)
	if err != nil || len(probs) != 2 || probs[0].Name != "api" || probs[1].Name != "bad" {
		t.Fatalf("problems %v %v", probs, err)
	}
	if _, ok := e.g.conf().Targets["good"]; !ok || e.g.conf().Targets["api"].Origin != config.OriginConfig {
		t.Fatal("good target missing or the file's target replaced")
	}
	list, _ := e.g.UITargets(admin)
	if len(list) != 3 || list[0].Problem == "" || list[2].Problem != "" {
		t.Fatalf("list %+v", list)
	}
	for _, bad := range []any{"not json", map[string]any{"version": 2, "targets": map[string]any{}}, map[string]any{"version": 1, "extra": true}} {
		if s, ok := bad.(string); ok {
			os.WriteFile(filepath.Join(dir, TargetsFileName), []byte(s), 0o600)
		} else {
			write(bad)
		}
		if _, err := newEnv(t, "http://127.0.0.1:1").g.LoadUITargets(dir); err == nil {
			t.Errorf("%v loaded", bad)
		}
	}
}

// An approved write whose target's definition changes before (or while) it
// runs: the remaining steps are not run against the new definition.
func TestUITargetChangeStopsApprovedWrite(t *testing.T) {
	u := newUIEnv(t)
	ctx := context.Background()
	def := u.httpDef(u.base, "api2", config.ModeHTTPGet)
	if err := u.change(t, "api2", def, "", false); err != nil {
		t.Fatal(err)
	}
	u.grant(t, "api2", access.RW)
	r, err := u.g.Queue.Add(approval.Request{Requester: alice.OID, Target: "api2", Kind: "http",
		Steps: []approval.Step{httpStep("POST", "/api/services/a", "{}"), httpStep("POST", "/api/services/b", "{}")}, Reason: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if r, err = u.g.Queue.Approve(r.ID, r.Hash, approval.Person{OID: alice.OID}); err != nil {
		t.Fatal(err)
	}
	u.g.defMu.RLock()
	revs := u.g.revisionsLocked(r.Targets())
	u.g.defMu.RUnlock()
	before := len(u.hits())
	if err := u.change(t, "api2", strings.Replace(def, "second API", "moved", 1), defHash(def), false); err != nil {
		t.Fatal(err)
	}
	u.g.executeAt(ctx, alice, r, revs)
	got, _ := u.g.RWStatus(ctx, alice, r.ID, 0)
	if got.State != approval.Failed || len(got.Results) != 1 || !strings.Contains(got.Results[0].Error, "changed after approval") {
		t.Fatalf("ran against the new definition: %+v", got)
	}
	if len(u.hits()) != before {
		t.Fatalf("target called: %v", u.hits()[before:])
	}
	// a target of the configuration file keeps revision 0: unaffected
	if revs := u.g.revisionsLocked([]string{"api"}); revs["api"] != 0 {
		t.Fatalf("api revision %d", revs["api"])
	}
}

// Creating a target under a name that still has stored rights says so.
func TestUITargetCreateShowsInheritedRights(t *testing.T) {
	u := newUIEnv(t)
	ctx := context.Background()
	def := u.httpDef(u.base, "api2", config.ModeHTTPGet)
	if err := u.change(t, "api2", def, "", false); err != nil {
		t.Fatal(err)
	}
	u.grant(t, "api2", access.RO)
	if err := u.change(t, "api2", "", defHash(def), true); err != nil { // the rights stay
		t.Fatal(err)
	}
	c, err := u.g.PrepareTargetChange(ctx, admin, "api2", u.httpDef(u.base, "api2", config.ModeHTTPGet), "", false)
	if err != nil {
		t.Fatal(err)
	}
	if c.Op != TargetCreate || len(c.Inherits) != 1 || c.Inherits[0].Role != "agent-gate-scope-ops" || c.Inherits[0].Right != access.RO {
		t.Fatalf("inherits: %+v", c.Inherits)
	}
	c, err = u.g.PrepareTargetChange(ctx, admin, "api3", u.httpDef(u.base, "api2", config.ModeHTTPGet), "", false)
	if err != nil || len(c.Inherits) != 0 {
		t.Fatalf("api3: %+v %v", c, err)
	}
}

// The rules only a UI target obeys are applied when it is prepared.
func TestUITargetUIOnlyRules(t *testing.T) {
	u := newUIEnv(t)
	ctx := context.Background()
	def := u.httpDef(u.base, "api2", config.ModeHTTPGet)
	for what, d := range map[string]string{
		"passkey off":     strings.Replace(def, "allow_plain_http = true\n", "allow_plain_http = true\napproval_passkey = \"off\"\n", 1),
		"tls fingerprint": strings.Replace(def, "allow_plain_http = true\n", "tls_fingerprint = \"ab\"\n", 1),
	} {
		if _, err := u.g.PrepareTargetChange(ctx, admin, "api2", d, "", false); err == nil {
			t.Errorf("%s: prepared", what)
		}
	}
}

// Rights stored on the name after the create was reviewed: the confirmation
// does not give them to the target unseen.
func TestUITargetCreateRefusesChangedRights(t *testing.T) {
	u := newUIEnv(t)
	ctx := context.Background()
	def := u.httpDef(u.base, "api2", config.ModeHTTPGet)
	a, err := u.g.PrepareTargetChange(ctx, admin, "api2", def, "", false) // reviewed: no rights
	if err != nil || len(a.Inherits) != 0 {
		t.Fatalf("%+v %v", a, err)
	}
	// meanwhile: created, given a right and removed again
	if err := u.change(t, "api2", def, "", false); err != nil {
		t.Fatal(err)
	}
	u.grant(t, "api2", access.RW)
	if err := u.change(t, "api2", "", defHash(def), true); err != nil {
		t.Fatal(err)
	}
	opts, pend, err := u.g.BeginTargetChange(ctx, admin, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof := &PasskeyProof{Pending: pend, Response: u.key.Assert(t, opts, []byte(admin.OID), passkeytest.Tweak{})}
	if err := u.g.ApplyTargetChange(ctx, admin, a.ID, a.Hash, proof); err == nil || !strings.Contains(err.Error(), "rights stored") {
		t.Fatalf("applied with unseen rights: %v", err)
	}
	if _, ok := u.g.conf().Targets["api2"]; ok {
		t.Fatal("target created")
	}
}

// Where approvals need no passkey, a target change is confirmed without one
// (the binding to Passbolt holds either way); a passkey offered anyway is
// still verified. A definition asking for passkeys needs one to change.
func TestUITargetChangeWithoutPasskey(t *testing.T) {
	u := newUIEnv(t) // [approval] passkey = "off"
	ctx := context.Background()
	def := u.httpDef(u.base, "api2", config.ModeHTTPGet)
	c, err := u.g.PrepareTargetChange(ctx, admin, "api2", def, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := u.g.TargetChangeGet(admin, c.ID); got.NeedsPasskey {
		t.Fatal("needs passkey")
	}
	if err := u.g.ApplyTargetChange(ctx, admin, c.ID, c.Hash, nil); err != nil {
		t.Fatalf("plain confirmation: %v", err)
	}
	if _, ok := u.g.conf().Targets["api2"]; !ok || len(u.records(audit.TypeTarget, TargetCreate)) != 1 {
		t.Fatal("not in effect / not audited")
	}
	// a bad passkey offered anyway: refused
	def2 := strings.Replace(def, "second API", "moved", 1)
	c, _ = u.g.PrepareTargetChange(ctx, admin, "api2", def2, defHash(def), false)
	if err := u.g.ApplyTargetChange(ctx, admin, c.ID, c.Hash, &PasskeyProof{Response: []byte("{}")}); err == nil {
		t.Fatal("a bad passkey was accepted")
	}
	// the target asks for passkeys: changing it (and to it) needs one
	req := strings.Replace(def, "allow_plain_http = true\n", "allow_plain_http = true\napproval_passkey = \"required\"\n", 1)
	c, _ = u.g.PrepareTargetChange(ctx, admin, "api2", req, defHash(def), false)
	if got, _ := u.g.TargetChangeGet(admin, c.ID); !got.NeedsPasskey {
		t.Fatal("to required: no passkey needed")
	}
	if err := u.g.ApplyTargetChange(ctx, admin, c.ID, c.Hash, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("to required without passkey: %v", err)
	}
	if err := u.change(t, "api2", req, defHash(def), false); err != nil {
		t.Fatal(err)
	}
	c, _ = u.g.PrepareTargetChange(ctx, admin, "api2", def, defHash(req), false)
	if err := u.g.ApplyTargetChange(ctx, admin, c.ID, c.Hash, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("from required without passkey: %v", err)
	}
}

// With [server] ui_targets off (the default) an existing targets.json is not
// loaded and no change can be prepared: targets come only from the file.
func TestUITargetsOff(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	e.g.base.Server.UITargets = false
	dir := t.TempDir()
	def := "kind = \"http\"\nbase_url = \"https://example.test\"\nro = { mode = \"http-get\", credential = \"x\", auth = \"bearer\" }\n"
	b, _ := json.Marshal(map[string]any{"version": 1, "targets": map[string]any{"extra": map[string]any{"definition": def}}})
	os.WriteFile(filepath.Join(dir, TargetsFileName), b, 0o600)
	if probs, err := e.g.LoadUITargets(dir); err != nil || len(probs) != 0 {
		t.Fatalf("load: %v %v", probs, err)
	}
	if e.g.UITargetsEnabled() {
		t.Fatal("enabled while off")
	}
	if _, ok := e.g.conf().Targets["extra"]; ok {
		t.Fatal("a target of targets.json is in effect while ui_targets is off")
	}
	_, err := e.g.PrepareTargetChange(context.Background(), admin, "new", def, "", false)
	var ge *Error
	if !errors.As(err, &ge) || ge.Code != CodeUnavailable {
		t.Fatalf("prepare while off: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, TargetsFileName)); string(got) != string(b) {
		t.Fatal("targets.json changed")
	}
}

// The "target" record carries the whole new definition, also one of the
// largest size allowed (here padded with comments before the effective keys).
func TestUITargetRecordHoldsWholeDefinition(t *testing.T) {
	u := newUIEnv(t)
	keys := u.httpDef(u.base, "api2", config.ModeHTTPGet)
	pad := strings.Repeat("# "+strings.Repeat("x", 77)+"\n", (config.MaxTargetText-len(keys))/80)
	def := pad + strings.Repeat("#", config.MaxTargetText-len(pad)-len(keys)-1) + "\n" + keys
	if len(def) != config.MaxTargetText {
		t.Fatalf("definition of %d bytes", len(def))
	}
	if err := u.change(t, "api2", def, "", false); err != nil {
		t.Fatalf("change: %v", err)
	}
	recs := u.records(audit.TypeTarget, TargetCreate)
	if len(recs) != 1 || !strings.HasSuffix(recs[0].Message, "\n"+def) {
		t.Fatalf("definition not in the record in full: %d records", len(recs))
	}
	if b, _ := json.Marshal(recs[0]); len(b) > audit.MaxRecord {
		t.Fatalf("record of %d bytes", len(b))
	}
}
