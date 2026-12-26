package gate

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// adminAddr is the administrator's address in the policy tests.
var adminAddr = netip.MustParseAddr("10.1.2.3")

// polEnv is a gate that keeps its policy in its state directory (0006):
// bootstrap from cfgTemplate, an empty policy until root imports one.
type polEnv struct {
	*lvEnv
	sdir string
	base string // the http targets' address
}

// newPolicyEnv builds the gate the way serve does – a memory assignments
// store, LoadPolicy before the store exists – then root's enrolment creates
// the store (sealing the empty policy) and root unlocks.
func newPolicyEnv(t *testing.T) *polEnv {
	t.Helper()
	srv, hits := recorder(t, func(string) int { return 200 })
	dir := t.TempDir()
	p := filepath.Join(dir, "c.toml")
	os.WriteFile(p, []byte(strings.ReplaceAll(cfgTemplate, "BASE", srv.URL)), 0o600)
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Now()}
	v := vault.New(&fakeSource{}, cfg.Unlock.MaxTTL.Duration)
	v.SetClock(c.now)
	g := New(cfg, v, access.NewDecider(access.NewMemory(nil), nil))
	g.Timeout = 2 * time.Second
	g.SetPasskeyStateDir(dir)
	g.SetClock(c.now)
	rec := &memAudit{}
	g.Audit = rec
	store := local.Open(dir)
	g.SetLocalVault(store)
	if err := g.LoadPolicy(dir); err != nil {
		t.Fatal(err)
	}
	if n := len(g.conf().Targets); n != 0 {
		t.Fatalf("before the store exists the policy is empty, got %d targets", n)
	}
	e := &polEnv{lvEnv: &lvEnv{pkEnv: &pkEnv{env: &env{g: g, clock: c}, dir: dir, rec: rec, hits: hits}, store: store}, sdir: dir, base: srv.URL}
	e.rootKey = passkeytest.New(t, false)
	e.register(t, root, e.rootKey, "root")
	ctx := context.Background()
	res, err := g.FinishVaultEnroll(ctx, root, vaultProof(t, root, e.rootKey, func() ([]byte, []byte, error) { return g.BeginVaultEnroll(ctx, root) }))
	if err != nil || !res.Created {
		t.Fatalf("creating the store: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, SealFileName)); err != nil {
		t.Fatalf("creating the store must seal the empty policy: %v", err)
	}
	if _, err := store.Put(local.Entry{Name: "token:api", Secret: []byte("SECRET-TOKEN"), URI: srv.URL, Description: vault.ReadOnlyMarker}, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.unlockRoot(t)
	return e
}

func (e *polEnv) unlockRoot(t *testing.T) {
	t.Helper()
	if _, err := e.unlock(t, root, e.rootKey); err != nil {
		t.Fatalf("unlock: %v", err)
	}
}

// policyDoc is an agent-gate.toml to import: cfgTemplate without Passbolt
// (it would need an OTP at every unlock), with assignments.
func (e *polEnv) policyDoc() string {
	s := strings.ReplaceAll(cfgTemplate, "BASE", e.base)
	s = strings.Replace(s, "[passbolt]\nurl = \"https://passbolt.test\"\nfolder_id = \"f1\"\n", "", 1)
	return s + `
[rw_filters.lights]
description = "light services only"
http = ["POST /api/services/light/*"]

[assignments.agent-gate-scope-ops]
api = "rw"
box = "ro"
`
}

// confirm runs the passkey ceremony for change c as p with a and applies it.
func (e *polEnv) confirm(t *testing.T, p access.Principal, a *passkeytest.Authenticator, c *PolicyChange) error {
	t.Helper()
	ctx := context.Background()
	opts, pend, err := e.g.BeginPolicyChange(ctx, p, c.ID)
	if err != nil {
		return err
	}
	return e.g.ApplyPolicyChange(ctx, p, adminAddr, c.ID, c.Hash, &PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(p.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)})
}

// must prepares with prepare and confirms as root; the change must apply.
func (e *polEnv) must(t *testing.T, what string, prepare func() (*PolicyChange, error)) *PolicyChange {
	t.Helper()
	c, err := prepare()
	if err != nil {
		t.Fatalf("%s: prepare: %v", what, err)
	}
	if err := e.confirm(t, root, e.rootKey, c); err != nil {
		t.Fatalf("%s: apply: %v", what, err)
	}
	return c
}

func (e *polEnv) item(t *testing.T, kind, name, body string) func() (*PolicyChange, error) {
	return func() (*PolicyChange, error) {
		v, err := e.g.Policy(root)
		if err != nil {
			return nil, err
		}
		expect := ""
		if it := v.Item(kind, name); it != nil {
			expect = it.Hash
		}
		return e.g.PreparePolicyItem(context.Background(), root, adminAddr, kind, name, body, expect, false)
	}
}

func (e *polEnv) remove(t *testing.T, kind, name string) (*PolicyChange, error) {
	v, _ := e.g.Policy(root)
	expect := ""
	if it := v.Item(kind, name); it != nil {
		expect = it.Hash
	}
	return e.g.PreparePolicyItem(context.Background(), root, adminAddr, kind, name, "", expect, true)
}

func (e *polEnv) importDoc(t *testing.T) {
	t.Helper()
	e.must(t, "import", func() (*PolicyChange, error) {
		return e.g.PrepareImport(context.Background(), root, adminAddr, []byte(e.policyDoc()))
	})
	// a policy change loads no credential (0007 §3.2): the imported targets'
	// credentials come with the next unlock
	e.unlockRoot(t)
}

func (e *polEnv) records(typ string) []audit.Event {
	var out []audit.Event
	for _, ev := range e.rec.all() {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func TestPolicyImportExportRoundTrip(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	c, err := e.g.PrepareImport(ctx, root, adminAddr, []byte(e.policyDoc()))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(c.Summary, "\n")
	for _, want := range []string{"create targets.api", "create allowlists.read", "create rw_filters.lights", "replace the assignments"} {
		if !strings.Contains(joined, want) {
			t.Errorf("summary lacks %q: %v", want, c.Summary)
		}
	}
	if notes := strings.Join(c.Notes, "\n"); !strings.Contains(notes, "bootstrap") {
		t.Errorf("notes: %v", c.Notes)
	}
	if err := e.confirm(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
	if len(e.g.conf().Targets) != 5 || e.g.access.Store().Assignments().GetGrant("agent-gate-scope-ops", "api").Right != access.RW {
		t.Fatalf("imported policy not in effect: %d targets", len(e.g.conf().Targets))
	}
	// A policy change loads no credential (0007 §3.2): the imported target
	// is refused until the next unlock, which loads its stored credential.
	if _, err := e.g.ROHTTP(ctx, root, "api", httpexec.Request{Method: "GET", Path: "/api/states"}); code(err) != CodeLocked || !strings.Contains(err.Error(), "not loaded") {
		t.Fatalf("read after import, before an unlock: %v", err)
	}
	e.unlockRoot(t)
	if _, err := e.g.ROHTTP(ctx, root, "api", httpexec.Request{Method: "GET", Path: "/api/states"}); err != nil {
		t.Fatalf("read after import: %v", err)
	}
	ev := e.records(audit.TypePolicy)
	if len(ev) != 1 || ev[0].Code != PolicyImport || ev[0].Principal != root.OID || !strings.Contains(ev[0].Message, "rev=0→1") {
		t.Fatalf("policy records %+v", ev)
	}

	// export → import again: nothing changes
	out, err := e.g.ExportPolicy(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET-TOKEN", "tenant_id", "client_id"} {
		if strings.Contains(out, secret) {
			t.Errorf("export contains %q", secret)
		}
	}
	again, err := e.g.PrepareImport(ctx, root, adminAddr, []byte(out))
	if err != nil {
		t.Fatalf("export does not import: %v\n%s", err, out)
	}
	if len(again.Summary) != 1 || again.Summary[0] != "nothing changes" {
		t.Fatalf("round trip changes something: %v\n%s", again.Summary, out)
	}
	before, _ := ItemsOfGate(e.g)
	parsed, _, err := config.ParseImport([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	after, _ := config.ItemsOf(parsed)
	for _, kind := range config.Kinds {
		for _, n := range before.Names(kind) {
			if b, _ := after.Get(kind, n); b != before[kind][n] {
				t.Errorf("%s %s differs after the round trip:\n%s\n---\n%s", kind, n, before[kind][n], b)
			}
		}
	}
}

// ItemsOfGate is the items of the policy in effect.
func ItemsOfGate(g *Gate) (config.Items, error) { return config.ItemsOf(g.conf()) }

// Every kind: create, change, remove – each with the passkey, each in effect
// at once and audited once.
func TestPolicyItemsEachKind(t *testing.T) {
	e := newPolicyEnv(t)
	e.importDoc(t)
	ctx := context.Background()
	n := len(e.records(audit.TypePolicy))

	e.must(t, "allowlist create", e.item(t, config.KindAllowlist, "logs", "[programs]\njournalctl = {}\n"))
	if _, ok := e.g.conf().Allowlists["logs"]; !ok {
		t.Fatal("allowlist not in effect")
	}
	e.must(t, "allowlist update", e.item(t, config.KindAllowlist, "logs", "deny_paths = [\"/x\"]\n[programs]\njournalctl = {}\n"))
	if c, err := e.remove(t, config.KindAllowlist, "logs"); err != nil {
		t.Fatal(err)
	} else if err := e.confirm(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
	e.must(t, "rw filter create", e.item(t, config.KindRWFilter, "cat-only", "description = \"x only\"\nhttp = [\"POST /x\"]\n"))
	e.must(t, "settings", e.item(t, config.KindSettings, "", "[unlock]\nmax_ttl = \"2h\"\ndefault_ttl = \"30m\"\n"))
	if e.g.conf().Unlock.MaxTTL.Duration != 2*time.Hour {
		t.Fatalf("settings not in effect: %+v", e.g.conf().Unlock)
	}
	e.must(t, "target create", e.item(t, config.KindTarget, "wiki", "kind = \"http\"\nbase_url = \""+e.base+"\"\nallow_plain_http = true\nro = { mode = \"http-get\", credential = \"api\", auth = \"bearer\" }\n"))
	if _, ok := e.g.access.Targets()["wiki"]; !ok {
		t.Fatal("new target not in the decider's catalogue")
	}
	e.must(t, "passbolt create", e.item(t, config.KindPassbolt, "", "url = \"https://passbolt.test\"\nfolder_id = \"f1\"\n"))
	if e.g.lv.pb() == nil {
		t.Fatal("passbolt not in effect")
	}
	if c, err := e.remove(t, config.KindPassbolt, ""); err != nil {
		t.Fatal(err)
	} else if err := e.confirm(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
	if e.g.lv.pb() != nil {
		t.Fatal("passbolt still in effect")
	}
	if c, err := e.remove(t, config.KindTarget, "wiki"); err != nil {
		t.Fatal(err)
	} else if err := e.confirm(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
	// assignments
	e.must(t, "assign", func() (*PolicyChange, error) {
		return e.g.PrepareAssignment(ctx, root, adminAddr, "agent-gate-scope-ops", "short", access.Grant{Right: access.RW, Filter: "lights"}, access.Grant{})
	})
	if gr := e.g.access.Store().Assignments().GetGrant("agent-gate-scope-ops", "short"); gr.Filter != "lights" {
		t.Fatalf("assignment not in effect: %v", gr)
	}
	if got := len(e.records(audit.TypePolicy)) - n; got != 10 {
		t.Fatalf("%d policy records for 10 changes", got)
	}
	// the direct assignment API is closed on a gate with a stored policy
	if _, err := e.g.SetAssignment(ctx, root, "agent-gate-scope-ops", "short", access.RO, access.RW); code(err) != CodeBadRequest {
		t.Fatalf("SetAssignment: %v", err)
	}
	// the files are what the gate wrote, and they verify at the next unlock
	e.g.LockAll(ctx, root)
	e.unlockRoot(t)
	if st := e.g.sealState(); st != SealOK {
		t.Fatalf("seal after changes: %s", st)
	}
}

func TestPolicyChangeRefusals(t *testing.T) {
	e := newPolicyEnv(t)
	e.importDoc(t)
	ctx := context.Background()
	body := "[programs]\nuptime = {}\n"

	// not an administrator: forbidden, audited
	if _, err := e.g.PreparePolicyItem(ctx, alice, adminAddr, config.KindAllowlist, "x", body, "", false); code(err) != CodeForbidden {
		t.Fatalf("member: %v", err)
	}
	if _, err := e.g.Policy(alice); code(err) != CodeForbidden {
		t.Fatalf("member view: %v", err)
	}

	// a prepared change, then the binding: another change's ceremony fails
	c1, err := e.item(t, config.KindAllowlist, "x", body)()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := e.item(t, config.KindAllowlist, "y", body)()
	if err != nil {
		t.Fatal(err)
	}
	opts, pend, err := e.g.BeginPolicyChange(ctx, root, c2.ID)
	if err != nil {
		t.Fatal(err)
	}
	wrong := &PasskeyProof{Pending: pend, Response: e.rootKey.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: e.rootKey.PRF(t, opts)}
	if err := e.g.ApplyPolicyChange(ctx, root, adminAddr, c1.ID, c1.Hash, wrong); code(err) != CodePasskeyFailed {
		t.Fatalf("ceremony of another change: %v", err)
	}
	// a change is tried once
	if err := e.confirm(t, root, e.rootKey, c1); code(err) != CodeNotFound {
		t.Fatalf("second attempt: %v", err)
	}
	// without any ceremony: passkey required
	c3, _ := e.item(t, config.KindAllowlist, "z", body)()
	if err := e.g.ApplyPolicyChange(ctx, root, adminAddr, c3.ID, c3.Hash, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("no ceremony: %v", err)
	}
	if _, ok := e.g.conf().Allowlists["x"]; ok {
		t.Fatal("a refused change took effect")
	}

	// stale revision: c4 and c5 prepared on the same revision, c4 applies first
	c4, _ := e.item(t, config.KindAllowlist, "a", body)()
	c5, _ := e.item(t, config.KindAllowlist, "b", body)()
	if err := e.confirm(t, root, e.rootKey, c4); err != nil {
		t.Fatal(err)
	}
	if err := e.confirm(t, root, e.rootKey, c5); code(err) != CodeConflict {
		t.Fatalf("stale revision: %v", err)
	}
	// the editor's expect: a changed item is a conflict
	if _, err := e.g.PreparePolicyItem(ctx, root, adminAddr, config.KindAllowlist, "a", body+"\n", "0000", false); code(err) != CodeConflict {
		t.Fatalf("stale expect: %v", err)
	}

	// references
	if _, err := e.remove(t, config.KindAllowlist, "read"); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "target box") {
		t.Fatalf("allowlist in use: %v", err)
	}
	if _, err := e.remove(t, config.KindTarget, "api"); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "assignment agent-gate-scope-ops → api") {
		t.Fatalf("target with assignments: %v", err)
	}
	// self-lockout
	if _, err := e.item(t, config.KindSettings, "", "[server]\nui_allowed_sources = [\"192.0.2.0/24\"]\n")(); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "lock yourself out") {
		t.Fatalf("self-lockout: %v", err)
	}
	e.must(t, "ui sources with own address", e.item(t, config.KindSettings, "", "[server]\nui_allowed_sources = [\"10.0.0.0/8\"]\n"))
	if _, ui := e.g.SourceLimits(); len(ui) != 1 {
		t.Fatalf("source limits: %v", ui)
	}
	// an invalid policy as a whole: a target naming an unknown allowlist
	if _, err := e.item(t, config.KindTarget, "bad", "kind = \"ssh\"\nhost = \"h\"\nhost_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample\"\nro = { mode = \"ssh-allowlist\", user = \"u\", credential = \"c\", allowlist = \"nope\" }\n")(); code(err) != CodeBadRequest {
		t.Fatalf("invalid policy: %v", err)
	}

	// without a live activation of the administrator: locked
	c6, _ := e.item(t, config.KindAllowlist, "c", body)()
	e.g.Lock(ctx, root)
	if err := e.confirm(t, root, e.rootKey, c6); code(err) != CodeLocked {
		t.Fatalf("not activated: %v", err)
	}
	if _, err := e.item(t, config.KindAllowlist, "d", body)(); code(err) != CodeLocked {
		t.Fatalf("prepare while not activated: %v", err)
	}
	var denied int
	for _, ev := range e.records(audit.TypeDenied) {
		if strings.HasPrefix(ev.Message, "policy_apply") {
			denied++
		}
	}
	if denied < 4 {
		t.Fatalf("refused applies audited %d times", denied)
	}
}

// A changed definition rejects the pending writes on the target; approved
// writes keep the revision check of rw.go.
func TestPolicyChangeRejectsPendingWrites(t *testing.T) {
	e := newPolicyEnv(t)
	e.importDoc(t)
	ctx := context.Background()
	r, err := e.g.RWRequest(ctx, root, "api", []approval.Step{httpStep("POST", "/x", "1")}, "x")
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.g.RWRequest(ctx, root, "api", []approval.Step{httpStep("POST", "/y", "1")}, "y")
	if err != nil {
		t.Fatal(err)
	}

	def, _ := e.g.Policy(root)
	body := "description = \"changed\"\n" + def.Item(config.KindTarget, "api").Definition
	e.must(t, "change api", e.item(t, config.KindTarget, "api", body))
	if st := e.state(t, r.ID); st != approval.Rejected {
		t.Fatalf("pending write on a changed target: %s", st)
	}
	// a change of the allowlist of box touches box, not api
	r2, _ := e.g.RWRequest(ctx, root, "api", []approval.Step{httpStep("POST", "/z", "1")}, "z")
	e.must(t, "allowlist", e.item(t, config.KindAllowlist, "read", "[programs]\ncat = {}\nls = {}\n"))
	if st := e.state(t, r2.ID); st != approval.Pending {
		t.Fatalf("pending write on an unrelated target: %s", st)
	}
}

func TestPolicySealMismatch(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		tamper func(t *testing.T, dir string)
	}{
		{"byte changed", func(t *testing.T, dir string) {
			p := filepath.Join(dir, PolicyFileName)
			b, _ := os.ReadFile(p)
			os.WriteFile(p, bytes.Replace(b, []byte("127.0.0.1"), []byte("127.0.0.2"), 1), 0o600)
		}},
		{"file removed", func(t *testing.T, dir string) { os.Remove(filepath.Join(dir, access.FileName)) }},
		{"seal missing", func(t *testing.T, dir string) { os.Remove(filepath.Join(dir, SealFileName)) }},
		{"revision changed", func(t *testing.T, dir string) {
			p := filepath.Join(dir, SealFileName)
			b, _ := os.ReadFile(p)
			os.WriteFile(p, regexp.MustCompile(`"revision": \d+`).ReplaceAll(b, []byte(`"revision": 7`)), 0o600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPolicyEnv(t)
			e.importDoc(t)
			if _, err := e.g.ROHTTP(ctx, root, "api", httpexec.Request{Method: "GET", Path: "/"}); err != nil {
				t.Fatal(err)
			}
			e.g.LockAll(ctx, root)
			tc.tamper(t, e.sdir)
			e.unlockRoot(t) // the unlock itself works, but opens no credential (0007: no verified need set)
			if st := e.g.sealState(); st != SealMismatch {
				t.Fatalf("state %s", st)
			}
			// agents are refused with a neutral message
			_, err := e.g.ROHTTP(ctx, root, "api", httpexec.Request{Method: "GET", Path: "/"})
			if code(err) != CodeUnavailable || strings.Contains(err.Error(), "seal") {
				t.Fatalf("read while mismatched: %v", err)
			}
			if _, err := e.g.RWRequest(ctx, root, "api", []approval.Step{httpStep("POST", "/x", "")}, "x"); code(err) != CodeUnavailable {
				t.Fatalf("write while mismatched: %v", err)
			}
			if _, ui := e.g.SourceLimits(); ui != nil {
				t.Fatal("no UI restriction was set")
			}
			// one error record, also after another unlock
			e.g.LockAll(ctx, root)
			e.unlockRoot(t)
			var n int
			for _, ev := range e.records(audit.TypeError) {
				if ev.Code == "policy_seal" {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%d policy_seal records", n)
			}
			// ordinary changes are refused; the review shows the disk
			if _, err := e.item(t, config.KindAllowlist, "x", "[programs]\nuptime = {}\n")(); code(err) != CodeConflict {
				t.Fatalf("change while mismatched: %v", err)
			}
			rv, err := e.g.SealReview(root)
			if err != nil || rv == nil || rv.Verified == "" {
				t.Fatalf("review %+v %v", rv, err)
			}
			// restore the last verified policy (passkey), and it works again
			e.must(t, "restore", func() (*PolicyChange, error) { return e.g.PrepareRestore(ctx, root, adminAddr) })
			if st := e.g.sealState(); st != SealOK {
				t.Fatalf("after restore: %s", st)
			}
			// the credentials come with the next unlock (a restore loads none)
			e.unlockRoot(t)
			if _, err := e.g.ROHTTP(ctx, root, "api", httpexec.Request{Method: "GET", Path: "/"}); err != nil {
				t.Fatalf("read after restore: %v", err)
			}
			e.g.LockAll(ctx, root)
			e.unlockRoot(t)
			if st := e.g.sealState(); st != SealOK {
				t.Fatalf("after restore and unlock: %s", st)
			}
		})
	}
}

// Re-sealing adopts the files on disk as they are: bound to their content,
// loudly audited; a file added where there was none is a mismatch too.
func TestPolicyReseal(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	// nothing imported: assignments.json does not exist; adding it is a mismatch
	e.g.LockAll(ctx, root)
	os.WriteFile(filepath.Join(e.sdir, access.FileName), []byte(`{"version":1,"roles":{"agent-gate-scope-ops":{"api":"rw"}}}`), 0o600)
	e.unlockRoot(t)
	if st := e.g.sealState(); st != SealMismatch {
		t.Fatalf("file added: %s", st)
	}
	if _, err := e.g.PrepareRestore(ctx, root, adminAddr); err != nil {
		// restoring is possible: the empty policy was verified at the first unlock
		t.Fatalf("restore offered: %v", err)
	}
	c, err := e.g.PrepareReseal(ctx, root, adminAddr)
	if err != nil {
		t.Fatalf("reseal: %v", err)
	}
	// the disk changes after the review: the reseal is refused
	os.WriteFile(filepath.Join(e.sdir, access.FileName), []byte(`{"version":1,"roles":{}}`), 0o600)
	if err := e.confirm(t, root, e.rootKey, c); code(err) != CodeConflict {
		t.Fatalf("reseal of changed files: %v", err)
	}
	c, err = e.g.PrepareReseal(ctx, root, adminAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.confirm(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
	ev := e.records(audit.TypePolicy)
	if len(ev) == 0 || ev[len(ev)-1].Code != PolicyReseal || !strings.Contains(ev[len(ev)-1].Message, "RE-SEALED") {
		t.Fatalf("reseal record %+v", ev)
	}
	e.g.LockAll(ctx, root)
	e.unlockRoot(t)
	if st := e.g.sealState(); st != SealOK {
		t.Fatalf("after reseal: %s", st)
	}
}

// Rolling the policy back together with its seal (an older sealed state)
// is not detected after a restart: a documented residual (0006 As built).
// Within one process the gate notices a lower revision.
func TestPolicyRollbackResidual(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	e.importDoc(t)
	old := map[string][]byte{}
	for _, n := range append([]string{SealFileName}, sealedFiles...) {
		old[n], _ = os.ReadFile(filepath.Join(e.sdir, n))
	}
	e.must(t, "allowlist", e.item(t, config.KindAllowlist, "later", "[programs]\nuptime = {}\n"))
	e.g.LockAll(ctx, root)
	for n, b := range old {
		os.WriteFile(filepath.Join(e.sdir, n), b, 0o600)
	}
	e.unlockRoot(t)
	if st := e.g.sealState(); st != SealMismatch {
		t.Fatalf("rollback within the process: %s", st)
	}
	// a restarted gate has nothing to compare with
	g2 := New(e.g.base, vault.New(&fakeSource{}, time.Hour), access.NewDecider(access.NewMemory(nil), nil))
	g2.SetPasskeyStateDir(e.sdir)
	g2.SetLocalVault(e.store)
	if err := g2.LoadPolicy(e.sdir); err != nil {
		t.Fatal(err)
	}
	opts, pend, err := g2.BeginVaultUnlock(ctx, root, LevelRW, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g2.ActivateWithPasskey(ctx, root, &VaultProof{Pending: pend, Response: e.rootKey.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: e.rootKey.PRF(t, opts)}, "", 0, OpenAll, LevelRW, false); err != nil {
		t.Fatal(err)
	}
	if st := g2.sealState(); st != SealOK {
		t.Fatalf("rolled back state after a restart: %s (the residual is documented as not detected)", st)
	}
	if _, ok := g2.conf().Allowlists["later"]; ok {
		t.Fatal("the later change is in effect")
	}
}

// A journal left by an interrupted change is completed at the next unlock
// when it verifies, and ignored when it does not.
func TestPolicyJournal(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	e.importDoc(t)
	// simulate a crash after the journal: write the journal of a new state only
	var key []byte
	e.g.pol.withKey(func(k []byte) error { key = bytes.Clone(k); return nil })
	files, _ := readPolicyFiles(e.sdir)
	files[access.FileName] = []byte(`{"version":1,"roles":{}}` + "\n")
	seal, _ := readSeal(e.sdir)
	jfiles := files.clone()
	writeJournalOnly(t, e.sdir, key, seal.Revision+1, jfiles)
	e.g.LockAll(ctx, root)
	e.unlockRoot(t)
	if st := e.g.sealState(); st != SealOK {
		t.Fatalf("journal not completed: %s", st)
	}
	if len(e.g.access.Store().Assignments().Entries()) != 0 {
		t.Fatal("the journal's state is not in effect")
	}
	if _, err := os.Stat(filepath.Join(e.sdir, JournalFileName)); err == nil {
		t.Fatal("journal left behind")
	}
	// a journal that does not verify is not used
	writeJournalOnly(t, e.sdir, bytes.Repeat([]byte{1}, 32), seal.Revision+5, jfiles)
	e.g.LockAll(ctx, root)
	e.unlockRoot(t)
	if st := e.g.sealState(); st != SealOK {
		t.Fatalf("a foreign journal broke the policy: %s", st)
	}
}

// writeJournalOnly writes the journal step of writePolicyFiles and stops.
func writeJournalOnly(t *testing.T, dir string, key []byte, rev uint64, files policyFiles) {
	t.Helper()
	tmp := t.TempDir()
	if err := writePolicyFiles(tmp, key, rev, files); err != nil {
		t.Fatal(err)
	}
	// rebuild the journal the way writePolicyFiles wrote it (it removed it)
	j := journalFor(key, rev, files)
	if err := writeFileAtomic(filepath.Join(dir, JournalFileName), j); err != nil {
		t.Fatal(err)
	}
}

// The seal is over every file's exact bytes and the revision; the binding
// of a change covers the whole proposed policy.
func TestSealMACCoversEverything(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	base := policyFiles{PolicyFileName: []byte("{}"), access.FileName: []byte("{}")}
	m := sealMAC(key, 3, base)
	for name, f := range map[string]policyFiles{
		"byte":          {PolicyFileName: []byte("{ }"), access.FileName: []byte("{}")},
		"missing":       {PolicyFileName: []byte("{}")},
		"moved bytes":   {PolicyFileName: []byte("{}{"), access.FileName: []byte("}")},
		"empty vs none": {PolicyFileName: []byte("{}"), access.FileName: []byte{}},
	} {
		if bytes.Equal(sealMAC(key, 3, f), m) {
			t.Errorf("%s: same MAC", name)
		}
	}
	if bytes.Equal(sealMAC(key, 4, base), m) || bytes.Equal(sealMAC(bytes.Repeat([]byte{8}, 32), 3, base), m) {
		t.Error("revision or key not covered")
	}
	if !verifySeal(key, &sealDoc{Version: sealVersion, Revision: 3, MAC: hex.EncodeToString(m)}, base) {
		t.Error("a valid seal does not verify")
	}

}
