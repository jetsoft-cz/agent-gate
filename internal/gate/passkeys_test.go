package gate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

// erin operates like alice (a second person with rw on api).
var erin = access.Principal{OID: "oid-erin", Name: "Erin", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}

type pkEnv struct {
	*env
	dir  string
	rec  *memAudit
	hits func() []hit
}

// newPasskeyEnv is a gate with a passkey store whose targets all require
// the passkey at approval; alice and erin are activated.
func newPasskeyEnv(t *testing.T) *pkEnv {
	t.Helper()
	e := newPasskeyEnvOptional(t)
	for name := range e.g.conf().Targets {
		requirePasskey(e.g, name, true)
	}
	return e
}

// newPasskeyEnvOptional is newPasskeyEnv with the targets as configured:
// approving needs no passkey (the default).
func newPasskeyEnvOptional(t *testing.T) *pkEnv {
	t.Helper()
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	dir := t.TempDir()
	e.g.SetPasskeyStateDir(dir)
	e.g.SetClock(e.clock.now)
	rec := &memAudit{}
	e.g.Audit = rec
	activate(t, e.g, alice)
	activate(t, e.g, erin)
	return &pkEnv{env: e, dir: dir, rec: rec, hits: hits}
}

// requirePasskey sets a target's approval_passkey (tests: before use).
func requirePasskey(g *Gate, name string, on bool) { g.SetPasskeyAtApproval(name, on) }

func (e *pkEnv) register(t *testing.T, p access.Principal, a *passkeytest.Authenticator, label string) passkey.Credential {
	t.Helper()
	opts, pend, err := e.g.BeginPasskeyRegistration(context.Background(), p)
	if err != nil {
		t.Fatalf("begin registration: %v", err)
	}
	c, err := e.g.FinishPasskeyRegistration(context.Background(), p, pend, a.Register(t, opts, passkeytest.Tweak{}), label)
	if err != nil {
		t.Fatalf("finish registration: %v", err)
	}
	return c
}

func (e *pkEnv) submit(t *testing.T, p access.Principal, body string) *approval.Request {
	t.Helper()
	r, err := e.g.RWRequest(context.Background(), p, "api", []approval.Step{httpStep("POST", "/api/services/x", body)}, "change "+body)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// proof runs BeginPasskeyApproval as p for id and answers with a.
func (e *pkEnv) proof(t *testing.T, p access.Principal, id string, a *passkeytest.Authenticator) *PasskeyProof {
	t.Helper()
	opts, pend, err := e.g.BeginPasskeyApproval(context.Background(), p, id)
	if err != nil {
		t.Fatalf("begin approval: %v", err)
	}
	return &PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(p.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)}
}

func (e *pkEnv) state(t *testing.T, id string) string {
	t.Helper()
	r, err := e.g.Queue.GetAny(id)
	if err != nil {
		t.Fatal(err)
	}
	return r.State
}

// denials returns the codes of denied records for a request.
func (e *pkEnv) denials(id string) []string {
	var out []string
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypeDenied && ev.Request == id {
			out = append(out, ev.Code)
		}
	}
	return out
}

func (e *pkEnv) mustRefuse(t *testing.T, what string, p access.Principal, r *approval.Request, proof *PasskeyProof, want string) {
	t.Helper()
	before := len(e.hits())
	_, err := e.g.ApproveWithPasskey(context.Background(), p, r.ID, r.Hash, proof)
	if code(err) != want {
		t.Fatalf("%s: want %s, got %v", what, want, err)
	}
	if e.state(t, r.ID) != approval.Pending {
		t.Fatalf("%s: request left pending", what)
	}
	if len(e.hits()) != before {
		t.Fatalf("%s: something was executed", what)
	}
}

func TestPasskeyApprovalRequired(t *testing.T) {
	e := newPasskeyEnv(t)
	a := passkeytest.New(t, true)
	r := e.submit(t, alice, "1")

	// no passkey registered: refused, and the display check says so
	if need, err := e.g.PasskeyNeeded(alice, r); !need || code(err) != CodePasskeyRequired || !strings.Contains(err.Error(), "https://") && !strings.Contains(err.Error(), "passkeys") {
		t.Fatalf("PasskeyNeeded without a passkey: %v %v", need, err)
	}
	e.mustRefuse(t, "no passkey registered", alice, r, nil, CodePasskeyRequired)
	if _, _, err := e.g.BeginPasskeyApproval(context.Background(), alice, r.ID); code(err) != CodePasskeyRequired {
		t.Fatalf("begin without a passkey: %v", err)
	}

	e.register(t, alice, a, "Laptop")
	if need, err := e.g.PasskeyNeeded(alice, r); !need || err != nil {
		t.Fatalf("PasskeyNeeded: %v %v", need, err)
	}
	// plain Approve (no ceremony material): passkey_required, still pending, audited
	e.mustRefuse(t, "plain approve", alice, r, nil, CodePasskeyRequired)
	e.mustRefuse(t, "empty proof", alice, r, &PasskeyProof{}, CodePasskeyRequired)
	if _, err := e.g.ApproveWithPasskey(context.Background(), alice, r.ID, r.Hash, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("Approve: %v", err)
	}
	if d := e.denials(r.ID); len(d) != 5 || d[0] != CodePasskeyRequired {
		t.Fatalf("denials %v", d)
	}

	// a valid assertion for THIS request: approved and executed once
	done, err := e.g.ApproveWithPasskey(context.Background(), alice, r.ID, r.Hash, e.proof(t, alice, r.ID, a))
	if err != nil {
		t.Fatalf("approve with passkey: %v", err)
	}
	<-done
	if h := e.hits(); len(h) != 1 || h[0].body != "1" {
		t.Fatalf("target saw %+v", h)
	}
	found := false
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypeRWDecision && ev.Request == r.ID && ev.Code == "approved" &&
			strings.Contains(ev.Message, `passkey "Laptop"`) && strings.Contains(ev.Message, "credential ") {
			found = true
		}
		for _, f := range []string{ev.Message, ev.Command, ev.Output} {
			if strings.Contains(f, "clientDataJSON") || strings.Contains(f, "agpk1.") {
				t.Fatalf("ceremony material in a record: %+v", ev)
			}
		}
	}
	if !found {
		t.Fatal("no approval record naming the passkey")
	}
	// approving again: not pending (no second execution)
	if _, err := e.g.ApproveWithPasskey(context.Background(), alice, r.ID, r.Hash, e.proofRaw(t, alice, r, a)); code(err) != CodeNotPending {
		t.Fatalf("second approval: %v", err)
	}
	if len(e.hits()) != 1 {
		t.Fatal("executed twice")
	}
}

// proofRaw makes a ceremony directly with the passkey service (bypassing
// BeginPasskeyApproval's checks), for binding tests.
func (e *pkEnv) proofRaw(t *testing.T, p access.Principal, r *approval.Request, a *passkeytest.Authenticator) *PasskeyProof {
	t.Helper()
	return e.proofFor(t, p, passkey.Binding{RequestID: r.ID, ContentHash: r.Hash}, a)
}

func (e *pkEnv) proofFor(t *testing.T, p access.Principal, b passkey.Binding, a *passkeytest.Authenticator) *PasskeyProof {
	t.Helper()
	svc, err := e.g.passkeyService()
	if err != nil {
		t.Fatal(err)
	}
	opts, pend, err := svc.BeginApproval(p.OID, b)
	if err != nil {
		t.Fatal(err)
	}
	return &PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(p.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)}
}

func TestPasskeyApprovalBypasses(t *testing.T) {
	e := newPasskeyEnv(t)
	a := passkeytest.New(t, false) // non-counting: reuse is caught by the gate, not by the counter
	d := passkeytest.New(t, false)
	e.register(t, alice, a, "Alice key")
	e.register(t, erin, d, "Erin key")
	r1 := e.submit(t, alice, "1")
	r2 := e.submit(t, alice, "2")

	// an assertion made for another request of the same person (same target)
	e.mustRefuse(t, "assertion for another request", alice, r1, e.proof(t, alice, r2.ID, a), CodePasskeyFailed)
	// made for the same request id but another content hash
	e.mustRefuse(t, "assertion for other content", alice, r1,
		e.proofFor(t, alice, passkey.Binding{RequestID: r1.ID, ContentHash: strings.Repeat("0", 64)}, a), CodePasskeyFailed)
	// another person's assertion, bound to alice's request
	e.mustRefuse(t, "another person's ceremony", alice, r1, e.proofRaw(t, erin, r1, d), CodePasskeyFailed)
	// alice's ceremony answered by erin's authenticator
	opts, pend, err := e.g.BeginPasskeyApproval(context.Background(), alice, r1.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.mustRefuse(t, "another person's authenticator", alice, r1,
		&PasskeyProof{Pending: pend, Response: d.Assert(t, opts, []byte(alice.OID), passkeytest.Tweak{}), PRF: d.PRF(t, opts)}, CodePasskeyFailed)
	// erin cannot even start a ceremony for alice's request: not_found
	if _, _, err := e.g.BeginPasskeyApproval(context.Background(), erin, r1.ID); code(err) != CodeNotFound {
		t.Fatalf("erin begins for alice's request: %v", err)
	}
	// and cannot approve it with his own valid ceremony: not_found
	if _, err := e.g.ApproveWithPasskey(context.Background(), erin, r1.ID, r1.Hash, e.proofRaw(t, erin, r1, d)); code(err) != CodeNotFound {
		t.Fatalf("erin approves alice's request: %v", err)
	}

	// expired ceremony
	p := e.proof(t, alice, r1.ID, a)
	e.clock.add(passkey.Timeout + time.Second)
	e.mustRefuse(t, "expired ceremony", alice, r1, p, CodePasskeyFailed)

	// reuse after a failure: the same pending with a now-correct response
	opts, pend, err = e.g.BeginPasskeyApproval(context.Background(), alice, r1.ID)
	if err != nil {
		t.Fatal(err)
	}
	e.mustRefuse(t, "first try, wrong authenticator", alice, r1,
		&PasskeyProof{Pending: pend, Response: d.Assert(t, opts, []byte(alice.OID), passkeytest.Tweak{}), PRF: d.PRF(t, opts)}, CodePasskeyFailed)
	e.mustRefuse(t, "reuse after a failure", alice, r1,
		&PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(alice.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)}, CodePasskeyFailed)

	// a stale hash (the person saw something else) is refused before the
	// gesture is looked at (0007 §3.3: nothing is loaded for a refusal)
	p = e.proof(t, alice, r1.ID, a)
	if _, err := e.g.ApproveWithPasskey(context.Background(), alice, r1.ID, strings.Repeat("f", 64), p); code(err) != CodeBadRequest {
		t.Fatalf("stale hash: %v", err)
	}
	// reuse after a successful verification: the passkey verified, but the
	// approval did not go through; the request stays pending and the
	// ceremony is spent
	if _, err := e.g.verifyPasskey(context.Background(), alice, r1, p); err != nil {
		t.Fatalf("verification: %v", err)
	}
	e.mustRefuse(t, "reuse after a successful verification", alice, r1, p, CodePasskeyFailed)

	// every passkey refusal is audited with the generic code and a detail
	// that never contains the ceremony material
	n := 0
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypeDenied && ev.Code == CodePasskeyFailed {
			n++
			if !strings.HasPrefix(ev.Message, "approve: ") || strings.Contains(ev.Message, "agpk1.") || strings.Contains(ev.Message, "clientDataJSON") {
				t.Errorf("record %+v", ev)
			}
		}
	}
	if n < 8 {
		t.Errorf("%d passkey_failed records", n)
	}
	for _, msg := range []string{"already used", "expired", "another request", "another person"} {
		hit := false
		for _, ev := range e.rec.all() {
			hit = hit || strings.Contains(ev.Message, msg)
		}
		if !hit {
			t.Errorf("no record detail mentions %q", msg)
		}
	}

	// and in the end a correct ceremony still works, once
	done, err := e.g.ApproveWithPasskey(context.Background(), alice, r1.ID, r1.Hash, e.proof(t, alice, r1.ID, a))
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if h := e.hits(); len(h) != 1 || h[0].body != "1" {
		t.Fatalf("target saw %+v", h)
	}
}

func TestPasskeyCloneSuspected(t *testing.T) {
	e := newPasskeyEnv(t)
	a := passkeytest.New(t, true)
	e.register(t, alice, a, "Key")
	r := e.submit(t, alice, "1")
	opts, pend, err := e.g.BeginPasskeyApproval(context.Background(), alice, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	stale := a.Counter // the counter stored at registration: not increased
	e.mustRefuse(t, "counter did not increase", alice, r,
		&PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(alice.OID), passkeytest.Tweak{Counter: &stale}), PRF: a.PRF(t, opts)}, CodePasskeyFailed)
	found := false
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypeError && ev.Code == "passkey_clone_suspected" && ev.Request == r.ID && ev.Principal == alice.OID {
			found = true
		}
	}
	if !found {
		t.Fatal("no passkey_clone_suspected error record")
	}
}

func TestPasskeyStoreBroken(t *testing.T) {
	e := newPasskeyEnv(t)
	a := passkeytest.New(t, false)
	e.register(t, alice, a, "Key")
	r := e.submit(t, alice, "1")
	p := e.proof(t, alice, r.ID, a)
	// the file breaks while the gate runs
	f := filepath.Join(e.dir, passkey.FileName)
	if err := os.WriteFile(f, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, proof := range []*PasskeyProof{nil, p} {
		_, err := e.g.ApproveWithPasskey(context.Background(), alice, r.ID, r.Hash, proof)
		if code(err) != CodePasskeyUnavailable || !strings.Contains(err.Error(), passkey.FileName) || !strings.Contains(err.Error(), "operator") {
			t.Fatalf("broken file: %v", err)
		}
	}
	if need, err := e.g.PasskeyNeeded(alice, r); !need || code(err) != CodePasskeyUnavailable {
		t.Fatalf("PasskeyNeeded with a broken file: %v %v", need, err)
	}
	// removed after it existed: still refused, never "nobody has passkeys"
	os.Remove(f)
	if _, err := e.g.ApproveWithPasskey(context.Background(), alice, r.ID, r.Hash, nil); code(err) != CodePasskeyUnavailable {
		t.Fatalf("vanished file: %v", err)
	}
	// broken at start (a gate opening the store for the first time)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, passkey.FileName), []byte("[]"), 0o600)
	e.g.SetPasskeyStateDir(dir)
	if _, err := e.g.ApproveWithPasskey(context.Background(), alice, r.ID, r.Hash, nil); code(err) != CodePasskeyUnavailable {
		t.Fatalf("broken at start: %v", err)
	}
	if e.state(t, r.ID) != approval.Pending || len(e.hits()) != 0 {
		t.Fatal("approved with a broken store")
	}
	if d := e.denials(r.ID); len(d) == 0 || d[len(d)-1] != CodePasskeyUnavailable {
		t.Fatalf("denials %v", d)
	}
	// repaired: works again without a restart
	os.WriteFile(filepath.Join(dir, passkey.FileName), []byte(`{"version":1,"people":{}}`), 0o600)
	if _, err := e.g.ApproveWithPasskey(context.Background(), alice, r.ID, r.Hash, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("repaired: %v", err)
	}
}

// Whether approving needs a passkey is the target's approval_passkey:
// [approval] stays gone, a target takes only "required" (or nothing), a
// target without it is approved with a click (audited as such), one with it
// only with the passkey – and a request is decided by its targets as they
// are when it is approved.
func TestPasskeyPerTarget(t *testing.T) {
	for _, extra := range []string{"\n[approval]\npasskey = \"off\"\n", "\n[approval]\npasskey = \"required\"\n"} {
		c := strings.ReplaceAll(cfgTemplate, "BASE", "http://127.0.0.1:1") + extra
		if _, err := loadConfigText(t, c); err == nil || !strings.Contains(err.Error(), "approval.passkey") {
			t.Fatalf("%q: %v", extra, err)
		}
	}
	base := strings.ReplaceAll(cfgTemplate, "BASE", "http://127.0.0.1:1")
	c := strings.Replace(base, "[targets.short]\n", "[targets.short]\napproval_passkey = \"off\"\n", 1)
	if _, err := loadConfigText(t, c); err == nil || !strings.Contains(err.Error(), "approval_passkey") {
		t.Fatalf("approval_passkey = off: %v", err)
	}
	c = strings.Replace(base, "[targets.short]\n", "[targets.short]\napproval_passkey = \"required\"\n", 1)
	cfg, err := loadConfigText(t, c)
	if err != nil || !cfg.Targets["short"].PasskeyAtApproval() || cfg.Targets["api"].PasskeyAtApproval() {
		t.Fatalf("approval_passkey = required: %v", err)
	}

	e := newPasskeyEnvOptional(t)
	requirePasskey(e.g, "short", true)
	submit := func(target string) *approval.Request {
		r, err := e.g.RWRequest(context.Background(), alice, target, []approval.Step{httpStep("POST", "/x", "")}, "s")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// required: refused without the passkey, never a click
	rs := submit("short")
	if need, _ := e.g.PasskeyNeeded(alice, rs); !need {
		t.Fatal("short: PasskeyNeeded false")
	}
	e.mustRefuse(t, "short without a passkey", alice, rs, nil, CodePasskeyRequired)

	// the default: a click, without any passkey registered
	ra := submit("api")
	if need, err := e.g.PasskeyNeeded(alice, ra); need || err != nil {
		t.Fatalf("api: PasskeyNeeded %v %v", need, err)
	}
	done, err := e.g.ApproveWithPasskey(context.Background(), alice, ra.ID, ra.Hash, nil)
	if err != nil {
		t.Fatalf("api with a click: %v", err)
	}
	<-done
	var approved bool
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypeRWDecision && ev.Request == ra.ID && ev.Code == "approved" && strings.Contains(ev.Message, "without a passkey") {
			approved = true
		}
	}
	if !approved {
		t.Fatal("no approval record saying it was without a passkey")
	}

	// still the activation and the requester: a click by somebody else, or
	// without a live activation, is refused as before
	rb := submit("api")
	if _, err := e.g.ApproveWithPasskey(context.Background(), erin, rb.ID, rb.Hash, nil); code(err) != CodeNotFound {
		t.Fatalf("erin approves alice's request: %v", err)
	}

	// material handed over anyway is verified: a broken proof never passes
	e.mustRefuse(t, "api with a bogus proof", alice, rb, &PasskeyProof{Pending: []byte("x"), Response: []byte("y")}, CodePasskeyFailed)

	// switched on later: the pending request needs the passkey now
	requirePasskey(e.g, "api", true)
	e.mustRefuse(t, "api after it was switched on", alice, rb, nil, CodePasskeyRequired)
}

// The pre-existing order holds: no rights → not_found, not active →
// locked, administrator → forbidden – never a passkey prompt.
func TestPasskeyOrdering(t *testing.T) {
	e := newPasskeyEnv(t)
	a := passkeytest.New(t, false)
	e.register(t, alice, a, "Key")
	r := e.submit(t, alice, "1")
	ctx := context.Background()
	for _, c := range []struct {
		p    access.Principal
		want string
	}{{mallory, CodeNotFound}, {bob, CodeNotFound}, {outsider, CodeForbidden}, {admin, CodeForbidden}} {
		if _, _, err := e.g.BeginPasskeyApproval(ctx, c.p, r.ID); code(err) != c.want {
			t.Errorf("%s begin: %v", c.p.Name, err)
		}
		if _, err := e.g.ApproveWithPasskey(ctx, c.p, r.ID, r.Hash, nil); code(err) != c.want {
			t.Errorf("%s approve: %v", c.p.Name, err)
		}
	}
	// alice locked: locked, before the passkey
	if err := e.g.Lock(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.g.BeginPasskeyApproval(ctx, alice, r.ID); code(err) != CodeLocked {
		t.Errorf("locked begin: %v", err)
	}
	if _, err := e.g.ApproveWithPasskey(ctx, alice, r.ID, r.Hash, nil); code(err) != CodeLocked {
		t.Errorf("locked approve: %v", err)
	}
	// rw revoked: forbidden, before the passkey
	activate(t, e.g, alice)
	if _, err := e.store.Set(e.g.conf().AccessTargets(), "agent-gate-scope-ops", "api", access.RO); err != nil {
		t.Fatal(err)
	}
	e.g.access.Refresh()
	if _, err := e.g.ApproveWithPasskey(ctx, alice, r.ID, r.Hash, nil); code(err) != CodeForbidden {
		t.Errorf("rw revoked: %v", err)
	}
	for _, d := range e.denials(r.ID) {
		if strings.HasPrefix(d, "passkey") {
			t.Errorf("a passkey refusal before the earlier checks: %v", e.denials(r.ID))
		}
	}
}

// Concurrent approvals with the same ceremony material: exactly one wins,
// the request runs once.
func TestPasskeyConcurrentReuse(t *testing.T) {
	e := newPasskeyEnv(t)
	a := passkeytest.New(t, false)
	e.register(t, alice, a, "Key")
	r := e.submit(t, alice, "1")
	p := e.proof(t, alice, r.ID, a)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	var dones []<-chan struct{}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done, err := e.g.ApproveWithPasskey(context.Background(), alice, r.ID, r.Hash, p)
			if err == nil {
				mu.Lock()
				ok++
				dones = append(dones, done)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	for _, d := range dones {
		<-d
	}
	if ok != 1 || len(e.hits()) != 1 {
		t.Fatalf("%d approvals, %d executions", ok, len(e.hits()))
	}
}

func TestPasskeyManagement(t *testing.T) {
	e := newPasskeyEnv(t)
	ctx := context.Background()
	a, b := passkeytest.New(t, false), passkeytest.New(t, false)
	ca := e.register(t, alice, a, "Laptop")
	e.register(t, alice, b, "  Phone\x00 <b> ")
	cs, err := e.g.Passkeys(alice)
	if err != nil || len(cs) != 2 || cs[1].Label != "Phone <b>" {
		t.Fatalf("list %+v %v", cs, err)
	}
	if cs, _ := e.g.Passkeys(erin); len(cs) != 0 {
		t.Fatal("erin sees passkeys")
	}
	// the same authenticator twice: refused
	opts, pend, _ := e.g.BeginPasskeyRegistration(ctx, alice)
	if _, err := e.g.FinishPasskeyRegistration(ctx, alice, pend, a.Register(t, opts, passkeytest.Tweak{}), "again"); code(err) != CodeBadRequest {
		t.Fatalf("duplicate: %v", err)
	}
	// a registration ceremony is used once
	d := passkeytest.New(t, false)
	opts, pend, _ = e.g.BeginPasskeyRegistration(ctx, erin)
	resp := d.Register(t, opts, passkeytest.Tweak{})
	if _, err := e.g.FinishPasskeyRegistration(ctx, erin, pend, resp, "Erin"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.FinishPasskeyRegistration(ctx, erin, pend, resp, "Erin"); code(err) != CodePasskeyFailed {
		t.Fatalf("registration reuse: %v", err)
	}
	// erin cannot remove alice's passkey; alice removes her own
	if err := e.g.RemovePasskey(ctx, erin, ca.IDString(), nil); code(err) != CodeNotFound {
		t.Fatalf("erin removes alice's: %v", err)
	}
	if err := e.g.RemovePasskey(ctx, alice, ca.IDString(), nil); err != nil {
		t.Fatal(err)
	}
	if err := e.g.RemovePasskey(ctx, alice, "not base64!", nil); code(err) != CodeNotFound {
		t.Fatalf("garbage id: %v", err)
	}
	// administrators: overview and removal; members may not
	if _, err := e.g.PasskeyHolders(alice); code(err) != CodeForbidden {
		t.Fatalf("member overview: %v", err)
	}
	if _, err := e.g.RemovePersonPasskeys(ctx, alice, erin.OID, false, nil); code(err) != CodeForbidden {
		t.Fatalf("member removal: %v", err)
	}
	hs, err := e.g.PasskeyHolders(admin)
	if err != nil || len(hs) != 2 || hs[0].OID != alice.OID || hs[0].Count != 1 || hs[0].Name != "Alice" || hs[1].Count != 1 {
		t.Fatalf("holders %+v %v", hs, err)
	}
	if _, err := e.g.RemovePersonPasskeys(ctx, admin, erin.OID, false, nil); code(err) == "" {
		t.Fatal("admin removal without a gesture")
	}
	ka := passkeytest.New(t, false)
	e.register(t, admin, ka, "admin")
	if n, err := e.g.RemovePersonPasskeys(ctx, admin, erin.OID, false, gesture(t, admin, ka, func() ([]byte, []byte, error) {
		return e.g.BeginRemovePersonPasskeys(ctx, admin, erin.OID, false)
	})); err != nil || n != 1 {
		t.Fatalf("admin removal: %d %v", n, err)
	}
	var types []string
	for _, ev := range e.rec.all() {
		switch ev.Type {
		case audit.TypePasskeyRegistered, audit.TypePasskeyRemoved:
			types = append(types, ev.Type+"/"+ev.Principal)
		}
	}
	want := []string{"passkey_registered/oid-alice", "passkey_registered/oid-alice", "passkey_registered/oid-erin",
		"passkey_removed/oid-alice", "passkey_registered/oid-admin", "passkey_removed/oid-admin"}
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("records %v", types)
	}
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypePasskeyRemoved && ev.Principal == admin.OID && !strings.Contains(ev.Message, erin.OID+" (Erin)") {
			t.Errorf("admin removal record %q", ev.Message)
		}
		if ev.Type == audit.TypePasskeyRegistered && !strings.Contains(ev.Message, "backup eligible") {
			t.Errorf("registration record %q", ev.Message)
		}
	}
}

// With [server] url an IP address, passkeys are unavailable (config
// validation refuses "required" in that case; here everything is off).
func TestPasskeysUnavailableOnIPURL(t *testing.T) {
	e := newPasskeyEnv(t)
	e.g.conf().Server.URL = "https://192.0.2.7"
	e.g.SetPasskeyStateDir(e.dir)
	if err := e.g.PasskeysAvailable(); code(err) != CodePasskeyUnavailable || !strings.Contains(err.Error(), "IP address") {
		t.Fatalf("%v", err)
	}
}

// loadConfigText loads a configuration from text.
func loadConfigText(t *testing.T, text string) (*config.Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Load(p)
}
