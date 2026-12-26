package gate

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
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
	"github.com/jetsoft-cz/agent-gate/internal/vault/passbolttest"
)

// ── scoped unlock (docs/enhancements/0007) ──────────────────────────────────

const (
	wrRead  = "READ-SECRET-wr"
	wrWrite = "WRITE-SECRET-wr"
)

// newScopeEnv is a gate with its own store (root holds it) and, besides the
// usual targets, "wr": read with token:wr-read, write with token:wr-write,
// writes approved with a passkey. pbWrite puts token:wr-write into a
// Passbolt folder instead of the store.
func newScopeEnv(t *testing.T, pbWrite bool) (*lvEnv, *passbolttest.Server) {
	t.Helper()
	srv, hits := recorder(t, func(string) int { return 200 })
	extra := fmt.Sprintf(`
[targets.wr]
kind = "http"
base_url = %q
allow_plain_http = true
ro = { mode = "http-get", credential = "wr-read", auth = "bearer" }
rw = { credential = "wr-write", auth = "bearer" }
`, srv.URL)
	e := newEnvWith(t, srv.URL, extra)
	if _, err := e.store.Set(e.g.conf().AccessTargets(), "agent-gate-scope-ops", "wr", access.RW); err != nil {
		t.Fatal(err)
	}
	requirePasskey(e.g, "wr", true)
	dir := t.TempDir()
	e.g.SetPasskeyStateDir(dir)
	e.g.SetClock(e.clock.now)
	rec := &memAudit{}
	e.g.Audit = rec
	store := local.Open(dir)
	e.g.SetLocalVault(store)
	lv := &lvEnv{pkEnv: &pkEnv{env: e, dir: dir, rec: rec, hits: hits}, store: store}
	lv.rootKey = passkeytest.New(t, true)
	lv.register(t, root, lv.rootKey, "root")
	ctx := context.Background()
	if res, err := e.g.FinishVaultEnroll(ctx, root, vaultProof(t, root, lv.rootKey, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, root) })); err != nil || !res.Created {
		t.Fatalf("creating the store: %+v %v", res, err)
	}
	put := func(name, secret string, ro bool) {
		en := local.Entry{Name: name, Secret: []byte(secret), URI: srv.URL}
		if ro {
			en.Description = vault.ReadOnlyMarker
		}
		if _, err := store.Put(en, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	put("token:api", "SECRET-TOKEN", false)
	put("token:wr-read", wrRead, true)
	var pb *passbolttest.Server
	if pbWrite {
		pb = passbolttest.New(t, true)
		pb.SetResources(passbolttest.Resource{Name: "token:wr-write", Secret: wrWrite, URI: srv.URL})
		e.g.SetPassbolt(&vault.Passbolt{URL: pb.URL, FolderID: passbolttest.FolderID})
		if _, err := store.Put(local.Entry{Name: vault.PassboltRecord, Secret: pb.AccountKeyJSON(t)}, time.Now()); err != nil {
			t.Fatal(err)
		}
	} else {
		put("token:wr-write", wrWrite, false)
	}
	return lv, pb
}

func (e *lvEnv) unlockAt(t *testing.T, p access.Principal, a *passkeytest.Authenticator, otp string, level Level) {
	t.Helper()
	ctx := context.Background()
	proof := vaultProof(t, p, a, func() ([]byte, []byte, error) { return e.g.BeginVaultUnlock(ctx, p, level, false) })
	if _, err := e.g.ActivateWithPasskey(ctx, p, proof, otp, 0, OpenAll, level, false); err != nil {
		t.Fatalf("unlock %s: %v", level, err)
	}
}

func (e *lvEnv) submitWR(t *testing.T, body string) *approval.Request {
	t.Helper()
	r, err := e.g.RWRequest(context.Background(), root, "wr", []approval.Step{httpStep("POST", "/api/services/x", body)}, "change "+body)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *lvEnv) holders() int {
	e.g.hold.mu.Lock()
	defer e.g.hold.mu.Unlock()
	return len(e.g.hold.m)
}

func (e *lvEnv) loadedHas(name string) bool { return slices.Contains(e.g.vault.LoadedNames(), name) }

// Read-only loads the read keys only; a write can be submitted but not
// approved, with a refusal that says so; going up needs a new unlock.
func TestScopeReadOnly(t *testing.T) {
	e, _ := newScopeEnv(t, false)
	ctx := context.Background()
	e.unlockAt(t, root, e.rootKey, "", LevelRO)
	if st, _ := e.g.Status(root); !st.Active || st.Level != "read-only" {
		t.Fatalf("status %+v", st)
	}
	if !e.loadedHas("token:wr-read") || !e.loadedHas("token:api") || e.loadedHas("token:wr-write") {
		t.Fatalf("loaded at read-only: %v", e.g.vault.LoadedNames())
	}
	if _, err := e.g.ROHTTP(ctx, root, "wr", httpexec.Request{Method: "GET", Path: "/x"}); err != nil {
		t.Fatalf("read at read-only: %v", err)
	}
	// api shares its key between reading and writing: loaded, but no write
	// is approvable on it either
	for _, target := range []string{"wr", "api"} {
		r, err := e.g.RWRequest(ctx, root, target, []approval.Step{httpStep("POST", "/api/services/x", "")}, "x")
		if err != nil {
			t.Fatalf("submit at read-only on %s: %v", target, err)
		}
		if err := e.g.MayApprove(root, r); !errors.Is(err, ErrReadOnly) || code(err) != CodeLocked || !strings.Contains(err.Error(), "unlock for writing") {
			t.Fatalf("may approve %s at read-only: %v", target, err)
		}
		if _, _, err := e.g.BeginPasskeyApproval(ctx, root, r.ID); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("begin approval %s at read-only: %v", target, err)
		}
		if _, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, nil); !errors.Is(err, ErrReadOnly) {
			t.Fatalf("approve %s at read-only: %v", target, err)
		}
		if e.state(t, r.ID) != approval.Pending {
			t.Fatal("approved at read-only")
		}
	}
	if note := e.g.ReadOnlyNote(root); !strings.Contains(note, "READ + WRITE") {
		t.Fatalf("note %q", note)
	}
	if e.holders() != 0 || e.loadedHas("token:wr-write") {
		t.Fatal("a refused approval loaded a key")
	}
	// up: a new unlock; the write key of wr is still not loaded (per request)
	e.unlockAt(t, root, e.rootKey, "", LevelRW)
	if st, _ := e.g.Status(root); st.Level != "read + write" || e.g.ReadOnlyNote(root) != "" {
		t.Fatalf("status after the unlock for writing %+v", st)
	}
	if e.loadedHas("token:wr-write") {
		t.Fatal("the write key of a passkey target was loaded with the activation")
	}
}

// The write key of a passkey target comes with the approval gesture, for
// that request only, and goes when it ends.
func TestScopeJITApproval(t *testing.T) {
	e, _ := newScopeEnv(t, false)
	ctx := context.Background()
	e.unlockAt(t, root, e.rootKey, "", LevelRW)
	r := e.submitWR(t, "on")
	if e.g.ApprovalNeedsOTP(root, r) {
		t.Fatal("OTP asked for a key in the store")
	}
	ch, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, e.proof(t, root, r.ID, e.rootKey))
	if err != nil {
		t.Fatal(err)
	}
	<-ch
	if st := e.state(t, r.ID); st != approval.Done {
		got, _ := e.g.Queue.GetAny(r.ID)
		t.Fatalf("state %s %+v", st, got.Results)
	}
	var auth string
	for _, h := range e.hits() {
		if h.method == "POST" {
			auth = h.auth
		}
	}
	if auth != "Bearer "+wrWrite {
		t.Fatalf("the step ran with %q", auth)
	}
	if e.holders() != 0 || e.loadedHas("token:wr-write") {
		t.Fatal("the write key stayed after the request")
	}
	found := false
	for _, ev := range e.records(audit.TypeRWDecision) {
		if ev.Request == r.ID && strings.Contains(ev.Message, "loaded for this request only, from the secret store") && !strings.Contains(ev.Message, wrWrite) {
			found = true
		}
	}
	if !found {
		t.Fatalf("approval record %+v", e.records(audit.TypeRWDecision))
	}
	// the Secrets view knows when the record was opened
	v, err := e.g.Secrets(root)
	if err != nil {
		t.Fatal(err)
	}
	if rec := v.Record("token:wr-write"); rec == nil || rec.OpenedAt.IsZero() {
		t.Fatalf("view %+v", rec)
	}
}

// A request that contains the write key is refused at approval – the key
// was not loaded when the request was submitted – and nothing stays.
func TestScopeJITSecretInRequest(t *testing.T) {
	e, _ := newScopeEnv(t, false)
	ctx := context.Background()
	e.unlockAt(t, root, e.rootKey, "", LevelRW)
	r := e.submitWR(t, "x "+wrWrite+" y")
	if _, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, e.proof(t, root, r.ID, e.rootKey)); !errors.Is(err, errSecretInRequest) {
		t.Fatalf("approve with the key in the request: %v", err)
	}
	if e.state(t, r.ID) != approval.Pending || e.holders() != 0 || e.loadedHas("token:wr-write") {
		t.Fatal("refused approval left something")
	}
	for _, h := range e.hits() {
		if h.method == "POST" {
			t.Fatal("the step ran")
		}
	}
}

// A failed gesture loads nothing.
func TestScopeJITFailuresLoadNothing(t *testing.T) {
	e, _ := newScopeEnv(t, false)
	ctx := context.Background()
	e.unlockAt(t, root, e.rootKey, "", LevelRW)
	r := e.submitWR(t, "on")
	if _, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("without a gesture: %v", err)
	}
	proof := e.proof(t, root, r.ID, e.rootKey)
	proof.PRF = "AAAA" + proof.PRF[4:]
	if _, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, proof); err == nil {
		t.Fatal("a wrong PRF output approved")
	}
	if _, err := e.g.ApproveWithPasskey(ctx, root, r.ID, strings.Repeat("0", 64), e.proof(t, root, r.ID, e.rootKey)); err != errHashMismatch {
		t.Fatalf("a wrong hash: %v", err)
	}
	if e.state(t, r.ID) != approval.Pending || e.holders() != 0 || e.loadedHas("token:wr-write") {
		t.Fatal("a failed approval left something")
	}
	// refused before the gesture opened anything: the record was not opened
	v, err := e.g.Secrets(root)
	if err != nil {
		t.Fatal(err)
	}
	if rec := v.Record("token:wr-write"); rec == nil || !rec.OpenedAt.IsZero() {
		t.Fatalf("a refused approval opened the write key: %+v", rec)
	}
}

// With the write key in Passbolt, a wrong hash is refused before the OTP is
// used and before Passbolt is asked for anything.
func TestScopeJITPassboltWrongHashFetchesNothing(t *testing.T) {
	e, pb := newScopeEnv(t, true)
	ctx := context.Background()
	e.unlockAt(t, root, e.rootKey, passbolttest.TOTP, LevelRW)
	e.clock.add(31 * time.Second) // a new OTP window
	r := e.submitWR(t, "on")
	logins, _, _ := pb.Counts()
	proof := e.proof(t, root, r.ID, e.rootKey)
	proof.OTP = passbolttest.TOTP
	if _, err := e.g.ApproveWithPasskey(ctx, root, r.ID, strings.Repeat("0", 64), proof); err != errHashMismatch {
		t.Fatalf("a wrong hash: %v", err)
	}
	if n, names := pb.SecretsSent(); n != 0 {
		t.Fatalf("Passbolt sent secrets for a refused approval: %v", names)
	}
	if l, _, _ := pb.Counts(); l != logins {
		t.Fatal("a refused approval logged in to Passbolt")
	}
	if e.state(t, r.ID) != approval.Pending || e.holders() != 0 {
		t.Fatal("a refused approval left something")
	}
	v, err := e.g.Secrets(root)
	if err != nil {
		t.Fatal(err)
	}
	if rec := v.Record(vault.PassboltRecord); rec != nil && !rec.OpenedAt.IsZero() && rec.OpenedAt.After(e.clock.now().Add(-time.Second)) {
		t.Fatalf("a refused approval opened the Passbolt account key: %+v", rec)
	}
	// the same OTP window still works for the right hash
	proof = e.proof(t, root, r.ID, e.rootKey)
	proof.OTP = passbolttest.TOTP
	ch, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, proof)
	if err != nil {
		t.Fatal(err)
	}
	<-ch
	if n, _ := pb.SecretsSent(); n != 1 {
		t.Fatalf("Passbolt sent %d secrets", n)
	}
}

// Back to read-only drops what only read + write needed, without a gesture,
// and ends the write keys of the person's running requests; Lock and Lock
// all do the same to holders.
func TestScopeDowngradeAndLocks(t *testing.T) {
	e, _ := newScopeEnv(t, false)
	ctx := context.Background()
	e.unlockAt(t, root, e.rootKey, "", LevelRW)
	if !e.loadedHas("token:api") {
		t.Fatal("api not loaded")
	}
	hold := func(oid, id string) *reqHolder {
		h := &reqHolder{oid: oid, request: id, secrets: map[string][]byte{"token:wr-write": []byte(wrWrite)}, meta: map[string]vault.Meta{}, target: map[string]string{"token:wr-write": "wr"}}
		e.g.addHolder(h)
		return h
	}
	mine, other := hold(root.OID, "r1"), hold("oid-other", "r2")
	if err := e.g.Downgrade(ctx, root); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.g.Status(root); !st.Active || st.Level != "read-only" {
		t.Fatalf("status after downgrade %+v", st)
	}
	if _, _, ok, err := mine.get("wr", "token:wr-write"); !ok || !errors.Is(err, vault.ErrLocked) {
		t.Fatal("the person's request key survived the downgrade")
	}
	if b, _, _, err := other.get("wr", "token:wr-write"); err != nil || string(b) != wrWrite {
		t.Fatal("another person's request key was dropped")
	}
	// read-only still reads; api's shared key stays (its read side needs it)
	if _, err := e.g.ROHTTP(ctx, root, "wr", httpexec.Request{Method: "GET", Path: "/x"}); err != nil {
		t.Fatal(err)
	}
	if !e.loadedHas("token:api") {
		t.Fatal("a key the read side needs was dropped")
	}
	if err := e.g.Downgrade(ctx, alice); code(err) != CodeLocked {
		t.Fatalf("downgrade without an activation: %v", err)
	}
	e.g.LockAll(ctx, root)
	if _, _, _, err := other.get("wr", "token:wr-write"); !errors.Is(err, vault.ErrLocked) {
		t.Fatal("Lock all left a request key")
	}
	e.g.dropHolder("r1")
	e.g.dropHolder("r2")
	if e.holders() != 0 {
		t.Fatal("holders left")
	}
}

// A write key in Passbolt: the approval takes an OTP too, reads only that
// resource, and the unlock read none of it.
func TestScopeJITPassbolt(t *testing.T) {
	e, pb := newScopeEnv(t, true)
	ctx := context.Background()
	e.unlockAt(t, root, e.rootKey, passbolttest.TOTP, LevelRW)
	if n, names := pb.SecretsSent(); n != 0 {
		t.Fatalf("the unlock read secrets from Passbolt: %v", names)
	}
	r := e.submitWR(t, "on")
	if !e.g.ApprovalNeedsOTP(root, r) {
		t.Fatal("no OTP asked for a key in Passbolt")
	}
	proof := e.proof(t, root, r.ID, e.rootKey)
	if _, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, proof); err == nil || e.state(t, r.ID) != approval.Pending {
		t.Fatalf("approved without an OTP: %v", err)
	}
	if n, _ := pb.SecretsSent(); n != 0 || e.holders() != 0 {
		t.Fatal("a refused approval read from Passbolt")
	}
	e.clock.add(31 * time.Second) // a new OTP window
	proof = e.proof(t, root, r.ID, e.rootKey)
	proof.OTP = passbolttest.TOTP
	ch, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, proof)
	if err != nil {
		t.Fatal(err)
	}
	<-ch
	if st := e.state(t, r.ID); st != approval.Done {
		t.Fatalf("state %s", st)
	}
	if n, names := pb.SecretsSent(); n != 1 || names[0] != "token:wr-write" {
		t.Fatalf("Passbolt sent %d secrets: %v", n, names)
	}
	if e.holders() != 0 || e.loadedHas("token:wr-write") {
		t.Fatal("the write key stayed")
	}
	found := false
	for _, ev := range e.records(audit.TypeRWDecision) {
		if ev.Request == r.ID && strings.Contains(ev.Message, "Passbolt") {
			found = true
		}
	}
	if !found {
		t.Fatal("the approval record does not say where the key came from")
	}
}

// The need set: only visible targets, the read side always, the write side
// at read + write, never a passkey target's own write key.
func TestScopeNeedSet(t *testing.T) {
	e, _ := newScopeEnv(t, false)
	ro, rw := e.g.needSet(root, LevelRO), e.g.needSet(root, LevelRW)
	if !ro.Wants("token:wr-read") || ro.Wants("token:wr-write") || rw.Wants("token:wr-write") || !rw.Wants("token:wr-read") {
		t.Fatalf("need ro %v rw %v", ro.Names(), rw.Names())
	}
	if _, ok := rw.For("token:api", "hidden"); ok {
		t.Fatal("an invisible target is in the need set")
	}
	if n := e.g.needSet(mallory, LevelRW); len(n) != 0 {
		t.Fatalf("mallory needs %v", n.Names())
	}
	// put_file reads the destination with the write key at submission, so a
	// passkey target that accepts put_file keeps its write key (0007 D4)
	t1 := e.g.conf().Targets["wr"]
	t1.Put = &config.Put{}
	e.g.conf().Targets["wr"] = t1
	if !e.g.needSet(root, LevelRW).Wants("token:wr-write") || e.g.needSet(root, LevelRO).Wants("token:wr-write") {
		t.Fatal("a passkey target with put_file")
	}
}

func (e *lvEnv) records(typ string) []audit.Event {
	var out []audit.Event
	for _, ev := range e.rec.all() {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// Rights granted after an unlock load nothing: the new target is refused as
// not loaded (audited apart from a missing record) until the next unlock.
func TestScopeRightsAfterUnlock(t *testing.T) {
	srv, _ := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	rec := &memAudit{}
	e.g.Audit = rec
	ctx := context.Background()
	activate(t, e.g, bob)
	if _, err := e.g.ROHTTP(ctx, bob, "api", httpexec.Request{Method: "GET", Path: "/x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Set(e.g.conf().AccessTargets(), "agent-gate-scope-viewer", "short", access.RO); err != nil {
		t.Fatal(err)
	}
	_, err := e.g.ROHTTP(ctx, bob, "short", httpexec.Request{Method: "GET", Path: "/x"})
	if code(err) != CodeLocked || !strings.Contains(err.Error(), "not loaded") {
		t.Fatalf("a target granted after the unlock: %v", err)
	}
	found := false
	for _, ev := range rec.all() {
		if ev.Code == "credential_not_loaded" && ev.Target == "short" {
			found = true
		}
		if ev.Code == "credential_missing" {
			t.Fatal("audited as a missing record")
		}
	}
	if !found {
		t.Fatal("no credential_not_loaded record")
	}
	activate(t, e.g, bob)
	if _, err := e.g.ROHTTP(ctx, bob, "short", httpexec.Request{Method: "GET", Path: "/x"}); err != nil {
		t.Fatalf("after the next unlock: %v", err)
	}
}

// A request-scoped write key ends with the person's access, also when
// nobody locks: the activation's expiry, a target's own TTL, closing the
// target, and the end of the activation by an administrator (vault.Lock, as
// removing a person's passkeys does) – 0007 §3.3.
func TestScopeHolderEndsWithAccess(t *testing.T) {
	e, _ := newScopeEnv(t, false)
	ctx := context.Background()
	hold := func(id string, targets ...string) *reqHolder {
		h := newHolder(root, &approval.Request{Target: targets[0]}, id)
		h.targets = targets
		h.secrets["token:wr-write"], h.target["token:wr-write"] = []byte(wrWrite), targets[0]
		e.g.addHolder(h)
		e.g.armHolder(h, root)
		return h
	}
	wiped := func(h *reqHolder) bool {
		_, _, ok, err := h.get(h.targets[0], "token:wr-write")
		return ok && errors.Is(err, vault.ErrLocked)
	}

	// the activation expires by itself
	e.unlockAt(t, root, e.rootKey, "", LevelRW)
	h := hold("r1", "wr")
	if wiped(h) {
		t.Fatal("wiped at once")
	}
	_, _, until := e.g.vault.Status(root.OID)
	e.clock.add(until.Sub(e.clock.now()))
	e.g.vault.Loaded() // anything that looks at the vault (or its timer)
	if !wiped(h) {
		t.Fatal("the request's write key outlived the activation")
	}

	// a target's own, shorter TTL ("short": 10 minutes) while the activation
	// goes on
	e.unlockAt(t, root, e.rootKey, "", LevelRW)
	short, long := hold("r2", "short"), hold("r3", "wr")
	e.clock.add(10 * time.Minute)
	if !wiped(short) {
		t.Fatal("the request's write key outlived its target's TTL")
	}
	if wiped(long) {
		t.Fatal("a key of another target went with the short one")
	}
	if len(short.values()) != 0 {
		t.Fatal("an expired holder is still masked from (it still has values)")
	}

	// closing the target
	other := hold("r4", "api")
	if err := e.g.SetTargetOpen(ctx, root, "wr", false); err != nil {
		t.Fatal(err)
	}
	if !wiped(long) || wiped(other) {
		t.Fatalf("closing wr: wr wiped %v, api wiped %v", wiped(long), wiped(other))
	}

	// the activation ended by an administrator (passkeys removed)
	e.g.vault.Lock(root.OID)
	if !wiped(other) {
		t.Fatal("the request's write key outlived the end of the activation")
	}
	for _, id := range []string{"r1", "r2", "r3", "r4"} {
		e.g.dropHolder(id)
	}
}

// Approving with Passbolt does not hold defMu across the network: unlocks
// and policy changes go on meanwhile; a definition changed in between is
// caught after the fetch, and what was fetched is wiped (0007 §3.3).
func TestScopeJITFetchOutsideDefLock(t *testing.T) {
	e, pb := newScopeEnv(t, true)
	ctx := context.Background()
	e.unlockAt(t, root, e.rootKey, passbolttest.TOTP, LevelRW)
	e.clock.add(31 * time.Second) // a new OTP window
	r := e.submitWR(t, "on")
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	pb.SetBeforeSecret(func() {
		once.Do(func() { close(started) })
		<-release
	})
	proof := e.proof(t, root, r.ID, e.rootKey)
	proof.OTP = passbolttest.TOTP
	errc := make(chan error, 1)
	go func() {
		_, err := e.g.ApproveWithPasskey(ctx, root, r.ID, r.Hash, proof)
		errc <- err
	}()
	<-started // the write key is being fetched from Passbolt
	if !e.g.defMu.TryLock() {
		close(release)
		t.Fatal("defMu is held while the approval fetches from Passbolt")
	}
	e.g.bumpRevisionLocked("wr") // the target's definition changes meanwhile
	e.g.defMu.Unlock()
	close(release)
	if err := <-errc; code(err) != CodeConflict {
		t.Fatalf("approval across a definition change: %v", err)
	}
	if e.state(t, r.ID) != approval.Pending || e.holders() != 0 || e.loadedHas("token:wr-write") {
		t.Fatal("a refused approval left something")
	}
	pb.SetBeforeSecret(nil)
}

// A target switched to approval_passkey = "required" while people are
// unlocked: its write key leaves their activations at once (it is loaded by
// each approval from now on), and nothing else goes (0007 §3.3).
func TestScopePolicyChangeToJITDropsWriteKey(t *testing.T) {
	e := newPolicyEnv(t)
	e.putSecret(t, SecretForm{Op: SecretPut, Name: "token:pw-write", URI: e.base, Secret: []byte("PW-WRITE-SECRET")})
	body := fmt.Sprintf("kind = \"http\"\nbase_url = %q\nallow_plain_http = true\nro = { mode = \"http-get\", credential = \"api\", auth = \"bearer\" }\nrw = { credential = \"pw-write\", auth = \"bearer\" }\n", e.base)
	e.must(t, "pw", e.item(t, config.KindTarget, "pw", body))
	e.must(t, "assign pw", func() (*PolicyChange, error) {
		return e.g.PrepareAssignment(context.Background(), root, adminAddr, "agent-gate-scope-ops", "pw", access.Grant{Right: access.RW}, access.Grant{})
	})
	e.unlockRoot(t) // read + write
	if !e.loadedHas("token:pw-write") || !e.g.vault.Serves(root.OID, "pw", vault.KindToken, "pw-write") {
		t.Fatalf("the write key of a click target is not loaded: %v", e.g.vault.LoadedNames())
	}
	e.must(t, "pw with a passkey", e.item(t, config.KindTarget, "pw", "approval_passkey = \"required\"\n"+body))
	if e.loadedHas("token:pw-write") || e.g.vault.Serves(root.OID, "pw", vault.KindToken, "pw-write") {
		t.Fatalf("the write key stayed in the activation after the target went to per-approval loading: %v", e.g.vault.LoadedNames())
	}
	if !e.loadedHas("token:api") || !e.g.vault.Serves(root.OID, "pw", vault.KindToken, "api") {
		t.Fatal("the read key went too")
	}
}
