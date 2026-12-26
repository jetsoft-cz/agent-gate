package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// lvEnv is a gate that keeps its secrets in its own store: nobody is
// activated, the store holds token:api and was created by root (an
// administrator) with the passkey rootKey; nobody else is enrolled.
type lvEnv struct {
	*pkEnv
	store    *local.Store
	recovery []byte
	rootKey  *passkeytest.Authenticator
}

// root is the administrator whose enrolment created the store of lvEnv.
var root = access.Principal{OID: "oid-root", Name: "Root", Roles: []string{access.RoleAdmin, "agent-gate-scope-ops"}}

func newLocalVaultEnv(t *testing.T) *lvEnv {
	t.Helper()
	e := newEmptyLocalVaultEnv(t)
	e.rootKey = passkeytest.New(t, true)
	e.register(t, root, e.rootKey, "root")
	ctx := context.Background()
	res, err := e.g.FinishVaultEnroll(ctx, root, vaultProof(t, root, e.rootKey, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, root) }))
	if err != nil || !res.Created {
		t.Fatalf("creating the store: %+v %v", res, err)
	}
	if e.recovery, err = local.ParseRecoveryKey(res.RecoveryKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Put(local.Entry{Name: "token:api", Secret: []byte("SECRET-TOKEN"), URI: e.g.conf().Targets["api"].BaseURL, Description: vault.ReadOnlyMarker}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return e
}

// newEmptyLocalVaultEnv is lvEnv before the store exists.
func newEmptyLocalVaultEnv(t *testing.T) *lvEnv {
	t.Helper()
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	dir := t.TempDir()
	e.g.SetPasskeyStateDir(dir)
	e.g.SetClock(e.clock.now)
	rec := &memAudit{}
	e.g.Audit = rec
	store := local.Open(dir)
	e.g.SetLocalVault(store)
	return &lvEnv{pkEnv: &pkEnv{env: e, dir: dir, rec: rec, hits: hits}, store: store}
}

// proof runs a vault ceremony begun by begin with the authenticator a.
func vaultProof(t *testing.T, p access.Principal, a *passkeytest.Authenticator, begin func() ([]byte, []byte, error)) *VaultProof {
	t.Helper()
	opts, pend, err := begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	return &VaultProof{Pending: pend, Response: a.Assert(t, opts, []byte(p.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)}
}

func (e *lvEnv) enroll(t *testing.T, p access.Principal, a *passkeytest.Authenticator) {
	t.Helper()
	ctx := context.Background()
	proof := vaultProof(t, p, a, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, p) })
	if res, err := e.g.FinishVaultEnroll(ctx, p, proof); err != nil || res.Already {
		t.Fatalf("enroll %s: %+v err=%v", p.Name, res, err)
	}
}

func (e *lvEnv) unlock(t *testing.T, p access.Principal, a *passkeytest.Authenticator) (int, error) {
	t.Helper()
	ctx := context.Background()
	proof := vaultProof(t, p, a, func() ([]byte, []byte, error) { return e.g.BeginVaultUnlock(ctx, p, LevelRW, false) })
	return e.g.ActivateWithPasskey(ctx, p, proof, "", 0, OpenAll, LevelRW, false)
}

func (e *lvEnv) active(t *testing.T, p access.Principal) bool {
	t.Helper()
	st, err := e.g.Status(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Active
}

func TestLocalVaultLifecycle(t *testing.T) {
	e := newLocalVaultEnv(t)
	ctx := context.Background()
	if va := e.g.VaultAccess(alice); !va.Local || va.Passbolt {
		t.Fatalf("vault access %+v", va)
	}

	// No activation without a passkey: the OTP-only test seam is refused.
	if _, err := e.g.Activate(ctx, alice, goodOTP, 0); code(err) != CodeBadRequest {
		t.Fatalf("OTP activation: %v", err)
	}
	if e.src.logins != 0 {
		t.Fatal("the OTP source was asked")
	}

	a := passkeytest.New(t, true)
	e.register(t, alice, a, "laptop")

	// Not enrolled: no ceremony is even offered.
	if _, _, err := e.g.BeginVaultUnlock(ctx, alice, LevelRW, false); code(err) != CodeForbidden {
		t.Fatalf("unlock before enrolment: %v", err)
	}
	e.enroll(t, alice, a)
	va := e.g.VaultAccess(alice)
	if !va.Local || va.CanUnlock || !va.Waiting || va.Passkeys[passkeytest.B64(a.CredID)] != VaultPasskeyWaiting {
		t.Fatalf("after enrolment: %+v", va)
	}
	// Enrolled, not granted: still nothing to unlock with.
	if _, _, err := e.g.BeginVaultUnlock(ctx, alice, LevelRW, false); code(err) != CodeForbidden {
		t.Fatalf("unlock before the grant: %v", err)
	}
	// A second enrolment of the same passkey changes nothing.
	proof := vaultProof(t, alice, a, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, alice) })
	if res, err := e.g.FinishVaultEnroll(ctx, alice, proof); err != nil || !res.Already || res.Created {
		t.Fatalf("second enrolment: %+v err=%v", res, err)
	}

	// The recovery key grants (as agent-gate recover does offline).
	if n, err := e.store.GrantWithRecovery(e.recovery, alice.OID, time.Now()); err != nil || n != 1 {
		t.Fatalf("recovery grant: %d %v", n, err)
	}
	if va := e.g.VaultAccess(alice); !va.CanUnlock || va.Waiting {
		t.Fatalf("after the grant: %+v", va)
	}

	n, err := e.unlock(t, alice, a)
	if err != nil || n == 0 {
		t.Fatalf("unlock: n=%d err=%v", n, err)
	}
	if !e.active(t, alice) || e.active(t, erin) {
		t.Fatal("alice must be active, erin not")
	}
	// The loaded secret is the store's: a read reaches the target.
	if _, err := e.g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/api/states"}); err != nil {
		t.Fatalf("read after unlock: %v", err)
	}
	if hs := e.hits(); len(hs) != 1 || !strings.Contains(hs[0].auth, "SECRET-TOKEN") {
		t.Fatalf("the target was not reached with the store's secret: %+v", hs)
	}

	var seen bool
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypeVault && ev.Code == "enrolled" {
			seen = true
		}
	}
	if !seen {
		t.Fatal("the enrolment was not audited")
	}
}

func TestLocalVaultRefusals(t *testing.T) {
	e := newLocalVaultEnv(t)
	ctx := context.Background()
	a, other := passkeytest.New(t, true), passkeytest.New(t, true)
	e.register(t, alice, a, "laptop")
	e.enroll(t, alice, a)
	if _, err := e.store.GrantWithRecovery(e.recovery, alice.OID, time.Now()); err != nil {
		t.Fatal(err)
	}
	begin := func() ([]byte, []byte, error) { return e.g.BeginVaultUnlock(ctx, alice, LevelRW, false) }

	// One use per ceremony.
	proof := vaultProof(t, alice, a, begin)
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, "", 0, OpenAll, LevelRW, false); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Lock(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, "", 0, OpenAll, LevelRW, false); code(err) != CodePasskeyFailed {
		t.Fatalf("reused ceremony: %v", err)
	}

	// A valid assertion with the wrong key material opens nothing.
	proof = vaultProof(t, alice, a, begin)
	proof.PRF = other.PRF(t, mustOptions(t, begin))
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, "", 0, OpenAll, LevelRW, false); code(err) != CodePasskeyFailed {
		t.Fatalf("wrong PRF output: %v", err)
	}
	// No key material at all.
	proof = vaultProof(t, alice, a, begin)
	proof.PRF = ""
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, "", 0, OpenAll, LevelRW, false); code(err) != CodePasskeyFailed {
		t.Fatalf("no PRF output: %v", err)
	}
	// Somebody else's ceremony.
	proof = vaultProof(t, alice, a, begin)
	if _, err := e.g.ActivateWithPasskey(ctx, erin, proof, "", 0, OpenAll, LevelRW, false); code(err) != CodePasskeyFailed {
		t.Fatalf("another person's ceremony: %v", err)
	}
	// A ceremony of another purpose: an enrolment is not an unlock …
	proof = vaultProof(t, alice, a, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, alice) })
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, "", 0, OpenAll, LevelRW, false); code(err) != CodePasskeyFailed {
		t.Fatalf("enrolment ceremony as unlock: %v", err)
	}
	// … and an approval ceremony is not one either (nor the other way round).
	ap := e.proofFor(t, alice, mustUnlockBinding(t, LevelRW), a)
	if _, err := e.g.ActivateWithPasskey(ctx, alice, &VaultProof{Pending: ap.Pending, Response: ap.Response, PRF: a.PRF(t, mustOptions(t, begin))}, "", 0, OpenAll, LevelRW, false); code(err) != CodePasskeyFailed {
		t.Fatalf("approval ceremony as unlock: %v", err)
	}
	svc, err := e.g.passkeyService()
	if err != nil {
		t.Fatal(err)
	}
	vp := vaultProof(t, alice, a, begin)
	if _, err := svc.FinishApproval(alice.OID, mustUnlockBinding(t, LevelRW), vp.Pending, vp.Response, e.clock.now()); err == nil {
		t.Fatal("a vault ceremony passed as an approval")
	}
	if e.active(t, alice) {
		t.Fatal("alice was activated by a refused ceremony")
	}

	for _, ev := range e.rec.all() {
		for _, secret := range []string{a.PRF(t, mustOptions(t, begin)), "SECRET-TOKEN", local.FormatRecoveryKey(e.recovery)} {
			if strings.Contains(ev.Message, secret) {
				t.Fatalf("key material in the audit log: %s", ev.Message)
			}
		}
	}
}

func mustOptions(t *testing.T, begin func() ([]byte, []byte, error)) []byte {
	t.Helper()
	opts, _, err := begin()
	if err != nil {
		t.Fatal(err)
	}
	return opts
}

func TestLocalVaultGrantAndRemove(t *testing.T) {
	e := newLocalVaultEnv(t)
	ctx := context.Background()
	boss := access.Principal{OID: "oid-boss", Name: "Boss", Roles: []string{access.RoleAdmin, "agent-gate-scope-ops"}}
	ab, ae, ae2 := passkeytest.New(t, true), passkeytest.New(t, true), passkeytest.New(t, true)
	e.register(t, boss, ab, "boss")
	e.register(t, erin, ae, "erin")
	e.enroll(t, boss, ab)
	e.enroll(t, erin, ae)
	if _, err := e.store.GrantWithRecovery(e.recovery, boss.OID, time.Now()); err != nil {
		t.Fatal(err)
	}
	grant := func(by access.Principal, a *passkeytest.Authenticator, to string) (int, error) {
		opts, pend, err := e.g.BeginVaultGrant(ctx, by, to)
		if err != nil {
			return 0, err
		}
		return e.g.FinishVaultGrant(ctx, by, to, &VaultProof{Pending: pend, Response: a.Assert(t, opts, []byte(by.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)})
	}

	// Only an administrator grants to another person; nobody grants without
	// a passkey that opens the store.
	if _, err := grant(alice, ae, erin.OID); code(err) != CodeForbidden {
		t.Fatalf("member granting to another person: %v", err)
	}
	if _, err := grant(erin, ae, erin.OID); code(err) != CodeForbidden {
		t.Fatalf("self-grant without the store: %v", err)
	}
	if _, err := e.g.VaultPeople(erin); code(err) != CodeForbidden {
		t.Fatalf("people list for a member: %v", err)
	}
	// A grant ceremony is bound to the person it was begun for.
	opts, pend, err := e.g.BeginVaultGrant(ctx, boss, erin.OID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.FinishVaultGrant(ctx, boss, boss.OID, &VaultProof{Pending: pend, Response: ab.Assert(t, opts, []byte(boss.OID), passkeytest.Tweak{}), PRF: ab.PRF(t, opts)}); code(err) != CodePasskeyFailed {
		t.Fatalf("grant ceremony for another person: %v", err)
	}

	if n, err := grant(boss, ab, erin.OID); err != nil || n != 1 {
		t.Fatalf("grant: %d %v", n, err)
	}
	if _, err := grant(boss, ab, erin.OID); code(err) != CodeBadRequest {
		t.Fatalf("nothing left to grant: %v", err)
	}
	if n, err := e.unlock(t, erin, ae); err != nil || n == 0 {
		t.Fatalf("erin unlock: %d %v", n, err)
	}

	// Erin gives the store to her own second passkey.
	e.register(t, erin, ae2, "phone")
	e.enroll(t, erin, ae2)
	if n, err := grant(erin, ae, erin.OID); err != nil || n != 1 {
		t.Fatalf("self-grant: %d %v", n, err)
	}
	people, err := e.g.VaultPeople(boss)
	if err != nil || len(people) != 3 {
		t.Fatalf("people: %+v %v", people, err)
	}

	// Removing a passkey drops its enrolment; removing the person locks them.
	// it holds the store: without the gesture refused, with it removed
	if err := e.g.RemovePasskey(ctx, erin, passkeytest.B64(ae2.CredID), nil); code(err) != CodePasskeyRequired {
		t.Fatalf("removing a passkey that holds the store without a gesture: %v", err)
	}
	if err := e.g.RemovePasskey(ctx, erin, passkeytest.B64(ae2.CredID), gesture(t, erin, ae2, func() ([]byte, []byte, error) {
		return e.g.BeginRemovePasskey(ctx, erin, passkeytest.B64(ae2.CredID))
	})); err != nil {
		t.Fatal(err)
	}
	if va := e.g.VaultAccess(erin); len(va.Passkeys) != 1 || !va.CanUnlock {
		t.Fatalf("after removing one passkey: %+v", va)
	}
	if _, err := e.g.RemoveVaultPerson(ctx, erin, erin.OID, false, nil); code(err) != CodeForbidden {
		t.Fatalf("member removing a person: %v", err)
	}
	// a signed-in session alone (an agent in the administrator's browser)
	// cannot take the store from anybody
	if _, err := e.g.RemoveVaultPerson(ctx, boss, erin.OID, false, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("remove person without a gesture: %v", err)
	}
	// a gesture for another person does not remove this one
	other := gesture(t, boss, ab, func() ([]byte, []byte, error) { return e.g.BeginRemoveVaultPerson(ctx, boss, alice.OID, false) })
	if _, err := e.g.RemoveVaultPerson(ctx, boss, erin.OID, false, other); code(err) != CodePasskeyFailed {
		t.Fatalf("gesture of another removal: %v", err)
	}
	if n, err := e.g.RemoveVaultPerson(ctx, boss, erin.OID, false, gesture(t, boss, ab, func() ([]byte, []byte, error) {
		return e.g.BeginRemoveVaultPerson(ctx, boss, erin.OID, false)
	})); err != nil || n != 1 {
		t.Fatalf("remove person: %d %v", n, err)
	}
	if e.active(t, erin) {
		t.Fatal("erin is still active after being removed from the store")
	}
	if _, _, err := e.g.BeginVaultUnlock(ctx, erin, LevelRW, false); code(err) != CodeForbidden {
		t.Fatalf("unlock after removal: %v", err)
	}
	if _, err := e.g.Passkeys(erin); err != nil {
		t.Fatal(err)
	}
}

// A gate built without its store (only tests build one) unlocks nothing with
// a passkey.
func TestLocalVaultNotSetUp(t *testing.T) {
	e := newPasskeyEnv(t)
	ctx := context.Background()
	if e.g.VaultAccess(alice).Local {
		t.Fatal("a store without SetLocalVault")
	}
	if _, _, err := e.g.BeginVaultUnlock(ctx, alice, LevelRW, false); code(err) != CodeUnavailable {
		t.Fatalf("begin: %v", err)
	}
	if _, err := e.g.ActivateWithPasskey(ctx, alice, &VaultProof{}, "", 0, OpenAll, LevelRW, false); code(err) != CodeUnavailable {
		t.Fatalf("activate: %v", err)
	}
	if _, _, err := e.g.BeginVaultEnroll(ctx, alice); code(err) != CodeUnavailable {
		t.Fatalf("enroll: %v", err)
	}
}

// Creation (0006 §5.2): there is no store until an administrator enrols a
// passkey; that enrolment creates it, gives it to the passkey and hands out
// the recovery key once. A member is refused before; a second administrator
// only enrols.
func TestLocalVaultCreation(t *testing.T) {
	e := newEmptyLocalVaultEnv(t)
	ctx := context.Background()
	boss := access.Principal{OID: "oid-boss", Name: "Boss", Roles: []string{access.RoleAdmin, "agent-gate-scope-ops"}}
	boss2 := access.Principal{OID: "oid-boss2", Name: "Boss Two", Roles: []string{access.RoleAdmin}}
	aa, ab, ac := passkeytest.New(t, true), passkeytest.New(t, true), passkeytest.New(t, true)
	e.register(t, alice, aa, "alice")
	e.register(t, boss, ab, "boss")
	e.register(t, boss2, ac, "boss2")
	enroll := func(p access.Principal, a *passkeytest.Authenticator) VaultEnrolled {
		t.Helper()
		res, err := e.g.FinishVaultEnroll(ctx, p, vaultProof(t, p, a, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, p) }))
		if err != nil {
			t.Fatalf("enroll %s: %v", p.Name, err)
		}
		return res
	}

	if va := e.g.VaultAccess(alice); !va.Local || !va.NoStore || va.MayCreate || va.Problem != "" {
		t.Fatalf("member before the store exists: %+v", va)
	}
	if va := e.g.VaultAccess(boss); !va.NoStore || !va.MayCreate {
		t.Fatalf("administrator before the store exists: %+v", va)
	}
	// A member can neither begin nor finish an enrolment yet.
	_, _, err := e.g.BeginVaultEnroll(ctx, alice)
	if code(err) != CodeForbidden || !strings.Contains(err.Error(), "administrator creates it") {
		t.Fatalf("member enrolment before the store: %v", err)
	}
	if _, err := e.g.FinishVaultEnroll(ctx, alice, &VaultProof{Pending: []byte("x"), Response: []byte("y"), PRF: "z"}); code(err) != CodeForbidden {
		t.Fatalf("member finishing an enrolment before the store: %v", err)
	}
	if _, _, err := e.g.BeginVaultUnlock(ctx, boss, LevelRW, false); code(err) != CodeUnavailable {
		t.Fatalf("unlock before the store: %v", err)
	}
	if _, err := e.store.Info(); err == nil {
		t.Fatal("a refused enrolment created the store")
	}

	// The administrator's enrolment creates the store.
	res := enroll(boss, ab)
	if !res.Created || res.Already || res.StoreKey == "" || res.Recovery == "" {
		t.Fatalf("administrator enrolment: %+v", res)
	}
	recovery, err := local.ParseRecoveryKey(res.RecoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	if va := e.g.VaultAccess(boss); !va.CanUnlock || va.Waiting || va.NoStore || va.MayCreate {
		t.Fatalf("administrator after creating the store: %+v", va)
	}
	if n, err := e.unlock(t, boss, ab); err != nil || n != 0 {
		t.Fatalf("unlock of the new store: %d %v", n, err)
	}
	var created []audit.Event
	for _, ev := range e.rec.ofType(audit.TypeVault) {
		if ev.Code == "created" {
			created = append(created, ev)
		}
		if strings.Contains(ev.Message, res.RecoveryKey) {
			t.Fatalf("the recovery key is in the audit log: %s", ev.Message)
		}
	}
	if len(created) != 1 || created[0].Principal != boss.OID || !strings.Contains(created[0].Message, res.Recovery) {
		t.Fatalf("audit of the creation: %+v", created)
	}

	// A second administrator does not create it again: an ordinary
	// enrolment, waiting for a grant.
	if res := enroll(boss2, ac); res.Created || res.RecoveryKey != "" || res.Already {
		t.Fatalf("second administrator: %+v", res)
	}
	if _, _, err := e.g.BeginVaultUnlock(ctx, boss2, LevelRW, false); code(err) != CodeForbidden {
		t.Fatalf("second administrator unlock: %v", err)
	}
	// Members enrol now, and the recovery key opens the store for them.
	if res := enroll(alice, aa); res.Created || res.Already {
		t.Fatalf("member enrolment: %+v", res)
	}
	if n, err := e.store.GrantWithRecovery(recovery, alice.OID, time.Now()); err != nil || n != 1 {
		t.Fatalf("recovery grant: %d %v", n, err)
	}
	if _, err := e.unlock(t, alice, aa); err != nil {
		t.Fatalf("member unlock: %v", err)
	}
	// The creator grants as usual.
	opts, pend, err := e.g.BeginVaultGrant(ctx, boss, boss2.OID)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := e.g.FinishVaultGrant(ctx, boss, boss2.OID, &VaultProof{Pending: pend, Response: ab.Assert(t, opts, []byte(boss.OID), passkeytest.Tweak{}), PRF: ab.PRF(t, opts)}); err != nil || n != 1 {
		t.Fatalf("grant to the second administrator: %d %v", n, err)
	}
}

// Two administrators who begin before the store exists: the first to finish
// creates it, the other one's enrolment fits it (same salt) and waits.
func TestLocalVaultCreationRace(t *testing.T) {
	e := newEmptyLocalVaultEnv(t)
	ctx := context.Background()
	boss2 := access.Principal{OID: "oid-boss2", Name: "Boss Two", Roles: []string{access.RoleAdmin}}
	a1, a2 := passkeytest.New(t, true), passkeytest.New(t, true)
	e.register(t, root, a1, "root")
	e.register(t, boss2, a2, "boss2")
	p1 := vaultProof(t, root, a1, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, root) })
	p2 := vaultProof(t, boss2, a2, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, boss2) })
	if res, err := e.g.FinishVaultEnroll(ctx, boss2, p2); err != nil || !res.Created {
		t.Fatalf("first to finish: %+v %v", res, err)
	}
	res, err := e.g.FinishVaultEnroll(ctx, root, p1)
	if err != nil || res.Created || res.RecoveryKey != "" {
		t.Fatalf("second to finish: %+v %v", res, err)
	}
	opts, pend, err := e.g.BeginVaultGrant(ctx, boss2, root.OID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.FinishVaultGrant(ctx, boss2, root.OID, &VaultProof{Pending: pend, Response: a2.Assert(t, opts, []byte(boss2.OID), passkeytest.Tweak{}), PRF: a2.PRF(t, opts)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.unlock(t, root, a1); err != nil {
		t.Fatalf("the slower administrator's passkey does not open the store: %v", err)
	}
}

// Removing the last person who holds the store needs the confirmation that
// the recovery key is at hand (offline recovery is then the only way back).
func TestLocalVaultRemoveLastHolder(t *testing.T) {
	e := newLocalVaultEnv(t)
	ctx := context.Background()
	people, err := e.g.VaultPeople(root)
	if err != nil || len(people) != 1 || !people[0].LastHolder {
		t.Fatalf("people: %+v %v", people, err)
	}
	if _, _, err := e.g.BeginRemoveVaultPerson(ctx, root, root.OID, false); code(err) != CodeConflict || !strings.Contains(err.Error(), "recovery key") {
		t.Fatalf("removing the last holder: %v", err)
	}
	// nor by removing all their passkeys, or their own last one
	if _, _, err := e.g.BeginRemovePersonPasskeys(ctx, root, root.OID, false); code(err) != CodeConflict {
		t.Fatalf("removing the last holder's passkeys: %v", err)
	}
	if _, _, err := e.g.BeginRemovePasskey(ctx, root, passkeytest.B64(e.rootKey.CredID)); code(err) != CodeConflict {
		t.Fatalf("the last holder removing their last passkey: %v", err)
	}
	if err := e.g.RemovePasskey(ctx, root, passkeytest.B64(e.rootKey.CredID), nil); code(err) != CodeConflict {
		t.Fatalf("the last holder removing their last passkey: %v", err)
	}
	if info, _ := e.store.Info(); !info.Person(root.OID).Granted() {
		t.Fatal("removed anyway")
	}
	// the gesture binds the confirmation: one made without it does not
	// serve a removal with it, and the other way round
	if n, err := e.g.RemoveVaultPerson(ctx, root, root.OID, true, gesture(t, root, e.rootKey, func() ([]byte, []byte, error) {
		return e.g.BeginRemoveVaultPerson(ctx, root, root.OID, true)
	})); err != nil || n != 1 {
		t.Fatalf("with the recovery key at hand: %d %v", n, err)
	}
}

func mustUnlockBinding(t *testing.T, level Level) passkey.Binding {
	t.Helper()
	b, err := unlockBinding(level, false)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The level is bound to the unlock ceremony (0007 §3.1): a ceremony begun
// for read-only does not finish as read + write – a level swapped after the
// person's gesture is refused, never raised; begun and finished at the same
// level it works.
func TestUnlockLevelBoundToCeremony(t *testing.T) {
	e := newLocalVaultEnv(t)
	ctx := context.Background()
	beginAt := func(l Level) func() ([]byte, []byte, error) {
		return func() ([]byte, []byte, error) { return e.g.BeginVaultUnlock(ctx, root, l, false) }
	}
	proof := vaultProof(t, root, e.rootKey, beginAt(LevelRO))
	if _, err := e.g.ActivateWithPasskey(ctx, root, proof, "", 0, OpenAll, LevelRW, false); code(err) != CodePasskeyFailed {
		t.Fatalf("begun read-only, finished read + write: %v", err)
	}
	if e.active(t, root) || e.g.vault.Loaded() {
		t.Fatal("a ceremony begun read-only unlocked read + write")
	}
	if _, _, err := e.g.BeginVaultUnlock(ctx, root, vault.LevelNone, false); code(err) != CodeBadRequest {
		t.Fatalf("begin without a level: %v", err)
	}
	proof = vaultProof(t, root, e.rootKey, beginAt(LevelRO))
	if _, err := e.g.ActivateWithPasskey(ctx, root, proof, "", 0, OpenAll, LevelRO, false); err != nil {
		t.Fatal(err)
	}
	if !e.g.vault.Loaded() || e.g.vault.Level(root.OID) != LevelRO {
		t.Fatalf("read-only unlock: level %v", e.g.vault.Level(root.OID))
	}
	proof = vaultProof(t, root, e.rootKey, beginAt(LevelRW))
	if _, err := e.g.ActivateWithPasskey(ctx, root, proof, "", 0, OpenAll, LevelRW, false); err != nil {
		t.Fatal(err)
	}
	if e.g.vault.Level(root.OID) != LevelRW {
		t.Fatalf("read + write unlock: level %v", e.g.vault.Level(root.OID))
	}
}
