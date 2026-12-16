package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// lvEnv is a gate that keeps its secrets in its own store: nobody is
// activated, the store holds token:api and nobody is enrolled.
type lvEnv struct {
	*pkEnv
	store    *local.Store
	recovery []byte
}

func newLocalVaultEnv(t *testing.T) *lvEnv { return newLocalVaultEnvWith(t, false) }

// newLocalVaultEnvWith: first = the store offers the first access (it was
// created for this gate's key), as on a gate set up by the book.
func newLocalVaultEnvWith(t *testing.T, first bool) *lvEnv {
	t.Helper()
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	dir := t.TempDir()
	e.g.SetPasskeyStateDir(dir)
	e.g.SetClock(e.clock.now)
	rec := &memAudit{}
	e.g.Audit = rec
	gateKey := local.NewGateKey()
	var gatePub []byte
	if first {
		gatePub, _ = local.GatePublicKey(gateKey)
	}
	recovery, err := local.Init(dir, nil, gatePub, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store := local.Open(dir)
	info, err := store.Info()
	if err != nil {
		t.Fatal(err)
	}
	b, err := local.Seal(info.StoreKey, []local.Plain{{Name: "token:api", Secret: []byte("SECRET-TOKEN")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Import(b, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.g.SetLocalVault(store, gateKey)
	return &lvEnv{pkEnv: &pkEnv{env: e, dir: dir, rec: rec, hits: hits}, store: store, recovery: recovery}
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
	proof := vaultProof(t, p, a, func() ([]byte, []byte, error) { return e.g.BeginVaultUnlock(ctx, p) })
	return e.g.ActivateWithPasskey(ctx, p, proof, 0, OpenAll)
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
	if e.g.VaultBackend() != config.VaultLocal {
		t.Fatalf("backend = %q", e.g.VaultBackend())
	}

	// No OTP on this gate.
	if _, err := e.g.Activate(ctx, alice, goodOTP, 0); code(err) != CodeBadRequest {
		t.Fatalf("OTP activation: %v", err)
	}
	if e.src.logins != 0 {
		t.Fatal("the OTP source was asked")
	}

	a := passkeytest.New(t, true)
	e.register(t, alice, a, "laptop")

	// Not enrolled: no ceremony is even offered.
	if _, _, err := e.g.BeginVaultUnlock(ctx, alice); code(err) != CodeForbidden {
		t.Fatalf("unlock before enrolment: %v", err)
	}
	e.enroll(t, alice, a)
	va := e.g.VaultAccess(alice)
	if !va.Local || va.CanUnlock || !va.Waiting || va.Passkeys[passkeytest.B64(a.CredID)] != VaultPasskeyWaiting {
		t.Fatalf("after enrolment: %+v", va)
	}
	// Enrolled, not granted: still nothing to unlock with.
	if _, _, err := e.g.BeginVaultUnlock(ctx, alice); code(err) != CodeForbidden {
		t.Fatalf("unlock before the grant: %v", err)
	}
	// A second enrolment of the same passkey changes nothing.
	proof := vaultProof(t, alice, a, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, alice) })
	if res, err := e.g.FinishVaultEnroll(ctx, alice, proof); err != nil || !res.Already || res.First {
		t.Fatalf("second enrolment: %+v err=%v", res, err)
	}

	// This store was created without a first access: the recovery key grants.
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
	begin := func() ([]byte, []byte, error) { return e.g.BeginVaultUnlock(ctx, alice) }

	// One use per ceremony.
	proof := vaultProof(t, alice, a, begin)
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, 0, OpenAll); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Lock(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, 0, OpenAll); code(err) != CodePasskeyFailed {
		t.Fatalf("reused ceremony: %v", err)
	}

	// A valid assertion with the wrong key material opens nothing.
	proof = vaultProof(t, alice, a, begin)
	proof.PRF = other.PRF(t, mustOptions(t, begin))
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, 0, OpenAll); code(err) != CodePasskeyFailed {
		t.Fatalf("wrong PRF output: %v", err)
	}
	// No key material at all.
	proof = vaultProof(t, alice, a, begin)
	proof.PRF = ""
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, 0, OpenAll); code(err) != CodePasskeyFailed {
		t.Fatalf("no PRF output: %v", err)
	}
	// Somebody else's ceremony.
	proof = vaultProof(t, alice, a, begin)
	if _, err := e.g.ActivateWithPasskey(ctx, erin, proof, 0, OpenAll); code(err) != CodePasskeyFailed {
		t.Fatalf("another person's ceremony: %v", err)
	}
	// A ceremony of another purpose: an enrolment is not an unlock …
	proof = vaultProof(t, alice, a, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, alice) })
	if _, err := e.g.ActivateWithPasskey(ctx, alice, proof, 0, OpenAll); code(err) != CodePasskeyFailed {
		t.Fatalf("enrolment ceremony as unlock: %v", err)
	}
	// … and an approval ceremony is not one either (nor the other way round).
	ap := e.proofFor(t, alice, vaultBinding(vaultUnlock, ""), a)
	if _, err := e.g.ActivateWithPasskey(ctx, alice, &VaultProof{Pending: ap.Pending, Response: ap.Response, PRF: a.PRF(t, mustOptions(t, begin))}, 0, OpenAll); code(err) != CodePasskeyFailed {
		t.Fatalf("approval ceremony as unlock: %v", err)
	}
	svc, err := e.g.passkeyService()
	if err != nil {
		t.Fatal(err)
	}
	vp := vaultProof(t, alice, a, begin)
	if _, err := svc.FinishApproval(alice.OID, vaultBinding(vaultUnlock, ""), vp.Pending, vp.Response, e.clock.now()); err == nil {
		t.Fatal("a vault ceremony passed as an approval")
	}
	if e.active(t, alice) {
		t.Fatal("alice was activated by a refused ceremony")
	}

	// Another gate key (the file moved to another VM): the entry does not open.
	e.g.SetLocalVault(e.store, local.NewGateKey())
	if _, err := e.unlock(t, alice, a); code(err) != CodePasskeyFailed {
		t.Fatalf("another gate key: %v", err)
	}
	for _, ev := range e.rec.all() {
		for _, secret := range []string{a.PRF(t, mustOptions(t, begin)), "SECRET-TOKEN"} {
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
	if err != nil || len(people) != 2 {
		t.Fatalf("people: %+v %v", people, err)
	}

	// Removing a passkey drops its enrolment; removing the person locks them.
	if err := e.g.RemovePasskey(ctx, erin, passkeytest.B64(ae2.CredID)); err != nil {
		t.Fatal(err)
	}
	if va := e.g.VaultAccess(erin); len(va.Passkeys) != 1 || !va.CanUnlock {
		t.Fatalf("after removing one passkey: %+v", va)
	}
	if _, err := e.g.RemoveVaultPerson(ctx, erin, erin.OID); code(err) != CodeForbidden {
		t.Fatalf("member removing a person: %v", err)
	}
	if n, err := e.g.RemoveVaultPerson(ctx, boss, erin.OID); err != nil || n != 1 {
		t.Fatalf("remove person: %d %v", n, err)
	}
	if e.active(t, erin) {
		t.Fatal("erin is still active after being removed from the store")
	}
	if _, _, err := e.g.BeginVaultUnlock(ctx, erin); code(err) != CodeForbidden {
		t.Fatalf("unlock after removal: %v", err)
	}
	if _, err := e.g.Passkeys(erin); err != nil {
		t.Fatal(err)
	}
}

func TestLocalVaultOnlyWithLocalBackend(t *testing.T) {
	e := newPasskeyEnv(t, "")
	ctx := context.Background()
	if e.g.VaultBackend() != config.VaultPassbolt || e.g.VaultAccess(alice).Local {
		t.Fatal("the default backend is Passbolt")
	}
	if _, _, err := e.g.BeginVaultUnlock(ctx, alice); code(err) != CodeBadRequest {
		t.Fatalf("begin: %v", err)
	}
	if _, err := e.g.ActivateWithPasskey(ctx, alice, &VaultProof{}, 0, OpenAll); code(err) != CodeBadRequest {
		t.Fatalf("activate: %v", err)
	}
	if _, _, err := e.g.BeginVaultEnroll(ctx, alice); code(err) != CodeBadRequest {
		t.Fatalf("enroll: %v", err)
	}
}

// The first access: the first administrator who enrols a passkey gets the
// store with that ceremony; a member does not, and it happens once.
func TestLocalVaultFirstAccess(t *testing.T) {
	e := newLocalVaultEnvWith(t, true)
	ctx := context.Background()
	boss := access.Principal{OID: "oid-boss", Name: "Boss", Roles: []string{access.RoleAdmin, "agent-gate-scope-ops"}}
	boss2 := access.Principal{OID: "oid-boss2", Name: "Boss Two", Roles: []string{access.RoleAdmin}}
	aa, ab, ab2, ac := passkeytest.New(t, true), passkeytest.New(t, true), passkeytest.New(t, true), passkeytest.New(t, true)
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

	if va := e.g.VaultAccess(alice); !va.Unclaimed || va.First {
		t.Fatalf("member before the first access: %+v", va)
	}
	if va := e.g.VaultAccess(boss); !va.Unclaimed || !va.First {
		t.Fatalf("administrator before the first access: %+v", va)
	}
	// A member who enrols first only waits.
	if res := enroll(alice, aa); res.First || res.Already {
		t.Fatalf("member enrolment: %+v", res)
	}
	if va := e.g.VaultAccess(alice); va.CanUnlock || !va.Waiting || !va.Unclaimed {
		t.Fatalf("member after enrolment: %+v", va)
	}
	// The administrator gets the store with the enrolment.
	if res := enroll(boss, ab); !res.First || res.Already {
		t.Fatalf("administrator enrolment: %+v", res)
	}
	if va := e.g.VaultAccess(boss); !va.CanUnlock || va.Waiting || va.Unclaimed || va.First {
		t.Fatalf("administrator after the first access: %+v", va)
	}
	if n, err := e.unlock(t, boss, ab); err != nil || n == 0 {
		t.Fatalf("unlock after the first access: %d %v", n, err)
	}
	var first []audit.Event
	for _, ev := range e.rec.ofType(audit.TypeVault) {
		if ev.Code == "granted" {
			first = append(first, ev)
		}
	}
	if len(first) != 1 || !strings.Contains(first[0].Message, "first access") || first[0].Principal != boss.OID {
		t.Fatalf("audit of the first access: %+v", first)
	}
	// Once only: neither another administrator nor the same one's second
	// passkey gets it that way.
	if res := enroll(boss2, ac); res.First {
		t.Fatalf("second administrator: %+v", res)
	}
	e.register(t, boss, ab2, "phone")
	if res := enroll(boss, ab2); res.First {
		t.Fatalf("second passkey of the first administrator: %+v", res)
	}
	if _, _, err := e.g.BeginVaultUnlock(ctx, boss2); code(err) != CodeForbidden {
		t.Fatalf("second administrator unlock: %v", err)
	}
	// From here on people grant: the first administrator to the member.
	opts, pend, err := e.g.BeginVaultGrant(ctx, boss, alice.OID)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := e.g.FinishVaultGrant(ctx, boss, alice.OID, &VaultProof{Pending: pend, Response: ab.Assert(t, opts, []byte(boss.OID), passkeytest.Tweak{}), PRF: ab.PRF(t, opts)}); err != nil || n != 1 {
		t.Fatalf("grant to the member: %d %v", n, err)
	}
	if n, err := e.unlock(t, alice, aa); err != nil || n == 0 {
		t.Fatalf("member unlock: %d %v", n, err)
	}
}

// An administrator whose passkey was enrolled before (waiting) takes the
// first access by running the enrolment again with it.
func TestLocalVaultFirstAccessWaitingPasskey(t *testing.T) {
	e := newLocalVaultEnvWith(t, true)
	ctx := context.Background()
	a := passkeytest.New(t, true)
	e.register(t, alice, a, "alice")
	e.enroll(t, alice, a)
	promoted := alice
	promoted.Roles = append([]string{access.RoleAdmin}, alice.Roles...)
	res, err := e.g.FinishVaultEnroll(ctx, promoted, vaultProof(t, promoted, a, func() ([]byte, []byte, error) { return e.g.BeginVaultEnroll(ctx, promoted) }))
	if err != nil || !res.Already || !res.First {
		t.Fatalf("enrolment again as an administrator: %+v %v", res, err)
	}
	if n, err := e.unlock(t, promoted, a); err != nil || n == 0 {
		t.Fatalf("unlock: %d %v", n, err)
	}
}
