package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// vaultSetup is a gate that keeps its secrets in its own store (token:api in
// it, nobody enrolled).
func vaultSetup(t *testing.T) (*env, *local.Store, []byte) { return vaultSetupWith(t, false) }

// vaultSetupWith: first = the store offers the first access to this gate's
// first administrator.
func vaultSetupWith(t *testing.T, first bool) (*env, *local.Store, []byte) {
	t.Helper()
	e := setup(t)
	dir := t.TempDir()
	e.Gate.SetPasskeyStateDir(dir)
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
	b, err := local.Seal(info.StoreKey, []local.Plain{{Name: "token:api", Secret: []byte(gatetest.Secret)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Import(b, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.Gate.SetLocalVault(store, gateKey)
	return e, store, recovery
}

// ceremony runs a vault ceremony in the browser: begin, the authenticator,
// finish. It returns the begin response (status, body) and, if begin
// succeeded, the page the finish redirects to.
func (b *browser) ceremony(t *testing.T, a *passkeytest.Authenticator, u entratest.User, begin, finish string, extra ...string) (int, string, string) {
	t.Helper()
	resp, opts := b.do(t, "POST", begin, b.form(extra...), nil)
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, opts, ""
	}
	kv := append([]string{"response", string(a.Assert(t, []byte(opts), []byte(u.OID), passkeytest.Tweak{})), "prf", a.PRF(t, []byte(opts))}, extra...)
	resp, _ = b.do(t, "POST", finish, b.form(kv...), nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("%s: %d", finish, resp.StatusCode)
	}
	_, page := b.get(t, resp.Header.Get("Location")[len(Prefix):])
	return http.StatusOK, opts, page
}

func TestVaultUnlockInUI(t *testing.T) {
	e, store, recovery := vaultSetup(t)
	a := passkeytest.New(t, true)
	b := e.signedIn(t, alice)
	rec := b.recorded()

	// No OTP form on this gate, and the OTP route opens nothing.
	_, page := b.get(t, "/")
	if strings.Contains(page, `name="otp"`) || strings.Contains(page, "Passbolt") || !strings.Contains(page, "unlocked with a passkey") {
		t.Fatalf("dashboard without an enrolled passkey: %s", page)
	}
	b.action(t, "/activate", url.Values{"otp": {gatetest.OTP}})
	if _, page := b.get(t, "/"); !strings.Contains(page, "refused") || strings.Contains(page, "active until") {
		t.Fatalf("OTP activation on a passkey gate: %s", page)
	}

	b.registerPasskey(t, alice, a, "Laptop")
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "not enrolled") || !strings.Contains(page, `data-begin="/admin/passkeys/vault/enroll/begin"`) {
		t.Fatalf("passkeys page before enrolment: %s", page)
	}
	if code, _, page := b.ceremony(t, a, alice, "/passkeys/vault/enroll/begin", "/passkeys/vault/enroll"); code != 200 ||
		!strings.Contains(page, "passkey enrolled for unlocking") || !strings.Contains(page, "waiting for a grant") {
		t.Fatalf("enrolment: %d %s", code, page)
	}
	if _, page := b.get(t, "/"); !strings.Contains(page, "waits for an administrator") || strings.Contains(page, "data-passkey-unlock") {
		t.Fatalf("dashboard while waiting: %s", page)
	}
	if code, body, _ := b.ceremony(t, a, alice, "/activate/begin", "/activate/passkey"); code != http.StatusForbidden {
		t.Fatalf("unlock begin before the grant: %d %s", code, body)
	}

	if _, err := store.GrantWithRecovery(recovery, alice.OID, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, page = b.get(t, "/")
	if !strings.Contains(page, `data-begin="/admin/activate/begin"`) || !strings.Contains(page, `data-open="none"`) || !strings.Contains(page, `name="prf"`) {
		t.Fatalf("dashboard with a granted passkey: %s", page)
	}

	// A finish without a begin, and a finish of another ceremony, open nothing.
	b.action(t, "/activate/passkey", url.Values{"response": {"{}"}, "prf": {"x"}})
	if _, page := b.get(t, "/"); !strings.Contains(page, "no unlock in progress") {
		t.Fatalf("finish without begin: %s", page)
	}
	if resp, _ := b.do(t, "POST", "/passkeys/vault/enroll/begin", b.form(), nil); resp.StatusCode != 200 {
		t.Fatal("enroll begin")
	}
	b.action(t, "/activate/passkey", url.Values{"response": {"{}"}, "prf": {"x"}})
	if _, page := b.get(t, "/"); !strings.Contains(page, "no unlock in progress") || b.session(t).vault != nil {
		t.Fatalf("finish of another ceremony: %s", page)
	}

	code, opts, page := b.ceremony(t, a, alice, "/activate/begin", "/activate/passkey", "open", "none")
	if code != 200 || !strings.Contains(page, "every target is closed") || !strings.Contains(page, "active until") {
		t.Fatalf("unlock: %d %s", code, page)
	}
	if b.session(t).vault != nil {
		t.Fatal("the ceremony stayed in the session")
	}
	// The pending blob never left the server; the key material is in no page.
	if prf := a.PRF(t, []byte(opts)); strings.Contains(page, prf) {
		t.Fatal("the PRF output is in a page")
	}
	if strings.Contains(opts, "pending") || rec.contains([]byte(gatetest.Secret)) {
		t.Fatal("pending state or a secret reached the browser")
	}

	// Administrators see who can unlock; members do not, and cannot remove.
	if _, page := b.get(t, "/passkeys"); strings.Contains(page, "who can unlock") || !strings.Contains(page, ">unlocks<") {
		t.Fatalf("member's passkeys page: %s", page)
	}
	if resp := b.action(t, "/passkeys/vault/remove", url.Values{"oid": {alice.OID}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member removing a person: %d", resp.StatusCode)
	}
	ab := e.signedIn(t, admin)
	if _, page := ab.get(t, "/passkeys"); !strings.Contains(page, "who can unlock") || !strings.Contains(page, alice.OID) {
		t.Fatalf("admin's passkeys page: %s", page)
	}
	if resp := ab.action(t, "/passkeys/vault/remove", url.Values{"oid": {alice.OID}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin removing a person: %d", resp.StatusCode)
	}
	if _, page := b.get(t, "/"); strings.Contains(page, "active until") {
		t.Fatalf("alice is still active after removal: %s", page)
	}
}

// The first access in the UI: a member who enrols first waits; the first
// administrator who enrols gets the store with that ceremony and can unlock
// and grant.
func TestVaultFirstAccessInUI(t *testing.T) {
	e, _, _ := vaultSetupWith(t, true)
	am, aa := passkeytest.New(t, true), passkeytest.New(t, true)

	m := e.signedIn(t, alice)
	m.registerPasskey(t, alice, am, "Laptop")
	if _, page := m.get(t, "/passkeys"); !strings.Contains(page, "An administrator has to enrol a passkey first") || strings.Contains(page, "take the secret store") {
		t.Fatalf("member's passkeys page before the first access: %s", page)
	}
	if code, _, page := m.ceremony(t, am, alice, "/passkeys/vault/enroll/begin", "/passkeys/vault/enroll"); code != 200 ||
		!strings.Contains(page, "passkey enrolled for unlocking") || !strings.Contains(page, "waiting for a grant") {
		t.Fatalf("member enrolment: %d %s", code, page)
	}

	b := e.signedIn(t, admin)
	if _, page := b.get(t, "/"); !strings.Contains(page, "nobody holds its secret store yet") {
		t.Fatalf("administrator's dashboard before the first access: %s", page)
	}
	b.registerPasskey(t, admin, aa, "Admin laptop")
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "Enrol a passkey and take the secret store") {
		t.Fatalf("administrator's passkeys page before the first access: %s", page)
	}
	code, _, page := b.ceremony(t, aa, admin, "/passkeys/vault/enroll/begin", "/passkeys/vault/enroll")
	if code != 200 || !strings.Contains(page, "you are its first administrator") || strings.Contains(page, "take the secret store") ||
		strings.Contains(page, "Nobody holds the secret store yet") {
		t.Fatalf("first access: %d %s", code, page)
	}
	if _, page := b.get(t, "/"); !strings.Contains(page, `data-begin="/admin/activate/begin"`) {
		t.Fatalf("administrator's dashboard after the first access: %s", page)
	}
	// The administrator grants the member's waiting passkey.
	if code, body, page := b.ceremony(t, aa, admin, "/passkeys/vault/grant/begin", "/passkeys/vault/grant", "oid", alice.OID); code != 200 ||
		!strings.Contains(page, "secret store granted to 1 passkey") {
		t.Fatalf("grant: %d %s %s", code, body, page)
	}
	if _, page := m.get(t, "/"); !strings.Contains(page, `data-begin="/admin/activate/begin"`) {
		t.Fatalf("member's dashboard after the grant: %s", page)
	}
}
