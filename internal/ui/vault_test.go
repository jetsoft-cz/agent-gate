package ui

import (
	"crypto/rand"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// vaultSetup is a gate that keeps its secrets in its own store (token:api in
// it, created by a creator who is not part of the test; nobody else
// enrolled). It returns the store's recovery key.
func vaultSetup(t *testing.T) (*env, *local.Store, []byte) {
	t.Helper()
	e, store := vaultSetupEmpty(t)
	cred, prf, salt := make([]byte, 16), make([]byte, local.KeySize), make([]byte, local.KeySize)
	for _, b := range [][]byte{cred, prf, salt} {
		rand.Read(b)
	}
	recovery, err := store.Create("oid-creator", cred, prf, salt, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(local.Entry{Name: "token:api", Secret: []byte(gatetest.Secret)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return e, store, recovery
}

// vaultSetupEmpty is vaultSetup before the store exists.
func vaultSetupEmpty(t *testing.T) (*env, *local.Store) {
	t.Helper()
	e := setup(t)
	dir := t.TempDir()
	e.Gate.SetPasskeyStateDir(dir)
	store := local.Open(dir)
	e.Gate.SetLocalVault(store)
	return e, store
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

	// No OTP step on this gate (no Passbolt), and nothing opens without an
	// enrolled passkey: the ceremony is not even offered.
	_, page := b.get(t, "/")
	if strings.Contains(page, `name="otp"`) || strings.Contains(page, "Passbolt") || !strings.Contains(page, "unlocked with a passkey") {
		t.Fatalf("dashboard without an enrolled passkey: %s", page)
	}
	if resp, body := b.do(t, "POST", "/activate/begin", b.form(), nil); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "enrol") {
		t.Fatalf("unlock without an enrolled passkey: %d %s", resp.StatusCode, body)
	}
	if resp := b.action(t, "/activate/passkey", url.Values{"otp": {gatetest.OTP}, "response": {"{}"}, "prf": {"x"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("finish without a ceremony: %d", resp.StatusCode)
	}
	if _, page := b.get(t, "/"); strings.Contains(page, "active until") {
		t.Fatalf("activation without a passkey: %s", page)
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
	if !strings.Contains(page, `data-begin="/admin/activate/begin"`) || !strings.Contains(page, `name="closed"`) || !strings.Contains(page, `name="prf"`) {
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
	// without a gesture (a signed-in session alone) nothing is removed
	if resp := ab.action(t, "/passkeys/vault/remove", url.Values{"oid": {alice.OID}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin removing a person: %d", resp.StatusCode)
	}
	if _, page := b.get(t, "/"); !strings.Contains(page, "active until") {
		t.Fatal("removed without a gesture")
	}
	// the administrator's own passkey that holds the store
	aa := passkeytest.New(t, false)
	ab.registerPasskey(t, admin, aa, "Admin")
	if code, _, page := ab.ceremony(t, aa, admin, "/passkeys/vault/enroll/begin", "/passkeys/vault/enroll"); code != 200 {
		t.Fatalf("admin enrolment: %d %s", code, page)
	}
	if _, err := store.GrantWithRecovery(recovery, admin.OID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, page := ab.get(t, "/passkeys"); !strings.Contains(page, `data-begin="/admin/passkeys/vault/remove/begin"`) {
		t.Fatalf("remove without the gesture button: %s", page)
	}
	if resp := ab.action(t, "/passkeys/vault/remove", ab.gestureForm(t, aa, admin, "/passkeys/vault/remove/begin", "oid", alice.OID)); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("admin removing a person: %d", resp.StatusCode)
	}
	if _, page := b.get(t, "/"); strings.Contains(page, "active until") {
		t.Fatalf("alice is still active after removal: %s", page)
	}
}

// Creation in the UI (0006 §5.2): before the store exists a member cannot
// enrol; the first administrator's enrolment creates it and the response
// shows the recovery key – once: not after a reload, not on any other page.
func TestVaultCreationInUI(t *testing.T) {
	e, store := vaultSetupEmpty(t)
	am, aa := passkeytest.New(t, true), passkeytest.New(t, true)

	m := e.signedIn(t, alice)
	m.registerPasskey(t, alice, am, "Laptop")
	if _, page := m.get(t, "/passkeys"); !strings.Contains(page, "An administrator creates it by enrolling the first passkey") ||
		strings.Contains(page, `data-begin="/admin/passkeys/vault/enroll/begin"`) {
		t.Fatalf("member's passkeys page before the store exists: %s", page)
	}
	if _, page := m.get(t, "/"); !strings.Contains(page, "does not exist yet: an administrator creates it first") {
		t.Fatalf("member's dashboard before the store exists: %s", page)
	}
	if code, body, _ := m.ceremony(t, am, alice, "/passkeys/vault/enroll/begin", "/passkeys/vault/enroll"); code != http.StatusForbidden ||
		!strings.Contains(body, "administrator creates it") {
		t.Fatalf("member enrolment before the store: %d %s", code, body)
	}

	b := e.signedIn(t, admin)
	if _, page := b.get(t, "/"); !strings.Contains(page, "that creates the store") {
		t.Fatalf("administrator's dashboard before the store exists: %s", page)
	}
	b.registerPasskey(t, admin, aa, "Admin laptop")
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "Enrol a passkey and create the secret store") || !strings.Contains(page, "recovery key, once") {
		t.Fatalf("administrator's passkeys page before the store exists: %s", page)
	}
	// Confirming before anything was shown confirms nothing.
	b.action(t, "/passkeys/vault/recovery", url.Values{"stored": {"yes"}})
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "nothing to confirm") {
		t.Fatalf("confirmation without a key shown: %s", page)
	}

	resp, opts := b.do(t, "POST", "/passkeys/vault/enroll/begin", b.form(), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("begin: %d %s", resp.StatusCode, opts)
	}
	finish := b.form("response", string(aa.Assert(t, []byte(opts), []byte(admin.OID), passkeytest.Tweak{})), "prf", aa.PRF(t, []byte(opts)))
	resp, page := b.do(t, "POST", "/passkeys/vault/enroll", finish, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "shown only once") || !strings.Contains(page, `name="stored"`) ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("creation: %d %s", resp.StatusCode, page)
	}
	m1 := regexp.MustCompile(`AGENT-GATE-RECOVERY-1-[A-Za-z0-9_-]+`).FindString(page)
	if m1 == "" {
		t.Fatalf("no recovery key in the page: %s", page)
	}
	recovery, err := local.ParseRecoveryKey(m1)
	if err != nil {
		t.Fatal(err)
	}
	// A reload repeats the POST: the ceremony is gone, the key is not shown.
	resp, page = b.do(t, "POST", "/passkeys/vault/enroll", finish, nil)
	if resp.StatusCode != http.StatusSeeOther || strings.Contains(page, m1) {
		t.Fatalf("reload of the creation: %d %s", resp.StatusCode, page)
	}
	for _, p := range []string{"/passkeys", "/", "/history"} {
		if _, page := b.get(t, p); strings.Contains(page, m1) {
			t.Fatalf("the recovery key is on %s again", p)
		}
	}
	if e.events.contains(m1) {
		t.Fatal("the recovery key is in the audit log")
	}
	// The confirmation needs the box ticked; then it is audited, once.
	b.action(t, "/passkeys/vault/recovery", nil)
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "cannot be shown again") {
		t.Fatalf("confirmation without the box: %s", page)
	}
	b.action(t, "/passkeys/vault/recovery", url.Values{"stored": {"yes"}})
	if _, page := b.get(t, "/passkeys"); !strings.Contains(page, "secret store created") || strings.Contains(page, "create the secret store") {
		t.Fatalf("after the confirmation: %s", page)
	}
	if !e.events.contains("confirmed storing its recovery key") || !e.events.contains("secret store created by the first administrator") {
		t.Fatal("the creation and the confirmation are not audited")
	}
	if _, page := b.get(t, "/"); !strings.Contains(page, `data-begin="/admin/activate/begin"`) {
		t.Fatalf("administrator's dashboard after the creation: %s", page)
	}

	// Now the member enrols; the recovery key from the page opens the store.
	if code, _, page := m.ceremony(t, am, alice, "/passkeys/vault/enroll/begin", "/passkeys/vault/enroll"); code != 200 ||
		!strings.Contains(page, "passkey enrolled for unlocking") {
		t.Fatalf("member enrolment: %d %s", code, page)
	}
	if n, err := store.GrantWithRecovery(recovery, alice.OID, time.Now()); err != nil || n != 1 {
		t.Fatalf("recovery grant: %d %v", n, err)
	}
	if _, page := m.get(t, "/"); !strings.Contains(page, `data-begin="/admin/activate/begin"`) {
		t.Fatalf("member's dashboard after the grant: %s", page)
	}
}

// contains reports whether any recorded audit message contains s.
func (m *memEvents) contains(s string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.events {
		if strings.Contains(e.Message, s) {
			return true
		}
	}
	return false
}

// Passbolt behind the passkey (0006 §5.5): the unlock form has the OTP step,
// hidden and disabled until the passkey gesture is done (ui.js); without
// Passbolt it has none. A missing account key is told before any gesture –
// to administrators with the command that adds it. The OTP of the form goes
// with the passkey response to one activation.
func TestPassboltUnlockStepInUI(t *testing.T) {
	f := newFixtureUI()
	member, admin := f.client(t, &fixMember), f.client(t, &fixAdmin)
	card := func(c *fixtureClient) string {
		_, page := c.get(t, path("/"))
		i := strings.Index(page, `<section class="card access`)
		if i < 0 {
			t.Fatalf("no access card: %s", page)
		}
		page = page[i:]
		return page[:strings.Index(page, "</section>")]
	}

	f.gate.set(fixtureState{Forward: "up", Locked: true})
	c := card(member)
	for _, want := range []string{`id="pk-unlock"`, `data-passkey-unlock`, `<div class="field" data-otp-step hidden>`, `name="otp"`, `autocomplete="one-time-code"`, `data-otp-step hidden disabled>`, `name="store_only" value="1" aria`, "unlock without Passbolt</label>"} {
		if !strings.Contains(c, want) {
			t.Errorf("Passbolt unlock form lacks %q", want)
		}
	}
	if strings.Contains(c, "Unlocking is possible only without Passbolt") {
		t.Error("account key reported missing")
	}

	f.gate.set(fixtureState{Forward: "up", Locked: true, Vault: "granted"})
	if c := card(member); strings.Contains(c, "data-otp-step") || strings.Contains(c, `name="otp"`) || strings.Contains(c, "store_only") || !strings.Contains(c, "data-passkey-unlock") {
		t.Errorf("passkey-only unlock form: %s", c)
	}

	f.gate.set(fixtureState{Forward: "up", Locked: true, Vault: "passbolt-missing"})
	if c := card(member); !strings.Contains(c, "Unlocking is possible only without Passbolt") || !strings.Contains(c, "An administrator has to add it") || strings.Contains(c, "passbolt-key") || !strings.Contains(c, `name="store_only" value="1" checked`) {
		t.Errorf("member, account key missing: %s", c)
	}
	if c := card(admin); !strings.Contains(c, "Settings → Secrets") {
		t.Errorf("administrator, account key missing: %s", c)
	}

	// the OTP travels with the passkey response: the fake rejects "000000"
	f.gate.set(fixtureState{Forward: "up", Locked: true})
	fixtureUnlock(t, f, member, "000000")
	if _, page := member.get(t, path("/")); !strings.Contains(page, "wrong OTP") {
		t.Error("the OTP of the form did not reach the activation")
	}
	fixtureUnlock(t, f, member, "123456")
	if _, page := member.get(t, path("/")); !strings.Contains(page, "activated (") {
		t.Error("activation with the OTP not confirmed")
	}

	// without Passbolt: no OTP goes with the form; the choice made at the
	// begin must come back with the finish
	csrf := sessionCSRF(f, member)
	member.post(t, path("/activate/begin"), url.Values{"csrf": {csrf}, "store_only": {"1"}})
	member.post(t, path("/activate/passkey"), url.Values{"csrf": {csrf}, "store_only": {"1"}, "response": {"{}"}, "prf": {"preview"}})
	if _, page := member.get(t, path("/")); !strings.Contains(page, "read-only, without Passbolt)") {
		t.Error("activation without Passbolt not confirmed")
	}
	member.post(t, path("/activate/begin"), url.Values{"csrf": {csrf}})
	member.post(t, path("/activate/passkey"), url.Values{"csrf": {csrf}, "store_only": {"1"}, "response": {"{}"}, "prf": {"preview"}})
	if _, page := member.get(t, path("/")); !strings.Contains(page, "the choice of Passbolt does") {
		t.Error("a choice swapped after the begin was not refused")
	}
}

// The level is chosen when the unlock begins and binds the ceremony (0007
// §3.1): an agent driving the signed-in browser that swaps the level after
// the person pressed READ ONLY gets nothing unlocked; begun and finished at
// the same level it works; an unknown level is refused at the begin.
func TestVaultUnlockLevelBound(t *testing.T) {
	e, store, recovery := vaultSetup(t)
	pa := access.Principal{OID: alice.OID}
	a := passkeytest.New(t, true)
	b := e.signedIn(t, alice)
	b.registerPasskey(t, alice, a, "Laptop")
	if code, _, _ := b.ceremony(t, a, alice, "/passkeys/vault/enroll/begin", "/passkeys/vault/enroll"); code != 200 {
		t.Fatal("enrolment")
	}
	if _, err := store.GrantWithRecovery(recovery, alice.OID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if resp, body := b.do(t, "POST", "/activate/begin", b.form("level", "admin"), nil); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("begin with an unknown level: %d %s", resp.StatusCode, body)
	}
	finish := func(beginLevel, finishLevel string) string {
		t.Helper()
		var begin []string
		if beginLevel != "" {
			begin = []string{"level", beginLevel}
		}
		resp, opts := b.do(t, "POST", "/activate/begin", b.form(begin...), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("begin: %d %s", resp.StatusCode, opts)
		}
		kv := []string{"response", string(a.Assert(t, []byte(opts), []byte(alice.OID), passkeytest.Tweak{})), "prf", a.PRF(t, []byte(opts))}
		if finishLevel != "" {
			kv = append(kv, "level", finishLevel)
		}
		resp, _ = b.do(t, "POST", "/activate/passkey", b.form(kv...), nil)
		if resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("finish: %d", resp.StatusCode)
		}
		_, page := b.get(t, resp.Header.Get("Location")[len(Prefix):])
		return page
	}
	// begun read-only (with and without the field), finished read + write
	for _, begun := range []string{"ro", ""} {
		page := finish(begun, "rw")
		if !strings.Contains(page, "level differs") || strings.Contains(page, "active until") {
			t.Fatalf("begun %q, finished rw: %s", begun, page)
		}
		if e.Gate.WriteLevel(pa) || e.Gate.ReadOnlyNote(pa) != "" {
			t.Fatal("a ceremony begun read-only unlocked")
		}
	}
	// begun read + write, finished without a level (= read-only): refused too
	if page := finish("rw", ""); !strings.Contains(page, "level differs") {
		t.Fatalf("begun rw, finished without a level: %s", page)
	}
	// the same level at both ends works
	if page := finish("ro", "ro"); !strings.Contains(page, "active until") || !strings.Contains(page, "read-only") {
		t.Fatalf("read-only unlock: %s", page)
	}
	if e.Gate.WriteLevel(pa) {
		t.Fatal("read-only unlock gave read + write")
	}
	if page := finish("rw", "rw"); !strings.Contains(page, "active until") || !e.Gate.WriteLevel(pa) {
		t.Fatalf("read + write unlock: %s", page)
	}
}
