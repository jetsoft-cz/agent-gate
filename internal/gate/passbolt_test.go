package gate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
	"github.com/jetsoft-cz/agent-gate/internal/vault/passbolttest"
)

// pbEnv is lvEnv with Passbolt as an additional source behind the passkey
// (0006 §5.5): the folder holds token:cam and ssh:box; the store holds
// token:api and – unless the test removes it – the Passbolt account key.
type pbEnv struct {
	*lvEnv
	pb *passbolttest.Server
}

func newPassboltEnv(t *testing.T) *pbEnv {
	t.Helper()
	e := &pbEnv{lvEnv: newLocalVaultEnv(t), pb: passbolttest.New(t, true)}
	e.pb.SetResources(
		passbolttest.Resource{Name: "token:cam", Secret: "PB-CAM", Username: "viewer", URI: "https://cam.example"},
		passbolttest.Resource{Name: "ssh:box", Secret: "PB-SSH-KEY"},
	)
	e.g.SetPassbolt(&vault.Passbolt{URL: e.pb.URL, FolderID: passbolttest.FolderID})
	e.putAccountKey(t)
	return e
}

func (e *pbEnv) putAccountKey(t *testing.T) {
	t.Helper()
	info, err := e.store.Info()
	if err != nil {
		t.Fatal(err)
	}
	b, err := local.Seal(info.StoreKey, []local.Plain{{Name: vault.PassboltRecord, Secret: e.pb.AccountKeyJSON(t)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.store.Import(b, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// unlockOTP is root's unlock with the passkey and otp.
func (e *pbEnv) unlockOTP(t *testing.T, otp string) (int, error) {
	t.Helper()
	ctx := context.Background()
	proof := vaultProof(t, root, e.rootKey, func() ([]byte, []byte, error) { return e.g.BeginVaultUnlock(ctx, root) })
	return e.g.ActivateWithPasskey(ctx, root, proof, otp, 0, OpenAll)
}

func (e *pbEnv) failures() int {
	e.g.guard.mu.Lock()
	defer e.g.guard.mu.Unlock()
	if pc := e.g.guard.persons[root.OID]; pc != nil {
		return len(pc.failures)
	}
	return 0
}

// The passkey opens the store, the account key in it and an OTP open the
// Passbolt folder; the credentials of both sources are served together with
// their own bindings, and the account key is never one of them.
func TestPassboltBehindPasskey(t *testing.T) {
	e := newPassboltEnv(t)
	if va := e.g.VaultAccess(root); !va.Passbolt || va.PassboltKeyMissing || !va.CanUnlock {
		t.Fatalf("vault access %+v", va)
	}

	n, err := e.unlockOTP(t, passbolttest.TOTP)
	if err != nil || n != 3 {
		t.Fatalf("unlock: %d %v", n, err)
	}
	if !e.active(t, root) {
		t.Fatal("not active")
	}
	if b, m, err := e.g.vault.GetWithMeta(root.OID, time.Hour, vault.KindToken, "cam"); err != nil || string(b) != "PB-CAM" || m.Username != "viewer" || m.URI != "https://cam.example" {
		t.Fatalf("Passbolt credential: %q %+v %v", b, m, err)
	}
	if b, err := e.g.vault.Get(root.OID, time.Hour, vault.KindToken, "api"); err != nil || string(b) != "SECRET-TOKEN" {
		t.Fatalf("store credential: %q %v", b, err)
	}
	if _, err := e.g.vault.Get(root.OID, time.Hour, vault.KindPassbolt, "account"); err == nil {
		t.Fatal("the account key is a credential")
	}
	for _, v := range e.g.vault.Values() {
		if strings.Contains(string(v), "PGP PRIVATE KEY") || strings.Contains(string(v), "passphrase") {
			t.Fatal("the account key is among the masked values")
		}
	}
	if logins, verifies, logouts := e.pb.Counts(); logins != 1 || verifies != 1 || logouts != 1 {
		t.Fatalf("Passbolt: %d logins, %d verifications, %d logouts", logins, verifies, logouts)
	}
	var detail bool
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypeActivate && strings.Contains(ev.Message, "OTP of the Passbolt account") && strings.Contains(ev.Message, "3 credentials") {
			detail = true
		}
		for _, s := range []string{"PB-CAM", "PB-SSH-KEY", "SECRET-TOKEN", "PGP PRIVATE", passbolttest.TOTP} {
			if strings.Contains(ev.Message, s) {
				t.Fatalf("%q in the audit: %+v", s, ev)
			}
		}
	}
	if !detail {
		t.Fatalf("activation not audited with its factors: %+v", e.rec.all())
	}

	// Lock and expiry wipe the credentials of both sources.
	if err := e.g.Lock(context.Background(), root); err != nil || e.g.vault.Loaded() {
		t.Fatalf("after Lock: loaded %t %v", e.g.vault.Loaded(), err)
	}
	if _, err := e.unlockOTP(t, passbolttest.TOTP); err != nil {
		t.Fatal(err)
	}
	e.clock.add(5 * time.Hour)
	if e.g.vault.Loaded() || e.active(t, root) {
		t.Fatal("credentials stayed after the activation ended")
	}
}

// A wrong OTP is a guess the OTP guard counts; it leaves nothing opened –
// no activation, no credentials of either source – and an activation that
// was live before stays as it was.
func TestPassboltWrongOTP(t *testing.T) {
	e := newPassboltEnv(t)
	if _, err := e.unlockOTP(t, "654321"); code(err) != CodeOTPRejected {
		t.Fatalf("wrong OTP: %v", err)
	}
	if e.active(t, root) || e.g.vault.Loaded() || e.failures() != 1 {
		t.Fatalf("after a wrong OTP: active %t, loaded %t, failures %d", e.active(t, root), e.g.vault.Loaded(), e.failures())
	}
	// A malformed OTP is refused before the passkey and Passbolt, not counted.
	logins, _, _ := e.pb.Counts()
	if _, err := e.unlockOTP(t, "12"); code(err) != CodeBadRequest || e.failures() != 1 {
		t.Fatalf("malformed OTP: %v, failures %d", err, e.failures())
	}
	if l, _, _ := e.pb.Counts(); l != logins {
		t.Fatal("a malformed OTP reached Passbolt")
	}

	if _, err := e.unlockOTP(t, passbolttest.TOTP); err != nil {
		t.Fatal(err)
	}
	_, _, until := e.g.vault.Status(root.OID)
	e.clock.add(time.Minute)
	if _, err := e.unlockOTP(t, "654321"); code(err) != CodeOTPRejected {
		t.Fatalf("wrong OTP while active: %v", err)
	}
	if ok, _, u := e.g.vault.Status(root.OID); !ok || !u.Equal(until) || !e.g.vault.Loaded() {
		t.Fatal("a wrong OTP changed the live activation")
	}

	// The person's limit: after 5 rejected OTPs even a valid passkey and the
	// right OTP are refused, before Passbolt is asked.
	for e.failures() < otpPersonMax {
		if _, err := e.unlockOTP(t, "654321"); code(err) != CodeOTPRejected && code(err) != CodeRateLimited {
			t.Fatal(err)
		}
	}
	logins, _, _ = e.pb.Counts()
	if _, err := e.unlockOTP(t, passbolttest.TOTP); code(err) != CodeRateLimited {
		t.Fatalf("after the limit: %v", err)
	}
	if l, _, _ := e.pb.Counts(); l != logins {
		t.Fatal("Passbolt was asked while the person is locked out")
	}
}

// Passbolt configured, but the store lacks the account key: unlocking is
// refused before the passkey gesture with what to do, and the UI is told.
func TestPassboltKeyMissing(t *testing.T) {
	e := newPassboltEnv(t)
	if err := e.store.RemoveRecord(vault.PassboltRecord); err != nil {
		t.Fatal(err)
	}
	if va := e.g.VaultAccess(root); !va.PassboltKeyMissing {
		t.Fatalf("vault access %+v", va)
	}
	_, _, err := e.g.BeginVaultUnlock(context.Background(), root)
	if code(err) != CodeUnavailable || !strings.Contains(err.Error(), "agent-gate secrets passbolt-key") {
		t.Fatalf("begin without the account key: %v", err)
	}
	// Removed between the begin and the finish: the activation fails the same
	// way and Passbolt is never asked.
	e.putAccountKey(t)
	ctx := context.Background()
	proof := vaultProof(t, root, e.rootKey, func() ([]byte, []byte, error) { return e.g.BeginVaultUnlock(ctx, root) })
	if err := e.store.RemoveRecord(vault.PassboltRecord); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.ActivateWithPasskey(ctx, root, proof, passbolttest.TOTP, 0, OpenAll); code(err) != CodeUnavailable || !strings.Contains(err.Error(), "passbolt-key") {
		t.Fatalf("finish without the account key: %v", err)
	}
	if logins, verifies, _ := e.pb.Counts(); logins != 0 || verifies != 0 || e.active(t, root) || e.failures() != 0 {
		t.Fatal("Passbolt was asked, or something opened")
	}
}

// A credential name in both sources refuses the activation and names it.
func TestPassboltNameClash(t *testing.T) {
	e := newPassboltEnv(t)
	e.pb.SetResources(passbolttest.Resource{Name: "token:api", Secret: "PB-API"}, passbolttest.Resource{Name: "wg:humans", Secret: "x"})
	_, err := e.unlockOTP(t, passbolttest.TOTP)
	if code(err) != CodeUnavailable || !strings.Contains(err.Error(), "token:api") || strings.Contains(err.Error(), "wg:humans") || strings.Contains(err.Error(), "PB-API") {
		t.Fatalf("clash: %v", err)
	}
	if e.active(t, root) || e.g.vault.Loaded() || e.failures() != 0 {
		t.Fatal("a clash opened something, or was counted as a guess")
	}
}

// Without [passbolt] an account key left in the store is not used and not
// loaded: the passkey alone unlocks, no OTP is asked.
func TestPasskeyOnlyIgnoresAccountKey(t *testing.T) {
	e := newPassboltEnv(t)
	e.g.lv.passbolt = nil
	if va := e.g.VaultAccess(root); va.Passbolt || va.PassboltKeyMissing {
		t.Fatalf("vault access %+v", va)
	}
	n, err := e.unlock(t, root, e.rootKey)
	if err != nil || n != 1 {
		t.Fatalf("unlock: %d %v", n, err)
	}
	for _, v := range e.g.vault.Values() {
		if strings.Contains(string(v), "PGP PRIVATE KEY") {
			t.Fatal("the account key was loaded")
		}
	}
	if logins, _, _ := e.pb.Counts(); logins != 0 {
		t.Fatal("Passbolt was asked")
	}
}
