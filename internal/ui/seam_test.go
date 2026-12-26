package ui

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// seamGate is the gate of the UI tests. A gate built without its secret
// store (gatetest – only tests build one) cannot be unlocked with a passkey;
// for it the seam stands in for the passkey step: UNLOCK is offered as on a
// gate with Passbolt behind the passkey, any ceremony response is taken, and
// the activation goes to the gate's OTP test seam (gate.ActivateWith) with
// the OTP of the form – so the UI's activation route, its messages and the
// gate's OTP limits are exercised for real. A gate with its store
// (vaultSetup) is passed through untouched.
type seamGate struct{ *gate.Gate }

func (s seamGate) seam(p access.Principal) bool { return !s.Gate.VaultAccess(p).Local }

func (s seamGate) VaultAccess(p access.Principal) gate.VaultAccess {
	if !s.seam(p) {
		return s.Gate.VaultAccess(p)
	}
	return gate.VaultAccess{Local: true, Passbolt: true, CanUnlock: access.MaySignIn(p), Passkeys: map[string]string{}}
}

func (s seamGate) BeginVaultUnlock(ctx context.Context, p access.Principal, l gate.Level, storeOnly bool) ([]byte, []byte, error) {
	if !s.seam(p) {
		return s.Gate.BeginVaultUnlock(ctx, p, l, storeOnly)
	}
	return []byte(`{"publicKey":{}}`), []byte("seam"), nil
}

func (s seamGate) ActivateWithPasskey(ctx context.Context, p access.Principal, proof *gate.VaultProof, otp string, ttl time.Duration, o gate.Opening, l gate.Level, storeOnly bool) (int, error) {
	if !s.seam(p) {
		return s.Gate.ActivateWithPasskey(ctx, p, proof, otp, ttl, o, l, storeOnly)
	}
	return s.Gate.ActivateLevel(ctx, p, otp, ttl, o, l)
}

// unlock runs UNLOCK in the browser: the passkey step (begin, then the
// finish with a ceremony response the seam takes) and the form's fields
// (otp, ttl, open, level – read + write unless given).
func (b *browser) unlock(t *testing.T, form url.Values) *http.Response {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if form.Get("level") == "" {
		form.Set("level", "rw") // the form's READ + WRITE button
	}
	// the level goes with the begin too: the ceremony is bound to it
	if resp, body := b.do(t, "POST", "/activate/begin", b.form("level", form.Get("level")), nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("unlock begin: %d %s", resp.StatusCode, body)
	}
	form.Set("response", "{}")
	form.Set("prf", "seam")
	return b.action(t, "/activate/passkey", form)
}
