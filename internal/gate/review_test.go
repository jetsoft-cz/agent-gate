package gate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// Findings of the review of the whole of 0006 (docs/enhancements/0006,
// "Review of the whole").

func passkeytestDecode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// plantEntry gives the passkey a an entry in secrets.json as somebody who
// can write the file would: enrolled with a PRF output of their choosing,
// then marked granted with a store key copied from root's entry (they have
// no store key of their own to encrypt).
func plantEntry(t *testing.T, e *polEnv, a *passkeytest.Authenticator, prfB64 string) {
	t.Helper()
	prf, err := passkeytestDecode(prfB64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Enroll(root.OID, a.CredID, prf, e.clock.now()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.sdir, local.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	people := doc["people"].(map[string]any)[root.OID].([]any)
	var granted string
	for _, p := range people {
		if s, ok := p.(map[string]any)["store_key"].(string); ok && s != "" {
			granted = s
		}
	}
	for _, p := range people {
		m := p.(map[string]any)
		if _, ok := m["store_key"]; !ok {
			m["store_key"] = granted
		}
	}
	out, _ := json.MarshalIndent(doc, "", "  ")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A passkey planted in passkeys.json for an administrator (and given an
// entry in secrets.json that looks granted) cannot confirm a policy change,
// even by whoever drives the administrator's signed-in session: the gesture
// must open the store key through the passkey's grant (holder.go).
func TestPlantedPasskeyCannotConfirmPolicyChange(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	planted := passkeytest.New(t, false)
	e.register(t, root, planted, "planted") // what a writer of passkeys.json can add

	c, err := e.item(t, config.KindAllowlist, "x", "[programs]\nuptime = {}\n")()
	if err != nil {
		t.Fatal(err)
	}
	// not offered: it holds nothing
	opts, pend, err := e.g.BeginPolicyChange(ctx, root, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.g.ApplyPolicyChange(ctx, root, adminAddr, c.ID, c.Hash, &PasskeyProof{Pending: pend,
		Response: planted.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: planted.PRF(t, opts)}); code(err) != CodePasskeyFailed {
		t.Fatalf("planted passkey: %v", err)
	}

	// with an entry in secrets.json that claims a grant: offered, but its
	// PRF output opens no store key
	c, err = e.item(t, config.KindAllowlist, "x", "[programs]\nuptime = {}\n")()
	if err != nil {
		t.Fatal(err)
	}
	opts, pend, err = e.g.BeginPolicyChange(ctx, root, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	plantEntry(t, e, planted, planted.PRF(t, opts))
	opts, pend, err = e.g.BeginPolicyChange(ctx, root, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.g.ApplyPolicyChange(ctx, root, adminAddr, c.ID, c.Hash, &PasskeyProof{Pending: pend,
		Response: planted.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: planted.PRF(t, opts)}); code(err) != CodePasskeyFailed {
		t.Fatalf("planted passkey with a planted entry: %v", err)
	}
	if v, _ := e.g.Policy(root); v.Item(config.KindAllowlist, "x") != nil {
		t.Fatal("the change took effect")
	}
	// the real one still works
	c, _ = e.item(t, config.KindAllowlist, "x", "[programs]\nuptime = {}\n")()
	if err := e.confirm(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
}

// The same for approving a write: only a passkey that holds the store.
func TestPlantedPasskeyCannotApprove(t *testing.T) {
	e := newPolicyEnv(t)
	e.importDoc(t)
	planted := passkeytest.New(t, false)
	e.register(t, root, planted, "planted")
	ctx := context.Background()
	// approving uses the same check (verifyPasskey → verifyHolder)
	b := passkey.Binding{RequestID: "w1", ContentHash: "h1"}
	opts, pend, err := e.g.beginHolder(root, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.g.verifyHolder(ctx, root, b, "", "", &PasskeyProof{Pending: pend,
		Response: planted.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: planted.PRF(t, opts)}); code(err) != CodePasskeyFailed {
		t.Fatalf("planted: %v", err)
	}
	opts, pend, _ = e.g.beginHolder(root, b)
	if _, _, err := e.g.verifyHolder(ctx, root, b, "", "", &PasskeyProof{Pending: pend,
		Response: e.rootKey.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: e.rootKey.PRF(t, opts)}); err != nil {
		t.Fatalf("root: %v", err)
	}
	// a PRF output that is not the passkey's opens nothing either
	opts, pend, _ = e.g.beginHolder(root, b)
	if _, _, err := e.g.verifyHolder(ctx, root, b, "", "", &PasskeyProof{Pending: pend,
		Response: e.rootKey.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: planted.PRF(t, opts)}); code(err) != CodePasskeyFailed {
		t.Fatalf("wrong PRF: %v", err)
	}
}

// gesture runs a gesture ceremony (begin) as p with a and returns its proof.
func gesture(t *testing.T, p access.Principal, a *passkeytest.Authenticator, begin func() ([]byte, []byte, error)) *PasskeyProof {
	t.Helper()
	opts, pend, err := begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	return &PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(p.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)}
}

// A seal mismatch after this process verified the policy keeps the verified
// source restrictions (writing the files must not open the UI to everybody)
// and hides the operator's free text from agents.
func TestMismatchAfterVerificationKeepsSources(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	e.importDoc(t)
	e.must(t, "ui sources", e.item(t, config.KindSettings, "", "[server]\nui_allowed_sources = [\"10.0.0.0/8\"]\n"))
	if e.g.operatorText("notes") != "notes" {
		t.Fatal("verified text hidden")
	}
	e.g.LockAll(ctx, root)
	p := filepath.Join(e.sdir, "policy.json")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, append(b, ' '), 0o600)
	e.unlockRoot(t)
	if st := e.g.sealState(); st != SealMismatch {
		t.Fatalf("state %s", st)
	}
	if _, ui := e.g.SourceLimits(); len(ui) != 1 || ui[0].String() != "10.0.0.0/8" {
		t.Fatalf("ui sources while mismatched after a verification: %v", ui)
	}
	if e.g.operatorText("notes") != "" {
		t.Fatal("unverified text shown")
	}
	found := false
	for _, ev := range e.records("error") {
		if ev.Code == "policy_seal" && strings.Contains(ev.Message, "stay in effect") {
			found = true
		}
	}
	if !found {
		t.Fatal("the policy_seal record does not say what stays in effect")
	}
}

// verifyPolicy takes the definitions' lock before the policy's, like every
// path that reaches the policy under the definitions' read lock (a write
// request's checks): unlocking while requests are checked must not
// deadlock.
func TestVerifyPolicyLockOrder(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	e.importDoc(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				e.g.RWRequest(ctx, root, "api", []approval.Step{httpStep("POST", "/x", "")}, "x")
			}
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 30 {
			e.g.LockAll(ctx, root)
			e.unlockRoot(t)
		}
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("deadlock: unlocking while write requests are checked")
	}
	close(stop)
	wg.Wait()
}

// A grant seals the store only to an entry this gate saw enrolled with its
// passkey: an entry written into secrets.json (or one enrolled before the
// gate last started) is refused before the gesture, so whoever can write the
// file cannot have the store sealed to a key of their own.
func TestGrantOnlyToConfirmedEnrolment(t *testing.T) {
	e := newLocalVaultEnv(t)
	ctx := context.Background()
	ae := passkeytest.New(t, true)
	e.register(t, erin, ae, "erin")
	e.enroll(t, erin, ae)
	confirmed := e.g.lv.confirmed
	e.g.lv.confirmed = nil // as after a restart
	if _, _, err := e.g.BeginVaultGrant(ctx, root, erin.OID); code(err) != CodeConflict || !strings.Contains(err.Error(), "enrols it again") {
		t.Fatalf("grant to an unconfirmed entry: %v", err)
	}
	e.g.lv.confirmed = confirmed
	opts, pend, err := e.g.BeginVaultGrant(ctx, root, erin.OID)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := e.g.FinishVaultGrant(ctx, root, erin.OID, &VaultProof{Pending: pend, Response: e.rootKey.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: e.rootKey.PRF(t, opts)}); err != nil || n != 1 {
		t.Fatalf("grant to a confirmed entry: %d %v", n, err)
	}
}
