package vault_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/passbolttest"
)

// Every OTP is checked by Passbolt: a login that gets no MFA challenge is
// refused as a configuration error, not as a wrong OTP, and its session is
// logged out.
func TestPassboltLoginNeedsMFAChallenge(t *testing.T) {
	ctx := context.Background()

	f := passbolttest.New(t, true)
	p := &vault.Passbolt{URL: f.URL, FolderID: passbolttest.FolderID}
	if _, err := p.FetchResources(ctx, f.AccountKey(t), passbolttest.TOTP); err != nil {
		t.Fatalf("with MFA, right OTP: %v", err)
	}
	if _, err := p.FetchResources(ctx, f.AccountKey(t), "654321"); !errors.Is(err, vault.ErrOTP) {
		t.Fatalf("with MFA, wrong OTP: %v", err)
	}
	if _, err := p.FetchResources(ctx, f.AccountKey(t), "12"); !errors.Is(err, vault.ErrOTPFormat) {
		t.Fatalf("malformed OTP: %v", err)
	}
	if _, _, logouts := f.Counts(); logouts != 1 {
		t.Fatalf("logouts %d, want 1", logouts)
	}

	f = passbolttest.New(t, false)
	p = &vault.Passbolt{URL: f.URL, FolderID: passbolttest.FolderID}
	v, err := p.FetchResources(ctx, f.AccountKey(t), "654321")
	if !errors.Is(err, vault.ErrUnavailable) || errors.Is(err, vault.ErrOTP) || !strings.Contains(err.Error(), "no MFA challenge") || v != nil {
		t.Fatalf("without MFA: %v %v", v, err)
	}
	if _, _, logouts := f.Counts(); logouts != 1 {
		t.Fatalf("logouts %d, want 1", logouts)
	}

	// A key that does not open is the account key's problem, not Passbolt's
	// and not the OTP's.
	bad := f.AccountKey(t)
	bad.PrivateKey = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nnot a key\n-----END PGP PRIVATE KEY BLOCK-----"
	if _, err := p.FetchResources(ctx, bad, passbolttest.TOTP); !errors.Is(err, vault.ErrAccountKey) || errors.Is(err, vault.ErrOTP) {
		t.Fatalf("unusable key: %v", err)
	}
}

// storeRecords is what a passkey opened in the gate's store: a local
// credential and, unless without, the Passbolt account key.
func storeRecords(t *testing.T, f *passbolttest.Server, local ...string) (map[string]vault.Resource, [][]byte) {
	t.Helper()
	recs := map[string]vault.Resource{vault.PassboltRecord: {Value: f.AccountKeyJSON(t)}}
	var vals [][]byte
	for _, name := range local {
		v := []byte("LOCAL-" + name)
		recs[name] = vault.Resource{Value: v, URI: "https://local.example"}
		vals = append(vals, v)
	}
	vals = append(vals, recs[vault.PassboltRecord].Value)
	return recs, vals
}

func wiped(vals [][]byte) bool {
	for _, v := range vals {
		if !bytes.Equal(v, make([]byte, len(v))) {
			return false
		}
	}
	return true
}

// Merge takes the account key out of the store's records, loads the folder
// and serves both sources together; the account key is never among the
// results, and its bytes are wiped.
func TestPassboltMerge(t *testing.T) {
	ctx := context.Background()
	f := passbolttest.New(t, true)
	f.SetResources(
		passbolttest.Resource{Name: "token:pb", Secret: "PB-TOKEN", URI: "https://pb.example", Username: "svc", Description: "x\nagent-gate:read-only"},
		passbolttest.Resource{Name: "wg:humans", Secret: "not ours"},
	)
	p := &vault.Passbolt{URL: f.URL, FolderID: passbolttest.FolderID}
	recs, vals := storeRecords(t, f, "token:api")
	key := vals[len(vals)-1]
	out, err := p.Merge(ctx, recs, passbolttest.TOTP)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out[vault.PassboltRecord]; ok {
		t.Fatal("the account key is among the records")
	}
	if !wiped([][]byte{key}) {
		t.Fatal("the account key's bytes were not wiped")
	}
	if string(out["token:api"].Value) != "LOCAL-token:api" || string(out["token:pb"].Value) != "PB-TOKEN" {
		t.Fatalf("records %v", out)
	}
	if m := vault.MetaOf(out["token:pb"]); m.URI != "https://pb.example" || m.Username != "svc" || !m.ReadOnly {
		t.Fatalf("Passbolt binding %+v", m)
	}
	if m := vault.MetaOf(out["token:api"]); m.URI != "https://local.example" {
		t.Fatalf("local binding %+v", m)
	}
}

// Every way Merge fails leaves nothing: the store's records (and the
// account key) are wiped, and nothing is returned.
func TestPassboltMergeFailures(t *testing.T) {
	ctx := context.Background()
	f := passbolttest.New(t, true)
	f.SetResources(passbolttest.Resource{Name: "token:api", Secret: "PB"}, passbolttest.Resource{Name: "ssh:box", Secret: "PB"})
	p := &vault.Passbolt{URL: f.URL, FolderID: passbolttest.FolderID}

	// a name in both sources: refused, naming it
	recs, vals := storeRecords(t, f, "token:api", "token:other")
	out, err := p.Merge(ctx, recs, passbolttest.TOTP)
	if !errors.Is(err, vault.ErrClash) || !strings.Contains(err.Error(), "token:api") || strings.Contains(err.Error(), "token:other") || out != nil || !wiped(vals) {
		t.Fatalf("clash: %v %v", out, err)
	}

	// a wrong OTP
	f.SetResources(passbolttest.Resource{Name: "ssh:box", Secret: "PB"})
	recs, vals = storeRecords(t, f, "token:api")
	if out, err := p.Merge(ctx, recs, "654321"); !errors.Is(err, vault.ErrOTP) || out != nil || !wiped(vals) {
		t.Fatalf("wrong OTP: %v %v", out, err)
	}

	// no account key in the store: Passbolt is not asked
	logins, verifies, _ := f.Counts()
	recs, vals = storeRecords(t, f, "token:api")
	delete(recs, vault.PassboltRecord)
	if out, err := p.Merge(ctx, recs, passbolttest.TOTP); !errors.Is(err, vault.ErrAccountKey) || out != nil || !wiped(vals[:1]) {
		t.Fatalf("no account key: %v %v", out, err)
	}
	// a malformed account key
	recs, vals = storeRecords(t, f, "token:api")
	recs[vault.PassboltRecord] = vault.Resource{Value: []byte(`{"private_key":"x"}`)}
	if out, err := p.Merge(ctx, recs, passbolttest.TOTP); !errors.Is(err, vault.ErrAccountKey) || out != nil || !wiped(vals[:1]) {
		t.Fatalf("malformed account key: %v %v", out, err)
	}
	if l, v, _ := f.Counts(); l != logins || v != verifies {
		t.Fatal("Passbolt was asked without an account key")
	}
}

func TestDropAccountKey(t *testing.T) {
	f := passbolttest.New(t, true)
	recs, vals := storeRecords(t, f, "token:api")
	vault.DropAccountKey(recs)
	if _, ok := recs[vault.PassboltRecord]; ok || !wiped(vals[1:]) || len(recs) != 1 {
		t.Fatalf("%v", recs)
	}
}
