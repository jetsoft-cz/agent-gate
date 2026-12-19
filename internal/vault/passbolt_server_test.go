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
	if _, _, err := p.FetchResources(ctx, f.AccountKey(t), passbolttest.TOTP, wantAll); err != nil {
		t.Fatalf("with MFA, right OTP: %v", err)
	}
	if _, _, err := p.FetchResources(ctx, f.AccountKey(t), "654321", wantAll); !errors.Is(err, vault.ErrOTP) {
		t.Fatalf("with MFA, wrong OTP: %v", err)
	}
	if _, _, err := p.FetchResources(ctx, f.AccountKey(t), "12", wantAll); !errors.Is(err, vault.ErrOTPFormat) {
		t.Fatalf("malformed OTP: %v", err)
	}
	if _, _, logouts := f.Counts(); logouts != 1 {
		t.Fatalf("logouts %d, want 1", logouts)
	}

	f = passbolttest.New(t, false)
	p = &vault.Passbolt{URL: f.URL, FolderID: passbolttest.FolderID}
	v, _, err := p.FetchResources(ctx, f.AccountKey(t), "654321", wantAll)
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
	if _, _, err := p.FetchResources(ctx, bad, passbolttest.TOTP, wantAll); !errors.Is(err, vault.ErrAccountKey) || errors.Is(err, vault.ErrOTP) {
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
	out, _, err := p.Merge(ctx, recs, nil, passbolttest.TOTP, wantAll)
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
	out, _, err := p.Merge(ctx, recs, nil, passbolttest.TOTP, wantAll)
	if !errors.Is(err, vault.ErrClash) || !strings.Contains(err.Error(), "token:api") || strings.Contains(err.Error(), "token:other") || out != nil || !wiped(vals) {
		t.Fatalf("clash: %v %v", out, err)
	}

	// a wrong OTP
	f.SetResources(passbolttest.Resource{Name: "ssh:box", Secret: "PB"})
	recs, vals = storeRecords(t, f, "token:api")
	if out, _, err := p.Merge(ctx, recs, nil, "654321", wantAll); !errors.Is(err, vault.ErrOTP) || out != nil || !wiped(vals) {
		t.Fatalf("wrong OTP: %v %v", out, err)
	}

	// no account key in the store: Passbolt is not asked
	logins, verifies, _ := f.Counts()
	recs, vals = storeRecords(t, f, "token:api")
	delete(recs, vault.PassboltRecord)
	if out, _, err := p.Merge(ctx, recs, nil, passbolttest.TOTP, wantAll); !errors.Is(err, vault.ErrAccountKey) || out != nil || !wiped(vals[:1]) {
		t.Fatalf("no account key: %v %v", out, err)
	}
	// a malformed account key
	recs, vals = storeRecords(t, f, "token:api")
	recs[vault.PassboltRecord] = vault.Resource{Value: []byte(`{"private_key":"x"}`)}
	if out, _, err := p.Merge(ctx, recs, nil, passbolttest.TOTP, wantAll); !errors.Is(err, vault.ErrAccountKey) || out != nil || !wiped(vals[:1]) {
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

func wantAll(string) bool { return true }

// Only the wanted secrets are downloaded and decrypted (0007 §3.2): the
// folder is listed without secrets, each wanted secret is fetched on its
// own, and the listing still names every resource.
func TestPassboltFetchesOnlyWanted(t *testing.T) {
	ctx := context.Background()
	f := passbolttest.New(t, true)
	f.SetResources(
		passbolttest.Resource{Name: "token:a", Secret: "A", URI: "https://a.example"},
		passbolttest.Resource{Name: "token:b", Secret: "B"},
		passbolttest.Resource{Name: "ssh:c", Secret: "C"},
	)
	p := &vault.Passbolt{URL: f.URL, FolderID: passbolttest.FolderID}
	recs, _ := storeRecords(t, f, "token:local")
	out, listed, err := p.Merge(ctx, recs, []string{"token:local", "ssh:unopened"}, passbolttest.TOTP,
		func(name string) bool { return name == "token:a" || name == "token:local" })
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || string(out["token:a"].Value) != "A" || string(out["token:local"].Value) != "LOCAL-token:local" {
		t.Fatalf("records %v", out)
	}
	if _, ok := out["token:b"]; ok {
		t.Fatal("an unwanted resource was loaded")
	}
	sent, names := f.SecretsSent()
	if sent != 1 || len(names) != 1 || names[0] != "token:a" {
		t.Fatalf("secrets sent %d %v, want only token:a", sent, names)
	}
	var got []string
	for _, l := range listed {
		got = append(got, l.Name)
	}
	if strings.Join(got, ",") != "token:a,token:b,ssh:c" || listed[0].URI != "https://a.example" {
		t.Fatalf("listing %+v", listed)
	}
}

// A clash with a store record is found on names, also when neither side
// was going to be loaded – and no secret is downloaded for it.
func TestPassboltClashOnNames(t *testing.T) {
	ctx := context.Background()
	f := passbolttest.New(t, true)
	f.SetResources(passbolttest.Resource{Name: "ssh:box", Secret: "PB"})
	p := &vault.Passbolt{URL: f.URL, FolderID: passbolttest.FolderID}
	recs, vals := storeRecords(t, f)
	out, _, err := p.Merge(ctx, recs, []string{"ssh:box"}, passbolttest.TOTP, func(string) bool { return false })
	if !errors.Is(err, vault.ErrClash) || !strings.Contains(err.Error(), "ssh:box") || out != nil || !wiped(vals) {
		t.Fatalf("clash: %v %v", out, err)
	}
	if sent, _ := f.SecretsSent(); sent != 0 {
		t.Fatalf("%d secrets downloaded for a clash", sent)
	}
	// duplicate names in the folder are refused on names too
	f.SetResources(passbolttest.Resource{Name: "token:x", Secret: "1"}, passbolttest.Resource{Name: "token:x", Secret: "2"})
	recs, _ = storeRecords(t, f)
	if _, _, err := p.Merge(ctx, recs, nil, passbolttest.TOTP, func(string) bool { return false }); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate: %v", err)
	}
}
