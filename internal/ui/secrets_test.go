package ui

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// The Secrets settings on the fixture gate: the list, the forms, a prepared
// change. The fake seals nothing; it notes what the forms sent.

const (
	fixSecretChangeID = "0123456789abcdef0123abcd"
	fixSSHPublic      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample agent-gate:box"
)

var fixCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("preview certificate (DER)")}))

// what the fake gate's secret forms received (per gate)
var (
	fakeSecretMu    sync.Mutex
	fakeSecretForms = map[*fakeGate][]gate.SecretForm{}
)

func (f *fakeGate) secretForms() []gate.SecretForm {
	fakeSecretMu.Lock()
	defer fakeSecretMu.Unlock()
	return append([]gate.SecretForm(nil), fakeSecretForms[f]...)
}

func adminOnlyErr(p access.Principal) error {
	if !access.IsAdmin(p) {
		return &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	return nil
}

func (f *fakeGate) Secrets(p access.Principal) (*gate.SecretsView, error) {
	if err := adminOnlyErr(p); err != nil {
		return nil, err
	}
	switch f.state().Vault {
	case "first":
		return &gate.SecretsView{NoStore: true}, nil
	case "problem":
		return &gate.SecretsView{Problem: "the secret store cannot be read (preview)"}, nil
	}
	at := f.now.Add(-3 * 24 * time.Hour)
	rec := func(name, user, uri, by string) local.Record {
		return local.Record{Name: name, Username: user, URI: uri, AddedBy: by, AddedByOID: fixAdmin.OID, AddedAt: at}
	}
	v := &gate.SecretsView{PassboltConfigured: true, LastUnlock: f.now.Add(-time.Hour), CanChange: f.state().Vault != "waiting",
		PassboltKeyMissing: f.state().Vault == "passbolt-missing"}
	v.Records = []gate.SecretRecord{
		{Record: rec("token:api", "", "https://api.example.net", fixAdmin.Name), Kind: "token", Note: "monitoring API token", UsedBy: []string{"target api (ro)", "target api (rw)", "target short (ro)"}},
		{Record: func() local.Record {
			r := rec("ssh:box", "root", "ssh://box.example.net", fixAdmin.Name)
			r.Public = fixSSHPublic
			return r
		}(), Kind: "ssh", ReadOnly: true, PublicFingerprint: "SHA256:previewpreviewpreviewpreviewpreviewpreview", UsedBy: []string{"target box (ro)"}},
		{Record: func() local.Record {
			r := rec("key:azure", "", "https://management.azure.com", fixAdmin.Name)
			r.Public = fixCertPEM
			return r
		}(), Kind: "key", CertExpires: f.now.Add(300 * 24 * time.Hour), PublicFingerprint: strings.Repeat("ab", 32)},
		{Record: rec("token:camera", "viewer", "https://192.0.2.10", "Mia Member"), Kind: "token", ReadOnly: true, Pins: []string{strings.Repeat("0f", 32)},
			Broken: "the record does not open: its binding or secret was changed outside the gate"},
	}
	if !v.PassboltKeyMissing {
		v.Records = append(v.Records, gate.SecretRecord{Record: rec("passbolt:account", "", "", fixAdmin.Name), Kind: "passbolt", UsedBy: []string{"the Passbolt connection"}})
	}
	v.Passbolt = []gate.SecretRecord{{Record: local.Record{Name: "token:legacy", URI: "https://legacy.example.net"}, Kind: "token", Passbolt: true}}
	return v, nil
}

func (f *fakeGate) SecretPublic(p access.Principal, name string) (string, error) {
	v, err := f.Secrets(p)
	if err != nil {
		return "", err
	}
	if r := v.Record(name); r != nil {
		return r.Public, nil
	}
	return "", &gate.Error{Code: gate.CodeNotFound, Msg: "no such record"}
}

// PrepareSecret notes the form (the secret's length only), wipes it like the
// gate, and refuses a name with "bad" in it – with a message that names the
// record, as the gate's do.
func (f *fakeGate) PrepareSecret(_ context.Context, p access.Principal, form gate.SecretForm) (*gate.SecretChange, error) {
	seen := form
	seen.Secret, seen.Passphrase = make([]byte, len(form.Secret)), make([]byte, len(form.Passphrase))
	clear(form.Secret)
	clear(form.Passphrase)
	fakeSecretMu.Lock()
	fakeSecretForms[f] = append(fakeSecretForms[f], seen)
	fakeSecretMu.Unlock()
	if err := adminOnlyErr(p); err != nil {
		return nil, err
	}
	if strings.Contains(form.Name, "bad") {
		return nil, &gate.Error{Code: gate.CodeBadRequest, Msg: "record " + form.Name + ": not an SSH private key"}
	}
	return f.fixSecretChange(), nil
}

func (f *fakeGate) fixSecretChange() *gate.SecretChange {
	r := local.Record{Name: "ssh:box", Username: "root", URI: "ssh://box.example.net", AddedBy: fixAdmin.Name, AddedByOID: fixAdmin.OID, AddedAt: f.now, Public: fixSSHPublic}
	return &gate.SecretChange{ID: fixSecretChangeID, Op: gate.SecretGenerateSSH, Name: r.Name, Replaces: true,
		Record: gate.SecretRecord{Record: r, Kind: "ssh", ReadOnly: true, PublicFingerprint: "SHA256:previewpreviewpreviewpreviewpreviewpreview", Note: "the backup box"},
		Hash:   strings.Repeat("5e", 32), Created: f.now, Expires: f.now.Add(15 * time.Minute)}
}

func (f *fakeGate) PrepareSecretRemove(_ context.Context, p access.Principal, name string) (*gate.SecretChange, error) {
	if err := adminOnlyErr(p); err != nil {
		return nil, err
	}
	return nil, &gate.Error{Code: gate.CodeConflict, Msg: name + " is in use: target api (ro) – change what uses it first"}
}
func (f *fakeGate) SecretChangeGet(p access.Principal, id string) (*gate.SecretChange, error) {
	if err := adminOnlyErr(p); err != nil {
		return nil, err
	}
	if id != fixSecretChangeID {
		return nil, &gate.Error{Code: gate.CodeNotFound, Msg: "no such change"}
	}
	return f.fixSecretChange(), nil
}
func (f *fakeGate) CancelSecretChange(access.Principal, string) {}
func (f *fakeGate) BeginSecretChange(context.Context, access.Principal, string) ([]byte, []byte, error) {
	return nil, nil, preview("no passkey ceremonies in the preview")
}
func (f *fakeGate) ApplySecretChange(context.Context, access.Principal, string, string, *gate.PasskeyProof) (*gate.SecretChange, error) {
	return nil, preview("nothing is changed")
}

func TestSecretsPages(t *testing.T) {
	f := newFixtureUI()
	a := f.client(t, &fixAdmin)
	m := f.client(t, &fixMember)

	r, b := a.get(t, path("/settings/secrets"))
	if r.StatusCode != 200 || !strings.Contains(b, "token:api") || !strings.Contains(b, "does not open") || !strings.Contains(b, "unused") ||
		!strings.Contains(b, "target api (rw)") || !strings.Contains(b, "token:legacy") {
		t.Fatalf("list: %d %s", r.StatusCode, b)
	}
	if cc := r.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("Cache-Control %q", cc)
	}
	if r, _ := m.get(t, path("/settings/secrets")); r.StatusCode != http.StatusForbidden {
		t.Fatalf("member: %d", r.StatusCode)
	}

	// the forms: no secret is ever pre-filled; a replacement has the binding
	for _, op := range []string{"put", "generate-ssh", "generate-cert", "passbolt-key"} {
		r, b := a.get(t, path("/settings/secrets/new?op="+op))
		if r.StatusCode != 200 || strings.Contains(b, `name="secret" value=`) {
			t.Fatalf("form %s: %d", op, r.StatusCode)
		}
		if op == "put" && (!strings.Contains(b, `name="secret"`) || !strings.Contains(b, "GitHub App")) {
			t.Fatalf("put form: %s", b)
		}
		if op == "passbolt-key" && !strings.Contains(b, `autocomplete="new-password"`) {
			t.Fatal("passphrase field without autocomplete=new-password")
		}
		if hasYears := strings.Contains(b, `name="cert_years"`); hasYears != (op == "generate-cert") {
			t.Fatalf("form %s: validity field %v", op, hasYears)
		}
		if op == "generate-cert" && (!strings.Contains(b, `<option value="1" selected>1 year</option>`) || !strings.Contains(b, `<option value="10">10 years</option>`)) {
			t.Fatalf("certificate form: %s", b)
		}
	}
	if r, b := a.get(t, path("/settings/secrets/new?op=put&name=token:api")); r.StatusCode != 200 || !strings.Contains(b, "https://api.example.net") || !strings.Contains(b, "monitoring API token") {
		t.Fatalf("replace form: %d", r.StatusCode)
	}
	if r, _ := a.get(t, path("/settings/secrets/new?op=export")); r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown form: %d", r.StatusCode)
	}

	// a refused form comes back with the binding and without the secret
	const secret = "S3CRET-pasted-in-the-form"
	r, b = a.post(t, path("/settings/secrets/prepare"), url.Values{"csrf": {sessionCSRF(f, a)}, "op": {"put"}, "name": {"ssh:bad"},
		"uri": {"ssh://bad.example.net"}, "secret": {secret}})
	if r.StatusCode != http.StatusBadRequest || strings.Contains(b, secret) || !strings.Contains(b, "ssh://bad.example.net") || !strings.Contains(b, "not an SSH private key") {
		t.Fatalf("refused form: %d %s", r.StatusCode, b)
	}
	forms := f.gate.secretForms()
	if len(forms) != 1 || len(forms[0].Secret) != len(secret) || forms[0].Name != "ssh:bad" {
		t.Fatalf("forms: %+v", forms)
	}
	// nothing of it in the session
	if _, b := a.get(t, path("/settings/secrets")); strings.Contains(b, secret) {
		t.Fatal("the secret came back on the next page")
	}
	f.ui.mu.Lock()
	for _, ss := range f.ui.sessions {
		if strings.Contains(ss.flash, secret) {
			t.Error("the secret is in a flash")
		}
	}
	f.ui.mu.Unlock()
	// without the form token or from another origin: refused before the gate
	if r, _ := a.post(t, path("/settings/secrets/prepare"), url.Values{"op": {"put"}, "name": {"token:x"}, "secret": {secret}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("no csrf: %d", r.StatusCode)
	}
	req, _ := http.NewRequest("POST", a.srv.URL+path("/settings/secrets/prepare"), strings.NewReader(url.Values{"csrf": {sessionCSRF(f, a)}, "op": {"put"}, "name": {"token:x"}, "secret": {secret}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if resp, err := a.client.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin: %v %v", resp, err)
	}
	if n := len(f.gate.secretForms()); n != 1 {
		t.Fatalf("forms after refused posts: %d", n)
	}

	// prepared: off to the confirmation, which shows the public half
	r, _ = a.post(t, path("/settings/secrets/prepare"), url.Values{"csrf": {sessionCSRF(f, a)}, "op": {"generate-ssh"}, "name": {"ssh:box"}})
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != path("/settings/secrets/change/"+fixSecretChangeID) {
		t.Fatalf("prepared: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r, b := a.get(t, path("/settings/secrets/change/"+fixSecretChangeID)); r.StatusCode != 200 || !strings.Contains(b, fixSSHPublic) || !strings.Contains(b, strings.Repeat("5e", 32)) || !strings.Contains(b, "data-passkey-approve") {
		t.Fatalf("change page: %d %s", r.StatusCode, b)
	}
	// a certificate's validity goes to the gate as chosen; a refused form keeps it
	lastForm := func() gate.SecretForm {
		forms := f.gate.secretForms()
		return forms[len(forms)-1]
	}
	r, _ = a.post(t, path("/settings/secrets/prepare"), url.Values{"csrf": {sessionCSRF(f, a)}, "op": {"generate-cert"}, "name": {"key:sp"}, "cert_years": {"5"}})
	if got := lastForm(); r.StatusCode != http.StatusSeeOther || got.Op != gate.SecretGenerateCert || got.CertYears != 5 {
		t.Fatalf("certificate: %d %+v", r.StatusCode, got)
	}
	r, b = a.post(t, path("/settings/secrets/prepare"), url.Values{"csrf": {sessionCSRF(f, a)}, "op": {"generate-cert"}, "name": {"key:bad"}, "cert_years": {"3"}})
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(b, `<option value="3" selected>3 years</option>`) || strings.Contains(b, `<option value="1" selected>`) {
		t.Fatalf("refused certificate form: %d %s", r.StatusCode, b)
	}
	a.post(t, path("/settings/secrets/prepare"), url.Values{"csrf": {sessionCSRF(f, a)}, "op": {"generate-cert"}, "name": {"key:sp"}, "cert_years": {"forever"}})
	if got := lastForm(); got.CertYears != -1 {
		t.Fatalf("unparsable validity reached the gate as %d", got.CertYears)
	}
	// removal refused while in use: back to the list with the reason
	r, _ = a.post(t, path("/settings/secrets/remove"), url.Values{"csrf": {sessionCSRF(f, a)}, "name": {"token:api"}})
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove: %d", r.StatusCode)
	}
	if _, b := a.get(t, path("/settings/secrets")); !strings.Contains(b, "is in use: target api (ro)") {
		t.Fatal("no reason for the refused removal")
	}

	// the public halves download; there is no way to download a secret
	r, b = a.get(t, path("/settings/secrets/public?name=ssh:box"))
	if r.StatusCode != 200 || b != fixSSHPublic || !strings.Contains(r.Header.Get("Content-Disposition"), "agent-gate-box.pub") {
		t.Fatalf("pub: %d %q", r.StatusCode, b)
	}
	if r, b := a.get(t, path("/settings/secrets/public?name=key:azure&format=cer")); r.StatusCode != 200 || b != "preview certificate (DER)" || r.Header.Get("Content-Type") != "application/pkix-cert" {
		t.Fatalf("cer: %d %q", r.StatusCode, b)
	}
	if r, _ := a.get(t, path("/settings/secrets/public?name=token:api")); r.StatusCode != http.StatusNotFound {
		t.Fatalf("token download: %d", r.StatusCode)
	}
}
