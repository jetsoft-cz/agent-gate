package gate

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"golang.org/x/crypto/ssh"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
	"github.com/jetsoft-cz/agent-gate/internal/mint"
	"github.com/jetsoft-cz/agent-gate/internal/mint/minttest"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// confirmSecret runs the passkey ceremony for c as p with a and applies it.
func (e *polEnv) confirmSecret(t *testing.T, p access.Principal, a *passkeytest.Authenticator, c *SecretChange) (*SecretChange, error) {
	t.Helper()
	ctx := context.Background()
	opts, pend, err := e.g.BeginSecretChange(ctx, p, c.ID)
	if err != nil {
		return nil, err
	}
	return e.g.ApplySecretChange(ctx, p, c.ID, c.Hash, &PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(p.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)})
}

func (e *polEnv) putSecret(t *testing.T, form SecretForm) *SecretChange {
	t.Helper()
	c, err := e.g.PrepareSecret(context.Background(), root, form)
	if err != nil {
		t.Fatalf("prepare %s: %v", form.Name, err)
	}
	done, err := e.confirmSecret(t, root, e.rootKey, c)
	if err != nil {
		t.Fatalf("apply %s: %v", form.Name, err)
	}
	return done
}

// noSecret fails if secret is in anything the gate gave out or wrote down:
// the values (as JSON and %+v), every audit record, the store file.
func (e *polEnv) noSecret(t *testing.T, secret string, values ...any) {
	t.Helper()
	for _, v := range values {
		j, _ := json.Marshal(v)
		if strings.Contains(string(j), secret) || strings.Contains(fmt.Sprintf("%+v", v), secret) {
			t.Fatalf("the secret is in %T", v)
		}
	}
	for _, ev := range e.rec.all() {
		if strings.Contains(fmt.Sprintf("%+v", ev), secret) {
			t.Fatalf("the secret is in the audit record %+v", ev)
		}
	}
	disk, _ := os.ReadFile(filepath.Join(e.sdir, local.FileName))
	if bytes.Contains(disk, []byte(secret)) {
		t.Fatal("the secret is readable in secrets.json")
	}
}

func TestSecretPutReplaceRemove(t *testing.T) {
	e := newPolicyEnv(t)
	e.importDoc(t)
	ctx := context.Background()
	const secret = "S3CRET-VALUE-not-to-be-seen-anywhere"
	pin := strings.Repeat("ab:", 31) + "ab"
	form := SecretForm{Op: SecretPut, Name: "token:new", URI: "https://new.example.net", Description: "monitoring token",
		ReadOnly: true, Pin: pin, Secret: []byte(secret)}
	c, err := e.g.PrepareSecret(ctx, root, form)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(form.Secret, make([]byte, len(secret))) {
		t.Fatal("the form's secret was not wiped")
	}
	r := c.Record
	if c.Replaces || r.Kind != "token" || !r.ReadOnly || len(r.Pins) != 1 || r.Pins[0] != strings.Repeat("ab", 32) || r.Note != "monitoring token" || r.AddedBy != root.Name || len(c.Hash) != 64 {
		t.Fatalf("change %+v", c)
	}
	e.noSecret(t, secret, c)
	// nothing is written before the passkey
	if info, _ := e.store.Info(); len(info.Records) != 2 { // token:api and the gate's identity record
		t.Fatalf("records before the confirmation: %v", info.Records)
	}
	// the hash is the change's: another one is refused, and the change is gone
	opts, pend, err := e.g.BeginSecretChange(ctx, root, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof := &PasskeyProof{Pending: pend, Response: e.rootKey.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: e.rootKey.PRF(t, opts)}
	if _, err := e.g.ApplySecretChange(ctx, root, c.ID, strings.Repeat("0", 64), proof); code(err) != CodeConflict {
		t.Fatalf("wrong hash: %v", err)
	}
	done, err := e.g.ApplySecretChange(ctx, root, c.ID, c.Hash, proof)
	if err != nil || done.Name != "token:new" {
		t.Fatalf("apply: %+v %v", done, err)
	}
	if _, err := e.g.ApplySecretChange(ctx, root, c.ID, c.Hash, proof); code(err) != CodeNotFound {
		t.Fatalf("second attempt: %v", err)
	}
	v, err := e.g.Secrets(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Record("token:new"); got == nil || got.URI != "https://new.example.net" || !got.ReadOnly || len(got.UsedBy) != 0 {
		t.Fatalf("listed %+v", got)
	}
	if got := v.Record("token:api"); got == nil || len(got.UsedBy) == 0 || !strings.Contains(strings.Join(got.UsedBy, ","), "target api (ro)") {
		t.Fatalf("token:api used by %+v", got)
	}
	added := 0
	for _, ev := range e.records(audit.TypeVault) {
		if ev.Code == "record_added" && strings.Contains(ev.Message, "token:new") && strings.Contains(ev.Message, "https://new.example.net") && strings.Contains(ev.Message, "read-only=true") {
			added++
		}
	}
	if added != 1 {
		t.Fatalf("audit: %+v", e.records(audit.TypeVault))
	}
	e.noSecret(t, secret, v, done)

	// An unlock opens only what a target uses (0007 §3.2): not loaded; a
	// holder gesture opens it with its binding, as an approval would.
	e.unlockRoot(t)
	if _, _, err := e.g.vaultGet(root.OID, vault.KindToken, "new"); !errors.Is(err, vault.ErrNotLoaded) {
		t.Fatalf("a record no target uses was loaded: %v", err)
	}
	rec, ok := e.openRecord(t, "token:new")
	val, meta := rec.Value, vault.MetaOf(rec)
	if !ok || string(val) != secret || !meta.ReadOnly || meta.URI != "https://new.example.net" {
		t.Fatalf("unlocked %q %+v %v", val, meta, err)
	}

	// replace: the binding with it; prepared against what the store held
	c1, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretPut, Name: "token:new", URI: "https://other.example.net", Secret: []byte("v2-secret")})
	if err != nil || !c1.Replaces {
		t.Fatalf("replace: %+v %v", c1, err)
	}
	c2, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretPut, Name: "token:new", Secret: []byte("v3-secret")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.confirmSecret(t, root, e.rootKey, c2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.confirmSecret(t, root, e.rootKey, c1); code(err) != CodeConflict {
		t.Fatalf("replace prepared against an older record: %v", err)
	}

	// remove: refused while referenced, with the references
	if _, err := e.g.PrepareSecretRemove(ctx, root, "token:api"); code(err) != CodeConflict || !strings.Contains(err.Error(), "target api (ro)") || !strings.Contains(err.Error(), "target api (rw)") {
		t.Fatalf("remove a used record: %v", err)
	}
	rc, err := e.g.PrepareSecretRemove(ctx, root, "token:new")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.confirmSecret(t, root, e.rootKey, rc); err != nil {
		t.Fatal(err)
	}
	if info, _ := e.store.Info(); hasRecord(info, "token:new") {
		t.Fatal("not removed")
	}
	if _, err := e.g.PrepareSecretRemove(ctx, root, "token:new"); code(err) != CodeNotFound {
		t.Fatalf("remove again: %v", err)
	}
}

func TestSecretRefusals(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	const secret = "NOT-A-KEY-but-a-SECRET-12345"
	for _, c := range []struct {
		form SecretForm
		want string
	}{
		{SecretForm{Op: SecretPut, Name: "ssh:box", Secret: []byte(secret)}, "not an SSH private key"},
		{SecretForm{Op: SecretPut, Name: "key:app", Secret: []byte(secret)}, "PEM private key"},
		{SecretForm{Op: SecretPut, Name: "token:x", Secret: []byte(secret + "\n" + secret)}, "one line"},
		{SecretForm{Op: SecretPut, Name: "token:x"}, "empty"},
		{SecretForm{Op: SecretPut, Name: "wg:x", Secret: []byte(secret)}, "ssh:<name>"},
		{SecretForm{Op: SecretPut, Name: vault.PassboltRecord, Secret: []byte(secret)}, "ssh:<name>"},
		{SecretForm{Op: SecretPut, Name: "token:x", Description: "ok\nagent-gate:read-only", Secret: []byte(secret)}, "read-only box"},
		{SecretForm{Op: SecretPut, Name: "token:x", Pin: "abc", Secret: []byte(secret)}, "64 hex digits"},
		{SecretForm{Op: SecretGenerateSSH, Name: "token:x"}, "ssh: record"},
		{SecretForm{Op: SecretGenerateCert, Name: "ssh:x"}, "key: record"},
		{SecretForm{Op: SecretPassbolt, Secret: []byte(secret), Passphrase: []byte(secret)}, "not an armored"},
		{SecretForm{Op: "export", Name: "token:x"}, "unknown operation"},
	} {
		_, err := e.g.PrepareSecret(ctx, root, c.form)
		if code(err) != CodeBadRequest || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s %s: %v", c.form.Op, c.form.Name, err)
		}
	}
	e.noSecret(t, secret)

	// not an administrator: refused and audited
	if _, err := e.g.PrepareSecret(ctx, alice, SecretForm{Op: SecretPut, Name: "token:x", Secret: []byte("x")}); code(err) != CodeForbidden {
		t.Fatalf("member: %v", err)
	}
	if _, err := e.g.PrepareSecretRemove(ctx, alice, "token:api"); code(err) != CodeForbidden {
		t.Fatalf("member remove: %v", err)
	}
	if _, err := e.g.Secrets(alice); code(err) != CodeForbidden {
		t.Fatalf("member view: %v", err)
	}
	denied := 0
	for _, ev := range e.records(audit.TypeDenied) {
		if ev.Principal == alice.OID {
			denied++
		}
	}
	if denied < 3 {
		t.Fatalf("denied records: %d", denied)
	}

	// another administrator's change is not mine to confirm
	c, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretPut, Name: "token:x", Secret: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	other := access.Principal{OID: "oid-admin2", Name: "Admin Two", Roles: []string{access.RoleAdmin}}
	if _, _, err := e.g.BeginSecretChange(ctx, other, c.ID); code(err) != CodeNotFound {
		t.Fatalf("someone else's change: %v", err)
	}
	// an administrator whose passkey does not hold the store cannot confirm
	key2 := passkeytest.New(t, false)
	e.register(t, other, key2, "admin two")
	c2, err := e.g.PrepareSecret(ctx, other, SecretForm{Op: SecretPut, Name: "token:y", Secret: []byte("y")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.confirmSecret(t, other, key2, c2); code(err) != CodeForbidden || !strings.Contains(err.Error(), "holds the secret store") {
		t.Fatalf("not a holder: %v", err)
	}
	// a ceremony is used once: begun for one change, it does not confirm another
	c3, _ := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretPut, Name: "token:z", Secret: []byte("z")})
	opts, pend, err := e.g.BeginSecretChange(ctx, root, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof := &PasskeyProof{Pending: pend, Response: e.rootKey.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: e.rootKey.PRF(t, opts)}
	if _, err := e.g.ApplySecretChange(ctx, root, c3.ID, c3.Hash, proof); code(err) != CodePasskeyFailed {
		t.Fatalf("ceremony of another change: %v", err)
	}
	if _, err := e.g.ApplySecretChange(ctx, root, c.ID, c.Hash, proof); code(err) != CodePasskeyFailed {
		t.Fatalf("reused ceremony: %v", err)
	}
	if _, err := e.g.ApplySecretChange(ctx, root, c.ID, c.Hash, nil); code(err) != CodeNotFound {
		t.Fatalf("after a failed attempt: %v", err)
	}
	// without a ceremony
	c4, _ := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretPut, Name: "token:w", Secret: []byte("w")})
	if _, err := e.g.ApplySecretChange(ctx, root, c4.ID, c4.Hash, nil); code(err) != CodePasskeyRequired {
		t.Fatalf("no passkey: %v", err)
	}
	if info, _ := e.store.Info(); len(info.Records) != 2 { // token:api and the gate's identity record
		t.Fatalf("records written by refused changes: %v", info.Records)
	}
}

// A record whose binding was changed in the file does not open: it is left
// out, audited and shown; the others work.
func TestSecretBrokenRecord(t *testing.T) {
	e := newPolicyEnv(t)
	e.putSecret(t, SecretForm{Op: SecretPut, Name: "token:other", URI: "https://other.example.net", Secret: []byte("other")})
	// targets use both records, so the unlock opens them (0007 §3.2)
	e.httpTarget(t, "api", e.base, "api")
	e.httpTarget(t, "other", "https://other.example.net", "other")
	path := filepath.Join(e.sdir, local.FileName)
	data, _ := os.ReadFile(path)
	data = bytes.Replace(data, []byte("https://other.example.net"), []byte("https://evil.example.net"), 1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	e.unlockRoot(t)
	if _, err := e.g.vaultValue(root.OID, vault.KindToken, "api"); err != nil {
		t.Fatalf("the intact record: %v", err)
	}
	if _, err := e.g.vaultValue(root.OID, vault.KindToken, "other"); err == nil {
		t.Fatal("the changed record opened")
	}
	found := false
	for _, ev := range e.records(audit.TypeError) {
		if ev.Code == "vault_record_broken" && strings.Contains(ev.Message, "token:other") {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit record names the broken record")
	}
	v, _ := e.g.Secrets(root)
	if r := v.Record("token:other"); r == nil || r.Broken == "" || v.LastUnlock.IsZero() {
		t.Fatalf("view %+v", r)
	}
	// entered again, it is usable and no longer marked
	e.putSecret(t, SecretForm{Op: SecretPut, Name: "token:other", URI: "https://evil.example.net", Secret: []byte("other")})
	if v, _ := e.g.Secrets(root); v.Record("token:other").Broken != "" {
		t.Fatal("still marked broken")
	}
}

// forward accepts on a port of its own and passes every connection on to
// addr (the binding names the port before the test server exists).
func forward(t *testing.T) (port int, to func(addr string)) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	target := make(chan string, 1)
	go func() {
		addr := <-target
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer s.Close()
				go io.Copy(s, c)
				io.Copy(c, s)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func(addr string) { target <- addr }
}

// An SSH key generated in the gate: the public line goes to the server, the
// private key never leaves the store, and a target reads with it.
func TestSecretGenerateSSH(t *testing.T) {
	e := newPolicyEnv(t)
	e.importDoc(t)
	ctx := context.Background()
	port, to := forward(t)
	c, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretGenerateSSH, Name: "ssh:box", Username: "root",
		URI: "ssh://127.0.0.1:" + strconv.Itoa(port), ReadOnly: true, Secret: []byte("ignored")})
	if err != nil {
		t.Fatal(err)
	}
	line := c.Record.Public
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 || comment != "agent-gate:box" || c.Record.PublicFingerprint != ssh.FingerprintSHA256(pub) {
		t.Fatalf("public line %q: %v", line, err)
	}
	done, err := e.confirmSecret(t, root, e.rootKey, c)
	if err != nil {
		t.Fatal(err)
	}
	if done.Record.Public != line {
		t.Fatal("the applied change shows another public key")
	}
	srv := sshtest.Start(t, pub)
	to(srv.Addr)
	e.must(t, "box", e.item(t, config.KindTarget, "box", fmt.Sprintf("kind = \"ssh\"\nhost = \"127.0.0.1\"\nport = %d\nhost_key = %q\nro = { mode = \"ssh-allowlist\", user = \"root\", credential = \"box\", allowlist = \"read\" }\n", port, srv.HostKeyLine())))
	e.unlockRoot(t)
	res, err := e.g.ROExec(ctx, root, "box", "cat /etc/hostname")
	if err != nil || res.ExitCode != 0 || len(srv.Received()) != 1 {
		t.Fatalf("read with the generated key: %+v %v", res, err)
	}
	// the list keeps showing the public half; the audit names its fingerprint
	v, _ := e.g.Secrets(root)
	if r := v.Record("ssh:box"); r == nil || r.Public != line || len(r.UsedBy) != 1 {
		t.Fatalf("listed %+v", r)
	}
	if pub, err := e.g.SecretPublic(root, "ssh:box"); err != nil || pub != line {
		t.Fatalf("download: %q %v", pub, err)
	}
	ok := false
	for _, ev := range e.records(audit.TypeVault) {
		if ev.Code == "record_generated" && strings.Contains(ev.Message, ssh.FingerprintSHA256(pub)) {
			ok = true
		}
	}
	if !ok {
		t.Fatal("no audit record of the generated key")
	}
	key, err := e.g.vaultValue(root.OID, vault.KindSSH, "box")
	if err != nil || !bytes.Contains(key, []byte("OPENSSH PRIVATE KEY")) {
		t.Fatalf("the sealed key: %v", err)
	}
	e.noSecret(t, string(key), v, done)
}

// A service principal's certificate generated in the gate: it matches the
// sealed key, expires in a year by default, and the key mints with it.
func TestSecretGenerateCert(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	c, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretGenerateCert, Name: "key:sp", URI: "https://management.azure.com"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(c.Record.Public))
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if want := e.clock.now().AddDate(1, 0, 0).UTC().Truncate(time.Second); !cert.NotAfter.Equal(want) || !c.Record.CertExpires.Equal(cert.NotAfter) || c.CertYears != 1 {
		t.Fatalf("validity: not after %v, want %v (%d years)", cert.NotAfter, want, c.CertYears)
	}
	if strings.Contains(c.Record.Public, "PRIVATE KEY") {
		t.Fatal("the public half holds a private key")
	}
	if _, err := e.confirmSecret(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
	// no target uses it, so an unlock does not open it (0007 §3.2); a holder
	// gesture opens it, as an approval would
	e.unlockRoot(t)
	if _, err := e.g.vaultValue(root.OID, vault.KindKey, "sp"); !errors.Is(err, vault.ErrNotLoaded) {
		t.Fatalf("a record no target uses was loaded: %v", err)
	}
	rec, ok := e.openRecord(t, "key:sp")
	if !ok {
		t.Fatal("the sealed bundle did not open")
	}
	secret := rec.Value
	exp, err := mint.CertificateExpiry(secret)
	if err != nil || !exp.Equal(cert.NotAfter) {
		t.Fatalf("the sealed bundle: %v %v", exp, err)
	}
	kb, _ := pem.Decode(secret)
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil || !k.(*rsa.PrivateKey).PublicKey.Equal(cert.PublicKey) {
		t.Fatalf("the sealed key does not match the certificate: %v", err)
	}
	prov := minttest.NewEntra(t)
	m, err := mint.NewEntraClientCredentials(mint.EntraConfig{TenantID: "11111111-2222-3333-4444-555555555555", ClientID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		Scope: "https://management.azure.com/.default", Authority: prov.URL(), HTTPClient: prov.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := m.Mint(ctx, secret); err != nil || len(tok.Value) == 0 {
		t.Fatalf("mint with the generated certificate: %v", err)
	}
	if pub, err := e.g.SecretPublic(root, "key:sp"); err != nil || pub != c.Record.Public {
		t.Fatalf("download: %v", err)
	}
	ok = false
	for _, ev := range e.records(audit.TypeVault) {
		if ev.Code == "record_generated" && strings.Contains(ev.Message, "valid for 1 year, until "+cert.NotAfter.Format(time.DateOnly)) {
			ok = true
		}
	}
	if !ok {
		t.Fatal("no audit record of the certificate's validity")
	}
}

// The validity of a generated certificate is chosen from CertYears; any
// other value is refused before anything is generated.
func TestSecretGenerateCertValidity(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	for _, years := range CertYears {
		c, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretGenerateCert, Name: fmt.Sprintf("key:sp%d", years), CertYears: years})
		if err != nil {
			t.Fatalf("%d years: %v", years, err)
		}
		b, _ := pem.Decode([]byte(c.Record.Public))
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if want := e.clock.now().AddDate(years, 0, 0).UTC().Truncate(time.Second); !cert.NotAfter.Equal(want) || !c.Record.CertExpires.Equal(want) || c.CertYears != years {
			t.Fatalf("%d years: not after %v, want %v", years, cert.NotAfter, want)
		}
	}
	for _, years := range []int{-1, 4, 11, 100} {
		if _, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretGenerateCert, Name: "key:bad", CertYears: years}); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "validity") {
			t.Fatalf("%d years: %v", years, err)
		}
	}
}

func TestSecretPassboltKey(t *testing.T) {
	e := newPolicyEnv(t)
	ctx := context.Background()
	const pass = "correct horse battery staple"
	pgp := crypto.PGP()
	key, err := pgp.KeyGeneration().AddUserId("gate", "gate@example.com").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	locked, _ := pgp.LockKey(key, []byte(pass))
	armored, _ := locked.Armor()
	if _, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretPassbolt, Secret: []byte(armored), Passphrase: []byte("wrong")}); code(err) != CodeBadRequest || !strings.Contains(err.Error(), "does not open") {
		t.Fatalf("wrong passphrase: %v", err)
	}
	c, err := e.g.PrepareSecret(ctx, root, SecretForm{Op: SecretPassbolt, Secret: []byte(armored), Passphrase: []byte(pass)})
	if err != nil || c.Name != vault.PassboltRecord || c.OpenPGP != key.GetFingerprint() {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := e.confirmSecret(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
	e.noSecret(t, pass, c)
	found := false
	for _, ev := range e.records(audit.TypeVault) {
		if strings.Contains(ev.Message, "Passbolt account key") && strings.Contains(ev.Message, key.GetFingerprint()) {
			found = true
		}
	}
	if info, _ := e.store.Info(); !found || !hasRecord(info, vault.PassboltRecord) {
		t.Fatal("not stored or not audited")
	}
}
