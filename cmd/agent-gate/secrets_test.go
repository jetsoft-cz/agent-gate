package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"

	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// localConfig is cliConfig: every gate has its own secret store; the example
// also has [passbolt], which the store commands do not mind.
func localConfig(t *testing.T) (cfgPath, stateDir string) {
	t.Helper()
	return cliConfig(t)
}

func TestSecretsCLI(t *testing.T) {
	cfg, state := localConfig(t)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runSecrets(append([]string{"--config", cfg}, args...), &out)
		return out.String(), err
	}
	if _, err := run("list"); err == nil {
		t.Fatal("list without a store")
	}
	store := local.Open(state)
	if _, err := store.Create(adminOID, randomBytes(16), randomBytes(local.KeySize), randomBytes(local.KeySize), time.Now()); err != nil {
		t.Fatal(err)
	}
	info, err := store.Info()
	if err != nil {
		t.Fatal(err)
	}

	// seal anywhere (no configuration), import on the gate
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key.pem")
	os.WriteFile(keyFile, []byte("-----BEGIN KEY-----\nline\n-----END KEY-----\n"), 0o600)
	recs := filepath.Join(dir, "records.toml")
	os.WriteFile(recs, []byte("[[record]]\nname = \"token:api\"\nusername = \"svc\"\nsecret = \"TOP-SECRET-VALUE\"\n\n[[record]]\nname = \"ssh:box\"\nsecret_file = '"+keyFile+"'\n"), 0o600)
	var bundle bytes.Buffer
	if err := runSecrets([]string{"seal", "--store-key", encodeKey(info.StoreKey), "--in", recs}, &bundle); err != nil {
		t.Fatalf("seal: %v", err)
	}
	if strings.Contains(bundle.String(), "TOP-SECRET-VALUE") || strings.Contains(bundle.String(), "BEGIN KEY") {
		t.Fatal("a secret is readable in the bundle")
	}
	bf := filepath.Join(dir, "bundle.json")
	os.WriteFile(bf, bundle.Bytes(), 0o600)
	if out, err := run("import", bf); err != nil || !strings.Contains(out, "2 record(s) added, 0 replaced") {
		t.Fatalf("import: %q %v", out, err)
	}
	if out, err := run("import", bf); err != nil || !strings.Contains(out, "0 record(s) added, 2 replaced") {
		t.Fatalf("second import: %q %v", out, err)
	}
	// a bundle for another store is refused
	otherPub := randomBytes(local.KeySize)
	bundle.Reset()
	if err := runSecrets([]string{"seal", "--store-key", encodeKey(otherPub), "--in", recs}, &bundle); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(bf, bundle.Bytes(), 0o600)
	if _, err := run("import", bf); err == nil {
		t.Fatal("a bundle sealed for another store was imported")
	}
	for _, bad := range [][]string{{"seal", "--in", recs}, {"seal", "--store-key", "x", "--in", recs}} {
		if err := runSecrets(bad, &bytes.Buffer{}); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}

	out, err := run("list")
	if err != nil || !strings.Contains(out, "token:api") || !strings.Contains(out, "svc") || !strings.Contains(out, "ssh:box") ||
		!strings.Contains(out, encodeKey(info.StoreKey)) || strings.Contains(out, "TOP-SECRET-VALUE") {
		t.Fatalf("list: %q %v", out, err)
	}
	if out, err := run("remove", "ssh:box"); err != nil || !strings.Contains(out, "removed") {
		t.Fatalf("remove: %q %v", out, err)
	}
	if _, err := run("remove", "ssh:box"); err == nil {
		t.Fatal("removing a missing record")
	}
	if _, err := run("revoke", "00000000-0000-0000-0000-0000000000a1"); err == nil {
		t.Fatal("revoking a person who is not in the store")
	}

	// nothing readable on disk, every change audited
	disk, _ := os.ReadFile(filepath.Join(state, local.FileName))
	if strings.Contains(string(disk), "TOP-SECRET-VALUE") {
		t.Fatal("a secret is readable in secrets.json")
	}
	logs, _ := filepath.Glob(filepath.Join(state, "audit", cliAuditPrefix+"-*.jsonl"))
	if len(logs) != 1 {
		t.Fatalf("audit files: %v", logs)
	}
	al, _ := os.ReadFile(logs[0])
	for _, want := range []string{"2 record(s) added", "record ssh:box removed", `"type":"vault"`} {
		if !strings.Contains(string(al), want) {
			t.Errorf("audit log lacks %q:\n%s", want, al)
		}
	}
	if strings.Contains(string(al), "TOP-SECRET-VALUE") {
		t.Fatal("a secret is in the audit log")
	}
}

// The commands of the gate key and of creating the store are gone, and so
// is a configuration with the former [vault] backend.
func TestSecretsCLIUsage(t *testing.T) {
	if err := runSecrets(nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("no command: %v", err)
	}
	lcfg, _ := localConfig(t)
	for _, gone := range []string{"init", "grant", "gate-key", "recovery-key"} {
		if err := runSecrets([]string{"--config", lcfg, gone}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%s: %v", gone, err)
		}
	}
	b, _ := os.ReadFile(lcfg)
	os.WriteFile(lcfg, append(b, []byte("\n[vault]\nbackend = \"local\"\n")...), 0o600)
	if err := runSecrets([]string{"--config", lcfg, "list"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "vault.backend is no longer used") {
		t.Fatalf("[vault] backend: %v", err)
	}
}

// passbolt-key checks the account key offline – a locked private key whose
// passphrase opens it – and seals key and passphrase to the store as the one
// reserved record; nothing of either is in the output or the audit log. The
// reserved name cannot be imported any other way.
func TestPassboltKeyCLI(t *testing.T) {
	cfg, state := localConfig(t)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runSecrets(append([]string{"--config", cfg}, args...), &out)
		return out.String(), err
	}
	store := local.Open(state)
	if _, err := store.Create(adminOID, randomBytes(16), randomBytes(local.KeySize), randomBytes(local.KeySize), time.Now()); err != nil {
		t.Fatal(err)
	}

	const pass = "correct horse battery staple"
	pgp := crypto.PGP()
	key, err := pgp.KeyGeneration().AddUserId("gate", "gate@example.com").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	locked, err := pgp.LockKey(key, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	armor := func(k *crypto.Key) string {
		s, err := k.Armor()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	pub, err := key.GetArmoredPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	lockedFile, passFile := write("locked.asc", armor(locked)), write("pass.txt", pass+"\n")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"passbolt-key"}, "needs --key"},
		{[]string{"passbolt-key", "--key", lockedFile}, "run it interactively"}, // stdin is not a terminal in tests
		{[]string{"passbolt-key", "--key", write("junk.asc", "not a key"), "--passphrase-file", passFile}, "not an armored OpenPGP key"},
		{[]string{"passbolt-key", "--key", write("pub.asc", pub), "--passphrase-file", passFile}, "holds a public key"},
		{[]string{"passbolt-key", "--key", write("open.asc", armor(key)), "--passphrase-file", passFile}, "not protected by a passphrase"},
		{[]string{"passbolt-key", "--key", lockedFile, "--passphrase-file", write("wrong.txt", "wrong")}, "does not open the key"},
	} {
		if _, err := run(c.args...); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), pass) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
	if info, _ := store.Info(); len(info.Records) != 0 {
		t.Fatal("a refused key was stored")
	}

	out, err := run("passbolt-key", "--key", lockedFile, "--passphrase-file", passFile)
	if err != nil || !strings.Contains(out, "added to the store as record "+vault.PassboltRecord) || !strings.Contains(out, key.GetFingerprint()) {
		t.Fatalf("passbolt-key: %q %v", out, err)
	}
	if out, err := run("passbolt-key", "--key", lockedFile, "--passphrase-file", passFile); err != nil || !strings.Contains(out, "replaced in the store") {
		t.Fatalf("second passbolt-key: %q %v", out, err)
	}
	if out, err := run("list"); err != nil || !strings.Contains(out, vault.PassboltRecord) {
		t.Fatalf("list: %q %v", out, err)
	}

	// the record opens to key and passphrase as the gate reads them
	info, err := store.Info()
	if err != nil {
		t.Fatal(err)
	}
	disk, _ := os.ReadFile(filepath.Join(state, local.FileName))
	logs, _ := filepath.Glob(filepath.Join(state, "audit", cliAuditPrefix+"-*.jsonl"))
	if len(logs) != 1 {
		t.Fatalf("audit files: %v", logs)
	}
	al, _ := os.ReadFile(logs[0])
	for _, s := range []string{string(disk), string(al)} {
		if strings.Contains(s, pass) || strings.Contains(s, "PRIVATE KEY") {
			t.Fatal("key or passphrase readable on disk or in the audit log")
		}
	}
	if !strings.Contains(string(al), "Passbolt account key") || len(info.Records) != 1 {
		t.Fatalf("audit log or records: %s %v", al, info.Records)
	}

	// the reserved name only through passbolt-key
	recs := write("records.toml", "[[record]]\nname = \""+vault.PassboltRecord+"\"\nsecret = \"x\"\n")
	if err := runSecrets([]string{"seal", "--store-key", encodeKey(info.StoreKey), "--in", recs}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "passbolt-key") {
		t.Fatalf("sealing the reserved name: %v", err)
	}
}

const adminOID = "00000000-0000-0000-0000-0000000000ad"

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// recover works offline on a copy of secrets.json, with nothing but the
// recovery key, which never comes from the command line.
func TestRecover(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets-copy.json")
	store := local.OpenFile(path)
	rec, err := store.Create(adminOID, randomBytes(16), randomBytes(local.KeySize), randomBytes(local.KeySize), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key := local.FormatRecoveryKey(rec)
	const oid = "00000000-0000-0000-0000-0000000000a1"
	cred, prf := randomBytes(16), randomBytes(local.KeySize)
	asked := 0
	keyIs := func(s string) func() ([]byte, error) {
		return func() ([]byte, error) { asked++; return []byte(s + "\n"), nil }
	}
	run := func(read func() ([]byte, error), args ...string) (string, error) {
		var out bytes.Buffer
		err := runRecover(args, read, &out)
		return out.String(), err
	}

	for _, bad := range [][]string{nil, {path}, {path, oid, key}, {"--key", key}} {
		if _, err := run(keyIs(key), bad...); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	// Nobody waiting: refused before the key is asked for.
	if _, err := run(keyIs(key), path, oid); err == nil || !strings.Contains(err.Error(), "no enrolled passkey waiting") || asked != 0 {
		t.Fatalf("nothing to grant: %v (asked %d)", err, asked)
	}
	if _, err := store.Enroll(oid, cred, prf, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Not this store's recovery key, or not a recovery key at all.
	other := local.FormatRecoveryKey(randomBytes(local.KeySize))
	if _, err := run(keyIs(other), path, oid); !errors.Is(err, local.ErrWrongKey) {
		t.Fatalf("another recovery key: %v", err)
	}
	if _, err := run(keyIs("hunter2"), path, oid); !errors.Is(err, local.ErrInvalid) {
		t.Fatalf("not a recovery key: %v", err)
	}
	out, err := run(keyIs(key), path, oid)
	if err != nil || !strings.Contains(out, "granted to 1 passkey") || strings.Contains(out, key) {
		t.Fatalf("recover: %q %v", out, err)
	}
	if _, err := store.Unlock(context.Background(), oid, cred, prf); err != nil {
		t.Fatalf("unlock after the recovery: %v", err)
	}
	if line, err := readLine(strings.NewReader(key + "\nrest")); err != nil || strings.TrimSpace(string(line)) != key {
		t.Fatalf("readLine: %q %v", line, err)
	}
}
