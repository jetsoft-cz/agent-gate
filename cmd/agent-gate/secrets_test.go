package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// localConfig is cliConfig with the gate's own secret store instead of
// Passbolt.
func localConfig(t *testing.T) (cfgPath, stateDir string) {
	t.Helper()
	cfgPath, stateDir = cliConfig(t)
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?s)\[passbolt\]\n.*?\n\n`)
	if !re.Match(b) {
		t.Fatal("no [passbolt] section in the example")
	}
	src := re.ReplaceAll(b, []byte("[vault]\nbackend = \"local\"\ncredential = \"agent-gate-key\"\n\n"))
	if err := os.WriteFile(cfgPath, src, 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, stateDir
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
	_, recPub := local.NewRecoveryKey()
	// Before the gate ran there is no gate-key.pub: init says what to do.
	if _, err := run("init", "--recovery-public", encodeKey(recPub)); err == nil || !strings.Contains(err.Error(), "--no-first-access") {
		t.Fatalf("init before the gate wrote its public key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, local.FileName)); err == nil {
		t.Fatal("the refused init created a store")
	}
	if err := local.WriteGatePublic(state, local.NewGateKey()); err != nil {
		t.Fatal(err)
	}
	out, err := run("init", "--recovery-public", encodeKey(recPub))
	if err != nil || !strings.Contains(out, "secret store created") || !strings.Contains(out, "first administrator") {
		t.Fatalf("init: %q %v", out, err)
	}
	if out, err := run("list"); err != nil || !strings.Contains(out, "first access: open") {
		t.Fatalf("list of a new store: %q %v", out, err)
	}
	if _, err := run("init", "--recovery-public", encodeKey(recPub)); err == nil {
		t.Fatal("a second init must not replace the store")
	}
	store := local.Open(state)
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
	_, otherPub := local.NewRecoveryKey()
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

	out, err = run("list")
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
	for _, want := range []string{"secret store created", "2 record(s) added", "record ssh:box removed", `"type":"vault"`} {
		if !strings.Contains(string(al), want) {
			t.Errorf("audit log lacks %q:\n%s", want, al)
		}
	}
	if strings.Contains(string(al), "TOP-SECRET-VALUE") {
		t.Fatal("a secret is in the audit log")
	}
}

// The secrets commands are refused on a Passbolt gate, and the gate key is
// key is not involved.
func TestSecretsCLIOnlyLocal(t *testing.T) {
	cfg, _ := cliConfig(t)
	err := runSecrets([]string{"--config", cfg, "list"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), `backend "local"`) {
		t.Fatalf("list on a Passbolt gate: %v", err)
	}
	if err := runSecrets(nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("no command: %v", err)
	}
}

func TestSecretsInitNoFirstAccess(t *testing.T) {
	cfg, state := localConfig(t)
	var out bytes.Buffer
	_, recPub := local.NewRecoveryKey()
	if err := runSecrets([]string{"--config", cfg, "init", "--no-first-access", "--recovery-public", encodeKey(recPub)}, &out); err != nil {
		t.Fatal(err)
	}
	if info, err := local.Open(state).Info(); err != nil || info.FirstAccess || !strings.Contains(out.String(), "recovery key") {
		t.Fatalf("store without a first access: %+v %v %q", info, err, out.String())
	}
}
