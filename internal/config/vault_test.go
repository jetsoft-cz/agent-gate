package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const examplePassbolt = `[passbolt]
url        = "https://passbolt.example.net"
credential = "passbolt-gate"                           # systemd-creds name of the sealed key of the gate's account
folder_id  = "00000000-0000-0000-0000-000000000001"
`

// loadWithVault loads the example with its [passbolt] section replaced.
func loadWithVault(t *testing.T, section string) (*Config, error) {
	t.Helper()
	base, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(base), examplePassbolt) {
		t.Fatal("the example's [passbolt] section changed – update examplePassbolt")
	}
	p := filepath.Join(t.TempDir(), "agent-gate.toml")
	if err := os.WriteFile(p, []byte(strings.Replace(string(base), examplePassbolt, section, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

// A configuration without [vault] is a Passbolt gate, as before the section
// existed.
func TestVaultDefaultsToPassbolt(t *testing.T) {
	c, err := Load(example)
	if err != nil {
		t.Fatal(err)
	}
	if c.Vault.Backend != VaultPassbolt || c.LocalVault() {
		t.Fatalf("backend %q", c.Vault.Backend)
	}
	c, err = loadWithVault(t, "[vault]\nbackend = \"passbolt\"\n"+examplePassbolt)
	if err != nil || c.Vault.Backend != VaultPassbolt {
		t.Fatalf("explicit passbolt: %v", err)
	}
}

func TestVaultLocal(t *testing.T) {
	c, err := loadWithVault(t, "[vault]\nbackend = \"local\"\ncredential = \"vault-gate\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.LocalVault() || c.Vault.Credential != "vault-gate" {
		t.Fatalf("vault %+v", c.Vault)
	}
}

func TestVaultInvalid(t *testing.T) {
	for name, tt := range map[string]struct{ section, want string }{
		"unknown backend":       {"[vault]\nbackend = \"bitwarden\"\n" + examplePassbolt, `vault.backend must be "passbolt" or "local"`},
		"local without key":     {"[vault]\nbackend = \"local\"\n", "vault.credential"},
		"local bad key name":    {"[vault]\nbackend = \"local\"\ncredential = \"../x\"\n", "vault.credential"},
		"local with passbolt":   {"[vault]\nbackend = \"local\"\ncredential = \"vault-gate\"\n" + examplePassbolt, "[passbolt] is set but vault.backend"},
		"passbolt with key":     {"[vault]\ncredential = \"vault-gate\"\n" + examplePassbolt, "vault.credential is the gate key"},
		"passbolt without sect": {"[vault]\nbackend = \"passbolt\"\n", "passbolt.url"},
		"unknown key":           {"[vault]\nbackend = \"local\"\ncredential = \"vault-gate\"\nfolder_id = \"x\"\n", "unknown keys"},
	} {
		_, err := loadWithVault(t, tt.section)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", name, err, tt.want)
		}
	}
}
