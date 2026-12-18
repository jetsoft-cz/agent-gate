package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const examplePassbolt = `[passbolt]
url        = "https://passbolt.example.net"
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

// The gate always keeps its secrets in its own store; [passbolt] only adds
// a source behind the passkey (0006 §5.5).
func TestPassboltOptional(t *testing.T) {
	c, err := Load(example)
	if err != nil {
		t.Fatal(err)
	}
	if !c.PassboltEnabled() {
		t.Fatal("the example's Passbolt folder is not enabled")
	}
	c, err = loadWithVault(t, "")
	if err != nil || c.PassboltEnabled() {
		t.Fatalf("without [passbolt]: %v", err)
	}
	if _, err := loadWithVault(t, "[vault]\n"); err != nil {
		t.Fatalf("an empty [vault]: %v", err)
	}
}

func TestVaultRefused(t *testing.T) {
	for name, tt := range map[string]struct{ section, want string }{
		"backend local":        {"[vault]\nbackend = \"local\"\n", "vault.backend is no longer used"},
		"backend passbolt":     {"[vault]\nbackend = \"passbolt\"\n" + examplePassbolt, "vault.backend is no longer used"},
		"gate key":             {"[vault]\ncredential = \"vault-gate\"\n", "vault.credential is no longer used"},
		"sealed passbolt key":  {strings.Replace(examplePassbolt, "[passbolt]\n", "[passbolt]\ncredential = \"passbolt-gate\"\n", 1), "passbolt.credential is no longer used"},
		"passbolt without url": {"[passbolt]\nfolder_id = \"00000000-0000-0000-0000-000000000001\"\n", "passbolt.url"},
		"passbolt plain http":  {strings.Replace(examplePassbolt, "https:", "http:", 1), "passbolt.url"},
		"passbolt no folder":   {"[passbolt]\nurl = \"https://passbolt.example.net\"\n", "passbolt.folder_id"},
		"unknown key":          {"[vault]\nfolder_id = \"x\"\n", "unknown keys"},
	} {
		_, err := loadWithVault(t, tt.section)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %q", name, err, tt.want)
		}
	}
}
