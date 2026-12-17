package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/config"
)

// cliConfig writes a bootstrap file (0006: no policy in it) with its own
// state and audit directories.
func cliConfig(t *testing.T) (cfgPath, stateDir string) {
	t.Helper()
	stateDir = t.TempDir()
	if err := os.Mkdir(filepath.Join(stateDir, "audit"), 0o700); err != nil { // created by the service
		t.Fatal(err)
	}
	src := `version = 2

[server]
url       = "https://agent-gate.example.com"
listen    = "127.0.0.1:8080"
tls       = "off"
state_dir = '` + stateDir + `'
audit_dir = '` + filepath.Join(stateDir, "audit") + `'

[entra]
tenant_id      = "00000000-0000-0000-0000-000000000001"
client_id      = "00000000-0000-0000-0000-000000000002"
mcp_client_ids = ["00000000-0000-0000-0000-000000000003"]
`
	cfgPath = filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, stateDir
}

// The gate starts from the environment alone: no file at the default path
// is no error, a named file that is missing is.
func TestBootstrapFromEnvironment(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		config.EnvURL: "https://gate.example.net", config.EnvEntraTenantID: "00000000-0000-0000-0000-000000000001",
		config.EnvEntraClientID: "00000000-0000-0000-0000-000000000002", config.EnvMCPClientIDs: "00000000-0000-0000-0000-000000000003",
		config.EnvStateDir: dir, config.EnvAuditDir: dir, config.EnvTLS: "off", config.EnvListen: ":8080",
	}
	getenv := func(k string) string { return env[k] }
	c, err := config.LoadBootstrap(filepath.Join(dir, "missing.toml"), false, getenv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.URL != "https://gate.example.net" || len(c.Targets) != 0 || c.Unlock.MaxTTL.Duration == 0 {
		t.Fatalf("bootstrap: %+v", c.Server)
	}
	if _, err := config.LoadBootstrap(filepath.Join(dir, "missing.toml"), true, getenv); err == nil {
		t.Fatal("a named file that is missing must be an error")
	}
}

// A bootstrap file with policy in it is refused, naming the sections; the
// example policy is not a bootstrap file but checks as an import.
func TestBootstrapRefusesPolicy(t *testing.T) {
	cfg, _ := cliConfig(t)
	b, _ := os.ReadFile(cfg)
	os.WriteFile(cfg, append(b, []byte("\n[unlock]\nmax_ttl = \"8h\"\n\n[allowlists.x]\ndeny_paths = [\"/x\"]\n")...), 0o600)
	_, err := loadBootstrap(cfg)
	if err == nil || !strings.Contains(err.Error(), "allowlists") || !strings.Contains(err.Error(), "unlock") || !strings.Contains(err.Error(), "Import") {
		t.Fatalf("policy in the bootstrap file: %v", err)
	}
	ex, err := os.ReadFile("../../examples/agent-gate.toml")
	if err != nil {
		t.Fatal(err)
	}
	c, notes, err := config.ParseImport(ex)
	if err != nil {
		t.Fatalf("the example does not import: %v", err)
	}
	if len(c.Targets) == 0 || !c.HasAssignments() || len(notes) != 1 || !strings.Contains(notes[0], "bootstrap") {
		t.Fatalf("example: %d targets, notes %q", len(c.Targets), notes)
	}
}
