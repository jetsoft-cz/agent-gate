package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bootstrap of a gate from the environment alone, without Entra.
func singleUserEnv(extra map[string]string) map[string]string {
	env := map[string]string{
		EnvURL: "https://gate.example.org", EnvListen: "0.0.0.0:8443", EnvTLS: "off",
		EnvStateDir: "/data/state", EnvAuditDir: "/data/audit", EnvAuth: ServerAuthSingleUser,
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func TestAuthModes(t *testing.T) {
	entraEnv := map[string]string{
		EnvEntraTenantID: "99999999-2222-3333-4444-555555555555", EnvEntraClientID: "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee",
		EnvMCPClientIDs: "cccccccc-0000-0000-0000-000000000002",
	}
	for _, c := range []struct {
		name   string
		env    map[string]string
		single bool
		err    string
	}{
		{name: "single-user without Entra", env: singleUserEnv(nil), single: true},
		{name: "single-user with the tenant", env: singleUserEnv(map[string]string{EnvEntraTenantID: entraEnv[EnvEntraTenantID]}),
			err: `server.auth is "single-user": the gate uses no identity provider, so entra.tenant_id must be absent`},
		{name: "single-user with the MCP client ids", env: singleUserEnv(map[string]string{EnvMCPClientIDs: entraEnv[EnvMCPClientIDs]}),
			err: "entra.mcp_client_ids must be absent"},
		{name: "single-user with all of Entra", env: singleUserEnv(entraEnv),
			err: "entra.tenant_id, entra.client_id, entra.mcp_client_ids must be absent"},
		{name: "unknown mode", env: singleUserEnv(map[string]string{EnvAuth: "none"}), err: `server.auth must be "entra" or "single-user", got "none"`},
		// Entra: the default and the explicit value validate exactly as before
		{name: "entra (default) without Entra", env: singleUserEnv(map[string]string{EnvAuth: ""}), err: "entra.mcp_client_ids is required"},
		{name: "entra (explicit) without Entra", env: singleUserEnv(map[string]string{EnvAuth: ServerAuthEntra}), err: "entra.mcp_client_ids is required"},
		{name: "entra (default)", env: func() map[string]string {
			m := singleUserEnv(entraEnv)
			delete(m, EnvAuth)
			return m
		}()},
		{name: "entra (explicit)", env: singleUserEnv(map[string]string{EnvAuth: ServerAuthEntra, EnvEntraTenantID: entraEnv[EnvEntraTenantID],
			EnvEntraClientID: entraEnv[EnvEntraClientID], EnvMCPClientIDs: entraEnv[EnvMCPClientIDs]})},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := LoadBootstrap("", false, envOf(c.env))
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("error %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.SingleUser() != c.single {
				t.Errorf("SingleUser() = %t", cfg.SingleUser())
			}
			if c.single && (cfg.Entra.MCPScope != "" || cfg.Entra.TenantID != "") {
				t.Errorf("single-user gate with Entra settings: %+v", cfg.Entra)
			}
			if !c.single && cfg.Entra.MCPScope == "" {
				t.Error("Entra gate without the default scope")
			}
		})
	}
}

// The file's [server] auth, overridden by the environment; the [entra]
// table of the file refused next to single-user.
func TestAuthInFile(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "boot.toml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	base := "version = 2\n[server]\nauth = \"single-user\"\nurl = \"https://gate.example.org\"\nlisten = \"0.0.0.0:443\"\ntls = \"off\"\nstate_dir = \"/s\"\naudit_dir = \"/a\"\n"
	cfg, err := LoadBootstrap(write(base), true, envOf(nil))
	if err != nil || !cfg.SingleUser() {
		t.Fatalf("file: %v", err)
	}
	if _, err := LoadBootstrap(write(base+"[entra]\ntenant_id = \"99999999-2222-3333-4444-555555555555\"\n"), true, envOf(nil)); err == nil ||
		!strings.Contains(err.Error(), "entra.tenant_id must be absent") {
		t.Fatalf("file with [entra]: %v", err)
	}
	// the environment overrides the file
	if _, err := LoadBootstrap(write(base), true, envOf(map[string]string{EnvAuth: "entra"})); err == nil ||
		!strings.Contains(err.Error(), "entra.mcp_client_ids is required") {
		t.Fatalf("env entra over file single-user: %v", err)
	}
	// an import ignores it as bootstrap
	_, notes, err := ParseImport([]byte("version = 2\n[server]\nauth = \"single-user\"\n"))
	if err != nil || len(notes) == 0 || !strings.Contains(strings.Join(notes, " "), "server.auth") {
		t.Fatalf("import: %v %q", err, notes)
	}
}
