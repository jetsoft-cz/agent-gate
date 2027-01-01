package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mintedBase is a complete configuration with an Entra-minted and a GitHub
// App-minted target (the shapes documented in design.md).
const mintedBase = `
version = 2

[server]
listen = "0.0.0.0:443"
url = "https://gate.example.net"
tls_cert = "/etc/agent-gate/tls/fullchain.pem"
tls_key = "/etc/agent-gate/tls/privkey.pem"
state_dir = "/var/lib/agent-gate"
audit_dir = "/var/log/agent-gate"

[entra]
tenant_id = "11111111-2222-3333-4444-555555555555"
client_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
mcp_client_ids = ["cccccccc-0000-0000-0000-000000000001"]

[passbolt]
url = "https://passbolt.example.net"
folder_id = "f1"

[unlock]
default_ttl = "8h"

[targets.azure-arm]
kind = "http"
base_url = "https://management.azure.com"
ro = { mode = "http-trusted", why = "service principal has only the Reader role", auth = "entra-client-credentials", credential = "azure-reader", tenant_id = "11111111-2222-3333-4444-555555555555", client_id = "00000000-0000-0000-0000-0000000000a1", scope = "https://management.azure.com/.default" }
rw = { auth = "entra-client-credentials", credential = "azure-writer", tenant_id = "11111111-2222-3333-4444-555555555555", client_id = "00000000-0000-0000-0000-0000000000a2", scope = "https://management.azure.com/.default" }

[targets.github]
kind = "http"
base_url = "https://api.github.com"
ro = { mode = "http-trusted", why = "token minted with read-only permissions, verified", auth = "github-app", credential = "github-app-key", app_id = "123456", installation_id = "7890", permissions = { contents = "read", metadata = "read" }, repositories = [] }
rw = { auth = "github-app", credential = "github-app-key", app_id = "123456", installation_id = "7890", permissions = { contents = "write", metadata = "read" } }

[targets.box]
kind = "ssh"
host = "192.0.2.1"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampl3"
ro = { mode = "ssh-trusted", why = "read-only user", user = "reader", credential = "box" }
`

func loadText(t *testing.T, src string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestMintedTargetsLoad(t *testing.T) {
	c, err := loadText(t, mintedBase)
	if err != nil {
		t.Fatal(err)
	}
	arm, gh := c.Targets["azure-arm"], c.Targets["github"]
	if !arm.RO.Minted() || !arm.RW.Minted() || !gh.RO.Minted() || c.Targets["box"].RO.Minted() {
		t.Fatal("Minted")
	}
	for _, a := range []*Access{arm.RO, arm.RW, gh.RO, gh.RW} {
		if _, err := a.NewMinter(nil); err != nil {
			t.Errorf("NewMinter: %v", err)
		}
	}
	// mode http-get works the same way (the gate then guarantees GET only)
	src := strings.Replace(mintedBase, `mode = "http-trusted", why = "service principal has only the Reader role"`,
		`mode = "http-get", extra_routes = ["POST /providers/Microsoft.ResourceGraph/resources"]`, 1)
	if _, err := loadText(t, src); err != nil {
		t.Fatalf("http-get: %v", err)
	}
	// overrides for tests and GitHub Enterprise: https only
	src = strings.Replace(mintedBase, `installation_id = "7890", permissions = { contents = "read"`,
		`installation_id = "7890", api_base = "https://github.example.net/api/v3", permissions = { contents = "read"`, 1)
	src = strings.Replace(src, `client_id = "00000000-0000-0000-0000-0000000000a1",`,
		`client_id = "00000000-0000-0000-0000-0000000000a1", mint_authority = "https://login.microsoftonline.us",`, 1)
	if _, err := loadText(t, src); err != nil {
		t.Fatalf("overrides: %v", err)
	}
}

func TestMintedInvalid(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		want           []string
	}{
		{"client_auth is not a setting", `scope = "https://management.azure.com/.default" }`, `scope = "https://management.azure.com/.default", client_auth = "secret" }`,
			[]string{"unknown keys", "client_auth"}},
		{"entra without tenant", `auth = "entra-client-credentials", credential = "azure-reader", tenant_id = "11111111-2222-3333-4444-555555555555", `,
			`auth = "entra-client-credentials", credential = "azure-reader", `, []string{"targets.azure-arm.ro: tenant_id must be a GUID"}},
		{"entra bad client id", `client_id = "00000000-0000-0000-0000-0000000000a1"`, `client_id = "reader-app"`,
			[]string{"targets.azure-arm.ro: client_id must be a GUID"}},
		{"entra without scope", `client_id = "00000000-0000-0000-0000-0000000000a2", scope = "https://management.azure.com/.default"`,
			`client_id = "00000000-0000-0000-0000-0000000000a2"`, []string{"targets.azure-arm.rw: scope must be exactly one URI"}},
		{"entra scope without .default", `client_id = "00000000-0000-0000-0000-0000000000a1", scope = "https://management.azure.com/.default"`,
			`client_id = "00000000-0000-0000-0000-0000000000a1", scope = "https://management.azure.com/user_impersonation"`, []string{"/.default"}},
		{"entra http authority", `client_id = "00000000-0000-0000-0000-0000000000a1",`, `client_id = "00000000-0000-0000-0000-0000000000a1", mint_authority = "http://127.0.0.1:1",`,
			[]string{"authority must be an absolute https URL"}},
		{"entra same service principal", `client_id = "00000000-0000-0000-0000-0000000000a2"`, `client_id = "00000000-0000-0000-0000-0000000000a1"`,
			[]string{"different service principals", "would mint the same token"}},
		{"entra same credential", `credential = "azure-writer"`, `credential = "azure-reader"`, []string{"different credentials"}},
		{"entra with github fields", `credential = "azure-reader",`, `credential = "azure-reader", app_id = "1",`,
			[]string{`targets.azure-arm.ro: app_id are for auth = "github-app"`}},
		{"github with entra fields", `credential = "github-app-key", app_id = "123456", installation_id = "7890", permissions = { contents = "read"`,
			`credential = "github-app-key", scope = "x", app_id = "123456", installation_id = "7890", permissions = { contents = "read"`, []string{`scope are for auth = "entra-client-credentials"`}},
		{"github ro write permission", `permissions = { contents = "read", metadata = "read" }`, `permissions = { contents = "write", metadata = "read" }`,
			[]string{`targets.github.ro.permissions.contents = "write": every ro permission must be "read"`}},
		{"github ro admin permission", `permissions = { contents = "read", metadata = "read" }`, `permissions = { contents = "read", metadata = "admin" }`,
			[]string{`ro.permissions.metadata = "admin"`}},
		{"github ro without permissions", `permissions = { contents = "read", metadata = "read" }, `, ``, []string{"targets.github.ro: permissions are required"}},
		{"github unrestricted is not a setting", `permissions = { contents = "write", metadata = "read" } }`, `unrestricted = true }`, []string{"unknown keys"}},
		{"github same permission set", `permissions = { contents = "write", metadata = "read" }`, `permissions = { contents = "read", metadata = "read" }`,
			[]string{"targets.github: ro and rw would mint the same token"}},
		{"github bad level", `permissions = { contents = "write", metadata = "read" }`, `permissions = { contents = "owner", metadata = "read" }`,
			[]string{"level must be read, write or admin"}},
		{"github bad installation", `installation_id = "7890", permissions = { contents = "write"`, `installation_id = "x", permissions = { contents = "write"`,
			[]string{"targets.github.rw: installation_id must be numeric"}},
		{"github repository with owner", `repositories = []`, `repositories = ["org/repo"]`, []string{"name only, without owner"}},
		{"github http api base", `installation_id = "7890", permissions = { contents = "read"`, `installation_id = "7890", api_base = "http://github.example.net", permissions = { contents = "read"`,
			[]string{"api_base must be an absolute https URL"}},
		{"minted over plain http", `base_url = "https://api.github.com"`, "base_url = \"http://api.github.com\"\nallow_plain_http = true",
			[]string{"targets.github: a minted token is sent only over https"}},
		{"minted fields on a static auth", `ro = { mode = "ssh-trusted"`, "[targets.cam]\nkind = \"http\"\nbase_url = \"https://cam.example.net\"\nro = { mode = \"http-get\", auth = \"bearer\", credential = \"cam\", app_id = \"1\", tenant_id = \"x\" }\n\n[targets.box2]\nkind = \"ssh\"\nhost = \"192.0.2.2\"\nhost_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampl3\"\nro = { mode = \"ssh-trusted\"",
			[]string{`targets.cam.ro: tenant_id / app_id are only for auth = "entra-client-credentials" or "github-app"`}},
		{"minted fields on an ssh target", `user = "reader", credential = "box" }`, `user = "reader", credential = "box", auth = "github-app", app_id = "1", permissions = { contents = "read" } }`,
			[]string{`targets.box.ro.auth must be "password" or absent (a private key) for ssh targets, got "github-app"`, "targets.box.ro: app_id / permissions are minted-credential settings of http targets"}},
		{"unknown auth", `auth = "github-app", credential = "github-app-key", app_id = "123456", installation_id = "7890", permissions = { contents = "write"`,
			`auth = "github-pat", credential = "github-app-key", app_id = "123456", installation_id = "7890", permissions = { contents = "write"`, []string{"rw.auth must be bearer, basic, digest, header:<Name>, entra-client-credentials or github-app"}},
		{"rw with why", `rw = { auth = "entra-client-credentials"`, `rw = { why = "x", auth = "entra-client-credentials"`, []string{"rw takes no mode, extra_routes, deny_routes, reads or why"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(mintedBase, tc.from) {
				t.Fatalf("test setup: %q not found", tc.from)
			}
			_, err := loadText(t, strings.Replace(mintedBase, tc.from, tc.to, 1))
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("want %q in:\n%v", w, err)
				}
			}
		})
	}
}

// Several minted-credential problems in different targets are all reported.
func TestMintedAllProblemsAtOnce(t *testing.T) {
	src := strings.Replace(mintedBase, `client_id = "00000000-0000-0000-0000-0000000000a2"`, `client_id = "00000000-0000-0000-0000-0000000000a1"`, 1)
	src = strings.Replace(src, `permissions = { contents = "read", metadata = "read" }`, `permissions = { contents = "write", metadata = "read" }`, 1)
	src = strings.Replace(src, `installation_id = "7890", permissions = { contents = "write"`, `installation_id = "x", permissions = { contents = "write"`, 1)
	_, err := loadText(t, src)
	if err == nil {
		t.Fatal("accepted")
	}
	for _, w := range []string{"different service principals", "every ro permission must be \"read\"", "installation_id must be numeric"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("missing %q in %v", w, err)
		}
	}
}

// The commented cloud targets in the shipped example are valid once
// uncommented (they must not rot).
func TestExampleCloudTargets(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	on := false
	for _, line := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(line, "# [targets.azure-arm]"):
			on = true
		case strings.HasPrefix(line, "# ── allowlists"), strings.HasPrefix(line, "# ── put_file"):
			on = false
		}
		if on && strings.HasPrefix(line, "#") {
			line = strings.TrimPrefix(strings.TrimPrefix(line, "#"), " ")
			if strings.HasPrefix(line, "#") {
				continue
			}
		}
		out = append(out, line)
	}
	c, err := loadText(t, strings.Join(out, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"azure-arm", "graph", "log-analytics", "github"} {
		if tg, ok := c.Targets[name]; !ok || !tg.RO.Minted() {
			t.Errorf("target %s missing or not minted", name)
		}
	}
}

// auth = "password" is for ssh targets only, and the only auth they take.
func TestSSHPasswordAuth(t *testing.T) {
	const ro = `user = "reader", credential = "box" }`
	c, err := loadText(t, strings.Replace(mintedBase, ro, `user = "reader", credential = "box", auth = "password" }`, 1))
	if err != nil || c.Targets["box"].RO.Auth != AuthPassword {
		t.Fatalf("%v", err)
	}
	for to, want := range map[string]string{
		`user = "reader", credential = "box", auth = "basic" }`:                                "targets.box.ro.auth must be",
		`user = "reader", credential = "box", auth = "Password" }`:                             "targets.box.ro.auth must be",
		`user = "reader", auth = "password" }`:                                                 "targets.box.ro.credential",
		`user = "", credential = "box", auth = "password" }`:                                   "targets.box.ro.user",
		`user = "reader", credential = "box", auth = "password", extra_routes = ["POST /x"] }`: "extra_routes / deny_routes / reads are for http targets",
	} {
		if _, err := loadText(t, strings.Replace(mintedBase, ro, to, 1)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", to, err)
		}
	}
	noKey := strings.Replace(mintedBase, "host = \"192.0.2.1\"\nhost_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampl3\"", `host = "192.0.2.1"`, 1)
	if _, err := loadText(t, strings.Replace(noKey, ro, `user = "reader", credential = "box", auth = "password" }`, 1)); err == nil || !strings.Contains(err.Error(), "host_key") {
		t.Errorf("no host_key: %v", err)
	}
	web := mintedBase + "\n[targets.cam]\nkind = \"http\"\nbase_url = \"https://cam.example.net\"\nro = { mode = \"http-get\", auth = \"password\", credential = \"cam\" }\n"
	if _, err := loadText(t, web); err == nil || !strings.Contains(err.Error(), "targets.cam.ro.auth must be bearer") {
		t.Errorf("http: %v", err)
	}
}
