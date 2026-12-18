package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// loadEnvMutated is loadMutated with an environment.
func loadEnvMutated(t *testing.T, from, to string, env map[string]string) (*Config, error) {
	t.Helper()
	base, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	src := string(base)
	if from != "" {
		if !strings.Contains(src, from) {
			t.Fatalf("test setup: %q not found in example", from)
		}
		src = strings.Replace(src, from, to, 1)
	}
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadEnv(p, envOf(env))
}

const certLines = "tls_cert     = \"/etc/agent-gate/tls/fullchain.pem\"     # one public certificate,\ntls_key      = \"/etc/agent-gate/tls/privkey.pem\"       # renewed in place (re-read without a restart)\n"

func TestTLSOff(t *testing.T) {
	// default: on, certificate required
	c, err := Load(example)
	if err != nil || !c.TLSEnabled() || c.Server.TLS != TLSOn {
		t.Fatalf("default: %v %+v", err, c.Server)
	}
	// off without certificate files
	c, err = loadEnvMutated(t, certLines, "tls = \"off\"\n", nil)
	if err != nil || c.TLSEnabled() {
		t.Fatalf("off: %v", err)
	}
	// off with a certificate refused
	if _, err = loadEnvMutated(t, certLines, certLines+"tls = \"off\"\n", nil); err == nil || !strings.Contains(err.Error(), "tls_cert/tls_key are set") {
		t.Fatalf("off with cert: %v", err)
	}
	// on without a certificate refused (as before)
	if _, err = loadEnvMutated(t, certLines, "", nil); err == nil || !strings.Contains(err.Error(), "tls_cert must be an absolute path") {
		t.Fatalf("on without cert: %v", err)
	}
	if _, err = loadEnvMutated(t, certLines, "tls = \"maybe\"\n", nil); err == nil || !strings.Contains(err.Error(), "server.tls must be") {
		t.Fatalf("bad value: %v", err)
	}
	// from the environment, validated by the same rules
	if _, err = loadEnvMutated(t, "", "", map[string]string{EnvTLS: "off"}); err == nil || !strings.Contains(err.Error(), "tls_cert/tls_key are set") {
		t.Fatalf("env off with file cert: %v", err)
	}
}

func TestTrustedProxyHopsSetting(t *testing.T) {
	c, err := Load(example)
	if err != nil || c.Server.TrustedProxyHops != 0 {
		t.Fatalf("default: %v %d", err, c.Server.TrustedProxyHops)
	}
	c, err = loadEnvMutated(t, certLines, "tls = \"off\"\ntrusted_proxy_hops = 2\n", nil)
	if err != nil || c.Server.TrustedProxyHops != 2 {
		t.Fatalf("file: %v", err)
	}
	for _, v := range []string{"-1", "9"} {
		if _, err = loadEnvMutated(t, "", "", map[string]string{EnvTrustedProxyHop: v}); err == nil || !strings.Contains(err.Error(), "trusted_proxy_hops") {
			t.Errorf("hops %s: %v", v, err)
		}
	}
	if _, err = loadEnvMutated(t, "", "", map[string]string{EnvTrustedProxyHop: "one"}); err == nil || !strings.Contains(err.Error(), EnvTrustedProxyHop) {
		t.Errorf("not a number: %v", err)
	}
}

// Environment variables override the file; empty ones do not.
func TestEnvOverrides(t *testing.T) {
	c, err := loadEnvMutated(t, "", "", map[string]string{
		EnvURL: "https://gate.example.org", EnvEntraTenantID: "99999999-2222-3333-4444-555555555555",
		EnvEntraClientID: "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee", EnvMCPClientIDs: " cccccccc-0000-0000-0000-000000000002 , ,cccccccc-0000-0000-0000-000000000003",
		EnvListen: "127.0.0.1:9000", EnvStateDir: "/data/state", EnvAuditDir: "/data/audit", EnvTrustedProxyHop: "1",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := c.Server
	if s.URL != "https://gate.example.org" || s.Listen != "127.0.0.1:9000" || s.StateDir != "/data/state" || s.AuditDir != "/data/audit" || s.TrustedProxyHops != 1 {
		t.Errorf("server: %+v", s)
	}
	if c.Entra.TenantID != "99999999-2222-3333-4444-555555555555" || c.Entra.ClientID != "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Errorf("entra: %+v", c.Entra)
	}
	if got := strings.Join(c.Entra.MCPClientIDs, "|"); got != "cccccccc-0000-0000-0000-000000000002|cccccccc-0000-0000-0000-000000000003" {
		t.Errorf("mcp client ids: %q", got)
	}
	if c.RedirectURL() != "https://gate.example.org/admin/callback" {
		t.Errorf("derived URL: %s", c.RedirectURL())
	}
	// empty values do not override
	base, _ := Load(example)
	c, err = loadEnvMutated(t, "", "", map[string]string{EnvURL: "", EnvListen: "  ", EnvMCPClientIDs: ""})
	if err != nil || c.Server.URL != base.Server.URL || c.Server.Listen != base.Server.Listen || len(c.Entra.MCPClientIDs) != len(base.Entra.MCPClientIDs) {
		t.Errorf("empty env changed the file's values: %v %+v", err, c.Server)
	}
	// overrides are validated
	if _, err = loadEnvMutated(t, "", "", map[string]string{EnvURL: "http://gate.example.org"}); err == nil || !strings.Contains(err.Error(), "server.url") {
		t.Errorf("bad url: %v", err)
	}
	if _, err = loadEnvMutated(t, "", "", map[string]string{EnvStateDir: "relative"}); err == nil || !strings.Contains(err.Error(), "state_dir") {
		t.Errorf("relative state dir: %v", err)
	}
}

// PORT is the last resort for the listen address.
func TestPortFallback(t *testing.T) {
	listenLine := `listen       = "0.0.0.0:443"`
	c, err := loadEnvMutated(t, listenLine, "", map[string]string{EnvPort: "8080"})
	if err != nil || c.Server.Listen != "0.0.0.0:8080" {
		t.Fatalf("PORT without listen: %v %q", err, c.Server.Listen)
	}
	c, err = loadEnvMutated(t, "", "", map[string]string{EnvPort: "8080"})
	if err != nil || c.Server.Listen != "0.0.0.0:443" {
		t.Fatalf("file's listen wins over PORT: %v %q", err, c.Server.Listen)
	}
	c, err = loadEnvMutated(t, "", "", map[string]string{EnvPort: "8080", EnvListen: "0.0.0.0:9"})
	if err != nil || c.Server.Listen != "0.0.0.0:9" {
		t.Fatalf("AGENT_GATE_LISTEN wins over PORT: %v %q", err, c.Server.Listen)
	}
	if _, err = loadEnvMutated(t, listenLine, "", nil); err == nil || !strings.Contains(err.Error(), "server.listen") {
		t.Fatalf("no listen at all: %v", err)
	}
}

func TestTLSACME(t *testing.T) {
	acme := "tls = \"acme\"\n"
	c, err := loadEnvMutated(t, certLines, acme, nil)
	if err != nil || !c.ACME() || !c.TLSEnabled() {
		t.Fatalf("acme: %v", err)
	}
	if c.Server.ACMEDirectory != DefaultACMEDirectory || c.Server.ACMEEmail != "" {
		t.Errorf("defaults: %+v", c.Server)
	}
	if c.ACMEHost() != "gate.example.net" || c.ACMECacheDir() != filepath.Join("/var/lib/agent-gate", "acme") {
		t.Errorf("host %q, cache %q", c.ACMEHost(), c.ACMECacheDir())
	}
	// from the environment alone, with the staging directory and a contact
	c, err = loadEnvMutated(t, certLines, "", map[string]string{EnvTLS: "acme",
		EnvACMEDirectory: "https://acme-staging-v02.api.letsencrypt.org/directory", EnvACMEEmail: "ops@example.net"})
	if err != nil || c.Server.ACMEDirectory != "https://acme-staging-v02.api.letsencrypt.org/directory" || c.Server.ACMEEmail != "ops@example.net" {
		t.Fatalf("env: %v %+v", err, c.Server)
	}
	// the file's own settings
	c, err = loadEnvMutated(t, certLines, acme+"acme_directory = \"https://ca.example.net/dir\"\nacme_email = \"a@example.net\"\n", nil)
	if err != nil || c.Server.ACMEDirectory != "https://ca.example.net/dir" {
		t.Fatalf("file: %v", err)
	}

	for _, tc := range []struct {
		name, from, to string
		env            map[string]string
		want           string
	}{
		{"certificate files", certLines, acme + certLines, nil, "tls_cert/tls_key are set"},
		{"proxy in front", certLines, acme + "trusted_proxy_hops = 1\n", nil, "trusted_proxy_hops = 1"},
		{"proxy hops from the environment", certLines, acme, map[string]string{EnvTrustedProxyHop: "2"}, "trusted_proxy_hops = 2"},
		{"url on another port", certLines, acme, map[string]string{EnvURL: "https://gate.example.net:8443"}, "must be on 443"},
		{"url with an IP address", certLines, acme, map[string]string{EnvURL: "https://192.0.2.10"}, "IP address"},
		{"url with a single label", certLines, acme, map[string]string{EnvURL: "https://gate"}, "fully qualified DNS name"},
		{"directory over http", certLines, acme + "acme_directory = \"http://ca.example.net/dir\"\n", nil, "acme_directory must be an https URL"},
		{"directory not a URL", certLines, acme, map[string]string{EnvACMEDirectory: "letsencrypt"}, "acme_directory must be an https URL"},
		{"email with a name", certLines, acme + "acme_email = \"Ops <ops@example.net>\"\n", nil, "acme_email must be a plain e-mail"},
		{"email garbage", certLines, acme, map[string]string{EnvACMEEmail: "ops"}, "acme_email must be a plain e-mail"},
		{"directory without acme", certLines, certLines + "acme_directory = \"https://ca.example.net/dir\"\n", nil, "server.tls is not \"acme\""},
		{"email with tls off", certLines, "tls = \"off\"\n", map[string]string{EnvACMEEmail: "ops@example.net"}, "server.tls is not \"acme\""},
		{"unknown mode", certLines, "tls = \"lets-encrypt\"\n", nil, "must be \"on\", \"acme\" or \"off\""},
	} {
		if _, err := loadEnvMutated(t, tc.from, tc.to, tc.env); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want %q, got %v", tc.name, tc.want, err)
		}
	}
	// 443 written out is refused (by the passkey rule: browsers send the origin without it)
	if _, err := loadEnvMutated(t, certLines, acme, map[string]string{EnvURL: "https://gate.example.net:443"}); err == nil {
		t.Error("url with :443 accepted")
	}
}
