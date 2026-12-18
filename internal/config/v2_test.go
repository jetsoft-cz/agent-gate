package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
)

func TestExampleV2Settings(t *testing.T) {
	c, err := Load(example)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != 2 || c.Entra.MCPScope != "mcp" {
		t.Errorf("defaults: %+v %+v", c.Entra, c.Approval)
	}
	if c.Unlock.DefaultTTL.Duration != 8*time.Hour || c.Unlock.MaxTTL.Duration != 12*time.Hour {
		t.Errorf("unlock: %+v", c.Unlock)
	}
	if c.TargetTTL("router") != time.Hour || c.TargetTTL("ha-api") != 8*time.Hour || c.TargetTTL("nope") != 0 {
		t.Errorf("TargetTTL: router %s, ha-api %s", c.TargetTTL("router"), c.TargetTTL("ha-api"))
	}
	at := c.AccessTargets()
	if len(at) != len(c.Targets) || !at["router"].HasRW || at["cameras"].HasRW {
		t.Errorf("AccessTargets: %+v", at)
	}
	if c.UIURL() != "https://gate.example.net/admin" || c.MCPURL() != "https://gate.example.net/mcp" || c.RedirectURL() != "https://gate.example.net/admin/callback" {
		t.Errorf("derived URLs: UI %q, MCP %q, redirect %q", c.UIURL(), c.MCPURL(), c.RedirectURL())
	}
	ec := c.EntraConfig()
	if ec.MCPURL != "https://gate.example.net/mcp" || ec.TenantID != c.Entra.TenantID || ec.Validate() != nil {
		t.Errorf("EntraConfig: %+v", ec)
	}
	if len(c.MCPAllowedSources()) != 0 || len(c.UIAllowedSources()) != 0 {
		t.Error("source lists empty by default")
	}
}

// The base URL may carry a port; everything derived keeps it. An IP literal
// is refused: the gate is unlocked with a passkey, and an IP address cannot
// be a WebAuthn relying party ID.
func TestURLWithPort(t *testing.T) {
	for _, u := range []string{"https://192.0.2.7:8443", "https://[2001:db8::1]:8443"} {
		if _, err := loadMutated(t, `url          = "https://gate.example.net"`, `url = "`+u+`"`); err == nil || !strings.Contains(err.Error(), "unlocked with a passkey") {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"https://gate.example.net:8443"} {
		c, err := loadMutated(t, `url          = "https://gate.example.net"`, `url = "`+u+`"`)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		if c.MCPURL() != u+"/mcp" || c.RedirectURL() != u+"/admin/callback" || c.EntraConfig().Validate() != nil {
			t.Errorf("%s: %q %q", u, c.MCPURL(), c.RedirectURL())
		}
	}
}

func loadMutated(t *testing.T, from, to string) (*Config, error) {
	t.Helper()
	base, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	src := string(base)
	if !strings.Contains(src, from) {
		t.Fatalf("test setup: %q not found in example", from)
	}
	src = strings.Replace(src, from, to, 1)
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestAllowedSources(t *testing.T) {
	c, err := loadMutated(t, `mcp_allowed_sources = []`, `mcp_allowed_sources = ["160.79.104.0/21", "2001:db8::/32"]`)
	if err != nil {
		t.Fatal(err)
	}
	got := c.MCPAllowedSources()
	if len(got) != 2 || got[0] != netip.MustParsePrefix("160.79.104.0/21") || len(c.UIAllowedSources()) != 0 {
		t.Fatalf("mcp %v, ui %v", got, c.UIAllowedSources())
	}
	c, err = loadMutated(t, `ui_allowed_sources  = []`, `ui_allowed_sources = ["192.168.1.0/24"]`)
	if err != nil {
		t.Fatal(err)
	}
	if ui := c.UIAllowedSources(); len(ui) != 1 || ui[0] != netip.MustParsePrefix("192.168.1.0/24") || len(c.MCPAllowedSources()) != 0 {
		t.Fatalf("ui %v, mcp %v", ui, c.MCPAllowedSources())
	}
}

// [approval] passkey is refused whatever its value (0006); whether approving
// needs a passkey is a target's approval_passkey, "required" or nothing.
// The URL's host must be usable as a WebAuthn RP ID anyway (unlocking needs
// a passkey).
func TestPasskeySettings(t *testing.T) {
	const target = `unlock_ttl  = "1h"`
	for _, v := range []string{"off", "required"} {
		if _, err := loadMutated(t, "[unlock]\n", "[approval]\npasskey = \""+v+"\"\n\n[unlock]\n"); err == nil || !strings.Contains(err.Error(), "approval.passkey") {
			t.Errorf("[approval] passkey = %q: %v", v, err)
		}
	}
	for _, v := range []string{"off", "Required", "yes"} {
		if _, err := loadMutated(t, target, target+"\napproval_passkey = \""+v+"\""); err == nil || !strings.Contains(err.Error(), `approval_passkey must be "required"`) {
			t.Errorf("approval_passkey = %q: %v", v, err)
		}
	}
	c, err := loadMutated(t, target, target+"\napproval_passkey = \"required\"")
	if err != nil {
		t.Fatalf("approval_passkey = required: %v", err)
	}
	var on int
	for _, tg := range c.Targets {
		if tg.PasskeyAtApproval() {
			on++
		}
	}
	if on != 1 {
		t.Errorf("%d targets require the passkey, want 1", on)
	}
	c, err = Load(example)
	if err != nil {
		t.Fatal(err)
	}
	if pc := c.PasskeyConfig(); pc.RPID != "gate.example.net" || pc.RPOrigin != "https://gate.example.net" || pc.RPName != "agent-gate" {
		t.Errorf("RP %+v", pc)
	}
	for _, u := range []string{"https://192.0.2.7:8443", "https://[2001:db8::1]", "https://192.0.2.7", "https://gate.example.net:443"} {
		if _, err := loadMutated(t, `url          = "https://gate.example.net"`, `url = "`+u+`"`); err == nil || !strings.Contains(err.Error(), "unlocked with a passkey") {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestAllProblemsAtOnce(t *testing.T) {
	c := &Config{}
	err := c.Validate()
	if err == nil {
		t.Fatal("empty config accepted")
	}
	for _, want := range []string{"version = 2 is required", "server.listen", "server.url", "tls_cert", "state_dir", "mcp_client_ids"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

// The config's target names must be acceptable to the assignments store.
func TestTargetNamesFitAccess(t *testing.T) {
	c, err := Load(example)
	if err != nil {
		t.Fatal(err)
	}
	for name := range c.Targets {
		if err := access.ValidateTarget(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
