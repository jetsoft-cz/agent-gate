package config

import (
	"os"
	"strings"
	"testing"
)

func TestAuditForwardConfig(t *testing.T) {
	for _, ok := range []string{
		"",
		"[audit]\nforward = \"syslog+tls://logs.example.com:6514\"\n",
		"[audit]\nforward = \"syslog+tls://logs.example.com:6514\"\nforward_ca = \"/etc/agent-gate/log-ca.pem\"\n",
		"[audit]\nforward = \"syslog+tcp://192.0.2.10:514\"\n",
		"[audit]\nforward = \"syslog+tcp://192.0.2.10:514\"\nforward_content = true\n",
		"[audit]\nforward = \"syslog+udp://[2001:db8::10]:514\"\n",
	} {
		c, err := loadText(t, mintedBase+ok)
		if err != nil {
			t.Errorf("%q: %v", ok, err)
			continue
		}
		if ok == "" && c.Audit.Forward != "" {
			t.Error("forwarding must be off by default")
		}
	}
	for _, tt := range []struct{ toml, want string }{
		{"[audit]\nforward = \"tcp://h:514\"\n", "audit.forward: scheme must be"},
		{"[audit]\nforward = \"syslog+tls://h\"\n", "audit.forward: needs a port"},
		{"[audit]\nforward = \"syslog+tls://h:6514/x\"\n", "audit.forward: must be scheme://host:port"},
		{"[audit]\nforward = \"syslog+tcp://h:514\"\nforward_ca = \"/etc/ca.pem\"\n", "forward_ca is only for syslog+tls"},
		{"[audit]\nforward = \"syslog+udp://h:514\"\nforward_ca = \"/etc/ca.pem\"\n", "forward_ca is only for syslog+tls"},
		{"[audit]\nforward_ca = \"/etc/ca.pem\"\n", "audit.forward is not"},
		{"[audit]\nforward_content = true\n", "audit.forward_content is set but audit.forward is not"},
		{"[audit]\nforward = \"syslog+tls://h:6514\"\nforward_ca = \"ca.pem\"\n", "absolute path"},
		{"[audit]\nforward = \"syslog+tls://h:6514\"\ninsecure_skip_verify = true\n", "unknown keys"},
	} {
		_, err := loadText(t, mintedBase+tt.toml)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%q: want %q, got %v", tt.toml, tt.want, err)
		}
	}
}

// The commented [audit] block of examples/agent-gate.toml loads when
// uncommented.
func TestExampleAuditBlock(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, l := range []string{"[audit]", "forward    =", "forward_ca ="} {
		if !strings.Contains(src, "# "+l) {
			t.Fatalf("example has no commented %q", l)
		}
		src = strings.Replace(src, "# "+l, l, 1)
	}
	c, err := loadText(t, src)
	if err != nil {
		t.Fatal(err)
	}
	if c.Audit.Forward != "syslog+tls://logs.example.net:6514" || c.Audit.ForwardCA != "/etc/agent-gate/log-ca.pem" {
		t.Errorf("audit %+v", c.Audit)
	}
}
