package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

const example = "../../examples/agent-gate.toml"

func TestExampleLoads(t *testing.T) {
	c, err := Load(example)
	if err != nil {
		t.Fatal(err)
	}
	if c.Allowlist("ha-read") == nil || c.Allowlist("openwrt-read") == nil {
		t.Fatal("allowlists not compiled")
	}
}

// TestExampleAllowlists checks the shipped example allowlists against commands an
// agent really uses and against known write / secret-reading attempts.
func TestExampleAllowlists(t *testing.T) {
	c, err := Load(example)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct{ allow, deny []string }{
		"ha-read": {
			allow: []string{
				"ha core logs",
				"ha core logs --lines 200",
				"ha core info",
				"ha core check",
				"ha supervisor logs",
				"ha addons list",
				"ha addons info core_mosquitto",
				"ha addons logs core_mosquitto",
				"ha backups list",
				"ha info",
				"ha core info --raw-json",
				"ha core logs --no-progress --lines 50",
				"ha addons logs core_mosquitto --lines 20 --raw-json",
				"cat /config/automations.yaml",
				"grep -rn alias /config/automations.yaml",
				"find /config -name '*.yaml'",
				"tail -n 100 /config/home-assistant.log",
			},
			deny: []string{
				"ha core restart",
				"ha core update",
				"ha core rebuild",
				"ha host reboot",
				"ha os update",
				"ha backups remove abc",
				"ha backups restore abc",
				"ha backups new",
				"ha addons uninstall core_mosquitto",
				"ha addons restart core_mosquitto",
				"ha addons install x",
				"ha addons options x --boot auto",
				"ha supervisor repair",
				"ha dns reset",
				"ha jobs reset",
				"ha resolution fix",
				"ha network update",
				"ha core logs restart",
				"ha core info --endpoint 203.0.113.5:8080",
				"ha core info --api-token x",
				"ha info --endpoint 203.0.113.5",
				"ha core logs --follow",
				"ha core logs --lines x",
				"ha core logs --lines",
				"cat /config/secrets.yaml",
				"cat /config/.storage/auth",
				"cat /config/.storage/auth_provider.homeassistant",
				"cat /config/.storage/application_credentials_token",
				"find /config -delete",
				"sed -n 1p /config/a.yaml",
				"docker ps",
			},
		},
		"openwrt-read": {
			allow: []string{
				"uci show network",
				"uci export firewall",
				"logread",
				"logread -l 100",
				"logread -e dnsmasq",
				"logread -l 50 -e netifd -t",
				"wg show",
				"wg show wg0",
				"wg show wg0 peers",
				"cat /proc/meminfo",
				"cat /proc/net/dev",
				"ip -4 route show",
				"ip addr show",
				"ip a",
				"ip -4 addr show dev br-lan",
				"ip route",
				"ip -6 route show table main",
				"ip route show to 10.0.0.0/24",
				"ip link show",
				"ip -s link show dev eth0",
				"ip -br link show up",
				"ip neigh",
				"ip rule list",
				"ubus list",
				"ubus call system board",
				"ubus call network.interface.lan status",
				"opkg list-installed",
				"nft list ruleset",
				"dmesg",
			},
			deny: []string{
				"uci set network.lan.ipaddr=1.2.3.4",
				"uci commit network",
				"uci delete network.lan",
				"wg set wg0 private-key /tmp/k",
				"wg show wg0 private-key",
				"wg show wg0 preshared-keys",
				"wg show all dump",
				"wg showconf wg0",
				"cat ../etc/shadow",
				"cat /proc/self/root/etc/shadow",
				"grep -f/etc/shadow x",
				"ip route add default via 1.1.1.1",
				"ip route flush table main show",
				"ip -ba /tmp/x show",
				// iproute2 abbreviations: se = set, a = add, ex = exec
				"ip link se dev br-lan down alias show",
				"ip link set dev br-lan down",
				"ip link s dev br-lan down",
				"ip netns a show",
				"ip netns ex show sh show",
				"ip netns exec x sh",
				"ip route flush table main",
				"ip route add default via 1.2.3.4",
				"ip addr add 10.0.0.1/24 dev lo",
				"ip -batch /tmp/x",
				"ip -force addr show",
				"ip monitor",
				"ip route get 1.1.1.1",
				"ip route save",
				"ip route restore",
				"ip addr show dev lo; id",
				"ip addr dev lo",
				"ip link show dev br-lan set",
				"logread -F /etc/config/network",
				"logread -p /etc/passwd",
				"logread -r 203.0.113.5 514",
				"logread -f",
				"logread -u",
				"logread -S 128",
				"logread -e -F",
				"logread -l 10 -F /tmp/x",
				"ubus call system reboot",
				"ubus call network reload",
				"ubus call uci set",
				"opkg install x",
				"opkg remove x",
				"nft flush ruleset",
				"nft add rule inet x y drop",
				"dmesg -c",
				"dmesg --cle",
				"cat /etc/shadow",
				"cat /etc/dropbear/dropbear_ed25519_host_key",
				"reboot",
				"sysupgrade -n /tmp/x",
				"firstboot",
			},
		},
	}
	for name, cs := range cases {
		al := c.Allowlist(name)
		run := func(cmd string) error {
			argv, err := policy.Split(cmd)
			if err != nil {
				return err
			}
			return al.Check(argv)
		}
		for _, cmd := range cs.allow {
			if err := run(cmd); err != nil {
				t.Errorf("%s: %q: unexpected %v", name, cmd, err)
			}
		}
		for _, cmd := range cs.deny {
			if err := run(cmd); err == nil {
				t.Errorf("%s: %q: allowed, want denied", name, cmd)
			}
		}
	}
}

// TestInvalid mutates the example and expects a specific validation error.
func TestInvalid(t *testing.T) {
	base, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, from, to, want string
	}{
		{"unknown key", `[passbolt]`, "[passbolt]\nusername = \"x\"", "unknown keys"},
		{"v1 profile", `[passbolt]`, "[profiles.x]\ntoken_sha256 = \"x\"\n[passbolt]", "unknown keys"},
		{"v1 google key", `[entra]`, "oidc_client_id = \"x\"\n[entra]", "unknown keys"},
		{"no version", `version = 2`, ``, "version = 2 is required"},
		{"version 1", `version = 2`, `version = 1`, "version = 2 is required"},
		{"plain passbolt", `url        = "https://passbolt.example.net"`, `url = "http://passbolt.example.net"`, "passbolt.url"},
		{"no passbolt folder", `folder_id  = "00000000-0000-0000-0000-000000000001"`, ``, "passbolt.folder_id"},
		{"sealed passbolt key", `folder_id  = "00000000-0000-0000-0000-000000000001"`, "folder_id = \"00000000-0000-0000-0000-000000000001\"\ncredential = \"passbolt-gate\"", "passbolt.credential is no longer used"},
		{"bad listen", `listen       = "0.0.0.0:443"`, `listen = "443"`, "server.listen"},
		{"v1 two listeners", `listen       = "0.0.0.0:443"`, "listen = \"0.0.0.0:443\"\nui_listen = \"0.0.0.0:8443\"", "unknown keys"},
		{"v1 mcp_url", `listen       = "0.0.0.0:443"`, "listen = \"0.0.0.0:443\"\nmcp_url = \"https://gate.example.net/mcp\"", "unknown keys"},
		{"v1 allowed_sources", `listen       = "0.0.0.0:443"`, "listen = \"0.0.0.0:443\"\nallowed_sources = []", "unknown keys"},
		{"no url", `url          = "https://gate.example.net"`, ``, "server.url"},
		{"url http", `url          = "https://gate.example.net"`, `url = "http://gate.example.net"`, "server.url: must use https"},
		{"url path", `url          = "https://gate.example.net"`, `url = "https://gate.example.net/mcp"`, "server.url: must not have a path"},
		{"url trailing slash", `url          = "https://gate.example.net"`, `url = "https://gate.example.net/"`, "server.url: must not have a path"},
		{"url query", `url          = "https://gate.example.net"`, `url = "https://gate.example.net?x=1"`, "server.url: must not contain a query"},
		{"url fragment", `url          = "https://gate.example.net"`, `url = "https://gate.example.net#x"`, "server.url: must not contain a query"},
		{"url userinfo", `url          = "https://gate.example.net"`, `url = "https://u@gate.example.net"`, "server.url: must not contain user info"},
		{"url empty port", `url          = "https://gate.example.net"`, `url = "https://gate.example.net:"`, "server.url: empty port"},
		{"url bad port", `url          = "https://gate.example.net"`, `url = "https://gate.example.net:99999"`, "server.url: port out of range"},
		{"url no host", `url          = "https://gate.example.net"`, `url = "https://:443"`, "server.url: needs a host"},
		{"relative tls path", `tls_key      = "/etc/agent-gate/tls/privkey.pem"`, `tls_key = "privkey.pem"`, "tls_key must be an absolute"},
		{"relative state dir", `state_dir    = "/var/lib/agent-gate"`, `state_dir = "state"`, "state_dir must be an absolute"},
		{"bad mcp cidr", `mcp_allowed_sources = []`, `mcp_allowed_sources = ["10.0.0.1"]`, "server.mcp_allowed_sources: \"10.0.0.1\" is not a CIDR"},
		{"mcp cidr host bits", `mcp_allowed_sources = []`, `mcp_allowed_sources = ["10.0.0.1/8"]`, "host bits"},
		{"bad ui cidr", `ui_allowed_sources  = []`, `ui_allowed_sources = ["x"]`, "server.ui_allowed_sources: \"x\" is not a CIDR"},
		{"ui cidr host bits", `ui_allowed_sources  = []`, `ui_allowed_sources = ["192.168.1.1/24"]`, "did you mean 192.168.1.0/24"},
		{"tenant not guid", `tenant_id = "11111111-2222-3333-4444-555555555555"`, `tenant_id = "common"`, "tenant_id must be a GUID"},
		{"client not guid", `client_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"`, `client_id = "api://gate"`, "client_id must be a GUID"},
		{"bad mcp client id", `mcp_client_ids = ["cccccccc-0000-0000-0000-000000000001"]`, `mcp_client_ids = ["claude"]`, "not a GUID"},
		{"no mcp client ids", `mcp_client_ids = ["cccccccc-0000-0000-0000-000000000001"]`, ``, "entra.mcp_client_ids is required"},
		{"empty mcp client ids", `mcp_client_ids = ["cccccccc-0000-0000-0000-000000000001"]`, `mcp_client_ids = []`, "entra.mcp_client_ids is required"},
		{"bad scope", `mcp_scope = "mcp"`, `mcp_scope = "a b"`, "invalid MCP scope"},
		{"removed client secret credential", `[entra]`, "[entra]\nclient_secret_credential = \"entra-client-secret\"", "unknown keys: entra.client_secret_credential"},
		{"ttl too long", `max_ttl     = "12h"`, `max_ttl = "48h"`, "unlock.max_ttl"},
		{"default above max", `default_ttl = "8h"`, `default_ttl = "13h"`, "unlock.default_ttl"},
		{"no default ttl", `default_ttl = "8h"`, ``, "unlock.default_ttl"},
		{"target ttl above max", `unlock_ttl  = "1h"`, `unlock_ttl = "13h"`, "unlock_ttl must be"},
		{"target ttl tiny", `unlock_ttl  = "1h"`, `unlock_ttl = "1s"`, "unlock_ttl must be"},
		{"bad passkey", `passkey = "off"`, `passkey = "maybe"`, "approval.passkey must be"},
		{"bad target passkey", `unlock_ttl  = "1h"`, "approval_passkey = \"yes\"", "approval_passkey must be"},
		{"trusted without why", `, why = "user group has policy=ssh,read only – the router refuses writes"`, ``, "ro.why is required"},
		{"bad ro mode", `mode = "ssh-allowlist", user = "root"`, `mode = "ssh-anything", user = "root"`, "ro.mode must be"},
		{"http mode on ssh", `mode = "ssh-allowlist", user = "root"`, `mode = "http-get", user = "root"`, "ro.mode must be"},
		{"unknown allowlist", `allowlist = "openwrt-read"`, `allowlist = "nope"`, `unknown allowlist "nope"`},
		{"no host key", `host_key    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampl3"`, ``, "host_key"},
		{"plain http not allowed", "allow_plain_http = true\n", "", "allow_plain_http"},
		{"tls_server_name on ssh", `host        = "192.168.2.10"`, "host        = \"192.168.2.10\"\ntls_server_name = \"router.example.net\"", "tls_fingerprint / tls_server_name / tls_legacy_rsa are for http targets"},
		{"tls_server_name on plain http", "allow_plain_http = true\n", "allow_plain_http = true\ntls_server_name = \"cam.example.net\"\n", "tls_server_name needs an https base_url"},
		{"tls_legacy_rsa on ssh", `host        = "192.168.2.10"`, "host        = \"192.168.2.10\"\ntls_legacy_rsa = true", "tls_legacy_rsa are for http targets"},
		{"tls_legacy_rsa on plain http", "allow_plain_http = true\n", "allow_plain_http = true\ntls_legacy_rsa = true\n", "tls_legacy_rsa needs an https base_url"},
		{"tls_server_name with port", `tls_server_name = "ha.example.net"`, `tls_server_name = "ha.example.net:8123"`, "without a port"},
		{"tls_server_name with scheme", `tls_server_name = "ha.example.net"`, `tls_server_name = "https://ha.example.net"`, "without a scheme"},
		{"tls_server_name with path", `tls_server_name = "ha.example.net"`, `tls_server_name = "ha.example.net/api"`, "without a path"},
		{"tls_server_name ip", `tls_server_name = "ha.example.net"`, `tls_server_name = "192.168.1.10"`, "not an IP address"},
		{"tls_server_name ipv6", `tls_server_name = "ha.example.net"`, `tls_server_name = "fd00::21"`, "not an IP address"},
		{"tls_server_name wildcard", `tls_server_name = "ha.example.net"`, `tls_server_name = "*.example.net"`, "DNS host name"},
		{"tls_server_name trailing dot", `tls_server_name = "ha.example.net"`, `tls_server_name = "ha.example.net."`, "DNS host name"},
		{"tls_server_name numeric tld", `tls_server_name = "ha.example.net"`, `tls_server_name = "ha.1"`, "all digits"},
		{"tls_server_name with fingerprint", `tls_server_name = "ha.example.net"`, "tls_server_name = \"ha.example.net\"\ntls_fingerprint = \"" + strings.Repeat("ab", 32) + "\"", "tls_server_name and tls_fingerprint cannot be combined"},
		{"bad auth", `credential = "ha-api", auth = "bearer" }`, `credential = "ha-api", auth = "token" }`, "auth must be"},
		{"bad route", `credential = "ha-api", auth = "bearer" }`, `credential = "ha-api", auth = "bearer", extra_routes = ["post api"] }`, "extra_routes"},
		{"bad deny route", `credential = "ha-api", auth = "bearer" }`, `credential = "ha-api", auth = "bearer", deny_routes = ["* goform"] }`, "deny_routes"},
		{"program with path", "cat    = {}\nls     = {}\nhead", "\"/bin/cat\" = {}\nls     = {}\nhead", "bare command name"},
		{"option with dashes", `deny_options = ["clear", `, `deny_options = ["--clear", `, "without dashes"},
		{"bad pattern", `args_pattern = 'list(`, `args_pattern = '(list(`, "args_pattern"},
		{"bad glob", `"/etc/dropbear/*"]`, `"[x"]`, "invalid glob"},
		{"no ro", "ro = { mode = \"http-trusted\", credential = \"cam\", auth = \"digest\", why = \"viewer role cannot change settings\" }", "", "ro is required"},
		{"bad kind", `kind        = "ssh"
description = "MikroTik`, `kind        = "telnet"
description = "MikroTik`, "kind must be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := string(base)
			if !strings.Contains(src, tt.from) {
				t.Fatalf("test setup: %q not found in example", tt.from)
			}
			src = strings.Replace(src, tt.from, tt.to, 1)
			p := filepath.Join(t.TempDir(), "c.toml")
			if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(p)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("want error containing %q, got %v", tt.want, err)
			}
		})
	}
}
