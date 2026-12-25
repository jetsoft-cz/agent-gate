package config

import (
	"strings"
	"testing"
)

func TestCheckBinding(t *testing.T) {
	ssh := Target{Kind: "ssh", Host: "192.168.1.10", Port: 0}
	sshRO := &Access{Mode: ModeSSHTrusted, User: "claude-ro", Credential: "x"}
	sshRW := &Access{User: "claude-rw", Credential: "x"}
	web := Target{Kind: "http", BaseURL: "https://ha.example.net:8123/api"}
	webRO := &Access{Mode: ModeHTTPGet, Credential: "t", Auth: AuthBearer}
	webTrusted := &Access{Mode: ModeHTTPTrusted, Credential: "t", Auth: AuthBearer}
	for _, c := range []struct {
		what       string
		t          Target
		a          *Access
		uri, user  string
		wantErrSub string // "" = allowed
	}{
		{"ssh uri", ssh, sshRW, "ssh://192.168.1.10", "claude-rw", ""},
		{"ssh uri with port 22", ssh, sshRW, "ssh://192.168.1.10:22", "claude-rw", ""},
		{"ssh bare host", ssh, sshRW, "192.168.1.10", "claude-rw", ""},
		{"ssh host:port", ssh, sshRW, "192.168.1.10:22", "claude-rw", ""},
		{"ssh other host", ssh, sshRW, "ssh://192.168.1.13", "claude-rw", "names 192.168.1.13:22"},
		{"ssh other port", ssh, sshRW, "ssh://192.168.1.10:2222", "claude-rw", "names"},
		{"ssh user part ignored, username compared", ssh, sshRW, "ssh://root@192.168.1.10", "root", "username"},
		{"ssh no uri", ssh, sshRW, "", "claude-rw", "no URI"},
		{"ssh https uri", ssh, sshRW, "https://192.168.1.10", "claude-rw", "not ssh://"},
		{"ssh trusted ro, record without marker lines", ssh, sshRO, "ssh://192.168.1.10", "claude-ro", ""},
		{"ssh trusted ro, other username", ssh, sshRO, "ssh://192.168.1.10", "claude-rw", "username"},
		{"http same origin, other path", web, webRO, "https://HA.example.net:8123/lovelace", "", ""},
		{"http other scheme", web, webRO, "http://ha.example.net:8123", "", "names"},
		{"http default port differs", web, webRO, "https://ha.example.net", "", "names"},
		{"http other host", web, webRO, "https://evil.example.net:8123", "", "names"},
		{"http not a url", web, webRO, "ha.example.net", "", "not an http"},
		{"http trusted, record without marker lines", web, webTrusted, "https://ha.example.net:8123", "", ""},
		{"http trusted, other host", web, webTrusted, "https://evil.example.net:8123", "", "names"},
		{"http default port explicit", Target{Kind: "http", BaseURL: "https://x.test"}, webRO, "https://x.test:443/", "", ""},
	} {
		err := CheckBinding(c.t, c.a, Binding{URI: c.uri, Username: c.user})
		switch {
		case c.wantErrSub == "" && err != nil:
			t.Errorf("%s: %v", c.what, err)
		case c.wantErrSub != "" && (err == nil || !strings.Contains(err.Error(), c.wantErrSub)):
			t.Errorf("%s: want %q, got %v", c.what, c.wantErrSub, err)
		}
	}
}

func TestParseTargetText(t *testing.T) {
	tg, err := ParseTargetText("kind = \"ssh\"\nhost = \"h\"\n[ro]\nmode = \"ssh-trusted\"\nuser = \"u\"\n[put]\nroots = [\"/config\"]\n")
	if err != nil || tg.Kind != "ssh" || tg.RO == nil || tg.RO.User != "u" || tg.Put == nil || tg.Put.Roots[0] != "/config" {
		t.Fatalf("%+v %v", tg, err)
	}
	for _, bad := range []string{"", "  \n", "kind =", "kind = \"ssh\"\ncolour = 1\n", "origin = \"ui\"\n", strings.Repeat("#", MaxTargetText+1)} {
		if _, err := ParseTargetText(bad); err == nil {
			t.Errorf("%q parsed", bad[:min(len(bad), 20)])
		}
	}
}

// Keys that differ only in case would decode into one field, the winner
// varying between decodings; they are refused at every table level.
func TestParseTargetTextKeyCase(t *testing.T) {
	for _, bad := range []string{
		"kind = \"ssh\"\nhost = \"a\"\nHOST = \"b\"\n",
		"kind = \"ssh\"\nHost = \"a\"\nhOST = \"b\"\n",
		"kind = \"ssh\"\nro = { mode = \"ssh-trusted\", user = \"a\", USER = \"b\" }\n",
		"kind = \"ssh\"\n[ro]\nuser = \"a\"\nUser = \"b\"\n",
		"kind = \"ssh\"\n[ro]\nuser = \"a\"\n[RO]\nmode = \"ssh-trusted\"\n",
		"kind = \"ssh\"\n[put]\nroots = [\"/a\"]\nROOTS = [\"/b\"]\n",
	} {
		if _, err := ParseTargetText(bad); err == nil || !strings.Contains(err.Error(), "differ only in case") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// One spelling, whatever its case, decodes as before.
	if tg, err := ParseTargetText("kind = \"ssh\"\nHOST = \"h\"\n"); err != nil || tg.Host != "h" {
		t.Errorf("%+v %v", tg, err)
	}
}

func TestCheckBindingTLSAndRoutes(t *testing.T) {
	byIP := Target{Kind: "http", BaseURL: "https://192.168.1.1:8443/rest", TLSServerName: "router.example.net"}
	get := &Access{Mode: ModeHTTPGet, Credential: "t", Auth: AuthBasic}
	routes := &Access{Mode: ModeHTTPGet, Credential: "t", Auth: AuthBasic, ExtraRoutes: []string{"POST /rest/print"}}
	for _, c := range []struct {
		what       string
		t          Target
		a          *Access
		uri        string
		wantErrSub string
	}{
		{"tls name: uri names the verified name", byIP, get, "https://router.example.net:8443", ""},
		{"tls name: the IP is not the identity", byIP, get, "https://192.168.1.1:8443", "names"},
		{"tls name: port of base_url", byIP, get, "https://router.example.net", "names"},
		{"extra routes, record without marker lines", Target{Kind: "http", BaseURL: "https://x.test"}, routes, "https://x.test", ""},
		{"extra routes, other host", Target{Kind: "http", BaseURL: "https://x.test"}, routes, "https://y.test", "names"},
	} {
		err := CheckBinding(c.t, c.a, Binding{URI: c.uri})
		switch {
		case c.wantErrSub == "" && err != nil:
			t.Errorf("%s: %v", c.what, err)
		case c.wantErrSub != "" && (err == nil || !strings.Contains(err.Error(), c.wantErrSub)):
			t.Errorf("%s: want %q, got %v", c.what, c.wantErrSub, err)
		}
	}
}

// What the record had to repeat of the policy until 1.2 (a read-only line for
// a free ro.prefix, the pin of a tls_fingerprint) is the sealed policy's
// alone now (0006 §12.7); the address and the user stay bound, and a GitHub
// App's record names the host its token requests go to.
func TestCheckBindingPolicyNotRepeated(t *testing.T) {
	ssh := Target{Kind: "ssh", Host: "h"}
	ro := func(prefix string) *Access {
		return &Access{Mode: ModeSSHAllowlist, User: "u", Credential: "c", Allowlist: "a", Prefix: prefix}
	}
	rec := Binding{URI: "ssh://h", Username: "u"}
	for _, p := range []string{"", ". /etc/profile.d/homeassistant.sh;", ". /etc/profile 2>/dev/null;", "rm -rf /tmp/x;", ". /config/x.sh;"} {
		if err := CheckBinding(ssh, ro(p), rec); err != nil {
			t.Errorf("prefix %q: %v", p, err)
		}
		if err := CheckBinding(ssh, ro(p), Binding{URI: "ssh://other", Username: "u"}); err == nil {
			t.Errorf("prefix %q: a record of another host allowed", p)
		}
	}

	pin := strings.Repeat("ab", 32)
	web := Target{Kind: "http", BaseURL: "https://x.test", TLSFingerprint: strings.ToUpper(pin)}
	get := &Access{Mode: ModeHTTPGet, Credential: "t", Auth: AuthBearer}
	if err := CheckBinding(web, get, Binding{URI: "https://x.test"}); err != nil {
		t.Errorf("pinned target, record without the pin: %v", err)
	}
	if err := CheckBinding(web, get, Binding{URI: "https://y.test"}); err == nil {
		t.Error("pinned target: a record of another host allowed")
	}

	gh := Target{Kind: "http", BaseURL: "https://api.github.com"}
	app := &Access{Mode: ModeHTTPTrusted, Credential: "k", Auth: AuthGitHubApp}
	if err := CheckBinding(gh, app, Binding{URI: "https://api.github.com"}); err != nil {
		t.Errorf("github app, default api: %v", err)
	}
	app.APIBase = "https://ghe.example.net/api/v3"
	if err := CheckBinding(gh, app, Binding{URI: "https://api.github.com"}); err == nil {
		t.Error("github app: token requests to another host allowed")
	}
}

// An agent-gate:address line tells apart targets that share a tls_server_name
// (and so the URI): it must be base_url's host and port.
func TestCheckBindingAddress(t *testing.T) {
	named := Target{Kind: "http", BaseURL: "https://192.168.1.20:8123/api", TLSServerName: "ha.example.net"}
	other := named
	other.BaseURL = "https://192.168.1.21:8123"
	plain := Target{Kind: "http", BaseURL: "https://x.test"}
	v6 := Target{Kind: "http", BaseURL: "https://[fd00::1]:8443", TLSServerName: "ha.example.net"}
	get := &Access{Mode: ModeHTTPGet, Credential: "t", Auth: AuthBearer}
	const uri = "https://ha.example.net:8123"
	for _, c := range []struct {
		what       string
		t          Target
		uri        string
		addrs      []string
		wantErrSub string
	}{
		{"same address", named, uri, []string{"192.168.1.20:8123"}, ""},
		{"other target of the same name", other, uri, []string{"192.168.1.20:8123"}, `"192.168.1.20:8123" is not the target's address 192.168.1.21:8123`},
		{"other port", named, uri, []string{"192.168.1.20:443"}, "is not the target's address"},
		{"no line", other, uri, nil, ""},
		{"one of two lines differs", named, uri, []string{"192.168.1.20:8123", "192.168.1.21:8123"}, `"192.168.1.21:8123"`},
		{"no port", named, uri, []string{"192.168.1.20"}, "is not host:port"},
		{"a url", named, uri, []string{"https://192.168.1.20:8123"}, "is not host:port"},
		{"empty", named, uri, []string{""}, "is not host:port"},
		{"port out of range", named, uri, []string{"192.168.1.20:70000"}, "is not host:port"},
		{"uri still checked", named, "https://192.168.1.20:8123", []string{"192.168.1.20:8123"}, "names"},
		{"ipv6", v6, "https://ha.example.net:8443", []string{"[FD00::1]:8443"}, ""},
		{"no tls_server_name, default port", plain, "https://x.test", []string{"X.test:443"}, ""},
		{"no tls_server_name, other address", plain, "https://x.test", []string{"192.168.1.20:443"}, "is not the target's address x.test:443"},
	} {
		err := CheckBinding(c.t, get, Binding{URI: c.uri, Addresses: c.addrs})
		switch {
		case c.wantErrSub == "" && err != nil:
			t.Errorf("%s: %v", c.what, err)
		case c.wantErrSub != "" && (err == nil || !strings.Contains(err.Error(), c.wantErrSub)):
			t.Errorf("%s: want %q, got %v", c.what, c.wantErrSub, err)
		}
	}
}
