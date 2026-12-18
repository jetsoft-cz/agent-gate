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
		ro         bool
		uri, user  string
		readOnly   bool
		wantErrSub string // "" = allowed
	}{
		{"ssh uri", ssh, sshRW, false, "ssh://192.168.1.10", "claude-rw", false, ""},
		{"ssh uri with port 22", ssh, sshRW, false, "ssh://192.168.1.10:22", "claude-rw", false, ""},
		{"ssh bare host", ssh, sshRW, false, "192.168.1.10", "claude-rw", false, ""},
		{"ssh host:port", ssh, sshRW, false, "192.168.1.10:22", "claude-rw", false, ""},
		{"ssh other host", ssh, sshRW, false, "ssh://192.168.1.13", "claude-rw", false, "names 192.168.1.13:22"},
		{"ssh other port", ssh, sshRW, false, "ssh://192.168.1.10:2222", "claude-rw", false, "names"},
		{"ssh user part ignored, username compared", ssh, sshRW, false, "ssh://root@192.168.1.10", "root", false, "username"},
		{"ssh no uri", ssh, sshRW, false, "", "claude-rw", false, "no URI"},
		{"ssh https uri", ssh, sshRW, false, "https://192.168.1.10", "claude-rw", false, "not ssh://"},
		{"ssh trusted ro unmarked", ssh, sshRO, true, "ssh://192.168.1.10", "claude-ro", false, "read-only"},
		{"ssh trusted ro marked", ssh, sshRO, true, "ssh://192.168.1.10", "claude-ro", true, ""},
		{"http same origin, other path", web, webRO, true, "https://HA.example.net:8123/lovelace", "", false, ""},
		{"http other scheme", web, webRO, true, "http://ha.example.net:8123", "", false, "names"},
		{"http default port differs", web, webRO, true, "https://ha.example.net", "", false, "names"},
		{"http other host", web, webRO, true, "https://evil.example.net:8123", "", false, "names"},
		{"http not a url", web, webRO, true, "ha.example.net", "", false, "not an http"},
		{"http trusted unmarked", web, webTrusted, true, "https://ha.example.net:8123", "", false, "read-only"},
		{"http trusted marked", web, webTrusted, true, "https://ha.example.net:8123", "", true, ""},
		{"http default port explicit", Target{Kind: "http", BaseURL: "https://x.test"}, webRO, true, "https://x.test:443/", "", false, ""},
	} {
		err := CheckBinding(c.t, c.a, c.ro, Binding{URI: c.uri, Username: c.user, ReadOnly: c.readOnly})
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
		readOnly   bool
		wantErrSub string
	}{
		{"tls name: uri names the verified name", byIP, get, "https://router.example.net:8443", false, ""},
		{"tls name: the IP is not the identity", byIP, get, "https://192.168.1.1:8443", false, "names"},
		{"tls name: port of base_url", byIP, get, "https://router.example.net", false, "names"},
		{"extra routes unmarked", Target{Kind: "http", BaseURL: "https://x.test"}, routes, "https://x.test", false, "extra_routes"},
		{"extra routes marked", Target{Kind: "http", BaseURL: "https://x.test"}, routes, "https://x.test", true, ""},
	} {
		err := CheckBinding(c.t, c.a, true, Binding{URI: c.uri, ReadOnly: c.readOnly})
		switch {
		case c.wantErrSub == "" && err != nil:
			t.Errorf("%s: %v", c.what, err)
		case c.wantErrSub != "" && (err == nil || !strings.Contains(err.Error(), c.wantErrSub)):
			t.Errorf("%s: want %q, got %v", c.what, c.wantErrSub, err)
		}
	}
}

// The rules that were UI-only before 0006 are binding rules for every
// target now: a prefix other than sourcing a file under /etc needs a record
// marked read-only, a tls_fingerprint needs the record to name the same
// pin, a GitHub App's record names the host its token requests go to.
func TestCheckBindingFormerUIRules(t *testing.T) {
	ssh := Target{Kind: "ssh", Host: "h"}
	ro := func(prefix string) *Access {
		return &Access{Mode: ModeSSHAllowlist, User: "u", Credential: "c", Allowlist: "a", Prefix: prefix}
	}
	rec := Binding{URI: "ssh://h", Username: "u"}
	for _, p := range []string{"", ". /etc/profile.d/homeassistant.sh;", ". /etc/profile 2>/dev/null;", ". /etc/profile.d/ha.sh;"} {
		if err := CheckBinding(ssh, ro(p), true, rec); err != nil {
			t.Errorf("prefix %q: %v", p, err)
		}
	}
	for _, p := range []string{"rm -rf /tmp/x;", ". /etc/profile; touch /x;", ". profile;", ". /config/x.sh;", ". /etc/../config/x.sh;"} {
		if err := CheckBinding(ssh, ro(p), true, rec); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Errorf("prefix %q unmarked: %v", p, err)
		}
		marked := rec
		marked.ReadOnly = true
		if err := CheckBinding(ssh, ro(p), true, marked); err != nil {
			t.Errorf("prefix %q marked: %v", p, err)
		}
	}

	pin := strings.Repeat("ab", 32)
	web := Target{Kind: "http", BaseURL: "https://x.test", TLSFingerprint: strings.ToUpper(pin)}
	get := &Access{Mode: ModeHTTPGet, Credential: "t", Auth: AuthBearer}
	if err := CheckBinding(web, get, true, Binding{URI: "https://x.test"}); err == nil || !strings.Contains(err.Error(), PinMarker) {
		t.Errorf("pin not named: %v", err)
	}
	if err := CheckBinding(web, get, true, Binding{URI: "https://x.test", Pins: []string{strings.Repeat("cd", 32)}}); err == nil {
		t.Error("another pin allowed")
	}
	if err := CheckBinding(web, get, true, Binding{URI: "https://x.test", Pins: []string{NormalizePin(pin)}}); err != nil {
		t.Errorf("same pin: %v", err)
	}

	gh := Target{Kind: "http", BaseURL: "https://api.github.com"}
	app := &Access{Mode: ModeHTTPTrusted, Credential: "k", Auth: AuthGitHubApp}
	if err := CheckBinding(gh, app, true, Binding{URI: "https://api.github.com"}); err != nil {
		t.Errorf("github app, default api: %v", err)
	}
	app.APIBase = "https://ghe.example.net/api/v3"
	if err := CheckBinding(gh, app, true, Binding{URI: "https://api.github.com"}); err == nil {
		t.Error("github app: token requests to another host allowed")
	}
}
