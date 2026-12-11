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
		err := CheckBinding(c.t, c.a, c.ro, c.uri, c.user, c.readOnly)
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
		err := CheckBinding(c.t, c.a, true, c.uri, "", c.readOnly)
		switch {
		case c.wantErrSub == "" && err != nil:
			t.Errorf("%s: %v", c.what, err)
		case c.wantErrSub != "" && (err == nil || !strings.Contains(err.Error(), c.wantErrSub)):
			t.Errorf("%s: want %q, got %v", c.what, c.wantErrSub, err)
		}
	}
}

func TestUIOnlyRules(t *testing.T) {
	base := func() Target {
		return Target{Kind: "ssh", Host: "h", RO: &Access{Mode: ModeSSHAllowlist, User: "u", Credential: "c", Allowlist: "a"}}
	}
	ok := []func(*Target){
		func(*Target) {},
		func(t *Target) { t.RO.Prefix = ". /etc/profile.d/homeassistant.sh;" },
		func(t *Target) { t.RO.Prefix = ". /etc/profile 2>/dev/null;" },
		func(t *Target) { t.RO.Prefix = ". /etc/profile.d/ha.sh;" },
		func(t *Target) { t.ApprovalPasskey = PasskeyRequired },
	}
	bad := map[string]func(*Target){
		"prefix":             func(t *Target) { t.RO.Prefix = "rm -rf /tmp/x;" },
		"prefix chained":     func(t *Target) { t.RO.Prefix = ". /etc/profile; touch /x;" },
		"prefix relative":    func(t *Target) { t.RO.Prefix = ". profile;" },
		"prefix outside etc": func(t *Target) { t.RO.Prefix = ". /config/x.sh;" },
		"prefix dot-dot":     func(t *Target) { t.RO.Prefix = ". /etc/../config/x.sh;" },
		"tls_fingerprint":    func(t *Target) { t.TLSFingerprint = "ab:cd" },
		"approval_passkey":   func(t *Target) { t.ApprovalPasskey = PasskeyOff },
		"minted":             func(t *Target) { t.RO.Auth = AuthEntra },
	}
	for i, f := range ok {
		tg := base()
		f(&tg)
		if errs := uiOnlyRules(tg); len(errs) > 0 {
			t.Errorf("ok %d: %v", i, errs)
		}
	}
	for what, f := range bad {
		tg := base()
		f(&tg)
		if errs := uiOnlyRules(tg); len(errs) == 0 {
			t.Errorf("%s: allowed", what)
		}
	}
}
