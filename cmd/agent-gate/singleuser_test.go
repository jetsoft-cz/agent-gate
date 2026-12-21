package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

func bootFile(t *testing.T, auth, stateDir string) string {
	t.Helper()
	body := "version = 2\n[server]\nauth = \"" + auth + "\"\nurl = \"https://gate.example.org\"\nlisten = \"0.0.0.0:443\"\ntls = \"off\"\n" +
		"state_dir = \"" + filepath.ToSlash(stateDir) + "\"\naudit_dir = \"" + filepath.ToSlash(stateDir) + "\"\n"
	if auth == "entra" {
		body += "[entra]\ntenant_id = \"99999999-2222-3333-4444-555555555555\"\nclient_id = \"bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee\"\nmcp_client_ids = [\"cccccccc-0000-0000-0000-000000000002\"]\n"
	}
	p := filepath.Join(t.TempDir(), "boot.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAllowPasskey(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	var out bytes.Buffer
	if err := runAllowPasskey([]string{"--config", bootFile(t, "single-user", dir), "--ttl", "10m"}, &out, now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "agent-gate recover <copy> "+access.OwnerOID) {
		t.Errorf("output: %s", out.String())
	}
	b, err := os.ReadFile(filepath.Join(dir, gate.PermitFileName))
	if err != nil || !strings.Contains(string(b), now.Add(10*time.Minute).UTC().Format("2006-01-02T15:04")) {
		t.Fatalf("permit: %v %s", err, b)
	}
	// the code is printed, and only its salted hash is in the file
	m := regexp.MustCompile(`code: ([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no code printed: %s", out.String())
	}
	if strings.Contains(string(b), m[1]) || strings.Contains(string(b), strings.ReplaceAll(m[1], "-", "")) || !strings.Contains(string(b), "code_hash") {
		t.Fatalf("the code is in the permit: %s", b)
	}
	if !strings.Contains(out.String(), "STAYS") || !strings.Contains(out.String(), "grant ONLY") {
		t.Errorf("the steps do not say what persists and what recover grants: %s", out.String())
	}
	for name, args := range map[string][]string{
		"entra gate":  {"--config", bootFile(t, "entra", t.TempDir())},
		"too long":    {"--config", bootFile(t, "single-user", t.TempDir()), "--ttl", "2h"},
		"extra args":  {"--config", bootFile(t, "single-user", t.TempDir()), "now"},
		"missing dir": {"--config", bootFile(t, "single-user", filepath.Join(t.TempDir(), "gone"))},
	} {
		if err := runAllowPasskey(args, &out, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMCPSourcesWarner(t *testing.T) {
	var lines []string
	w := &mcpSourcesWarner{logf: func(f string, a ...any) { lines = append(lines, f) }}
	var open []netip.Prefix
	closed := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	w.policy(&config.Config{}) // a policy without the setting
	w.sources(open)            // the same again: no repeat
	w.sources(closed)
	w.sources(open)
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "warning:") || strings.HasPrefix(lines[1], "warning:") || !strings.HasPrefix(lines[2], "warning:") {
		t.Fatalf("%q", lines)
	}
	lines = nil
	w2 := &mcpSourcesWarner{logf: func(f string, a ...any) { lines = append(lines, f) }}
	w2.sources(closed)
	if len(lines) != 0 {
		t.Fatalf("restricted at start: %q", lines)
	}
}

// serve's wiring of a single-user gate (singleUserHandler): the router's
// Host and Origin checks for the host of server.url, the passkey sign-in
// page, no OAuth metadata – without a network.
func TestSingleUserServeWiring(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.LoadBootstrap(bootFile(t, "single-user", dir), true, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	g := gate.New(cfg, vault.New(nil, config.MaxTTL), access.NewDecider(access.NewMemory(nil), nil))
	g.SetLocalVault(local.Open(dir))
	g.SetSingleUser(true)
	if err := g.LoadPolicy(dir); err != nil {
		t.Fatal(err)
	}
	events, err := audit.Open(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	h, uiServer := singleUserHandler(cfg, g, events)
	defer uiServer.Close()
	do := func(method, target, host string, hdr map[string]string) (int, string) {
		r := httptest.NewRequest(method, target, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		r.Host = host
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := do("GET", "/admin/", "gate.example.org", nil); code != http.StatusOK || !strings.Contains(body, "Set up this gate") {
		t.Fatalf("sign-in page: %d %.200s", code, body)
	}
	for _, c := range []struct {
		method, path, host string
		hdr                map[string]string
		want               int
	}{
		{"GET", "/admin/", "rebound.example", nil, http.StatusMisdirectedRequest},
		{"POST", "/mcp", "192.168.1.5", nil, http.StatusMisdirectedRequest},
		{"POST", "/mcp", "gate.example.org", map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden},
		{"POST", "/mcp", "gate.example.org", map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"GET", "/.well-known/oauth-protected-resource/mcp", "gate.example.org", nil, http.StatusNotFound},
	} {
		if code, _ := do(c.method, c.path, c.host, c.hdr); code != c.want {
			t.Errorf("%s %s (Host %s, %v): %d, want %d", c.method, c.path, c.host, c.hdr, code, c.want)
		}
	}
	// the MCP side answers its own host (not refused by the guard)
	if code, _ := do("POST", "/mcp", "gate.example.org", map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}); code == http.StatusMisdirectedRequest || code == http.StatusForbidden || code == http.StatusUnauthorized {
		t.Fatalf("own host refused: %d", code)
	}
}
