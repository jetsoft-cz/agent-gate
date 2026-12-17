// Package gatetest builds a real gate (config, assignments store, vault with a
// fake Passbolt source, decider) for tests of the layers above it (MCP, UI).
// It is test support only.
package gatetest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// OTP is the only OTP the fake Passbolt account accepts.
const OTP = "123456"

// Secret is the token of the http targets; it must never reach an agent.
const Secret = "SECRET-TOKEN"

// Source is the fake Passbolt account.
type Source struct {
	mu     sync.Mutex
	Data   map[string][]byte
	Meta   map[string]vault.Resource // URI, username, description of a record (no Value)
	Delay  time.Duration             // how long a login takes (set before use)
	logins int
}

func (s *Source) Fetch(_ context.Context, otp string) (map[string][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logins++
	time.Sleep(s.Delay)
	if otp != OTP {
		return nil, vault.ErrOTP
	}
	out := map[string][]byte{}
	for k, v := range s.Data {
		out[k] = append([]byte(nil), v...)
	}
	return out, nil
}

// FetchResources is Fetch with the records' metadata (Meta; a record
// without an entry has none).
func (s *Source) FetchResources(ctx context.Context, otp string) (map[string]vault.Resource, error) {
	data, err := s.Fetch(ctx, otp)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]vault.Resource{}
	for k, v := range data {
		r := s.Meta[k]
		r.Value = v
		out[k] = r
	}
	return out, nil
}

// Logins is the number of Passbolt logins so far.
func (s *Source) Logins() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

// Clock is an adjustable clock for the vault.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *Clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *Clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// Roles used by the assignments of the test environment:
//
//	agent-gate-scope-ops:    rw api, rw short (unlock_ttl 10m), ro box
//	agent-gate-scope-viewer: ro api
//	hidden is assigned only to a role nobody holds.
const cfgTemplate = `
version = 2

[server]
listen = "127.0.0.1:443"
url = "GATEURL"
tls_cert = "/etc/agent-gate/tls.crt"
tls_key = "/etc/agent-gate/tls.key"
state_dir = "/var/lib/agent-gate"
audit_dir = "/var/log/agent-gate"

[entra]
tenant_id = "11111111-2222-3333-4444-555555555555"
client_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
mcp_client_ids = ["cccccccc-0000-0000-0000-000000000001"]

[passbolt]
url = "https://passbolt.test"
folder_id = "f1"

[unlock]
default_ttl = "1h"
max_ttl = "4h"

[targets.api]
kind = "http"
description = "test API"
base_url = "BASE"
allow_plain_http = true
ro = { mode = "http-get", credential = "api", auth = "bearer" }
rw = { credential = "api", auth = "bearer" }

[targets.short]
kind = "http"
base_url = "BASE"
allow_plain_http = true
unlock_ttl = "10m"
ro = { mode = "http-get", credential = "api", auth = "bearer" }
rw = { credential = "api", auth = "bearer" }

[targets.hidden]
kind = "http"
base_url = "BASE"
allow_plain_http = true
ro = { mode = "http-get", credential = "api", auth = "bearer" }
rw = { credential = "api", auth = "bearer" }

[targets.box]
description = "<img src=x onerror=alert(1)> box & \"co\""
kind = "ssh"
host = "127.0.0.1"
port = 1
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample"
ro = { mode = "ssh-allowlist", user = "root", credential = "box", allowlist = "read" }

[allowlists.read]
[allowlists.read.programs]
cat = {}

[allowlists.cat]
[allowlists.cat.programs]
cat = {}

[rw_filters.lights]
description = "light services only"
http = ["POST /api/services/light/*"]

[rw_filters.cat-only]
description = "cat only"
ssh_allowlist = "cat"
`

// Env is a gate with its parts exposed.
type Env struct {
	Gate   *gate.Gate
	Config *config.Config
	Store  *access.Store
	Source *Source
	Clock  *Clock
}

// New builds the environment; http targets point at base, gateURL is the
// configured public base URL of the gate ([server] url, e.g.
// "https://gate.test"; the MCP URL is gateURL + "/mcp").
func New(t testing.TB, base, gateURL string) *Env { return build(t, base, gateURL) }

func build(t testing.TB, base, gateURL string) *Env {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "c.toml")
	src := strings.NewReplacer("BASE", base, "GATEURL", gateURL).Replace(cfgTemplate)
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	store, err := access.Open(filepath.Join(dir, access.FileName))
	if err != nil {
		t.Fatal(err)
	}
	targets := cfg.AccessTargets()
	for _, a := range []struct {
		role, target string
		r            access.Right
	}{
		{"agent-gate-scope-ops", "api", access.RW}, {"agent-gate-scope-ops", "short", access.RW}, {"agent-gate-scope-ops", "box", access.RO},
		{"agent-gate-scope-viewer", "api", access.RO},
		{"agent-gate-scope-nobody-has-this", "hidden", access.RW},
	} {
		if _, err := store.Set(targets, a.role, a.target, a.r); err != nil {
			t.Fatal(err)
		}
	}
	s := &Source{Data: map[string][]byte{"token:api": []byte(Secret), "ssh:box": []byte("not-a-real-key")},
		// the records allow what the targets do (every credential is bound, 0006)
		Meta: map[string]vault.Resource{"token:api": {URI: base}, "ssh:box": {URI: "ssh://127.0.0.1:1", Username: "root"}}}
	c := &Clock{t: time.Now()}
	v := vault.New(s, cfg.Unlock.MaxTTL.Duration)
	v.SetClock(c.Now)
	g := gate.New(cfg, v, access.NewDecider(store, targets))
	g.Timeout = 2 * time.Second
	g.SetPasskeyStateDir(dir)
	return &Env{Gate: g, Config: cfg, Store: store, Source: s, Clock: c}
}

// Activate activates p (fails the test on error).
func (e *Env) Activate(t testing.TB, p access.Principal) {
	t.Helper()
	if _, err := e.Gate.Activate(context.Background(), p, OTP, 0); err != nil {
		t.Fatalf("activate %s: %v", p.Name, err)
	}
}
