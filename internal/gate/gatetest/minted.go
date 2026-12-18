package gatetest

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/mint/minttest"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// Client IDs of the service principals of the minted test targets.
const (
	ARMReader   = "00000000-0000-0000-0000-0000000000a1"
	ARMWriter   = "00000000-0000-0000-0000-0000000000a2"
	ShortReader = "00000000-0000-0000-0000-0000000000b1"
	ShortWriter = "00000000-0000-0000-0000-0000000000b2"
)

// Roles of the minted environment:
//
//	agent-gate-scope-ops:    rw arm, rw gh, rw arm-short (unlock_ttl 10m)
//	agent-gate-scope-viewer: ro arm
const mintedTemplate = `
version = 2

[server]
listen = "127.0.0.1:443"
url = "https://gate.test"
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

[targets.arm]
kind = "http"
base_url = "TARGET/arm"
tls_fingerprint = "FP"
ro = { mode = "http-trusted", why = "Reader only", auth = "entra-client-credentials", credential = "azure-reader", tenant_id = "11111111-2222-3333-4444-555555555555", client_id = "ARMREADER", scope = "https://management.azure.com/.default", mint_authority = "ENTRA" }
rw = { auth = "entra-client-credentials", credential = "azure-writer", tenant_id = "11111111-2222-3333-4444-555555555555", client_id = "ARMWRITER", scope = "https://management.azure.com/.default", mint_authority = "ENTRA" }

[targets.arm-short]
kind = "http"
base_url = "TARGET/short"
tls_fingerprint = "FP"
unlock_ttl = "10m"
ro = { mode = "http-get", auth = "entra-client-credentials", credential = "short-reader", tenant_id = "11111111-2222-3333-4444-555555555555", client_id = "SHORTREADER", scope = "https://management.azure.com/.default", mint_authority = "ENTRA" }
rw = { auth = "entra-client-credentials", credential = "short-writer", tenant_id = "11111111-2222-3333-4444-555555555555", client_id = "SHORTWRITER", scope = "https://management.azure.com/.default", mint_authority = "ENTRA" }

[targets.gh]
kind = "http"
base_url = "TARGET"
tls_fingerprint = "FP"
ro = { mode = "http-trusted", why = "read-only permission set, verified", auth = "github-app", credential = "gh-app", app_id = "123456", installation_id = "7890", permissions = { contents = "read", metadata = "read" }, api_base = "GITHUB" }
rw = { auth = "github-app", credential = "gh-app", app_id = "123456", installation_id = "7890", permissions = { contents = "write", metadata = "read" }, api_base = "GITHUB" }
`

// Hit is one request the fake target received.
type Hit struct{ Method, Path, Body, Auth string }

// Target is a fake HTTPS target that records every request and echoes the
// Authorization header it received in its body ("auth=<header>"). A path
// ending in "/401" answers 401.
type Target struct {
	Server *httptest.Server
	mu     sync.Mutex
	hits   []Hit
}

// Hits returns the requests so far.
func (t *Target) Hits() []Hit { t.mu.Lock(); defer t.mu.Unlock(); return append([]Hit(nil), t.hits...) }

// Recorder keeps audit records in memory.
type Recorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *Recorder) Record(e audit.Event) { r.mu.Lock(); r.events = append(r.events, e); r.mu.Unlock() }

// All returns the records so far.
func (r *Recorder) All() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]audit.Event(nil), r.events...)
}

// Find returns the records of type typ (and code, if not empty).
func (r *Recorder) Find(typ, code string) []audit.Event {
	var out []audit.Event
	for _, e := range r.All() {
		if e.Type == typ && (code == "" || e.Code == code) {
			out = append(out, e)
		}
	}
	return out
}

// MintedEnv is a gate whose targets authenticate with minted tokens from
// fake providers.
type MintedEnv struct {
	*Env
	Entra  *minttest.Entra
	GitHub *minttest.GitHub
	Target *Target
	Audit  *Recorder
}

// NewMinted builds the minted environment. bundle is the PEM bundle stored
// as every Entra key (nil: a certificate valid for a year).
func NewMinted(t testing.TB, bundle []byte) *MintedEnv {
	t.Helper()
	if bundle == nil {
		bundle = minttest.Bundle(time.Now().Add(365 * 24 * time.Hour))
	}
	tg := &Target{}
	tg.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		tg.mu.Lock()
		tg.hits = append(tg.hits, Hit{r.Method, r.URL.Path, string(b), r.Header.Get("Authorization")})
		tg.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/401") {
			w.WriteHeader(http.StatusUnauthorized)
		}
		_, _ = io.WriteString(w, "auth="+r.Header.Get("Authorization"))
	}))
	t.Cleanup(tg.Server.Close)
	fp := sha256.Sum256(tg.Server.Certificate().Raw)
	entra, gh := minttest.NewEntra(t), minttest.NewGitHub(t)

	dir := t.TempDir()
	p := filepath.Join(dir, "c.toml")
	src := strings.NewReplacer("TARGET", tg.Server.URL, "FP", hex.EncodeToString(fp[:]), "ENTRA", entra.URL(), "GITHUB", gh.URL(),
		"ARMREADER", ARMReader, "ARMWRITER", ARMWriter, "SHORTREADER", ShortReader, "SHORTWRITER", ShortWriter).Replace(mintedTemplate)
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
		{"agent-gate-scope-ops", "arm", access.RW}, {"agent-gate-scope-ops", "gh", access.RW}, {"agent-gate-scope-ops", "arm-short", access.RW},
		{"agent-gate-scope-viewer", "arm", access.RO},
	} {
		if _, err := store.Set(targets, a.role, a.target, a.r); err != nil {
			t.Fatal(err)
		}
	}
	s := &Source{Data: map[string][]byte{
		"key:azure-reader": bundle, "key:azure-writer": bundle, "key:short-reader": bundle, "key:short-writer": bundle,
		"key:gh-app": minttest.KeyPEM(),
	}}
	// the records allow what the targets do (every credential is bound, 0006)
	pinned := vault.Resource{URI: tg.Server.URL, Description: "agent-gate:read-only\nagent-gate:tls-fingerprint " + hex.EncodeToString(fp[:])}
	s.Meta = map[string]vault.Resource{
		"key:azure-reader": pinned, "key:azure-writer": pinned, "key:short-reader": pinned, "key:short-writer": pinned, "key:gh-app": pinned,
	}
	c := &Clock{t: time.Now()}
	v := vault.New(s, cfg.Unlock.MaxTTL.Duration)
	v.SetClock(c.Now)
	g := gate.New(cfg, v, access.NewDecider(store, targets))
	g.Timeout = 5 * time.Second
	g.SetPasskeyStateDir(dir)
	rec := &Recorder{}
	g.Audit = rec
	// One client trusting both fakes' certificates.
	hc := entra.Client()
	pool := hc.Transport.(*http.Transport).TLSClientConfig.RootCAs
	pool.AddCert(gh.Server.Certificate())
	if err := g.SetMintHTTPClient(hc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Shutdown)
	return &MintedEnv{Env: &Env{Gate: g, Config: cfg, Store: store, Source: s, Clock: c}, Entra: entra, GitHub: gh, Target: tg, Audit: rec}
}
