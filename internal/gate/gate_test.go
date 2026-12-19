package gate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// fakeSource is the gate's Passbolt account; "123456" is the only good OTP.
type fakeSource struct {
	mu     sync.Mutex
	data   map[string][]byte
	logins int
	fail   error                     // returned instead of logging in (e.g. vault.ErrUnavailable)
	panics bool                      // Fetch panics
	delay  time.Duration             // how long a login takes
	meta   map[string]vault.Resource // URI, username, description by resource name (Value ignored)
	// auto, if set, gives the metadata of a resource meta has no entry for:
	// what the configuration in effect needs (recordsFor).
	auto func() map[string]vault.Resource
}

// FetchResources is Fetch with the metadata of meta (vault.MetaSource).
func (f *fakeSource) FetchResources(ctx context.Context, otp string) (map[string]vault.Resource, error) {
	raw, err := f.Fetch(ctx, otp)
	if err != nil {
		return nil, err
	}
	var auto map[string]vault.Resource
	if f.auto != nil {
		auto = f.auto()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]vault.Resource{}
	for k, v := range raw {
		r, ok := f.meta[k]
		if !ok && auto != nil {
			r = auto[k]
		}
		r.Value = v
		out[k] = r
	}
	return out, nil
}

const goodOTP = "123456"

func (f *fakeSource) Fetch(_ context.Context, otp string) (map[string][]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins++
	time.Sleep(f.delay)
	if f.panics {
		panic("source exploded")
	}
	if f.fail != nil {
		return nil, f.fail
	}
	if otp != goodOTP {
		return nil, vault.ErrOTP
	}
	out := map[string][]byte{}
	for k, v := range f.data {
		out[k] = append([]byte(nil), v...)
	}
	return out, nil
}

const cfgTemplate = `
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

[targets.api]
kind = "http"
base_url = "BASE"
allow_plain_http = true
ro = { mode = "http-get", credential = "api", auth = "bearer", extra_routes = ["POST /api/template"], deny_routes = ["* /goform/*"] }
rw = { credential = "api", auth = "bearer" }

[targets.api-trusted]
kind = "http"
base_url = "BASE"
allow_plain_http = true
ro = { mode = "http-trusted", credential = "cam", auth = "basic", why = "viewer" }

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
kind = "ssh"
host = "127.0.0.1"
port = 1
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample"
ro = { mode = "ssh-allowlist", user = "root", credential = "box", allowlist = "read" }

[allowlists.read]
deny_paths = ["**/secrets.yaml"]
[allowlists.read.programs]
cat = {}
`

// People of the tests.
var (
	// alice operates: rw on api and short, ro on api-trusted and box.
	alice = access.Principal{OID: "oid-alice", Name: "Alice", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	// bob only reads api.
	bob = access.Principal{OID: "oid-bob", Name: "Bob", Roles: []string{access.RoleMember, "agent-gate-scope-viewer"}}
	// mallory may sign in but holds no permission role.
	mallory = access.Principal{OID: "oid-mallory", Name: "Mallory", Roles: []string{access.RoleMember}}
	// outsider holds a permission role but not the sign-in role.
	outsider = access.Principal{OID: "oid-outsider", Name: "Outsider", Roles: []string{"agent-gate-scope-ops"}}
	// noOID has the right roles but no identity.
	noOID = access.Principal{OID: "", Name: "Nobody", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	// admin administers, but has no permission role.
	admin = access.Principal{OID: "oid-admin", Name: "Admin", Roles: []string{access.RoleAdmin}}
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type env struct {
	g     *Gate
	src   *fakeSource
	store *access.Store
	clock *clock
}

func newEnv(t *testing.T, base string) *env { return newEnvWith(t, base, "") }

// newEnvWith is newEnv with extra appended to the configuration.
func newEnvWith(t *testing.T, base, extra string) *env {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "c.toml")
	os.WriteFile(p, []byte(strings.ReplaceAll(cfgTemplate, "BASE", base)+extra), 0o600)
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
		{"agent-gate-scope-ops", "api", access.RW}, {"agent-gate-scope-ops", "short", access.RW}, {"agent-gate-scope-ops", "api-trusted", access.RO}, {"agent-gate-scope-ops", "box", access.RO},
		{"agent-gate-scope-viewer", "api", access.RO},
		{"agent-gate-scope-nobody-has-this", "hidden", access.RW},
	} {
		if _, err := store.Set(targets, a.role, a.target, a.r); err != nil {
			t.Fatal(err)
		}
	}
	src := &fakeSource{data: map[string][]byte{
		"token:api": []byte("SECRET-TOKEN"), "token:cam": []byte("viewer:campass"), "ssh:box": []byte("not-a-real-key"),
	}}
	c := &clock{t: time.Now()}
	v := vault.New(src, cfg.Unlock.MaxTTL.Duration)
	v.SetClock(c.now)
	g := New(cfg, v, access.NewDecider(store, targets))
	g.Timeout = 2 * time.Second
	src.auto = func() map[string]vault.Resource { return recordsFor(g.conf()) }
	return &env{g: g, src: src, store: store, clock: c}
}

func newGate(t *testing.T, base string) *Gate { return newEnv(t, base).g }

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func activate(t *testing.T, g *Gate, p access.Principal) {
	t.Helper()
	if _, err := g.Activate(context.Background(), p, goodOTP, 0); err != nil {
		t.Fatalf("activate %s: %v", p.Name, err)
	}
}

func TestPrincipalFromEntra(t *testing.T) {
	ep := entra.Principal{OID: "o", Username: "u@example.com", Roles: []string{"a", "b"}, ClientID: "c", TenantID: "t"}
	p := Principal(ep)
	if p.OID != "o" || p.Name != "u@example.com" || len(p.Roles) != 2 {
		t.Fatalf("%+v", p)
	}
	ep.Roles[0] = "changed"
	if p.Roles[0] != "a" {
		t.Fatal("roles must be copied")
	}
	if Principal(entra.Principal{OID: "o", Name: "N", Username: "u"}).Name != "N" {
		t.Fatal("name preferred over username")
	}
}

func TestBasicErrors(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	activate(t, g, alice)
	ctx := context.Background()
	if _, err := g.ROExec(ctx, alice, "nope", "cat /x"); code(err) != CodeNotFound {
		t.Errorf("unknown target: %v", err)
	}
	if _, err := g.ROExec(ctx, alice, "api", "cat /x"); code(err) != CodeBadRequest {
		t.Errorf("ssh call on http target: %v", err)
	}
	if _, err := g.ROHTTP(ctx, alice, "box", httpexec.Request{Method: "GET", Path: "/"}); code(err) != CodeBadRequest {
		t.Errorf("http call on ssh target: %v", err)
	}
}

func TestPolicyBeforeVault(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()
	// not activated: the activation check comes before policy
	if _, err := g.ROExec(ctx, alice, "box", "rm -rf /"); code(err) != CodeLocked {
		t.Errorf("not activated: want locked, got %v", err)
	}
	activate(t, g, alice)
	for _, cmd := range []string{"rm -rf /", "cat a; reboot", "cat /config/secrets.yaml"} {
		if _, err := g.ROExec(ctx, alice, "box", cmd); code(err) != CodeDenied {
			t.Errorf("%q: want denied, got %v", cmd, err)
		}
	}
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "POST", Path: "/api/services/light/turn_on"}); code(err) != CodeDenied {
		t.Errorf("POST service: want denied, got %v", err)
	}
	// deny_routes come before GET/HEAD, on the decoded, collapsed path
	for _, p := range []string{"/goform/SetIP", "/goform/SetIP?x=1", "/%67oform/SetIP", "/goform//SetIP", "/goform/SetIP/"} {
		for _, m := range []string{"GET", "HEAD"} {
			if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: m, Path: p}); code(err) != CodeDenied {
				t.Errorf("%s %s: want denied, got %v", m, p, err)
			}
		}
	}
}

func TestActivateTTL(t *testing.T) {
	e := newEnv(t, "http://127.0.0.1:1")
	g, ctx := e.g, context.Background()
	if _, err := g.Activate(ctx, alice, goodOTP, 48*time.Hour); code(err) != CodeBadRequest {
		t.Errorf("ttl above max: %v", err)
	}
	if _, err := g.Activate(ctx, alice, goodOTP, time.Second); code(err) != CodeBadRequest {
		t.Errorf("ttl below 1m: %v", err)
	}
	if e.src.logins != 0 {
		t.Fatal("invalid ttl must not log in")
	}
	if n, err := g.Activate(ctx, alice, goodOTP, 0); err != nil || n != 3 {
		t.Errorf("default ttl: %d %v", n, err)
	}
	st, _ := g.Status(alice)
	// alice's longest target time is the default 1h: the activation is capped to it
	if !st.Active || st.Until == nil || st.Until.Sub(e.clock.now()) != time.Hour {
		t.Errorf("status %+v", st)
	}
	// a longer request is capped as well
	g.Activate(ctx, alice, goodOTP, 4*time.Hour)
	if st, _ := g.Status(alice); st.Until.Sub(e.clock.now()) != time.Hour {
		t.Errorf("4h request not capped: %v", st.Until)
	}
	// a shorter one caps every target
	g.Activate(ctx, alice, goodOTP, 5*time.Minute)
	st, _ = g.Status(alice)
	for _, ti := range st.Targets {
		if ti.Until == nil || ti.Until.Sub(e.clock.now()) != 5*time.Minute {
			t.Errorf("%s until %v", ti.Name, ti.Until)
		}
	}
	if _, err := g.Activate(ctx, alice, "000000", 0); !errors.Is(err, vault.ErrOTP) {
		t.Errorf("wrong OTP: %v", err)
	}
}

func TestROHTTPAndMasking(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		// a misbehaving target echoes credentials back
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Write([]byte("token=" + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") + " pass=campass"))
	}))
	defer srv.Close()
	g := newGate(t, srv.URL)
	ctx := context.Background()
	activate(t, g, alice)

	res, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/api/states"})
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer SECRET-TOKEN" {
		t.Fatalf("target got %q", gotAuth)
	}
	if strings.Contains(res.Body, "SECRET-TOKEN") || strings.Contains(res.Body, "campass") || strings.Contains(res.Headers["X-Echo"], "SECRET-TOKEN") {
		t.Fatalf("secret leaked to agent: %+v", res)
	}
	if !strings.Contains(res.Body, Masked) {
		t.Fatalf("expected masking marker: %q", res.Body)
	}
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "POST", Path: "/api/template", Body: `{"template":"x"}`}); err != nil {
		t.Errorf("extra route: %v", err)
	}
	if _, err := g.ROHTTP(ctx, alice, "api-trusted", httpexec.Request{Method: "DELETE", Path: "/x"}); err != nil {
		t.Errorf("http-trusted passes any method: %v", err)
	}
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "//evil/x"}); code(err) != CodeBadRequest {
		t.Errorf("bad path: %v", err)
	}
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/", Headers: map[string]string{"Accept": "a", "ACCEPT": "b"}}); code(err) != CodeBadRequest {
		t.Errorf("one header in two cases: %v", err)
	}
	g.Lock(ctx, alice)
	if _, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/"}); code(err) != CodeLocked {
		t.Errorf("after lock: %v", err)
	}
}

type memAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memAudit) Record(e audit.Event) { m.mu.Lock(); m.events = append(m.events, e); m.mu.Unlock() }
func (m *memAudit) all() []audit.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]audit.Event(nil), m.events...)
}

func TestAuditTrail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("body with SECRET-TOKEN"))
	}))
	defer srv.Close()
	g := newGate(t, srv.URL)
	rec := &memAudit{}
	g.Audit = rec
	ui := context.Background()
	agent := WithCaller(context.Background(), Caller{Session: "sess-1"})

	activate(t, g, alice)
	g.ROHTTP(agent, alice, "api", httpexec.Request{Method: "GET", Path: "/api/states"})
	g.ROExec(agent, alice, "box", "rm -rf /")
	g.ROExec(agent, bob, "box", "cat /x")
	g.Lock(ui, alice)

	want := []struct{ typ, code string }{
		{audit.TypeActivate, ""}, {audit.TypeRO, ""}, {audit.TypeDenied, CodeDenied}, {audit.TypeDenied, CodeNotFound}, {audit.TypeLock, ""},
	}
	ev := rec.all()
	if len(ev) != len(want) {
		t.Fatalf("events: %+v", ev)
	}
	for i, w := range want {
		if ev[i].Type != w.typ || ev[i].Code != w.code {
			t.Errorf("event %d = %s/%s, want %s/%s", i, ev[i].Type, ev[i].Code, w.typ, w.code)
		}
	}
	if ev[0].Principal != alice.OID || ev[0].PrincipalName != "Alice" || ev[1].Session != "sess-1" || ev[3].Principal != bob.OID {
		t.Error("principal / session not recorded")
	}
	if ro := ev[1]; ro.Status != 200 || strings.Contains(ro.Output, "SECRET-TOKEN") || ro.Path != "/api/states" {
		t.Errorf("ro event %+v", ro)
	}
	if d := ev[2]; d.Command != "rm -rf /" || d.Message == "" {
		t.Errorf("denied event %+v", d)
	}
	for _, e := range ev {
		if strings.Contains(e.Message+e.Output+e.Command, goodOTP) {
			t.Errorf("OTP in audit: %+v", e)
		}
	}
}

func TestTrustedSSHSingleLine(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	activate(t, g, alice)
	g.conf().Targets["box"] = func() config.Target {
		tg := g.conf().Targets["box"]
		ro := *tg.RO
		ro.Mode, ro.Why, ro.Allowlist = config.ModeSSHTrusted, "test", ""
		tg.RO = &ro
		return tg
	}()
	for _, cmd := range []string{"", "  ", "/ip print\n/system reboot", "/ip print\r"} {
		if _, err := g.ROExec(context.Background(), alice, "box", cmd); code(err) != CodeBadRequest {
			t.Errorf("%q: want bad_request, got %v", cmd, err)
		}
	}
}

// execute runs an approved request for the target definitions in effect now
// (tests only: production passes the revisions taken at approval to
// executeAt).
func (g *Gate) execute(ctx context.Context, p access.Principal, r *approval.Request) {
	g.defMu.RLock()
	revs := g.revisionsLocked(r.Targets())
	g.defMu.RUnlock()
	g.executeAt(ctx, p, r, revs, nil)
}

// recordsFor is the metadata of records that allow every credential of cfg
// where its targets use it (the first target wins where several use one
// credential differently): the URI of the target's address, the access's
// user, the read-only mark and the pinned certificate.
func recordsFor(cfg *config.Config) map[string]vault.Resource {
	out := map[string]vault.Resource{}
	for _, name := range sortedKeys(cfg.Targets) {
		t := cfg.Targets[name]
		for _, a := range []*config.Access{t.RO, t.RW} {
			if a == nil || a.Credential == "" {
				continue
			}
			r := vault.Resource{Description: config.ReadOnlyMarker}
			if t.TLSFingerprint != "" {
				r.Description += "\n" + config.PinMarker + " " + config.NormalizePin(t.TLSFingerprint)
			}
			switch t.Kind {
			case "ssh":
				port := t.Port
				if port == 0 {
					port = 22
				}
				r.URI, r.Username = fmt.Sprintf("ssh://%s:%d", t.Host, port), a.User
			default:
				r.URI = t.BaseURL
				if u, err := url.Parse(t.BaseURL); err == nil && t.TLSServerName != "" {
					u.Host = t.TLSServerName
					if p := u.Port(); p != "" {
						u.Host = net.JoinHostPort(t.TLSServerName, p)
					}
					r.URI = u.String()
				}
			}
			for _, kind := range []string{"token:", "ssh:", "key:"} {
				if _, ok := out[kind+a.Credential]; !ok {
					out[kind+a.Credential] = r
				}
			}
		}
	}
	return out
}
