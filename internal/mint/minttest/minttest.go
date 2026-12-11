// Package minttest provides fake token providers (Entra ID client
// credentials, GitHub App installation tokens) over TLS and PEM key material
// for tests of the packages built on internal/mint. It is test support only.
package minttest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	keyOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

// Key returns a process-wide 2048-bit RSA test key.
func Key() *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		rsaKey = k
	})
	return rsaKey
}

// KeyPEM is Key as a PKCS#1 PEM block (a GitHub App private key).
func KeyPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(Key())})
}

// Bundle returns Key with a self-signed certificate valid until notAfter, as
// a PEM bundle (an Entra service principal's key + certificate).
func Bundle(notAfter time.Time) []byte {
	k := Key()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(notAfter.Unix()),
		Subject:      pkix.Name{CommonName: "agent-gate test"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	return append(KeyPEM(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
}

// Failure makes a provider answer with an error.
type Failure struct {
	Status int
	Header map[string]string
	Body   string
}

// Provider is the common part of the fakes.
type Provider struct {
	Server *httptest.Server

	mu     sync.Mutex
	fail   *Failure
	hold   chan struct{} // non-nil: each request waits for a receive or close
	held   chan struct{} // receives once per request that started waiting
	n      int
	issued []string
}

// URL is the base URL of the fake (https).
func (p *Provider) URL() string { return p.Server.URL }

// Client trusts the fake's certificate.
func (p *Provider) Client() *http.Client { return p.Server.Client() }

// Fail makes every following request fail with f (nil: succeed again).
func (p *Provider) Fail(f *Failure) { p.mu.Lock(); p.fail = f; p.mu.Unlock() }

// Hold makes every following request wait until Release; Started receives
// once per request that waits.
func (p *Provider) Hold() {
	p.mu.Lock()
	p.hold, p.held = make(chan struct{}), make(chan struct{}, 16)
	p.mu.Unlock()
}

// Started receives once per request that waits while held.
func (p *Provider) Started() <-chan struct{} { p.mu.Lock(); defer p.mu.Unlock(); return p.held }

// Release lets held requests (and all following ones) continue.
func (p *Provider) Release() {
	p.mu.Lock()
	if p.hold != nil {
		close(p.hold)
		p.hold = nil
	}
	p.mu.Unlock()
}

// Mints is the number of tokens issued so far.
func (p *Provider) Mints() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.issued) }

// Requests is the number of token requests so far (also failed ones).
func (p *Provider) Requests() int { p.mu.Lock(); defer p.mu.Unlock(); return p.n }

// Issued returns every token issued so far.
func (p *Provider) Issued() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.issued...)
}

// begin counts a request, waits while held and returns the failure to send.
func (p *Provider) begin(r *http.Request) *Failure {
	p.mu.Lock()
	p.n++
	hold, held := p.hold, p.held
	p.mu.Unlock()
	if hold != nil {
		held <- struct{}{}
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.fail
}

func (p *Provider) issue(prefix string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	tok := fmt.Sprintf("%s-%04d-%x", prefix, len(p.issued)+1, time.Now().UnixNano())
	p.issued = append(p.issued, tok)
	return tok
}

func writeFailure(w http.ResponseWriter, f *Failure) {
	for k, v := range f.Header {
		w.Header().Set(k, v)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(f.Status)
	_, _ = io.WriteString(w, f.Body)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Entra is a fake Entra ID token endpoint (client credentials with a
// certificate assertion). Tokens are "entra-<client_id>-<n>-…".
type Entra struct {
	Provider
	clients []string // client_id of every successful request
	bodies  []string // every request body (to prove no key material is sent)
}

// NewEntra starts the fake; it is closed when the test ends.
func NewEntra(t testing.TB) *Entra {
	e := &Entra{}
	e.Server = httptest.NewTLSServer(http.HandlerFunc(e.serve))
	t.Cleanup(e.Server.Close)
	return e
}

func (e *Entra) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	f := e.begin(r)
	e.mu.Lock()
	e.bodies = append(e.bodies, string(body))
	e.mu.Unlock()
	if f != nil {
		writeFailure(w, f)
		return
	}
	if err := r.ParseForm(); err != nil || !strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") ||
		r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_assertion") == "" || r.PostForm.Has("client_secret") {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	client := r.PostForm.Get("client_id")
	tok := e.issue("entra-" + client)
	e.mu.Lock()
	e.clients = append(e.clients, client)
	e.mu.Unlock()
	writeJSON(w, 200, map[string]any{"token_type": "Bearer", "expires_in": 3600, "access_token": tok})
}

// Clients returns the client_id of every token issued, in order.
func (e *Entra) Clients() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.clients...)
}

// Bodies returns every request body received.
func (e *Entra) Bodies() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.bodies...)
}

// GitHub is a fake GitHub App installation-token endpoint. Tokens are
// "ghs-<n>-…". It grants what was requested unless Grant overrides it.
type GitHub struct {
	Provider
	grant     map[string]string
	requested []map[string]string
}

// NewGitHub starts the fake; it is closed when the test ends.
func NewGitHub(t testing.TB) *GitHub {
	g := &GitHub{}
	g.Server = httptest.NewTLSServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.Server.Close)
	return g
}

// Grant makes the fake report these permissions instead of the requested
// ones (nil: grant what was requested).
func (g *GitHub) Grant(p map[string]string) { g.mu.Lock(); g.grant = p; g.mu.Unlock() }

func (g *GitHub) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f := g.begin(r)
	if f != nil {
		writeFailure(w, f)
		return
	}
	var req struct {
		Permissions map[string]string `json:"permissions"`
	}
	if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/app/installations/") || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") ||
		json.Unmarshal(body, &req) != nil {
		writeJSON(w, 400, map[string]string{"message": "bad request"})
		return
	}
	tok := g.issue("ghs")
	g.mu.Lock()
	g.requested = append(g.requested, req.Permissions)

	granted := req.Permissions
	if g.grant != nil {
		granted = g.grant
	}
	g.mu.Unlock()
	writeJSON(w, 201, map[string]any{
		"token": tok, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"permissions": granted, "repository_selection": "all",
	})
}

// Requested returns the permission set of every token issued, in order.
func (g *GitHub) Requested() []map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]string(nil), g.requested...)
}
