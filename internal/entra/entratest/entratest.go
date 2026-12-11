// Package entratest is a fake Entra ID tenant for tests of packages built on
// internal/entra: OIDC discovery, JWKS, an authorize step and a token
// endpoint with PKCE, plus helpers to mint access tokens. It is test support
// only and is never linked into the gate binary.
package entratest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jetsoft-cz/agent-gate/internal/entra"
)

const (
	Tenant       = "11111111-2222-3333-4444-555555555555"
	Client       = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" // the gate's application
	ClaudeClient = "cccccccc-0000-0000-0000-000000000001" // an MCP client application
)

// User is an identity the fake tenant signs tokens for.
type User struct {
	OID   string
	Name  string
	Roles []string
}

type grant struct {
	user      User
	nonce     string
	challenge string
	fresh     bool // the authorize request asked for a new interactive sign-in (prompt=login)
}

// Issuer is the fake tenant.
type Issuer struct {
	t   testing.TB
	srv *httptest.Server
	key *rsa.PrivateKey

	mu          sync.Mutex
	codes       map[string]grant
	keyFetches  int
	tokenErrors int
	tokenCalls  int
	authTime    func(u User, fresh bool) (time.Time, bool)
}

// New starts a fake tenant (TLS) that is stopped when the test ends.
func New(t testing.TB) *Issuer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &Issuer{t: t, key: k, codes: map[string]grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+Tenant+"/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := i.srv.URL + "/" + Tenant
		writeJSON(w, map[string]any{
			"issuer":                                base + "/v2.0",
			"authorization_endpoint":                base + "/oauth2/v2.0/authorize",
			"token_endpoint":                        base + "/oauth2/v2.0/token",
			"jwks_uri":                              base + "/discovery/v2.0/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"pairwise"},
		})
	})
	mux.HandleFunc("GET /"+Tenant+"/discovery/v2.0/keys", func(w http.ResponseWriter, r *http.Request) {
		i.mu.Lock()
		i.keyFetches++
		i.mu.Unlock()
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /"+Tenant+"/oauth2/v2.0/token", i.token)
	i.srv = httptest.NewTLSServer(mux)
	t.Cleanup(i.srv.Close)
	return i
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Config returns an entra.Config pointing at the fake tenant.
func (i *Issuer) Config(mcpURL string) entra.Config {
	return entra.Config{TenantID: Tenant, ClientID: Client, MCPURL: mcpURL, AuthorityBase: i.srv.URL}
}

// HTTPClient trusts the fake tenant's certificate.
func (i *Issuer) HTTPClient() *http.Client { return i.srv.Client() }

// Option is entra.WithHTTPClient(i.HTTPClient()).
func (i *Issuer) Option() entra.Option { return entra.WithHTTPClient(i.HTTPClient()) }

// KeyFetches is how often the JWKS was downloaded.
func (i *Issuer) KeyFetches() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.keyFetches
}

func (i *Issuer) issuer() string { return i.srv.URL + "/" + Tenant + "/v2.0" }

// AccessClaims returns the claims of a valid MCP access token for u.
func (i *Issuer) AccessClaims(u User) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": i.issuer(), "aud": Client, "tid": Tenant, "ver": "2.0",
		"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
		"oid": u.OID, "sub": "pairwise-" + u.OID, "name": u.Name, "preferred_username": u.Name + "@example.com",
		"roles": u.Roles, "scp": "mcp", "azp": ClaudeClient,
	}
}

// AccessToken mints a valid MCP access token for u.
func (i *Issuer) AccessToken(u User) string { return i.Sign(i.AccessClaims(u)) }

// Sign signs claims with the published key.
func (i *Issuer) Sign(claims map[string]any) string { return i.SignWithKid(claims, "k1") }

// SignWithKid signs claims with the published key but names kid in the
// header (an unknown kid makes a verifier refetch the JWKS).
func (i *Issuer) SignWithKid(claims map[string]any, kid string) string {
	payload, err := json.Marshal(claims)
	if err != nil {
		i.t.Fatal(err)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: i.key, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		i.t.Fatal(err)
	}
	jws, err := s.Sign(payload)
	if err != nil {
		i.t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		i.t.Fatal(err)
	}
	return out
}

// Authorize plays the browser + Entra sign-in for authURL (the URL the gate
// redirected to) as u and returns the authorization code the gate's callback
// receives, together with the state from the URL.
func (i *Issuer) Authorize(authURL string, u User) (code, state string) {
	i.t.Helper()
	pu, err := url.Parse(authURL)
	if err != nil {
		i.t.Fatal(err)
	}
	q := pu.Query()
	if q.Get("client_id") != Client || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
		i.t.Fatalf("unexpected authorize request %s", authURL)
	}
	b := make([]byte, 16)
	rand.Read(b)
	code = base64.RawURLEncoding.EncodeToString(b)
	i.mu.Lock()
	i.codes[code] = grant{user: u, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), fresh: q.Get("prompt") == "login"}
	i.mu.Unlock()
	return code, q.Get("state")
}

func (i *Issuer) token(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	i.tokenCalls++
	i.mu.Unlock()
	fail := func() {
		i.mu.Lock()
		i.tokenErrors++
		i.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	}
	// The gate signs in as a public client: any client authentication on the
	// token request (Authorization header, client_secret even if empty,
	// client_assertion) is a regression and is refused.
	if r.Header.Get("Authorization") != "" {
		fail()
		return
	}
	if err := r.ParseForm(); err != nil {
		fail()
		return
	}
	f := r.PostForm
	if f.Has("client_secret") || f.Has("client_assertion") || f.Has("client_assertion_type") {
		fail()
		return
	}
	i.mu.Lock()
	g, ok := i.codes[f.Get("code")]
	delete(i.codes, f.Get("code")) // codes are single-use
	i.mu.Unlock()
	// PKCE: the verifier must match the S256 challenge seen at authorize time.
	sum := sha256.Sum256([]byte(f.Get("code_verifier")))
	if !ok || f.Get("grant_type") != "authorization_code" || f.Get("client_id") != Client ||
		f.Get("code_verifier") == "" || g.challenge == "" ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		fail()
		return
	}
	c := i.AccessClaims(g.user)
	delete(c, "scp")
	delete(c, "azp")
	c["nonce"] = g.nonce
	i.mu.Lock()
	at := i.authTime
	i.mu.Unlock()
	if at == nil {
		at = DefaultAuthTime
	}
	if v, ok := at(g.user, g.fresh); ok {
		c["auth_time"] = v.Unix()
	}
	writeJSON(w, map[string]any{"access_token": "opaque", "token_type": "Bearer", "expires_in": 3600, "id_token": i.Sign(c)})
}

// TokenCalls is how often the token endpoint was called.
func (i *Issuer) TokenCalls() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.tokenCalls
}

// DefaultAuthTime is the ID token's auth_time unless SetAuthTime is used: the
// moment of the token request for a fresh sign-in (prompt=login), an hour ago
// otherwise (a sign-in reusing the browser's Entra session).
func DefaultAuthTime(_ User, fresh bool) (time.Time, bool) {
	if fresh {
		return time.Now(), true
	}
	return time.Now().Add(-time.Hour), true
}

// SetAuthTime replaces how the auth_time claim of ID tokens is chosen; ok
// false omits the claim. nil restores DefaultAuthTime.
func (i *Issuer) SetAuthTime(f func(u User, fresh bool) (t time.Time, ok bool)) {
	i.mu.Lock()
	i.authTime = f
	i.mu.Unlock()
}
