package entra

import (
	"context"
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
)

const (
	testTenant   = "11111111-2222-3333-4444-555555555555"
	otherTenant  = "99999999-2222-3333-4444-555555555555"
	testClient   = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	claudeClient = "cccccccc-0000-0000-0000-000000000001"
	otherClient  = "cccccccc-0000-0000-0000-000000000002"
	testMCPURL   = "https://gate.example.com:8443/mcp"
	testOID      = "00000000-0000-0000-0000-0000000000a1"
	testRedirect = "https://gate.example.com/callback"
)

// fakeIssuer is an httptest Entra look-alike: discovery, JWKS, token endpoint.
type fakeIssuer struct {
	t   *testing.T
	srv *httptest.Server

	mu   sync.Mutex
	keys map[string]*rsa.PrivateKey // published in JWKS
	// idToken produces the id_token returned by the token endpoint.
	idToken func() string
	// fetches counts JWKS downloads.
	fetches int
	// jwksFail makes the JWKS endpoint answer 500.
	jwksFail bool
	// jwksBlock, if set, holds every JWKS answer until it is closed.
	jwksBlock chan struct{}
	// lastForm is the last form posted to the token endpoint.
	lastForm map[string]string
	// lastAuthorization is the Authorization header of the last token request.
	lastAuthorization string
	// challenge is the PKCE S256 code_challenge seen at authorize time (see
	// authorize); the token endpoint checks code_verifier against it.
	challenge string
}

// authorize plays the authorize step: it takes the code_challenge from the
// URL a sends the browser to and remembers it for the token endpoint.
func (f *fakeIssuer) authorize(t *testing.T, a *Authenticator, verifier string) {
	t.Helper()
	u, err := url.Parse(a.AuthCodeURL("st", "nn", verifier))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("authorize URL without S256 challenge: %s", u)
	}
	f.set(func(f *fakeIssuer) { f.challenge = q.Get("code_challenge") })
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{t: t, keys: map[string]*rsa.PrivateKey{}}
	f.addKey("k1")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /"+testTenant+"/v2.0/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := f.srv.URL + "/" + testTenant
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
	mux.HandleFunc("GET /"+testTenant+"/discovery/v2.0/keys", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.fetches++
		block := f.jwksBlock
		f.mu.Unlock()
		if block != nil {
			<-block
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.jwksFail {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		var set jose.JSONWebKeySet
		for kid, k := range f.keys {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid, Algorithm: "RS256", Use: "sig"})
		}
		writeJSON(w, set)
	})
	mux.HandleFunc("POST /"+testTenant+"/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		form := map[string]string{}
		for k := range r.PostForm {
			form[k] = r.PostForm.Get(k)
		}
		f.mu.Lock()
		f.lastForm = form
		f.lastAuthorization = r.Header.Get("Authorization")
		gen := f.idToken
		challenge := f.challenge
		f.mu.Unlock()
		// Public client: any client authentication is refused, and the PKCE
		// verifier must match the challenge from the authorize step.
		_, hasSecret := r.PostForm["client_secret"]
		_, hasAssertion := r.PostForm["client_assertion"]
		sum := sha256.Sum256([]byte(form["code_verifier"]))
		if r.Header.Get("Authorization") != "" || hasSecret || hasAssertion ||
			form["grant_type"] != "authorization_code" || form["code"] != "good-code" ||
			form["client_id"] != testClient || form["redirect_uri"] != testRedirect ||
			form["code_verifier"] == "" || challenge == "" ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		writeJSON(w, map[string]any{
			"access_token": "opaque-for-graph",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     gen(),
		})
	})
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeIssuer) issuer() string { return f.srv.URL + "/" + testTenant + "/v2.0" }

func (f *fakeIssuer) addKey(kid string) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	f.keys[kid] = k
	f.mu.Unlock()
	return k
}

func (f *fakeIssuer) removeKey(kid string) {
	f.mu.Lock()
	delete(f.keys, kid)
	f.mu.Unlock()
}

func (f *fakeIssuer) set(fn func(f *fakeIssuer)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

func (f *fakeIssuer) key(kid string) *rsa.PrivateKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys[kid]
}

func (f *fakeIssuer) config() Config {
	return Config{TenantID: testTenant, ClientID: testClient, MCPURL: testMCPURL, AuthorityBase: f.srv.URL}
}

func (f *fakeIssuer) verifier(t *testing.T, mut func(*Config)) *Verifier {
	t.Helper()
	cfg := f.config()
	if mut != nil {
		mut(&cfg)
	}
	v, err := NewVerifier(context.Background(), cfg, WithHTTPClient(f.srv.Client()))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

// accessClaims returns the claims of a valid MCP access token.
func (f *fakeIssuer) accessClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":                f.issuer(),
		"aud":                testClient,
		"iat":                now.Add(-time.Minute).Unix(),
		"nbf":                now.Add(-time.Minute).Unix(),
		"exp":                now.Add(time.Hour).Unix(),
		"tid":                testTenant,
		"oid":                testOID,
		"sub":                "pairwise-subject",
		"scp":                "mcp",
		"roles":              []string{"agent-gate-member", "agent-gate-scope-site"},
		"name":               "Test User",
		"preferred_username": "test.user@example.com",
		"azp":                claudeClient,
		"ver":                "2.0",
	}
}

// idClaims returns the claims of a valid UI ID token.
func (f *fakeIssuer) idClaims(nonce string) map[string]any {
	c := f.accessClaims()
	delete(c, "scp")
	delete(c, "azp")
	c["nonce"] = nonce
	return c
}

// sign signs claims with the key kid (signKey) and puts headerKid in the header.
func sign(t *testing.T, key *rsa.PrivateKey, headerKid string, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: headerKid}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	jws, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *fakeIssuer) sign(t *testing.T, claims map[string]any) string {
	return sign(t, f.key("k1"), "k1", claims)
}

// unsignedToken builds an alg=none JWT.
func unsignedToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	h := enc.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	p, _ := json.Marshal(claims)
	return h + "." + enc.EncodeToString(p) + "."
}

func (f *fakeIssuer) keyFetches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetches
}
