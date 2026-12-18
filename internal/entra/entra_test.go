package entra

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestConfigValidate(t *testing.T) {
	ok := Config{TenantID: testTenant, ClientID: testClient, MCPURL: testMCPURL}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := map[string]func(*Config){
		"tenant not guid":        func(c *Config) { c.TenantID = "contoso.onmicrosoft.com" },
		"tenant common":          func(c *Config) { c.TenantID = "common" },
		"client not guid":        func(c *Config) { c.ClientID = "api://agent-gate" },
		"mcp http":               func(c *Config) { c.MCPURL = "http://gate.example.com/mcp" },
		"mcp trailing slash":     func(c *Config) { c.MCPURL = "https://gate.example.com/mcp/" },
		"mcp query":              func(c *Config) { c.MCPURL = "https://gate.example.com/mcp?x=1" },
		"mcp fragment":           func(c *Config) { c.MCPURL = "https://gate.example.com/mcp#f" },
		"mcp userinfo":           func(c *Config) { c.MCPURL = "https://u@gate.example.com/mcp" },
		"mcp no host":            func(c *Config) { c.MCPURL = "https:///mcp" },
		"mcp empty":              func(c *Config) { c.MCPURL = "" },
		"scope with space":       func(c *Config) { c.MCPScope = "mcp other" },
		"allowed client invalid": func(c *Config) { c.AllowedClientIDs = []string{"claude"} },
		"authority http":         func(c *Config) { c.AuthorityBase = "http://login.example.com" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := ok
			mut(&c)
			if err := c.Validate(); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if got := ok.Issuer(); got != "https://login.microsoftonline.com/"+testTenant+"/v2.0" {
		t.Errorf("Issuer = %q", got)
	}
	if got := ok.ScopeURI(); got != testMCPURL+"/mcp" {
		t.Errorf("ScopeURI = %q", got)
	}
}

func TestDiscoveryIssuerMismatch(t *testing.T) {
	f := newFakeIssuer(t)
	cfg := f.config()
	cfg.TenantID = otherTenant // discovery for another tenant path does not exist / mismatches
	if _, err := NewVerifier(context.Background(), cfg, WithHTTPClient(f.srv.Client())); err == nil {
		t.Fatal("expected discovery failure")
	}
}

func TestVerifyAccessToken(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)

	tok := f.sign(t, f.accessClaims())
	p, err := v.VerifyAccessToken(context.Background(), tok)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	want := Principal{
		OID: testOID, TenantID: testTenant, Name: "Test User", Username: "test.user@example.com",
		Roles: []string{"agent-gate-member", "agent-gate-scope-site"}, ClientID: claudeClient,
	}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("principal = %+v, want %+v", p, want)
	}
	if v.Issuer() != f.issuer() {
		t.Fatalf("Issuer = %q", v.Issuer())
	}

	// scp with several scopes containing mcp is fine.
	c := f.accessClaims()
	c["scp"] = "User.Read mcp offline_access"
	if _, err := v.VerifyAccessToken(context.Background(), f.sign(t, c)); err != nil {
		t.Fatalf("multi-scope token rejected: %v", err)
	}
}

func TestVerifyAccessTokenRejects(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)

	type tc struct {
		name  string
		token func() string
		want  error
	}
	with := func(mut func(map[string]any)) func() string {
		return func() string {
			c := f.accessClaims()
			mut(c)
			return f.sign(t, c)
		}
	}
	unpublished := mustKey(t)
	cases := []tc{
		{"empty", func() string { return "" }, ErrNoToken},
		{"garbage", func() string { return "not-a-jwt" }, ErrInvalidToken},
		{"garbage three parts", func() string { return "a.b.c" }, ErrInvalidToken},
		{"wrong issuer", with(func(c map[string]any) { c["iss"] = "https://login.microsoftonline.com/" + testTenant + "/v2.0" }), ErrInvalidToken},
		{"v1 issuer", with(func(c map[string]any) { c["iss"] = "https://sts.windows.net/" + testTenant + "/" }), ErrInvalidToken},
		{"wrong audience", with(func(c map[string]any) { c["aud"] = otherClient }), ErrInvalidToken},
		{"identifier URI audience", with(func(c map[string]any) { c["aud"] = testMCPURL }), ErrInvalidToken},
		{"multiple audiences", with(func(c map[string]any) { c["aud"] = []string{testClient, otherClient} }), ErrNotAcceptable},
		{"wrong tenant", with(func(c map[string]any) { c["tid"] = otherTenant }), ErrNotAcceptable},
		{"missing tenant", with(func(c map[string]any) { delete(c, "tid") }), ErrNotAcceptable},
		{"expired", with(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }), ErrInvalidToken},
		{"not yet valid", with(func(c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() }), ErrInvalidToken},
		{"bad signature (known kid)", func() string { return sign(t, unpublished, "k1", f.accessClaims()) }, ErrInvalidToken},
		{"unknown kid", func() string { return sign(t, unpublished, "nope", f.accessClaims()) }, ErrInvalidToken},
		{"alg none", func() string { return unsignedToken(t, f.accessClaims()) }, ErrInvalidToken},
		{"missing oid", with(func(c map[string]any) { delete(c, "oid") }), ErrNotAcceptable},
		{"missing scp", with(func(c map[string]any) { delete(c, "scp") }), ErrNotAcceptable},
		{"scp other", with(func(c map[string]any) { c["scp"] = "User.Read" }), ErrNotAcceptable},
		{"scp empty", with(func(c map[string]any) { c["scp"] = "" }), ErrNotAcceptable},
		{"scp mcpx", with(func(c map[string]any) { c["scp"] = "mcpx" }), ErrNotAcceptable},
		{"scp xmcp", with(func(c map[string]any) { c["scp"] = "xmcp" }), ErrNotAcceptable},
		{"scp full uri", with(func(c map[string]any) { c["scp"] = testMCPURL + "/mcp" }), ErrNotAcceptable},
		{"scp not a string", with(func(c map[string]any) { c["scp"] = []string{"mcp"} }), ErrNotAcceptable},
		{"app-only token", with(func(c map[string]any) {
			delete(c, "scp")
			c["roles"] = []string{"agent-gate-admin"}
			c["idtyp"] = "app"
		}), ErrNotAcceptable},
		{"roles is a string", with(func(c map[string]any) { c["roles"] = "agent-gate-admin" }), ErrNotAcceptable},
		{"roles is an object", with(func(c map[string]any) { c["roles"] = map[string]any{"a": 1} }), ErrNotAcceptable},
		{"roles mixed array", with(func(c map[string]any) { c["roles"] = []any{"a", 1} }), ErrNotAcceptable},
		{"oid not a string", with(func(c map[string]any) { c["oid"] = 42 }), ErrNotAcceptable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := v.VerifyAccessToken(context.Background(), c.token())
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if !reflect.DeepEqual(p, Principal{}) {
				t.Fatalf("principal returned with error: %+v", p)
			}
		})
	}
}

func mustKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRolesShapes(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)
	cases := []struct {
		name  string
		roles any // nil + absent flag
		drop  bool
		want  []string
	}{
		{"absent", nil, true, nil},
		{"null", nil, false, nil},
		{"empty", []string{}, false, nil},
		{"array", []string{"agent-gate-admin"}, false, []string{"agent-gate-admin"}},
		{"duplicates and empty", []string{"a", "", "a", "b"}, false, []string{"a", "b"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cl := f.accessClaims()
			if c.drop {
				delete(cl, "roles")
			} else {
				cl["roles"] = c.roles
			}
			p, err := v.VerifyAccessToken(context.Background(), f.sign(t, cl))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(p.Roles, c.want) {
				t.Fatalf("roles = %#v, want %#v", p.Roles, c.want)
			}
		})
	}
}

func TestAllowedClientIDs(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, func(c *Config) { c.AllowedClientIDs = []string{strings.ToUpper(claudeClient)} })

	if _, err := v.VerifyAccessToken(context.Background(), f.sign(t, f.accessClaims())); err != nil {
		t.Fatalf("allowed client rejected: %v", err)
	}
	for name, azp := range map[string]any{"other": otherClient, "missing": nil} {
		t.Run(name, func(t *testing.T) {
			c := f.accessClaims()
			if azp == nil {
				delete(c, "azp")
			} else {
				c["azp"] = azp
			}
			if _, err := v.VerifyAccessToken(context.Background(), f.sign(t, c)); !errors.Is(err, ErrNotAcceptable) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestCustomScope(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, func(c *Config) { c.MCPScope = "gate.use" })
	c := f.accessClaims()
	c["scp"] = "gate.use"
	if _, err := v.VerifyAccessToken(context.Background(), f.sign(t, c)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyAccessToken(context.Background(), f.sign(t, f.accessClaims())); !errors.Is(err, ErrNotAcceptable) {
		t.Fatalf("err = %v", err)
	}
}

func TestKeyRotation(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)
	if _, err := v.VerifyAccessToken(context.Background(), f.sign(t, f.accessClaims())); err != nil {
		t.Fatal(err) // populates the JWKS cache with k1 only
	}
	now := time.Now()
	v.keys.now = func() time.Time { return now }
	k2 := f.addKey("k2")
	tok := sign(t, k2, "k2", f.accessClaims())
	// published after the last download and within keyRefetchInterval of it:
	// refused once (keys are not downloaded at will)…
	if _, err := v.VerifyAccessToken(context.Background(), tok); err == nil {
		t.Fatal("refetch not throttled")
	}
	// …and accepted once the interval has passed
	now = now.Add(keyRefetchInterval)
	if _, err := v.VerifyAccessToken(context.Background(), tok); err != nil {
		t.Fatalf("token signed by rotated-in key rejected: %v", err)
	}
	// a key published before any later download is accepted at once
	k3 := f.addKey("k3")
	now = now.Add(keyRefetchInterval)
	v.VerifyAccessToken(context.Background(), sign(t, mustKey(t), "junk", f.accessClaims())) // some download
	if _, err := v.VerifyAccessToken(context.Background(), sign(t, k3, "k3", f.accessClaims())); err != nil {
		t.Fatalf("key published before the last download rejected: %v", err)
	}
}

func TestMetadata(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)
	mux := http.NewServeMux()
	v.RegisterMetadata(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	want := `{"resource":"https://gate.example.com:8443/mcp","authorization_servers":["` + f.issuer() +
		`"],"scopes_supported":["https://gate.example.com:8443/mcp/mcp"],"bearer_methods_supported":["header"],"resource_name":"agent-gate"}`
	for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"} {
		t.Run(path, func(t *testing.T) {
			resp, err := http.Get(srv.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("status %d, content-type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
			}
			if string(body) != want {
				t.Fatalf("body\n got %s\nwant %s", body, want)
			}
		})
	}
	resp, err := http.Post(srv.URL+WellKnownPath, "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status %d", resp.StatusCode)
	}
}

func TestMetadataURL(t *testing.T) {
	cases := map[string]string{
		"https://gate.example.com:8443/mcp":  "https://gate.example.com:8443/.well-known/oauth-protected-resource/mcp",
		"https://gate.example.com/a/b":       "https://gate.example.com/.well-known/oauth-protected-resource/a/b",
		"https://gate.example.com":           "https://gate.example.com/.well-known/oauth-protected-resource",
		"https://[2001:db8::1]:8443/mcp":     "https://[2001:db8::1]:8443/.well-known/oauth-protected-resource/mcp",
		"https://gate.example.com/with%20sp": "https://gate.example.com/.well-known/oauth-protected-resource/with%20sp",
	}
	for in, want := range cases {
		got, err := MetadataURL(in)
		if err != nil || got != want {
			t.Errorf("MetadataURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := MetadataURL("http://gate.example.com/mcp"); err == nil {
		t.Error("http URL accepted")
	}
}

func TestChallenge(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)
	base := `Bearer resource_metadata="https://gate.example.com:8443/.well-known/oauth-protected-resource/mcp", scope="https://gate.example.com:8443/mcp/mcp"`
	for _, c := range []struct {
		invalid bool
		want    string
	}{{false, base}, {true, base + `, error="invalid_token"`}} {
		rec := httptest.NewRecorder()
		v.Challenge(rec, c.invalid)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", rec.Code)
		}
		if got := rec.Header().Get("WWW-Authenticate"); got != c.want {
			t.Fatalf("WWW-Authenticate\n got %s\nwant %s", got, c.want)
		}
	}
}

func TestBearerToken(t *testing.T) {
	cases := []struct {
		name    string
		headers []string
		want    string
		ok      bool
	}{
		{"none", nil, "", false},
		{"plain", []string{"Bearer abc.def-_~+/="}, "abc.def-_~+/=", true},
		{"lower scheme", []string{"bearer abc"}, "abc", true},
		{"upper scheme", []string{"BEARER abc"}, "abc", true},
		{"extra spaces between", []string{"Bearer    abc"}, "abc", true},
		{"surrounding spaces", []string{"  Bearer abc  "}, "abc", true},
		{"tab separator", []string{"Bearer\tabc"}, "", false},
		{"no token", []string{"Bearer"}, "", false},
		{"only spaces", []string{"Bearer   "}, "", false},
		{"basic", []string{"Basic dXNlcjpwYXNz"}, "", false},
		{"scheme glued", []string{"Bearerabc"}, "", false},
		{"two tokens", []string{"Bearer abc def"}, "", false},
		{"comma", []string{"Bearer abc,def"}, "", false},
		{"padding inside", []string{"Bearer ab=c"}, "", false},
		{"multiple headers", []string{"Bearer abc", "Bearer def"}, "", false},
		{"empty header", []string{""}, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/mcp", nil)
			for _, h := range c.headers {
				r.Header.Add("Authorization", h)
			}
			got, ok := BearerToken(r)
			if got != c.want || ok != c.ok {
				t.Fatalf("BearerToken = %q, %v; want %q, %v", got, ok, c.want, c.ok)
			}
		})
	}
}

func TestMiddleware(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)
	var rejected []error
	v.OnReject = func(_ *http.Request, err error) { rejected = append(rejected, err) }
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := FromContext(r.Context())
		if !ok {
			t.Error("no principal in context")
		}
		_, _ = io.WriteString(w, p.OID)
	}))

	do := func(auth string, extra map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/mcp", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		for k, val := range extra {
			r.Header.Set(k, val)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	rec := do("Bearer "+f.sign(t, f.accessClaims()), map[string]string{"X-User": "someone-else"})
	if rec.Code != 200 || rec.Body.String() != testOID {
		t.Fatalf("valid: %d %q", rec.Code, rec.Body.String())
	}

	rec = do("", nil)
	if rec.Code != 401 || strings.Contains(rec.Header().Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("no token: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	c := f.accessClaims()
	c["tid"] = otherTenant
	rec = do("Bearer "+f.sign(t, c), nil)
	if rec.Code != 401 || !strings.HasSuffix(rec.Header().Get("WWW-Authenticate"), `, error="invalid_token"`) {
		t.Fatalf("bad token: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if strings.Contains(rec.Body.String(), "tenant") {
		t.Fatalf("rejection detail leaked: %q", rec.Body.String())
	}
	if len(rejected) != 1 || !errors.Is(rejected[0], ErrNotAcceptable) {
		t.Fatalf("OnReject got %v", rejected)
	}

	rec = do("Basic abc", nil)
	if rec.Code != 401 || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("malformed header: %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func newAuthenticator(t *testing.T, f *fakeIssuer) *Authenticator {
	t.Helper()
	a, err := NewAuthenticator(context.Background(), f.config(), testRedirect, WithHTTPClient(f.srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAuthCodeURL(t *testing.T) {
	f := newFakeIssuer(t)
	a := newAuthenticator(t, f)
	u, err := url.Parse(a.AuthCodeURL("st", "nn", "verifier-verifier-verifier-verifier-verifier"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != f.srv.URL+"/"+testTenant+"/oauth2/v2.0/authorize" {
		t.Fatalf("authorize endpoint %s", u)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"client_id": testClient, "redirect_uri": testRedirect, "response_type": "code",
		"scope": "openid profile", "state": "st", "nonce": "nn", "code_challenge_method": "S256",
		"prompt": "select_account",
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	if q.Get("code_challenge") == "" {
		t.Error("no code_challenge")
	}
}

func TestExchange(t *testing.T) {
	f := newFakeIssuer(t)
	a := newAuthenticator(t, f)
	const nonce = "nonce-123"
	f.authorize(t, a, "pkce-verifier")

	f.idToken = func() string { return f.sign(t, f.idClaims(nonce)) }
	p, err := a.Exchange(context.Background(), "good-code", nonce, "pkce-verifier")
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	want := Principal{OID: testOID, TenantID: testTenant, Name: "Test User", Username: "test.user@example.com",
		Roles: []string{"agent-gate-member", "agent-gate-scope-site"}}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("principal = %+v, want %+v", p, want)
	}
	if f.lastForm["code_verifier"] != "pkce-verifier" || f.lastForm["redirect_uri"] != testRedirect {
		t.Fatalf("token request form: %v", f.lastForm)
	}
	// Public client: exactly these parameters, no client authentication.
	if len(f.lastForm) != 5 || f.lastForm["client_id"] != testClient || f.lastForm["grant_type"] != "authorization_code" ||
		f.lastForm["code"] != "good-code" {
		t.Fatalf("token request form: %v", f.lastForm)
	}
	if _, ok := f.lastForm["client_secret"]; ok {
		t.Fatalf("token request carries client_secret: %v", f.lastForm)
	}
	if f.lastAuthorization != "" {
		t.Fatalf("token request carries Authorization header %q", f.lastAuthorization)
	}

	cases := []struct {
		name string
		mut  func(map[string]any)
		code string
		want error // nil: any error
	}{
		{"nonce mismatch", func(c map[string]any) { c["nonce"] = "other" }, "good-code", ErrNotAcceptable},
		{"nonce missing", func(c map[string]any) { delete(c, "nonce") }, "good-code", ErrNotAcceptable},
		{"wrong tenant", func(c map[string]any) { c["tid"] = otherTenant }, "good-code", ErrNotAcceptable},
		{"wrong audience", func(c map[string]any) { c["aud"] = otherClient }, "good-code", ErrInvalidToken},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://login.microsoftonline.com/" + otherTenant + "/v2.0" }, "good-code", ErrInvalidToken},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, "good-code", ErrInvalidToken},
		{"missing oid", func(c map[string]any) { delete(c, "oid") }, "good-code", ErrNotAcceptable},
		{"bad code", func(map[string]any) {}, "bad-code", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f.idToken = func() string {
				cl := f.idClaims(nonce)
				c.mut(cl)
				return f.sign(t, cl)
			}
			p, err := a.Exchange(context.Background(), c.code, nonce, "pkce-verifier")
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if !reflect.DeepEqual(p, Principal{}) {
				t.Fatalf("principal returned with error: %+v", p)
			}
		})
	}

	// Entra with max_age=0 issues an ID token whose exp equals its iat.
	t.Run("just expired is accepted", func(t *testing.T) {
		f.idToken = func() string {
			cl := f.idClaims(nonce)
			cl["exp"] = time.Now().Add(-2 * time.Second).Unix()
			return f.sign(t, cl)
		}
		if _, err := a.Exchange(context.Background(), "good-code", nonce, "pkce-verifier"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("no id_token", func(t *testing.T) {
		f.idToken = func() string { return "" }
		if _, err := a.Exchange(context.Background(), "good-code", nonce, "pkce-verifier"); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestExchangePKCE(t *testing.T) {
	const nonce = "nonce-123"

	t.Run("empty verifier fails locally", func(t *testing.T) {
		f := newFakeIssuer(t)
		a := newAuthenticator(t, f)
		f.authorize(t, a, "pkce-verifier")
		f.idToken = func() string { return f.sign(t, f.idClaims(nonce)) }
		if _, err := a.Exchange(context.Background(), "good-code", nonce, ""); err == nil {
			t.Fatal("exchange without verifier succeeded")
		}
		if f.lastForm != nil {
			t.Fatalf("token endpoint was called: %v", f.lastForm)
		}
	})

	t.Run("wrong verifier refused by issuer", func(t *testing.T) {
		f := newFakeIssuer(t)
		a := newAuthenticator(t, f)
		f.authorize(t, a, "pkce-verifier")
		f.idToken = func() string { return f.sign(t, f.idClaims(nonce)) }
		if _, err := a.Exchange(context.Background(), "good-code", nonce, "other-verifier"); err == nil {
			t.Fatal("exchange with wrong verifier succeeded")
		}
		if f.lastForm["code_verifier"] != "other-verifier" {
			t.Fatalf("token request form: %v", f.lastForm)
		}
	})
}

// TestFakeIssuerRefusesClientAuth makes sure the fake issuer would catch a
// regression to a confidential client (secret in the form or Basic header).
func TestFakeIssuerRefusesClientAuth(t *testing.T) {
	const nonce = "nonce-123"
	for name, mut := range map[string]func(*Authenticator){
		"secret in params": func(a *Authenticator) { a.oauth.ClientSecret = "s3cret" },
		"basic header": func(a *Authenticator) {
			a.oauth.ClientSecret = "s3cret"
			a.oauth.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeIssuer(t)
			a := newAuthenticator(t, f)
			mut(a)
			f.authorize(t, a, "pkce-verifier")
			f.idToken = func() string { return f.sign(t, f.idClaims(nonce)) }
			if _, err := a.Exchange(context.Background(), "good-code", nonce, "pkce-verifier"); err == nil {
				t.Fatal("fake issuer accepted client authentication")
			}
			if f.lastForm == nil {
				t.Fatal("token endpoint was not called")
			}
		})
	}
}

// FreshLogin requests a new interactive sign-in (step-up).
func TestAuthCodeURLFreshLogin(t *testing.T) {
	f := newFakeIssuer(t)
	a := newAuthenticator(t, f)
	u, err := url.Parse(a.AuthCodeURL("st", "nn", "verifier-verifier-verifier-verifier-verifier", FreshLogin()))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("prompt") != "login" || q.Get("max_age") != "0" || q.Get("state") != "st" || q.Get("nonce") != "nn" ||
		q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || len(q["prompt"]) != 1 {
		t.Fatalf("fresh-login URL %s", u)
	}
	// without the option: account picker, no max_age
	u, _ = url.Parse(a.AuthCodeURL("st", "nn", "verifier-verifier-verifier-verifier-verifier"))
	if u.Query().Get("prompt") != "select_account" || u.Query().Has("max_age") {
		t.Fatalf("plain URL %s", u)
	}
}

// auth_time of the verified ID token is exposed; absent stays zero;
// malformed is refused.
func TestExchangeAuthTime(t *testing.T) {
	f := newFakeIssuer(t)
	a := newAuthenticator(t, f)
	const nonce = "nonce-at"
	f.authorize(t, a, "pkce-verifier")
	at := time.Now().Add(-90 * time.Second).Truncate(time.Second)
	for _, c := range []struct {
		name  string
		value any // nil: claim absent
		want  time.Time
		ok    bool
	}{
		{"present", at.Unix(), at.UTC(), true},
		{"absent", nil, time.Time{}, true},
		{"string", "1700000000", time.Time{}, false},
		{"fraction", 1700000000.5, time.Time{}, false},
		{"negative", -5, time.Time{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f.idToken = func() string {
				cl := f.idClaims(nonce)
				if c.value != nil {
					cl["auth_time"] = c.value
				}
				return f.sign(t, cl)
			}
			p, err := a.Exchange(context.Background(), "good-code", nonce, "pkce-verifier")
			if c.ok != (err == nil) {
				t.Fatalf("err = %v", err)
			}
			if c.ok && !p.AuthTime.Equal(c.want) {
				t.Fatalf("AuthTime = %v, want %v", p.AuthTime, c.want)
			}
			if !c.ok && !errors.Is(err, ErrNotAcceptable) {
				t.Fatalf("err = %v, want ErrNotAcceptable", err)
			}
		})
	}
	// an MCP access token never carries AuthTime into the principal
	v, err := NewVerifier(context.Background(), f.config(), WithHTTPClient(f.srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	cl := f.accessClaims()
	cl["auth_time"] = at.Unix()
	p, err := v.VerifyAccessToken(context.Background(), f.sign(t, cl))
	if err != nil || !p.AuthTime.IsZero() {
		t.Fatalf("access token: %+v %v", p, err)
	}
}
