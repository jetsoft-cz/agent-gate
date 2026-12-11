package mint

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	tenant   = "11111111-2222-3333-4444-555555555555"
	clientID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	armScope = "https://management.azure.com/.default"
	minted   = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.minted-access-token.sig"
)

// bundle1 is a valid PEM bundle (key1 + cert1, valid at t0).
func bundle1(t *testing.T) []byte {
	t.Helper()
	testKeys(t)
	return join(pemPKCS1(key1), pemCert(cert1))
}

func entraFor(t *testing.T, srvURL string, hc *http.Client) *EntraClientCredentials {
	t.Helper()
	m, err := NewEntraClientCredentials(EntraConfig{
		TenantID: tenant, ClientID: clientID, Scope: armScope,
		Authority: srvURL, HTTPClient: hc, Now: fixedClock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEntraExpiry(t *testing.T) {
	secret := bundle1(t)
	for _, tc := range []struct {
		name      string
		expiresIn any
		want      time.Duration
	}{
		{"number", 3599, 3599 * time.Second},
		{"numeric string", "3600", time.Hour},
		{"clamped", 999999999, MaxLifetime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/"+tenant+"/oauth2/v2.0/token" || r.URL.RawQuery != "" {
					t.Errorf("request %s %s", r.Method, r.URL)
				}
				if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
					t.Errorf("content type %q", ct)
				}
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				if r.PostForm.Has("client_secret") {
					t.Error("client_secret sent")
				}
				writeJSON(w, 200, map[string]any{"token_type": "Bearer", "expires_in": tc.expiresIn, "ext_expires_in": 3599, "access_token": minted})
			})
			tok, err := entraFor(t, srv.URL, srv.Client()).Mint(context.Background(), secret)
			if err != nil {
				t.Fatal(err)
			}
			if string(tok.Value) != minted {
				t.Errorf("token = %q", tok.Value)
			}
			if !tok.Expires.Equal(t0.Add(tc.want)) {
				t.Errorf("expires = %v, want %v", tok.Expires, t0.Add(tc.want))
			}
		})
	}
}

func TestEntraErrors(t *testing.T) {
	secret := bundle1(t)
	big := strings.Repeat("x", 70<<10)
	for _, tc := range []struct {
		name       string
		status     int
		header     map[string]string
		body       string
		kind       error
		code       string
		retryAfter time.Duration
	}{
		{"invalid_client", 401, nil, `{"error":"invalid_client","error_description":"AADSTS700027: Client assertion contains an invalid signature. Trace ID: abc Correlation ID: def"}`, ErrRejected, "invalid_client", 0},
		{"invalid_scope", 400, nil, `{"error":"invalid_scope"}`, ErrRejected, "invalid_scope", 0},
		{"not found html", 404, map[string]string{"Content-Type": "text/html"}, `<html>nope</html>`, ErrRejected, "", 0},
		{"server error", 500, nil, `{"error":"temporarily_unavailable"}`, ErrUnavailable, "temporarily_unavailable", 0},
		{"503 retry-after", 503, map[string]string{"Retry-After": "30"}, ``, ErrUnavailable, "", 30 * time.Second},
		{"429 retry-after", 429, map[string]string{"Retry-After": "120"}, `{"error":"throttled"}`, ErrUnavailable, "throttled", 2 * time.Minute},
		{"malformed json", 200, nil, `{"access_token":`, ErrBadResponse, "", 0},
		{"missing access_token", 200, nil, `{"token_type":"Bearer","expires_in":3599}`, ErrBadResponse, "", 0},
		{"empty access_token", 200, nil, `{"token_type":"Bearer","expires_in":3599,"access_token":""}`, ErrBadResponse, "", 0},
		{"escaped access_token", 200, nil, `{"token_type":"Bearer","expires_in":3599,"access_token":"a b"}`, ErrBadResponse, "", 0},
		{"zero expiry", 200, nil, `{"token_type":"Bearer","expires_in":0,"access_token":"abc"}`, ErrBadResponse, "", 0},
		{"negative expiry", 200, nil, `{"token_type":"Bearer","expires_in":-5,"access_token":"abc"}`, ErrBadResponse, "", 0},
		{"non-numeric expiry", 200, nil, `{"token_type":"Bearer","expires_in":"soon","access_token":"abc"}`, ErrBadResponse, "", 0},
		{"missing expiry", 200, nil, `{"token_type":"Bearer","access_token":"abc"}`, ErrBadResponse, "", 0},
		{"not bearer", 200, nil, `{"token_type":"pop","expires_in":3599,"access_token":"abc"}`, ErrBadResponse, "", 0},
		{"wrong content type", 200, map[string]string{"Content-Type": "text/html"}, `{"token_type":"Bearer","expires_in":3599,"access_token":"abc"}`, ErrBadResponse, "", 0},
		{"oversized body", 200, nil, `{"token_type":"Bearer","expires_in":3599,"access_token":"abc","pad":"` + big + `"}`, ErrBadResponse, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				for k, v := range tc.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			_, err := entraFor(t, srv.URL, srv.Client()).Mint(context.Background(), secret)
			e := wantKind(t, err, tc.kind)
			if e.Code != tc.code {
				t.Errorf("code = %q, want %q", e.Code, tc.code)
			}
			if e.RetryAfter != tc.retryAfter {
				t.Errorf("retry after = %v, want %v", e.RetryAfter, tc.retryAfter)
			}
			if strings.Contains(err.Error(), "Trace ID") {
				t.Errorf("trace id kept: %v", err)
			}
			if len(e.Description) > maxDescription+len("…") {
				t.Errorf("description not bounded: %d", len(e.Description))
			}
			assertNoLeak(t, err, secret, []byte(minted))
		})
	}
}

func TestEntraRedirectRefused(t *testing.T) {
	var followed atomic.Int32
	target := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
		writeJSON(w, 200, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": minted})
	})
	srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/token", http.StatusTemporaryRedirect)
	})
	// A client that would follow redirects: the minter must override it.
	hc := srv.Client()
	hc.CheckRedirect = nil
	_, err := entraFor(t, srv.URL, hc).Mint(context.Background(), bundle1(t))
	e := wantKind(t, err, ErrBadResponse)
	if e.Status != http.StatusTemporaryRedirect || followed.Load() != 0 {
		t.Fatalf("status %d, followed %d", e.Status, followed.Load())
	}
}

func TestEntraNetworkError(t *testing.T) {
	srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {})
	hc := srv.Client()
	u := srv.URL
	srv.Close()
	_, err := entraFor(t, u, hc).Mint(context.Background(), bundle1(t))
	wantKind(t, err, ErrUnavailable)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = entraFor(t, u, hc).Mint(ctx, bundle1(t))
	wantKind(t, err, ErrUnavailable)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("want context.Canceled in chain: %v", err)
	}
}

func TestEntraEchoedSecretRedacted(t *testing.T) {
	secret := bundle1(t)
	var assertion string
	srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		assertion = r.PostForm.Get("client_assertion")
		writeJSON(w, 400, map[string]any{
			"error":             "invalid_request " + assertion,
			"error_description": "echo: " + assertion,
		})
	})
	_, err := entraFor(t, srv.URL, srv.Client()).Mint(context.Background(), secret)
	wantKind(t, err, ErrRejected)
	assertNoLeak(t, err, secret, []byte(assertion))
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Errorf("expected redaction marker: %v", err)
	}
}

// An expired certificate is refused before anything is sent; the expiry of a
// valid one is reported by CertificateExpiry.
func TestEntraCertificateExpiry(t *testing.T) {
	testKeys(t)
	var hits atomic.Int32
	srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": minted})
	})
	exp, err := CertificateExpiry(bundle1(t))
	if err != nil || !exp.Equal(cert1.NotAfter) {
		t.Fatalf("expiry %v %v", exp, err)
	}
	if _, err := CertificateExpiry(pemPKCS1(key1)); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("bundle without certificate: %v", err)
	}
	late := func() time.Time { return cert1.NotAfter }
	m, err := NewEntraClientCredentials(EntraConfig{TenantID: tenant, ClientID: clientID, Scope: armScope, Authority: srv.URL, HTTPClient: srv.Client(), Now: late})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.Mint(context.Background(), bundle1(t))
	wantKind(t, err, ErrInvalidSecret)
	if !strings.Contains(err.Error(), "certificate expired") || hits.Load() != 0 {
		t.Fatalf("expired certificate: %v (hits %d)", err, hits.Load())
	}
}

func TestEntraCertificateFlow(t *testing.T) {
	testKeys(t)
	other := selfSigned(key2, "other")
	for _, tc := range []struct {
		name   string
		bundle []byte
	}{
		{"pkcs1 key first", join(pemPKCS1(key1), pemCert(cert1))},
		{"pkcs8 cert first", join(pemCert(cert1), pemPKCS8(key1))},
		{"chain with unrelated cert first", join(pemCert(other), []byte("comment\n"), pemCert(cert1), pemPKCS8(key1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srvURL string
			srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" {
					t.Error("Authorization header sent")
				}
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				keys := slices.Sorted(func(yield func(string) bool) {
					for k := range r.PostForm {
						if !yield(k) {
							return
						}
					}
				})
				if want := []string{"client_assertion", "client_assertion_type", "client_id", "grant_type", "scope"}; !slices.Equal(keys, want) {
					t.Errorf("form keys %v, want %v", keys, want)
				}
				if r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
					r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != clientID || r.PostForm.Get("scope") != armScope {
					t.Errorf("form %v", r.PostForm)
				}
				a := r.PostForm.Get("client_assertion")
				tok, err := jwt.ParseSigned(a, []jose.SignatureAlgorithm{jose.RS256})
				if err != nil {
					t.Fatalf("parse assertion: %v", err)
				}
				var c jwt.Claims
				if err := tok.Claims(cert1.PublicKey, &c); err != nil {
					t.Fatalf("assertion signature: %v", err)
				}
				aud := srvURL + "/" + tenant + "/oauth2/v2.0/token"
				if err := c.ValidateWithLeeway(jwt.Expected{Issuer: clientID, Subject: clientID, AnyAudience: jwt.Audience{aud}, Time: t0}, 0); err != nil {
					t.Errorf("claims: %v", err)
				}
				if c.Expiry.Time().Sub(t0) != 5*time.Minute || !c.IssuedAt.Time().Equal(t0) || !c.NotBefore.Time().Equal(t0) || len(c.ID) < 16 {
					t.Errorf("times/jti: exp %v iat %v nbf %v jti %q", c.Expiry.Time(), c.IssuedAt.Time(), c.NotBefore.Time(), c.ID)
				}
				h, _ := jwtParts(t, a)
				s1 := sha1.Sum(cert1.Raw)
				s256 := sha256.Sum256(cert1.Raw)
				if h["alg"] != "RS256" || h["x5t"] != base64.RawURLEncoding.EncodeToString(s1[:]) || h["x5t#S256"] != base64.RawURLEncoding.EncodeToString(s256[:]) {
					t.Errorf("header %v", h)
				}
				writeJSON(w, 200, map[string]any{"token_type": "Bearer", "expires_in": "3599", "access_token": minted})
			})
			srvURL = srv.URL
			orig := slices.Clone(tc.bundle)
			tok, err := entraFor(t, srv.URL, srv.Client()).Mint(context.Background(), tc.bundle)
			if err != nil {
				t.Fatal(err)
			}
			if string(tok.Value) != minted || !tok.Expires.Equal(t0.Add(3599*time.Second)) {
				t.Errorf("token %q exp %v", tok.Value, tok.Expires)
			}
			if !slices.Equal(orig, tc.bundle) {
				t.Error("bundle modified")
			}
		})
	}
}

func TestEntraCertificateBundleErrors(t *testing.T) {
	testKeys(t)
	encrypted := []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")
	for _, tc := range []struct {
		name   string
		bundle []byte
		want   string
	}{
		{"empty", nil, "no PEM blocks"},
		{"garbage", []byte("not a pem at all"), "no PEM blocks"},
		{"a client secret", []byte("client-secret-value-1234567890"), "no PEM blocks"},
		{"missing cert", pemPKCS1(key1), "no certificate"},
		{"missing key", pemCert(cert1), "no private key"},
		{"mismatched", join(pemPKCS1(key2), pemCert(cert1)), "matches the private key"},
		{"ec key pkcs8", join(pemPKCS8(ecKey), pemCert(cert1)), "not an RSA key"},
		{"ec key sec1", join(pem1("EC PRIVATE KEY", []byte{1, 2, 3}), pemCert(cert1)), "not an RSA key"},
		{"encrypted", join(encrypted, pemCert(cert1)), "encrypted"},
		{"two keys", join(pemPKCS1(key1), pemPKCS8(key1), pemCert(cert1)), "more than one"},
		{"corrupt key", join(pem1("RSA PRIVATE KEY", []byte{0x30, 0x03, 1, 2, 3}), pemCert(cert1)), "cannot be parsed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
			_, err := entraFor(t, srv.URL, srv.Client()).Mint(context.Background(), tc.bundle)
			wantKind(t, err, ErrInvalidSecret)
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q, want %q", err, tc.want)
			}
			if hits.Load() != 0 {
				t.Error("request sent despite an invalid secret")
			}
			assertNoLeak(t, err, tc.bundle)
		})
	}
}

func TestEntraConfigValidation(t *testing.T) {
	ok := EntraConfig{TenantID: tenant, ClientID: clientID, Scope: armScope}
	if _, err := NewEntraClientCredentials(ok); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	insecure := &http.Client{Transport: &http.Transport{}}
	insecure.Transport.(*http.Transport).TLSClientConfig = insecureTLS()
	for _, tc := range []struct {
		name string
		mod  func(*EntraConfig)
	}{
		{"tenant not guid", func(c *EntraConfig) { c.TenantID = "contoso.onmicrosoft.com" }},
		{"client not guid", func(c *EntraConfig) { c.ClientID = "app" }},
		{"empty scope", func(c *EntraConfig) { c.Scope = "" }},
		{"two scopes", func(c *EntraConfig) { c.Scope = armScope + " https://graph.microsoft.com/.default" }},
		{"no .default", func(c *EntraConfig) { c.Scope = "https://management.azure.com/user_impersonation" }},
		{"relative scope", func(c *EntraConfig) { c.Scope = "management/.default" }},
		{"http scope", func(c *EntraConfig) { c.Scope = "http://management.azure.com/.default" }},
		{"http authority", func(c *EntraConfig) { c.Authority = "http://127.0.0.1:8080" }},
		{"authority with query", func(c *EntraConfig) { c.Authority = "https://login.example.com/?x=1" }},
		{"authority with user", func(c *EntraConfig) { c.Authority = "https://u:p@login.example.com" }},
		{"insecure client", func(c *EntraConfig) { c.HTTPClient = insecure }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ok
			tc.mod(&c)
			if _, err := NewEntraClientCredentials(c); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestEntraKey(t *testing.T) {
	a, _ := NewEntraClientCredentials(EntraConfig{TenantID: strings.ToUpper(tenant), ClientID: clientID, Scope: armScope})
	b, _ := NewEntraClientCredentials(EntraConfig{TenantID: tenant, ClientID: strings.ToUpper(clientID), Scope: armScope, Authority: DefaultEntraAuthority + "/"})
	c, _ := NewEntraClientCredentials(EntraConfig{TenantID: tenant, ClientID: "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee", Scope: armScope})
	d, _ := NewEntraClientCredentials(EntraConfig{TenantID: tenant, ClientID: clientID, Scope: "https://graph.microsoft.com/.default"})
	if a.Key() != b.Key() {
		t.Errorf("equal configs, different keys: %q %q", a.Key(), b.Key())
	}
	if a.Key() == c.Key() || a.Key() == d.Key() {
		t.Error("different configs share a key")
	}
	if a.TokenEndpoint() != "https://login.microsoftonline.com/"+tenant+"/oauth2/v2.0/token" {
		t.Errorf("endpoint %q", a.TokenEndpoint())
	}
}
