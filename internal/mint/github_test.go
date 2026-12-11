package mint

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const ghToken = "ghs_16C7e42F292c6912E7710c838347Ae178B4a"

type ghCase struct {
	cfg        GitHubConfig
	status     int
	header     map[string]string
	respond    map[string]any // response body (JSON)
	wantBody   map[string]any // expected request body
	wantKind   error
	wantExpiry time.Time
}

func ghResponse(perms map[string]string, extra map[string]any) map[string]any {
	r := map[string]any{"token": ghToken, "expires_at": t0.Add(time.Hour).Format(time.RFC3339), "permissions": perms, "repository_selection": "all"}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

func runGitHub(t *testing.T, tc ghCase) (Token, error, string) {
	t.Helper()
	testKeys(t)
	var sentJWT string
	srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/app/installations/4242/access_tokens" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			t.Errorf("headers %v", r.Header)
		}
		sentJWT, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		tok, err := jwt.ParseSigned(sentJWT, []jose.SignatureAlgorithm{jose.RS256})
		if err != nil {
			t.Fatalf("app jwt: %v", err)
		}
		var claims map[string]any
		if err := tok.Claims(&key1.PublicKey, &claims); err != nil {
			t.Fatalf("app jwt signature: %v", err)
		}
		wantIss := any(tc.cfg.AppID)
		if tc.cfg.AppID == "12345" {
			wantIss = float64(12345)
		}
		if claims["iss"] != wantIss || claims["iat"] != float64(t0.Unix()-60) || claims["exp"] != float64(t0.Add(9*time.Minute).Unix()) || len(claims) != 3 {
			t.Errorf("claims %v", claims)
		}
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("body %q: %v", raw, err)
		}
		if !reflect.DeepEqual(body, tc.wantBody) {
			t.Errorf("body = %v, want %v", body, tc.wantBody)
		}
		for k, v := range tc.header {
			w.Header().Set(k, v)
		}
		writeJSON(w, tc.status, tc.respond)
	})
	cfg := tc.cfg
	cfg.InstallationID = "4242"
	cfg.APIBase = srv.URL
	cfg.HTTPClient = srv.Client()
	cfg.Now = fixedClock
	m, err := NewGitHubApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := m.Mint(context.Background(), pemPKCS1(key1))
	return tok, err, sentJWT
}

func TestGitHubMint(t *testing.T) {
	ro := map[string]string{"contents": "read", "metadata": "read"}
	rw := map[string]string{"contents": "write", "metadata": "read", "pull_requests": "write"}
	roBody := map[string]any{"permissions": map[string]any{"contents": "read", "metadata": "read"}}
	rwBody := map[string]any{"permissions": map[string]any{"contents": "write", "metadata": "read", "pull_requests": "write"}}
	for name, tc := range map[string]ghCase{
		"ro equal": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(ro, nil), wantBody: roBody, wantExpiry: t0.Add(time.Hour)},
		"rw lower granted": {cfg: GitHubConfig{AppID: "12345", Permissions: rw}, status: 201,
			respond: ghResponse(map[string]string{"contents": "read", "metadata": "read"}, nil), wantBody: rwBody, wantExpiry: t0.Add(time.Hour)},
		"client id issuer": {cfg: GitHubConfig{AppID: "Iv23liABCdef0123", Permissions: ro}, status: 201,
			respond: ghResponse(ro, nil), wantBody: roBody, wantExpiry: t0.Add(time.Hour)},
		"repositories selected": {cfg: GitHubConfig{AppID: "12345", Permissions: ro, Repositories: []string{"infra", "agent-gate", "infra"}}, status: 201,
			respond:  ghResponse(ro, map[string]any{"repository_selection": "selected", "repositories": []map[string]any{{"name": "Agent-Gate"}, {"name": "infra"}}}),
			wantBody: map[string]any{"permissions": roBody["permissions"], "repositories": []any{"agent-gate", "infra"}}, wantExpiry: t0.Add(time.Hour)},
		"unrestricted": {cfg: GitHubConfig{AppID: "12345", Unrestricted: true}, status: 201,
			respond: ghResponse(map[string]string{"administration": "write"}, nil), wantBody: map[string]any{}, wantExpiry: t0.Add(time.Hour)},
		"expiry clamped": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(ro, map[string]any{"expires_at": t0.Add(72 * time.Hour).Format(time.RFC3339)}), wantBody: roBody, wantExpiry: t0.Add(MaxLifetime)},

		"escalated level": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(map[string]string{"contents": "write", "metadata": "read"}, nil), wantBody: roBody, wantKind: ErrBadResponse},
		"admin over write": {cfg: GitHubConfig{AppID: "12345", Permissions: rw}, status: 201,
			respond: ghResponse(map[string]string{"contents": "admin"}, nil), wantBody: rwBody, wantKind: ErrBadResponse},
		"extra permission": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(map[string]string{"contents": "read", "issues": "read"}, nil), wantBody: roBody, wantKind: ErrBadResponse},
		"unknown level": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(map[string]string{"contents": "owner"}, nil), wantBody: roBody, wantKind: ErrBadResponse},
		"no permissions listed": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(nil, nil), wantBody: roBody, wantKind: ErrBadResponse},
		"all repositories despite list": {cfg: GitHubConfig{AppID: "12345", Permissions: ro, Repositories: []string{"infra"}}, status: 201,
			respond: ghResponse(ro, nil), wantBody: map[string]any{"permissions": roBody["permissions"], "repositories": []any{"infra"}}, wantKind: ErrBadResponse},
		"unrequested repository": {cfg: GitHubConfig{AppID: "12345", Permissions: ro, Repositories: []string{"infra"}}, status: 201,
			respond:  ghResponse(ro, map[string]any{"repository_selection": "selected", "repositories": []map[string]any{{"name": "secrets"}}}),
			wantBody: map[string]any{"permissions": roBody["permissions"], "repositories": []any{"infra"}}, wantKind: ErrBadResponse},
		"expires_at missing": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(ro, map[string]any{"expires_at": ""}), wantBody: roBody, wantKind: ErrBadResponse},
		"expires_at past": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(ro, map[string]any{"expires_at": t0.Add(-time.Minute).Format(time.RFC3339)}), wantBody: roBody, wantKind: ErrBadResponse},
		"token missing": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 201,
			respond: ghResponse(ro, map[string]any{"token": nil}), wantBody: roBody, wantKind: ErrBadResponse},
		"401": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 401,
			respond: map[string]any{"message": "A JSON web token could not be decoded"}, wantBody: roBody, wantKind: ErrRejected},
		"403": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 403,
			respond: map[string]any{"message": "Resource not accessible by integration"}, wantBody: roBody, wantKind: ErrRejected},
		"404": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 404,
			respond: map[string]any{"message": "Not Found"}, wantBody: roBody, wantKind: ErrRejected},
		"422": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 422,
			respond: map[string]any{"message": "The permissions requested are not granted to this installation."}, wantBody: roBody, wantKind: ErrRejected},
		"403 rate limited": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 403, header: map[string]string{"X-RateLimit-Remaining": "0", "Retry-After": "60"},
			respond: map[string]any{"message": "API rate limit exceeded"}, wantBody: roBody, wantKind: ErrUnavailable},
		"500": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 500,
			respond: map[string]any{"message": "Server Error"}, wantBody: roBody, wantKind: ErrUnavailable},
		"502": {cfg: GitHubConfig{AppID: "12345", Permissions: ro}, status: 502,
			respond: map[string]any{}, wantBody: roBody, wantKind: ErrUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			tok, err, sentJWT := runGitHub(t, tc)
			if tc.wantKind != nil {
				wantKind(t, err, tc.wantKind)
				assertNoLeak(t, err, pemPKCS1(key1), []byte(sentJWT), []byte(ghToken))
				grant := map[string]bool{"escalated level": true, "admin over write": true, "extra permission": true, "unknown level": true,
					"no permissions listed": true, "all repositories despite list": true, "unrequested repository": true}[name]
				if errors.Is(err, ErrGrantExceeded) != grant {
					t.Errorf("ErrGrantExceeded = %v, want %v: %v", errors.Is(err, ErrGrantExceeded), grant, err)
				}
				if tok.Value != nil {
					t.Error("token returned with an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(tok.Value) != ghToken || !tok.Expires.Equal(tc.wantExpiry) {
				t.Errorf("token %q exp %v, want exp %v", tok.Value, tok.Expires, tc.wantExpiry)
			}
		})
	}
}

func TestGitHubRetryAfter(t *testing.T) {
	_, err, _ := runGitHub(t, ghCase{cfg: GitHubConfig{AppID: "12345", Permissions: map[string]string{"contents": "read"}}, status: 429,
		header: map[string]string{"Retry-After": "90"}, respond: map[string]any{"message": "slow down"},
		wantBody: map[string]any{"permissions": map[string]any{"contents": "read"}}})
	e := wantKind(t, err, ErrUnavailable)
	if e.RetryAfter != 90*time.Second || e.Description != "slow down" {
		t.Errorf("%+v", e)
	}
}

func TestGitHubEchoedJWTRedacted(t *testing.T) {
	testKeys(t)
	var sent string
	srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Get("Authorization")
		writeJSON(w, 401, map[string]any{"message": "bad credentials: " + sent})
	})
	m, err := NewGitHubApp(GitHubConfig{AppID: "12345", InstallationID: "1", Permissions: map[string]string{"contents": "read"}, APIBase: srv.URL, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.Mint(context.Background(), pemPKCS8(key1))
	wantKind(t, err, ErrRejected)
	jwtOnly := strings.TrimPrefix(sent, "Bearer ")
	assertNoLeak(t, err, []byte(jwtOnly), pemPKCS8(key1))
}

func TestGitHubKeyErrors(t *testing.T) {
	testKeys(t)
	for name, secret := range map[string][]byte{
		"empty":   nil,
		"ec key":  pemPKCS8(ecKey),
		"cert":    pemCert(cert1),
		"garbage": []byte("-----BEGIN RSA PRIVATE KEY-----\nnope\n"),
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
			m, err := NewGitHubApp(GitHubConfig{AppID: "1", InstallationID: "1", Permissions: map[string]string{"contents": "read"}, APIBase: srv.URL, HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			_, err = m.Mint(context.Background(), secret)
			wantKind(t, err, ErrInvalidSecret)
			assertNoLeak(t, err, secret)
			if hits.Load() != 0 {
				t.Error("request sent")
			}
		})
	}
}

func TestGitHubConfigValidation(t *testing.T) {
	ok := GitHubConfig{AppID: "12345", InstallationID: "678", Permissions: map[string]string{"contents": "read"}}
	if _, err := NewGitHubApp(ok); err != nil {
		t.Fatalf("valid: %v", err)
	}
	for name, mod := range map[string]func(*GitHubConfig){
		"empty app id":            func(c *GitHubConfig) { c.AppID = "" },
		"app id with slash":       func(c *GitHubConfig) { c.AppID = "12/3" },
		"installation not number": func(c *GitHubConfig) { c.InstallationID = "abc" },
		"installation zero lead":  func(c *GitHubConfig) { c.InstallationID = "0123" },
		"no permissions":          func(c *GitHubConfig) { c.Permissions = nil },
		"both unrestricted":       func(c *GitHubConfig) { c.Unrestricted = true },
		"bad level":               func(c *GitHubConfig) { c.Permissions = map[string]string{"contents": "none"} },
		"bad permission name":     func(c *GitHubConfig) { c.Permissions = map[string]string{"Contents!": "read"} },
		"repo with owner":         func(c *GitHubConfig) { c.Repositories = []string{"org/repo"} },
		"repo dotdot":             func(c *GitHubConfig) { c.Repositories = []string{".."} },
		"http base":               func(c *GitHubConfig) { c.APIBase = "http://localhost:1234" },
		"base with fragment":      func(c *GitHubConfig) { c.APIBase = "https://ghe.example.com/api/v3#x" },
	} {
		t.Run(name, func(t *testing.T) {
			c := ok
			mod(&c)
			if _, err := NewGitHubApp(c); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestGitHubKey(t *testing.T) {
	mk := func(c GitHubConfig) string {
		t.Helper()
		m, err := NewGitHubApp(c)
		if err != nil {
			t.Fatal(err)
		}
		return m.Key()
	}
	ro := mk(GitHubConfig{AppID: "1", InstallationID: "2", Permissions: map[string]string{"contents": "read", "metadata": "read"}, Repositories: []string{"b", "a"}})
	ro2 := mk(GitHubConfig{AppID: "1", InstallationID: "2", Permissions: map[string]string{"metadata": "read", "contents": "read"}, Repositories: []string{"a", "b"}, APIBase: "https://api.github.com/"})
	rw := mk(GitHubConfig{AppID: "1", InstallationID: "2", Permissions: map[string]string{"contents": "write", "metadata": "read"}, Repositories: []string{"a", "b"}})
	if ro != ro2 {
		t.Errorf("equal configs, different keys: %q %q", ro, ro2)
	}
	if ro == rw {
		t.Error("ro and rw share a cache key")
	}
}
