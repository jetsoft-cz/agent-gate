package vault

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// fakePassbolt is just enough of a Passbolt server for the gate's login: the
// GPGAuth handshake, /users/me.json behind an optional TOTP challenge, the
// server settings and logout.
type fakePassbolt struct {
	key  *crypto.Key
	mfa  bool   // challenge every session for TOTP
	totp string // the accepted code

	mu      sync.Mutex
	logouts int
}

func newFakePassbolt(t *testing.T, mfa bool) (*fakePassbolt, *httptest.Server) {
	t.Helper()
	key, err := crypto.PGP().KeyGeneration().AddUserId("gate", "gate@example.com").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePassbolt{key: key, mfa: mfa, totp: "123456"}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakePassbolt) answer(w http.ResponseWriter, code int, url, msg string, body any) {
	status := "success"
	if code != http.StatusOK {
		status = "error"
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"header": map[string]any{"status": status, "code": code, "url": url, "message": msg},
		"body":   body,
	})
}

func (f *fakePassbolt) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Auth struct {
			Token string `json:"user_token_result"`
		} `json:"gpg_auth"`
		TOTP string `json:"totp"`
	}
	json.NewDecoder(r.Body).Decode(&in)
	signedIn := func() bool { c, err := r.Cookie("passbolt_session"); return err == nil && c.Value == "s" }
	switch r.URL.Path {
	case "/auth/login.json":
		if in.Auth.Token == "" { // stage 1: the encrypted challenge
			token := "gpgauthv1.3.0|36|" + "00000000-0000-4000-8000-000000000000" + "|gpgauthv1.3.0"
			enc, _ := crypto.PGP().Encryption().Recipient(f.key).New()
			msg, _ := enc.Encrypt([]byte(token))
			armored, _ := msg.Armor()
			w.Header().Set("X-GPGAuth-User-Auth-Token", url.QueryEscape(armored))
			f.answer(w, http.StatusForbidden, r.URL.Path, "The authentication failed.", nil)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "passbolt_session", Value: "s"})
		f.answer(w, http.StatusOK, r.URL.Path, "", nil)
	case "/mfa/verify/totp.json":
		if !signedIn() || in.TOTP != f.totp {
			f.answer(w, http.StatusBadRequest, r.URL.Path, "The OTP is not valid.", nil)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "passbolt_mfa", Value: "m"})
		f.answer(w, http.StatusOK, r.URL.Path, "", nil)
	case "/users/me.json", "/settings.json":
		if !signedIn() {
			f.answer(w, http.StatusUnauthorized, r.URL.Path, "Authentication is required.", nil)
			return
		}
		if c, err := r.Cookie("passbolt_mfa"); f.mfa && (err != nil || c.Value != "m") {
			f.answer(w, http.StatusForbidden, "/mfa/verify/error.json", "MFA authentication is required.", nil)
			return
		}
		if r.URL.Path == "/settings.json" {
			f.answer(w, http.StatusOK, r.URL.Path, "", map[string]any{"passbolt": map[string]any{"plugins": map[string]any{}}})
			return
		}
		f.answer(w, http.StatusOK, r.URL.Path, "", map[string]any{"id": "00000000-0000-4000-8000-000000000001", "username": "gate@example.com"})
	case "/auth/logout.json":
		f.mu.Lock()
		f.logouts++
		f.mu.Unlock()
		f.answer(w, http.StatusOK, r.URL.Path, "", nil)
	default:
		f.answer(w, http.StatusNotFound, r.URL.Path, "not found", nil)
	}
}

func (f *fakePassbolt) sealed(t *testing.T) *SealedKey {
	t.Helper()
	armored, err := f.key.Armor()
	if err != nil {
		t.Fatal(err)
	}
	return &SealedKey{PrivateKey: armored, Passphrase: "unused"}
}

// Every OTP is checked by Passbolt: a login that gets no MFA challenge is
// refused as a configuration error, not as a wrong OTP, and its session is
// logged out.
func TestPassboltLoginNeedsMFAChallenge(t *testing.T) {
	ctx := context.Background()

	f, srv := newFakePassbolt(t, true)
	if user, err := Verify(ctx, srv.URL, f.sealed(t), "123456"); err != nil || user != "gate@example.com" {
		t.Fatalf("with MFA, right OTP: %q %v", user, err)
	}
	if _, err := Verify(ctx, srv.URL, f.sealed(t), "654321"); !errors.Is(err, ErrOTP) {
		t.Fatalf("with MFA, wrong OTP: %v", err)
	}

	f, srv = newFakePassbolt(t, false)
	_, err := Verify(ctx, srv.URL, f.sealed(t), "654321")
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrOTP) || !strings.Contains(err.Error(), "no MFA challenge") {
		t.Fatalf("without MFA: %v", err)
	}
	p := &Passbolt{URL: srv.URL, Credential: "c", Keys: staticKey{f.sealed(t)}}
	if v, err := p.Fetch(ctx, "000000"); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrOTP) || v != nil {
		t.Fatalf("fetch without MFA: %v %v", v, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.logouts != 2 {
		t.Fatalf("logouts %d, want 2", f.logouts)
	}
}
