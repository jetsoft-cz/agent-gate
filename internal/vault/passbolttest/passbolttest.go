// Package passbolttest is a fake Passbolt server for tests: just enough for
// the gate's login (the GPGAuth handshake, a TOTP challenge), its folder
// listing with encrypted secrets, and logout. It must never be linked into
// the gate binary.
package passbolttest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/gopenpgp/v3/crypto"

	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// TOTP is the code the server accepts.
const TOTP = "123456"

// FolderID is the folder the server lists (any other folder is empty).
const FolderID = "00000000-0000-4000-8000-0000000000f0"

const resourceType = "00000000-0000-4000-8000-0000000000a1"

// Resource is one resource of the folder.
type Resource struct {
	Name, Username, URI, Description, Secret string
}

// Server is the fake. MFA: every session is challenged for TOTP.
type Server struct {
	URL string
	key *crypto.Key
	mfa bool

	mu        sync.Mutex
	resources []Resource
	logins    int // completed GPGAuth logins
	verifies  int // TOTP verifications asked for
	logouts   int
	// secretsSent counts the encrypted secrets sent; secretNames the names
	// of those sent one by one (GET /secrets/resource/<id>.json).
	secretsSent int
	secretNames []string
	// beforeSecret, if set, runs before a secret is sent one by one (tests
	// hold the fetch there, SetBeforeSecret).
	beforeSecret func()
}

// New starts a fake Passbolt server with a fresh account key.
func New(t testing.TB, mfa bool) *Server {
	t.Helper()
	key, err := crypto.PGP().KeyGeneration().AddUserId("gate", "gate@example.com").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{key: key, mfa: mfa}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// SetResources replaces the resources of the folder.
func (s *Server) SetResources(rs ...Resource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resources = append([]Resource(nil), rs...)
}

// AccountKey is the account's key as the gate's store holds it.
func (s *Server) AccountKey(t testing.TB) *vault.AccountKey {
	t.Helper()
	armored, err := s.key.Armor()
	if err != nil {
		t.Fatal(err)
	}
	return &vault.AccountKey{PrivateKey: armored, Passphrase: "unused"}
}

// AccountKeyJSON is AccountKey as the value of vault.PassboltRecord.
func (s *Server) AccountKeyJSON(t testing.TB) []byte {
	t.Helper()
	b, err := json.Marshal(s.AccountKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Counts returns the completed logins, the TOTP verifications asked for
// and the logouts so far.
func (s *Server) Counts() (logins, verifies, logouts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins, s.verifies, s.logouts
}

func (s *Server) answer(w http.ResponseWriter, code int, path, msg string, body any) {
	status := "success"
	if code != http.StatusOK {
		status = "error"
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"header": map[string]any{"status": status, "code": code, "url": path, "message": msg},
		"body":   body,
	})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Auth struct {
			Token string `json:"user_token_result"`
		} `json:"gpg_auth"`
		TOTP string `json:"totp"`
	}
	json.NewDecoder(r.Body).Decode(&in)
	signedIn := func() bool { c, err := r.Cookie("passbolt_session"); return err == nil && c.Value == "s" }
	authorized := func() bool {
		if !signedIn() {
			s.answer(w, http.StatusUnauthorized, r.URL.Path, "Authentication is required.", nil)
			return false
		}
		if c, err := r.Cookie("passbolt_mfa"); s.mfa && (err != nil || c.Value != "m") {
			s.answer(w, http.StatusForbidden, "/mfa/verify/error.json", "MFA authentication is required.", nil)
			return false
		}
		return true
	}
	switch r.URL.Path {
	case "/auth/login.json":
		if in.Auth.Token == "" { // stage 1: the encrypted challenge
			token := "gpgauthv1.3.0|36|" + "00000000-0000-4000-8000-000000000000" + "|gpgauthv1.3.0"
			enc, _ := crypto.PGP().Encryption().Recipient(s.key).New()
			msg, _ := enc.Encrypt([]byte(token))
			armored, _ := msg.Armor()
			w.Header().Set("X-GPGAuth-User-Auth-Token", url.QueryEscape(armored))
			s.answer(w, http.StatusForbidden, r.URL.Path, "The authentication failed.", nil)
			return
		}
		s.mu.Lock()
		s.logins++
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "passbolt_session", Value: "s"})
		s.answer(w, http.StatusOK, r.URL.Path, "", nil)
	case "/mfa/verify/totp.json":
		s.mu.Lock()
		s.verifies++
		s.mu.Unlock()
		if !signedIn() || in.TOTP != TOTP {
			s.answer(w, http.StatusBadRequest, r.URL.Path, "The OTP is not valid.", nil)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "passbolt_mfa", Value: "m"})
		s.answer(w, http.StatusOK, r.URL.Path, "", nil)
	case "/settings.json":
		if authorized() {
			s.answer(w, http.StatusOK, r.URL.Path, "", map[string]any{"passbolt": map[string]any{"plugins": map[string]any{}}})
		}
	case "/users/me.json":
		if authorized() {
			s.answer(w, http.StatusOK, r.URL.Path, "", map[string]any{"id": "00000000-0000-4000-8000-000000000001", "username": "gate@example.com"})
		}
	case "/resources.json":
		if authorized() {
			q := r.URL.Query()
			s.answer(w, http.StatusOK, r.URL.Path, "", s.listing(q.Get("filter[has-parent][]"), q.Get("contain[secret]") != ""))
		}
	case "/resource-types/" + resourceType + ".json":
		if authorized() {
			s.answer(w, http.StatusOK, r.URL.Path, "", map[string]any{"id": resourceType, "slug": "password-string"})
		}
	case "/auth/logout.json":
		s.mu.Lock()
		s.logouts++
		s.mu.Unlock()
		s.answer(w, http.StatusOK, r.URL.Path, "", nil)
	default:
		if id, ok := strings.CutPrefix(r.URL.Path, "/secrets/resource/"); ok && strings.HasSuffix(id, ".json") {
			if authorized() {
				s.secret(w, r.URL.Path, strings.TrimSuffix(id, ".json"))
			}
			return
		}
		s.answer(w, http.StatusNotFound, r.URL.Path, "not found", nil)
	}
}

func resourceID(i int) string { return "00000000-0000-4000-8000-1" + leftPad(i) }

// listing is the folder's resources as Passbolt lists them (v4 fields in
// clear), with each secret encrypted to the account's key only when asked
// for (contain[secret]).
func (s *Server) listing(folder string, withSecrets bool) []map[string]any {
	s.mu.Lock()
	rs := append([]Resource(nil), s.resources...)
	if withSecrets && folder == FolderID {
		s.secretsSent += len(rs)
	}
	s.mu.Unlock()
	out := []map[string]any{}
	if folder != FolderID {
		return out
	}
	enc, _ := crypto.PGP().Encryption().Recipient(s.key).New()
	for i, r := range rs {
		id := resourceID(i)
		res := map[string]any{
			"id": id, "name": r.Name, "username": r.Username, "uri": r.URI, "description": r.Description,
			"folder_parent_id": FolderID, "resource_type_id": resourceType,
		}
		if withSecrets {
			msg, _ := enc.Encrypt([]byte(r.Secret))
			armored, _ := msg.Armor()
			res["secrets"] = []map[string]any{{"resource_id": id, "data": armored}}
		}
		out = append(out, res)
	}
	return out
}

// secret answers GET /secrets/resource/<id>.json: the resource's secret
// encrypted to the account's key.
func (s *Server) secret(w http.ResponseWriter, path, id string) {
	s.mu.Lock()
	hook := s.beforeSecret
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	s.mu.Lock()
	var found *Resource
	for i := range s.resources {
		if resourceID(i) == id {
			r := s.resources[i]
			found = &r
			s.secretsSent++
			s.secretNames = append(s.secretNames, r.Name)
		}
	}
	s.mu.Unlock()
	if found == nil {
		s.answer(w, http.StatusNotFound, path, "not found", nil)
		return
	}
	enc, _ := crypto.PGP().Encryption().Recipient(s.key).New()
	msg, _ := enc.Encrypt([]byte(found.Secret))
	armored, _ := msg.Armor()
	s.answer(w, http.StatusOK, path, "", map[string]any{"resource_id": id, "data": armored})
}

// SetBeforeSecret makes f run before each secret sent one by one (nil: none),
// outside the server's lock: a test can hold a fetch in flight there.
func (s *Server) SetBeforeSecret(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beforeSecret = f
}

// SecretsSent returns how many encrypted secrets the server has sent (in
// listings and one by one) and the names of those sent one by one, in order.
func (s *Server) SecretsSent() (int, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.secretsSent, append([]string(nil), s.secretNames...)
}

func leftPad(i int) string {
	const digits = "00000000000"
	s := []byte(digits)
	for p := len(s) - 1; i > 0 && p >= 0; p-- {
		s[p] = byte('0' + i%10)
		i /= 10
	}
	return string(s)
}
