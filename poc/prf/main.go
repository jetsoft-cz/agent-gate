// Command prf is a throw-away proof of concept for docs/enhancements/0004:
// can a passkey unlock a secret store through the WebAuthn PRF extension?
//
// It serves one page on http://localhost:8787 (WebAuthn accepts localhost
// without TLS) and keeps everything in memory. It answers three questions
// for the authenticator and browser at hand:
//
//  1. does registration report PRF as enabled,
//  2. does an assertion return a PRF output, the same one every time,
//  3. does go-webauthn (the version the gate uses) carry the extension through
//     next to an ordinary assertion without it (today's approval ceremony).
//
// The server does with the PRF output what the gate would: derive a key from
// it and a "gate key", seal a demo secret at the first unlock and open it at
// every later one.
//
// Not part of the gate. Run: go run ./poc/prf
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

//go:embed page.html
var page []byte

const demoSecret = "demo secret of the PoC store"

type user struct{ creds []webauthn.Credential }

func (u *user) WebAuthnID() []byte                         { return []byte("poc-user") }
func (u *user) WebAuthnName() string                       { return "poc" }
func (u *user) WebAuthnDisplayName() string                { return "PRF PoC" }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type server struct {
	wa      *webauthn.WebAuthn
	gateKey []byte // stands for the key sealed to the vTPM
	salt    []byte // PRF input; per credential in the real design

	mu      sync.Mutex
	u       user
	session *webauthn.SessionData
	sealed  map[string][]byte // credential id → demo secret sealed under that passkey's key
	prfSeen map[string]string // credential id → fingerprint of its PRF output
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "listen address (keep it on localhost)")
	origin := flag.String("origin", "http://localhost:8787", "origin the page is opened at")
	flag.Parse()

	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  "localhost",
		RPDisplayName:         "agent-gate PRF PoC",
		RPOrigins:             []string{*origin},
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		log.Fatal(err)
	}
	s := &server{wa: wa, gateKey: random(32), salt: random(32), sealed: map[string][]byte{}, prfSeen: map[string]string{}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
		w.Write(page)
	})
	mux.HandleFunc("POST /register/begin", s.registerBegin)
	mux.HandleFunc("POST /register/finish", s.registerFinish)
	mux.HandleFunc("POST /assert/begin", s.assertBegin)
	mux.HandleFunc("POST /assert/finish", s.assertFinish)
	log.Printf("PRF PoC: open %s", *origin)
	log.Fatal(http.ListenAndServe(*addr, mux))
}

func (s *server) registerBegin(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exclude := make([]protocol.CredentialDescriptor, 0, len(s.u.creds))
	for _, c := range s.u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	notRequired := false
	opts, sess, err := s.wa.BeginRegistration(&s.u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: &notRequired,
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(exclude),
		// Ask whether PRF is available and try to evaluate it right away:
		// some authenticators answer at creation, others only at an assertion.
		webauthn.WithExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: s.salt})),
	)
	if err != nil {
		fail(w, err)
		return
	}
	s.session = sess
	reply(w, opts)
}

func (s *server) registerFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Credential json.RawMessage `json:"credential"`
	}
	if !read(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session == nil {
		fail(w, fmt.Errorf("no ceremony in progress"))
		return
	}
	sess := *s.session
	s.session = nil
	parsed, err := protocol.ParseCredentialCreationResponseBytes(in.Credential)
	if err != nil {
		fail(w, detail(err))
		return
	}
	cred, err := s.wa.CreateCredential(&s.u, sess, parsed)
	if err != nil {
		fail(w, detail(err))
		return
	}
	s.u.creds = append(s.u.creds, *cred)
	flags := parsed.Response.AttestationObject.AuthData.Flags
	out := map[string]any{
		"credential":      short(cred.ID),
		"userVerified":    flags.HasUserVerified(),
		"backupEligible":  cred.Flags.BackupEligible,
		"attachment":      cred.Authenticator.Attachment,
		"transports":      cred.Transport,
		"libraryPRFKnown": cred.Extensions.PRFEnabled != nil,
	}
	if cred.Extensions.PRFEnabled != nil {
		out["libraryPRFEnabled"] = *cred.Extensions.PRFEnabled
	}
	reply(w, out)
}

func (s *server) assertBegin(w http.ResponseWriter, r *http.Request) {
	withPRF := r.URL.Query().Get("prf") != "0"
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.u.creds) == 0 {
		fail(w, fmt.Errorf("register a passkey first"))
		return
	}
	opts := []webauthn.LoginOption{webauthn.WithUserVerification(protocol.VerificationRequired)}
	if withPRF {
		opts = append(opts, webauthn.WithAssertionExtensions(webauthn.WithExtensionPRF(protocol.PRFValues{First: s.salt})))
	}
	assertion, sess, err := s.wa.BeginLogin(&s.u, opts...)
	if err != nil {
		fail(w, err)
		return
	}
	s.session = sess
	reply(w, assertion)
}

func (s *server) assertFinish(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Credential json.RawMessage `json:"credential"`
		PRF        string          `json:"prf"` // base64url of results.first, empty without PRF
	}
	if !read(w, r, &in) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session == nil {
		fail(w, fmt.Errorf("no ceremony in progress"))
		return
	}
	sess := *s.session
	s.session = nil
	parsed, err := protocol.ParseCredentialRequestResponseBytes(in.Credential)
	if err != nil {
		fail(w, detail(err))
		return
	}
	// The assertion is verified first, as the gate would: the PRF output is
	// used only when it came with a valid, user-verified assertion.
	cred, err := s.wa.ValidateLogin(&s.u, sess, parsed)
	if err != nil {
		fail(w, detail(err))
		return
	}
	id := short(cred.ID)
	out := map[string]any{"credential": id, "userVerified": cred.Flags.UserVerified, "assertionValid": true}
	if in.PRF == "" {
		out["prf"] = false
		reply(w, out)
		return
	}
	prf, err := base64.RawURLEncoding.DecodeString(in.PRF)
	if err != nil || len(prf) != 32 {
		fail(w, fmt.Errorf("PRF output is not 32 bytes (%d, %v)", len(prf), err))
		return
	}
	sum := sha256.Sum256(prf)
	fp := hex.EncodeToString(sum[:4])
	out["prf"], out["prfFingerprint"] = true, fp
	if seen, ok := s.prfSeen[id]; ok {
		out["prfStable"] = seen == fp
	}
	s.prfSeen[id] = fp

	kek, err := hkdf.Key(sha256.New, append(append([]byte{}, prf...), s.gateKey...), nil, "agent-gate prf poc kek", 32)
	if err != nil {
		fail(w, err)
		return
	}
	block, _ := aes.NewCipher(kek)
	gcm, _ := cipher.NewGCM(block)
	if box, ok := s.sealed[id]; !ok {
		nonce := random(gcm.NonceSize())
		s.sealed[id] = gcm.Seal(nonce, nonce, []byte(demoSecret), []byte(id))
		out["store"] = "sealed the demo secret under this passkey's key (first unlock)"
	} else if plain, err := gcm.Open(nil, box[:gcm.NonceSize()], box[gcm.NonceSize():], []byte(id)); err != nil {
		out["store"], out["storeOpened"] = "the key derived now does NOT open what was sealed before", false
	} else {
		out["store"], out["storeOpened"] = "opened: "+string(plain), true
	}
	reply(w, out)
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func short(id []byte) string {
	s := base64.RawURLEncoding.EncodeToString(id)
	if len(s) > 12 {
		s = s[:12]
	}
	return s
}

// detail unwraps the library's developer text, which its Error() hides.
func detail(err error) error {
	if pe, ok := err.(*protocol.Error); ok {
		return fmt.Errorf("%s: %s %s", pe.Type, pe.Details, pe.DevInfo)
	}
	return err
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		fail(w, err)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	log.Printf("error: %v", err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}
