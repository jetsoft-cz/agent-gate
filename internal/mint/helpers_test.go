package mint

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func fixedClock() time.Time { return t0 }

var (
	keysOnce   sync.Once
	key1, key2 *rsa.PrivateKey
	ecKey      *ecdsa.PrivateKey
	cert1      *x509.Certificate // for key1
	cert2      *x509.Certificate // for key2
)

func testKeys(t *testing.T) {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		if key1, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if key2, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
		cert1 = selfSigned(key1, "sp-one")
		cert2 = selfSigned(key2, "sp-two")
	})
}

func selfSigned(k *rsa.PrivateKey, cn string) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    t0.Add(-time.Hour),
		NotAfter:     t0.Add(365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c
}

func pemPKCS1(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func pemPKCS8(k any) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// assertNoLeak fails if the error text contains any of the sensitive values.
func assertNoLeak(t *testing.T, err error, sensitive ...[]byte) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	for _, s := range sensitive {
		s = bytes.TrimSpace(s)
		if len(s) == 0 {
			continue
		}
		if strings.Contains(msg, string(s)) {
			t.Fatalf("error leaks a sensitive value: %q", msg)
		}
		// Also catch a leaked PEM body line or a JWT signature part.
		for _, line := range bytes.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '.' }) {
			if len(line) >= 16 && strings.Contains(msg, string(line)) {
				t.Fatalf("error leaks part of a sensitive value: %q", msg)
			}
		}
	}
}

func wantKind(t *testing.T, err, kind error) *Error {
	t.Helper()
	if !errors.Is(err, kind) {
		t.Fatalf("error = %v, want kind %v", err, kind)
	}
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error %v is not *Error", err)
	}
	return e
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newTLS(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// jwtParts decodes the header and claims of a compact JWS without verifying.
func jwtParts(t *testing.T, s string) (header, claims map[string]any) {
	t.Helper()
	p := strings.Split(s, ".")
	if len(p) != 3 {
		t.Fatalf("not a compact JWS")
	}
	dec := func(x string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(x)
		if err != nil {
			t.Fatalf("base64: %v", err)
		}
		m := map[string]any{}
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		if err := d.Decode(&m); err != nil {
			t.Fatalf("json: %v", err)
		}
		return m
	}
	return dec(p[0]), dec(p[1])
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func pem1(typ string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
}

func insecureTLS() *tls.Config { return &tls.Config{InsecureSkipVerify: true} } //nolint:gosec // test of the refusal
