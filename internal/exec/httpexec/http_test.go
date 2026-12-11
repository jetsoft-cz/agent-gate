package httpexec

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestResolvePath(t *testing.T) {
	ok := map[string]string{
		"/api/states":                     "https://ha.example:8123/api/states",
		"/api/states/sensor.x":            "https://ha.example:8123/api/states/sensor.x",
		"/api/history?filter=sensor.x":    "https://ha.example:8123/api/history?filter=sensor.x",
		"/api/states/sensor.with%20space": "https://ha.example:8123/api/states/sensor.with%20space",
	}
	for p, want := range ok {
		u, err := ResolvePath("https://ha.example:8123", p)
		if err != nil || u.String() != want {
			t.Errorf("ResolvePath(%q) = %v, %v; want %s", p, u, err, want)
		}
	}
	if u, err := ResolvePath("https://pve.example:8006/api2/json/", "/nodes"); err != nil || u.String() != "https://pve.example:8006/api2/json/nodes" {
		t.Errorf("base path join: %v %v", u, err)
	}

	bad := []string{
		"",
		"api/states",
		"//evil.example/x",
		"http://evil.example/x",
		"https://ha.example:8123/api",
		"/../secret",
		"/api/../../x",
		"/api/./x",
		"/api/%2e%2e/x",
		"/api/%2E%2E/x",
		"/api/x%2fy",
		"/api\\..\\x",
		"/api/x#frag",
		"/api/x y",
		"/api/x\r\nHost: evil",
	}
	for _, p := range bad {
		if u, err := ResolvePath("https://ha.example:8123", p); err == nil {
			t.Errorf("ResolvePath(%q) = %v, want error", p, u)
		}
	}
	// userinfo-looking paths stay on the target host
	if u, err := ResolvePath("https://ha.example:8123", "/@evil.example"); err != nil || u.Host != "ha.example:8123" {
		t.Errorf("/@evil.example: %v %v", u, err)
	}
}

type seen struct {
	method, path, auth, cookie, custom, body string
}

func server(t *testing.T, tlsServer bool) (*httptest.Server, *seen) {
	s := &seen{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*s = seen{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("Cookie"), r.Header.Get("X-Api-Key"), string(b)}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
		case "/big":
			w.Write([]byte(strings.Repeat("x", 1000)))
		default:
			w.Header().Set("Set-Cookie", "session=abc")
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ok":true}`))
		}
	})
	var srv *httptest.Server
	if tlsServer {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv, s
}

func TestBearerAndResponse(t *testing.T) {
	srv, s := server(t, false)
	res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("TOK")},
		Request{Method: "get", Path: "/api/states?x=1", Headers: map[string]string{"Accept": "application/json"}})
	if err != nil {
		t.Fatal(err)
	}
	if s.method != "GET" || s.path != "/api/states?x=1" || s.auth != "Bearer TOK" {
		t.Fatalf("server saw %+v", s)
	}
	if res.Status != 200 || res.Body != `{"ok":true}` || res.Headers["Content-Type"] != "application/json" {
		t.Fatalf("got %+v", res)
	}
	if _, ok := res.Headers["Set-Cookie"]; ok {
		t.Fatal("Set-Cookie must not reach the agent")
	}
}

func TestBasicAndHeaderAuth(t *testing.T) {
	srv, s := server(t, false)
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "basic", Secret: []byte("viewer:pw")}, Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatal(err)
	}
	if s.auth != "Basic dmlld2VyOnB3" {
		t.Fatalf("basic: %q", s.auth)
	}
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "header:X-Api-Key", Secret: []byte("K")}, Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatal(err)
	}
	if s.custom != "K" {
		t.Fatalf("header auth: %q", s.custom)
	}
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "basic", Secret: []byte("nocolon")}, Request{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("basic without colon must fail")
	}
}

func TestAgentCannotSetCredentials(t *testing.T) {
	srv, _ := server(t, false)
	for _, h := range []string{"Authorization", "authorization", "Cookie", "Host", "Proxy-Authorization", "Proxy-Foo", "Transfer-Encoding"} {
		_, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T")},
			Request{Method: "GET", Path: "/", Headers: map[string]string{h: "x"}})
		if err == nil {
			t.Errorf("header %s accepted", h)
		}
	}
	_, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "header:X-Api-Key", Secret: []byte("T")},
		Request{Method: "GET", Path: "/", Headers: map[string]string{"X-Api-Key": "mine"}})
	if err == nil {
		t.Error("agent overrode the credential header")
	}
}

// Two names of the same header (differing in case) are refused: only one
// value would be sent, which one is not defined.
func TestCheckHeadersCaseDuplicates(t *testing.T) {
	err := CheckHeaders(map[string]string{"X-A": "1", "x-a": "2", "Accept": "x"})
	if err == nil || !strings.Contains(err.Error(), `"X-A" and "x-a"`) {
		t.Fatalf("case duplicates: %v", err)
	}
	if err := CheckHeaders(map[string]string{"X-A": "1", "X-B": "2", "content-type": "text/plain"}); err != nil {
		t.Fatalf("distinct headers: %v", err)
	}
}

func TestNoRedirectFollow(t *testing.T) {
	srv, _ := server(t, false)
	res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T")}, Request{Method: "GET", Path: "/redirect"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusFound {
		t.Fatalf("status %d, want 302 returned as is", res.Status)
	}
}

func TestPostBodyAndTruncation(t *testing.T) {
	srv, s := server(t, false)
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T")},
		Request{Method: "POST", Path: "/api/template", Body: `{"template":"{{ 1 }}"}`}); err != nil {
		t.Fatal(err)
	}
	if s.method != "POST" || s.body != `{"template":"{{ 1 }}"}` {
		t.Fatalf("server saw %+v", s)
	}
	res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), MaxBody: 100}, Request{Method: "GET", Path: "/big"})
	if err != nil || len(res.Body) != 100 || !res.Truncated {
		t.Fatalf("truncation: %v %d %v", err, len(res.Body), res.Truncated)
	}
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer"}, Request{Method: "TRACE", Path: "/"}); err == nil {
		t.Fatal("TRACE must be refused")
	}
}

func TestTLSPinning(t *testing.T) {
	srv, _ := server(t, true)
	sum := sha256.Sum256(srv.Certificate().Raw)
	good := hex.EncodeToString(sum[:])
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), TLSFingerprint: good}, Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatalf("pinned cert rejected: %v", err)
	}
	bad := strings.Repeat("ab", 32)
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), TLSFingerprint: bad}, Request{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	// without pinning, the self-signed test certificate must fail CA verification
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T")}, Request{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
}

// nameServer starts an https server on 127.0.0.1 whose certificate, issued by
// a fresh test CA, names only the DNS name "example.test", and makes newClient
// trust that CA (in place of the system roots) for the test. It returns the
// server and the SNI name of the last handshake.
func nameServer(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent-gate test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "example.test"},
		DNSNames:  []string{"example.test"}, // no IP SAN: like a Let's Encrypt certificate
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	var sni string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(r.Host))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}},
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = hi.ServerName
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	old := rootCAs
	rootCAs = pool
	t.Cleanup(func() { rootCAs = old })
	return srv, &sni
}

func TestTLSServerName(t *testing.T) {
	srv, sni := nameServer(t)
	if !strings.HasPrefix(srv.URL, "https://127.0.0.1:") {
		t.Fatalf("test setup: server is at %s, want an IP", srv.URL)
	}
	get := func(name string) (*Response, error) {
		return Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), TLSServerName: name}, Request{Method: "GET", Path: "/"})
	}

	// 1. base_url on the IP, the certificate verified for tls_server_name
	res, err := get("example.test")
	if err != nil {
		t.Fatalf("certificate for example.test rejected: %v", err)
	}
	if *sni != "example.test" {
		t.Errorf("SNI = %q, want example.test", *sni)
	}
	if want := strings.TrimPrefix(srv.URL, "https://"); res.Body != want {
		t.Errorf("Host header = %q, want %q (from base_url)", res.Body, want)
	}

	// 2. a name the certificate does not carry fails name verification
	if _, err := get("jine.test"); err == nil || !strings.Contains(err.Error(), "not jine.test") {
		t.Fatalf("want a name verification error for jine.test, got %v", err)
	}

	// 3. without tls_server_name the IP is verified, and the certificate has no
	// IP SAN – the same failure as before the option existed
	if _, err := get(""); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("want a name verification error for the IP, got %v", err)
	}

	// CA verification stays on: the same name with the system roots fails
	rootCAs = nil
	if _, err := get("example.test"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("want an unknown authority error, got %v", err)
	}
}

func TestTLSServerNameWithFingerprint(t *testing.T) {
	_, err := Do(context.Background(), Spec{BaseURL: "https://127.0.0.1:1", Auth: "bearer", Secret: []byte("T"),
		TLSServerName: "example.test", TLSFingerprint: strings.Repeat("ab", 32)}, Request{Method: "GET", Path: "/"})
	if err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("want the combination refused, got %v", err)
	}
}
