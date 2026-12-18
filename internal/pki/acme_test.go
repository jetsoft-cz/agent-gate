package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/listen"
)

const acmeHost = "gate.example.net"

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(format string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, a...))
}

func (l *logSink) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// fakeCA is an ACME directory that only counts requests and fails them: any
// request to it means the gate contacted the CA.
func fakeCA(t *testing.T) (url string, hits *atomic.Int32) {
	t.Helper()
	hits = new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "fake CA: refused", http.StatusBadRequest) // not 5xx: the ACME client retries those for minutes
	}))
	t.Cleanup(srv.Close)
	return srv.URL, hits
}

func newTestACME(t *testing.T, dir string, backoff time.Duration) (*ACME, *logSink, *atomic.Int32) {
	t.Helper()
	caURL, hits := fakeCA(t)
	sink := &logSink{}
	a, err := NewACME(ACMEOptions{Host: acmeHost, Directory: caURL, CacheDir: dir, Logf: sink.logf, Backoff: backoff})
	if err != nil {
		t.Fatal(err)
	}
	return a, sink, hits
}

// selfSigned is a certificate for host valid for the given time, as PEM in
// the cache's format (private key first, then the chain).
func selfSignedFor(t *testing.T, host string, notBefore, notAfter time.Time) (pemData []byte, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: notBefore, NotAfter: notAfter, DNSNames: []string{host},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	pemData = append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	return pemData, der
}

func putCached(t *testing.T, a *ACME, key string, notBefore, notAfter time.Time) {
	t.Helper()
	data, _ := selfSignedFor(t, acmeHost, notBefore, notAfter)
	if err := a.cache.Put(t.Context(), key, data); err != nil {
		t.Fatal(err)
	}
}

// serveACME runs the gate's listener (listen.Serve, with its connection
// limits) on a free port with a's TLS configuration.
func serveACME(t *testing.T, a *ACME) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	srv := listen.NewServer(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }), a.TLSConfig(), nil)
	go listen.Serve(srv, true, listen.MaxConnsPerSource)
	t.Cleanup(func() { srv.Close() })
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return addr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("server did not start")
	return ""
}

func handshake(addr, name string, protos ...string) (*tls.ConnectionState, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: protos})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	st := c.ConnectionState()
	return &st, nil
}

func TestACMEDefaultsAgree(t *testing.T) {
	if DefaultACMEDirectory != autocert.DefaultACMEDirectory || config.DefaultACMEDirectory != autocert.DefaultACMEDirectory {
		t.Errorf("pki %q, config %q, autocert %q", DefaultACMEDirectory, config.DefaultACMEDirectory, autocert.DefaultACMEDirectory)
	}
}

func TestACMEHostPolicy(t *testing.T) {
	a, _, hits := newTestACME(t, filepath.Join(t.TempDir(), "acme"), 0)
	for _, ok := range []string{acmeHost, "GATE.Example.NET", acmeHost + ".", "Gate.Example.Net."} {
		if err := a.policy(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "example.net", "www.gate.example.net", "x.gate.example.net", "gate.example.net.evil.test", "*.example.net", "gate.example.com", "127.0.0.1"} {
		if err := a.policy(bad); err != ErrACMEName {
			t.Errorf("%q: %v", bad, err)
		}
		if _, err := a.GetCertificate(&tls.ClientHelloInfo{ServerName: bad}); err != ErrACMEName {
			t.Errorf("GetCertificate(%q): %v", bad, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the CA was contacted %d times for names that are not the host", hits.Load())
	}
}

func TestACMETLSConfig(t *testing.T) {
	a, _, _ := newTestACME(t, filepath.Join(t.TempDir(), "acme"), 0)
	cfg := a.TLSConfig()
	if cfg.MinVersion != tls.VersionTLS12 || cfg.GetCertificate == nil {
		t.Errorf("min version / certificate source: %+v", cfg)
	}
	if got := strings.Join(cfg.NextProtos, ","); got != "h2,http/1.1,acme-tls/1" {
		t.Errorf("NextProtos %q", got)
	}
	if cfg.NextProtos[2] != acme.ALPNProto {
		t.Error("not the ACME ALPN protocol")
	}
	// the file-certificate configuration keeps its minimum version too
	if (&FileCert{}).TLSConfig().MinVersion != cfg.MinVersion {
		t.Error("TLS versions differ between tls = on and acme")
	}
}

// Through the gate's listener: other names and no name never reach the CA, a
// failed issuance for the host is reported once per back-off, a certificate
// in the cache is served without the CA, and acme-tls/1 is negotiated.
func TestACMEHandshakes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "acme")
	a, sink, hits := newTestACME(t, dir, time.Hour)
	addr := serveACME(t, a)

	for _, name := range []string{"example.org", "www." + acmeHost, ""} {
		if _, err := handshake(addr, name, "h2", "http/1.1"); err == nil {
			t.Errorf("handshake for %q succeeded", name)
		}
	}
	// the CA's validation connection for a name that is not ours
	if _, err := handshake(addr, "example.org", acme.ALPNProto); err == nil {
		t.Error("acme-tls/1 for a foreign name succeeded")
	}
	if hits.Load() != 0 || sink.text() != "" {
		t.Fatalf("foreign names: %d CA requests, log %q", hits.Load(), sink.text())
	}

	// the host: issuance is tried, fails (the fake CA answers 400), is logged
	if _, err := handshake(addr, acmeHost, "h2"); err == nil {
		t.Fatal("handshake succeeded without a certificate")
	}
	first := hits.Load()
	if first == 0 {
		t.Fatal("no request to the CA for the host")
	}
	if !strings.Contains(sink.text(), "no certificate for "+acmeHost) {
		t.Errorf("failure not logged: %q", sink.text())
	}
	// again, many times (a scanner using the right name): no new attempt, no new line
	lines := len(sink.lines)
	for i := 0; i < 5; i++ {
		if _, err := handshake(addr, strings.ToUpper(acmeHost), "h2"); err == nil {
			t.Fatal("succeeded")
		}
	}
	if hits.Load() != first || len(sink.lines) != lines {
		t.Errorf("back-off not applied: %d -> %d requests, %d -> %d log lines", first, hits.Load(), lines, len(sink.lines))
	}
}

func TestACMECachedCertificateIsServed(t *testing.T) {
	a, sink, hits := newTestACME(t, filepath.Join(t.TempDir(), "acme"), 0)
	now := time.Now()
	putCached(t, a, acmeHost, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	addr := serveACME(t, a)

	for _, proto := range []string{"h2", "http/1.1"} {
		st, err := handshake(addr, acmeHost, proto)
		if err != nil {
			t.Fatalf("%s: %v", proto, err)
		}
		if st.NegotiatedProtocol != proto || st.Version < tls.VersionTLS12 {
			t.Errorf("%s: negotiated %q, version %x", proto, st.NegotiatedProtocol, st.Version)
		}
		if len(st.PeerCertificates) == 0 || st.PeerCertificates[0].VerifyHostname(acmeHost) != nil {
			t.Errorf("%s: wrong certificate", proto)
		}
	}
	// a client that only offers TLS 1.1 is refused, as with tls = on
	c, err := tls.Dial("tcp", addr, &tls.Config{ServerName: acmeHost, InsecureSkipVerify: true, MaxVersion: tls.VersionTLS11})
	if err == nil {
		c.Close()
		t.Error("TLS 1.1 accepted")
	}
	// another name is still refused although a certificate is cached
	if _, err := handshake(addr, "example.org", "h2"); err == nil {
		t.Error("foreign name got the cached certificate")
	}
	if hits.Load() != 0 {
		t.Errorf("CA contacted %d times", hits.Load())
	}
	if !strings.Contains(sink.text(), "certificate for "+acmeHost+" in use") {
		t.Errorf("serving the certificate not logged: %q", sink.text())
	}
	// the ACME validation protocol is negotiated, and without a pending
	// order there is no token certificate (and no CA request)
	if _, err := handshake(addr, acmeHost, acme.ALPNProto); err == nil {
		t.Error("token certificate without an order")
	}
	if hits.Load() != 0 {
		t.Errorf("CA contacted %d times for a validation connection", hits.Load())
	}
}

func TestACMEExpiryWatcher(t *testing.T) {
	a, sink, _ := newTestACME(t, filepath.Join(t.TempDir(), "acme"), 0)
	a.checkExpiry()
	if sink.text() != "" {
		t.Fatalf("no certificate yet: %q", sink.text())
	}
	now := time.Now()
	putCached(t, a, acmeHost, now.Add(-60*24*time.Hour), now.Add(30*24*time.Hour))
	a.checkExpiry()
	if sink.text() != "" {
		t.Fatalf("30 days left is not yet a problem: %q", sink.text())
	}
	putCached(t, a, acmeHost, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour))
	a.checkExpiry()
	if !strings.Contains(sink.text(), "has not been renewed") {
		t.Errorf("no warning with 10 days left: %q", sink.text())
	}
	if strings.Contains(sink.text(), "PRIVATE") {
		t.Error("the log holds key material")
	}
}

func TestACMECacheDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state", "acme")
	a, _, _ := newTestACME(t, dir, 0)
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		t.Fatalf("cache directory not created: %v", err)
	}
	if err := a.cache.Put(t.Context(), acmeHost, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, acmeHost)); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("modes do not exist on Windows; the service's data directory ACL protects the cache")
	}
	if m := st.Mode().Perm(); m != 0o700 {
		t.Errorf("directory mode %o", m)
	}
	fi, _ := os.Stat(filepath.Join(dir, acmeHost))
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("file mode %o", m)
	}
}
