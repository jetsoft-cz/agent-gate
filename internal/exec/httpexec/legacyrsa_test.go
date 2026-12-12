package httpexec

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A device that speaks only TLS 1.2 with RSA key exchange (old IP cameras)
// is reached only with TLSLegacyRSA; the pinned certificate is still checked.
func TestTLSLegacyRSA(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384}}
	srv.StartTLS()
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	fp := hex.EncodeToString(sum[:])

	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), TLSFingerprint: fp}, Request{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("RSA key exchange must not be offered by default")
	}
	res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), TLSFingerprint: fp, TLSLegacyRSA: true}, Request{Method: "GET", Path: "/"})
	if err != nil || res.Body != "ok" {
		t.Fatalf("legacy RSA: %v %+v", err, res)
	}
	bad := make([]byte, 32)
	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), TLSFingerprint: hex.EncodeToString(bad), TLSLegacyRSA: true}, Request{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("fingerprint must still be checked")
	}
}
