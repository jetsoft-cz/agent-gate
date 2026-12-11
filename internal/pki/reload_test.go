package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// selfSigned returns a PEM certificate and key for host.
func selfSigned(t *testing.T, host string) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func TestFileCertReload(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	write := func(host string, mod time.Time) {
		c, k := selfSigned(t, host)
		os.WriteFile(cp, c, 0o600)
		os.WriteFile(kp, k, 0o600)
		os.Chtimes(cp, mod, mod)
		os.Chtimes(kp, mod, mod)
	}
	name := func(f *FileCert) string {
		c, _ := f.GetCertificate(nil)
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		return leaf.DNSNames[0]
	}

	t0 := time.Now().Add(-time.Hour)
	write("one.test", t0)
	f, err := LoadFileCert(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	f.CheckEvery = time.Nanosecond
	if name(f) != "one.test" {
		t.Fatal("initial certificate")
	}

	write("two.test", t0.Add(time.Minute))
	if name(f) != "two.test" {
		t.Fatal("renewed certificate not picked up")
	}

	// a broken renewal keeps the working certificate
	os.WriteFile(cp, []byte("garbage"), 0o600)
	os.Chtimes(cp, t0.Add(2*time.Minute), t0.Add(2*time.Minute))
	if name(f) != "two.test" {
		t.Fatal("broken files replaced the certificate")
	}

	if _, err := LoadFileCert(cp, kp); err == nil {
		t.Fatal("loading broken files must fail at startup")
	}
}
