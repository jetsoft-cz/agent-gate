// Package pki serves the gate's TLS certificate (one publicly trusted
// certificate of the gate's one listener) from files renewed in place.
package pki

import (
	"crypto/tls"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// FileCert serves a certificate from files that an external tool renews in
// place (e.g. certbot / lego for Let's Encrypt). It re-reads the files when
// their modification time changes, checking at most once per CheckEvery, and
// keeps the previous certificate if the new files cannot be loaded.
type FileCert struct {
	CertFile, KeyFile string
	CheckEvery        time.Duration // 0 = 1 min

	mu      sync.Mutex
	cert    *tls.Certificate
	mod     time.Time
	checked time.Time
}

// LoadFileCert loads the certificate once; a failure here is fatal for the caller.
func LoadFileCert(certFile, keyFile string) (*FileCert, error) {
	f := &FileCert{CertFile: certFile, KeyFile: keyFile}
	if err := f.reload(); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *FileCert) modTime() (time.Time, error) {
	var latest time.Time
	for _, p := range []string{f.CertFile, f.KeyFile} {
		st, err := os.Stat(p)
		if err != nil {
			return time.Time{}, err
		}
		if st.ModTime().After(latest) {
			latest = st.ModTime()
		}
	}
	return latest, nil
}

// reload is called with f.mu held (or before f is shared).
func (f *FileCert) reload() error {
	mod, err := f.modTime()
	if err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(f.CertFile, f.KeyFile)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	f.cert, f.mod, f.checked = &c, mod, time.Now()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (f *FileCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	every := f.CheckEvery
	if every <= 0 {
		every = time.Minute
	}
	if time.Since(f.checked) >= every {
		f.checked = time.Now()
		if mod, err := f.modTime(); err == nil && !mod.Equal(f.mod) {
			if err := f.reload(); err != nil {
				log.Printf("keeping the previous certificate: %v", err)
			} else {
				log.Printf("reloaded certificate %s", f.CertFile)
			}
		}
	}
	return f.cert, nil
}

// TLSConfig returns a server config (TLS 1.2+, browsers) using f.
func (f *FileCert) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: f.GetCertificate}
}
