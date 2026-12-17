package pki

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// DefaultACMEDirectory is the Let's Encrypt production directory
// (autocert.DefaultACMEDirectory, checked by a test).
const DefaultACMEDirectory = "https://acme-v02.api.letsencrypt.org/directory"

// Timings of ACME (fields of ACMEOptions override them in tests).
const (
	// FailBackoff is how long after a failed issuance the next handshake for
	// the host does not try again. autocert itself retries on every
	// handshake after a minute; Let's Encrypt allows 5 failed validations per
	// hostname and hour, and anybody who can reach the port can send the
	// right name, so the gate waits longer between attempts.
	FailBackoff = 15 * time.Minute
	// ExpiryWarn is the remaining validity below which the watcher warns that
	// a renewal has not happened. autocert starts renewing 30 days before
	// expiry and retries every 30–60 minutes, so 14 days left means at
	// least two weeks of failed attempts.
	ExpiryWarn = 14 * 24 * time.Hour
	// WatchEvery is the interval of the expiry check.
	WatchEvery = 6 * time.Hour
)

// ErrACMEName is what a handshake for any other name gets. The name is
// never sent to the CA.
var ErrACMEName = errors.New("no certificate for this name")

// ACMEOptions configures ACME.
type ACMEOptions struct {
	Host      string // the one name a certificate is issued for (lower case)
	Directory string // ACME directory URL
	Email     string // optional contact
	CacheDir  string // certificate, its key and the account key (secrets; 0700 where the OS has modes)
	Logf      func(format string, args ...any)

	// Client, Now, Backoff are for tests: a client with its own HTTP client,
	// a clock, a failure back-off other than FailBackoff.
	Client  *acme.Client
	Now     func() time.Time
	Backoff time.Duration
}

// ACME is the gate's built-in certificate issuance: Let's Encrypt (or
// another ACME CA) with the TLS-ALPN-01 challenge on the TLS port itself, for
// exactly one host name. The certificate, its key and the account key are
// cached in CacheDir by autocert.DirCache (secrets of the class of tls_key).
type ACME struct {
	host    string
	logf    func(string, ...any)
	now     func() time.Time
	backoff time.Duration
	cache   autocert.DirCache
	mgr     *autocert.Manager

	mu       sync.Mutex
	failErr  error     // last issuance failure, returned without a new attempt until failTill
	failTill time.Time // end of the back-off
	served   time.Time // NotAfter of the certificate last served (a change is logged)
}

// NewACME prepares issuance; nothing is sent to the CA until a handshake for
// o.Host arrives. It creates CacheDir (0700).
func NewACME(o ACMEOptions) (*ACME, error) {
	if o.Host == "" || o.CacheDir == "" || o.Directory == "" {
		return nil, errors.New("acme: host, directory and cache directory are required")
	}
	a := &ACME{host: o.Host, logf: o.Logf, now: o.Now, backoff: o.Backoff, cache: autocert.DirCache(o.CacheDir)}
	if a.logf == nil {
		a.logf = func(string, ...any) {}
	}
	if a.now == nil {
		a.now = time.Now
	}
	if a.backoff <= 0 {
		a.backoff = FailBackoff
	}
	if err := os.MkdirAll(o.CacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("acme cache: %w", err)
	}
	client := o.Client
	if client == nil {
		client = &acme.Client{}
	}
	client.DirectoryURL = o.Directory
	if client.UserAgent == "" {
		client.UserAgent = "agent-gate"
	}
	a.mgr = &autocert.Manager{
		// Setting tls = "acme" is the operator's acceptance of the CA's
		// subscriber agreement; the URL is logged when it is presented.
		Prompt: func(tos string) bool {
			a.logf("agent-gate: accepting the certificate authority's subscriber agreement (%s) – tls = \"acme\" is the operator's acceptance", tos)
			return true
		},
		Cache:      a.cache,
		HostPolicy: func(_ context.Context, host string) error { return a.policy(host) },
		Client:     client,
		Email:      o.Email,
	}
	return a, nil
}

// normalize is the form in which names are compared: lower case, without a
// trailing dot.
func normalize(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// policy accepts exactly the configured host.
func (a *ACME) policy(name string) error {
	if normalize(name) != a.host {
		return ErrACMEName
	}
	return nil
}

// TLSConfig is the server's TLS configuration: TLS 1.2 or newer (as for
// FileCert), HTTP/2 and HTTP/1.1 (what net/http offers anyway) and acme-tls/1
// for the CA's validation connection.
func (a *ACME) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: a.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
	}
}

// tokenRequest reports whether hello is the CA's validation connection
// (only acme-tls/1 offered). autocert answers it only with a token it has
// itself put in place for a pending order, so no policy applies.
func tokenRequest(h *tls.ClientHelloInfo) bool {
	return len(h.SupportedProtos) == 1 && h.SupportedProtos[0] == acme.ALPNProto
}

// GetCertificate implements tls.Config.GetCertificate. A name other than the
// host (including none, e.g. a connection by IP address) is refused here,
// silently, before autocert sees it. For the host, a failed issuance is
// logged with its reason and not tried again before the back-off has passed.
func (a *ACME) GetCertificate(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if tokenRequest(h) {
		return a.mgr.GetCertificate(h)
	}
	if err := a.policy(h.ServerName); err != nil {
		return nil, err
	}
	a.mu.Lock()
	if a.failErr != nil && a.now().Before(a.failTill) {
		err := a.failErr
		a.mu.Unlock()
		return nil, err
	}
	a.mu.Unlock()

	cert, err := a.mgr.GetCertificate(h)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.failErr, a.failTill = err, a.now().Add(a.backoff)
		a.logf("warning: no certificate for %s: %v – no new attempt for %s; the name must resolve to this machine and port 443 must be reachable from the internet (TLS-ALPN-01); a staging directory is for trying only", a.host, err, a.backoff)
		return nil, err
	}
	a.failErr = nil
	if cert.Leaf != nil && !cert.Leaf.NotAfter.Equal(a.served) {
		a.served = cert.Leaf.NotAfter
		a.logf("agent-gate: certificate for %s in use, issued by %s, valid until %s (renewal starts 30 days earlier)",
			a.host, cert.Leaf.Issuer.CommonName, cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return cert, nil
}

// Watch runs until ctx ends. At the start it loads a certificate already in
// the cache, so that autocert's renewal timer runs without waiting for a
// client (autocert starts it when a certificate is first used in a process).
// It never requests a certificate: nothing is issued before a handshake.
// Every WatchEvery it warns when the cached certificate has less than
// ExpiryWarn left – autocert's renewal failures are not reported anywhere
// else.
func (a *ACME) Watch(ctx context.Context) {
	if t, ok := a.cachedExpiry(a.host); ok && t.After(a.now()) {
		// a hello that an ECDSA-capable client sends, so the ECDSA entry is used
		a.GetCertificate(&tls.ClientHelloInfo{ServerName: a.host,
			SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
			SupportedCurves:  []tls.CurveID{tls.CurveP256},
			CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}})
	}
	tick := time.NewTicker(WatchEvery)
	defer tick.Stop()
	for {
		a.checkExpiry()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// checkExpiry logs a warning for a cached certificate close to its end.
func (a *ACME) checkExpiry() {
	for _, name := range []string{a.host, a.host + "+rsa"} {
		if t, ok := a.cachedExpiry(name); ok && t.Sub(a.now()) < ExpiryWarn {
			a.logf("warning: the certificate for %s expires %s and has not been renewed (renewal is attempted from 30 days before expiry; look for the reason in the log lines above, the CA's status and reachability of port 443)",
				a.host, t.UTC().Format(time.RFC3339))
		}
	}
}

// cachedExpiry is the NotAfter of the certificate cached under key.
func (a *ACME) cachedExpiry(key string) (time.Time, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	data, err := a.cache.Get(ctx, key)
	if err != nil {
		return time.Time{}, false
	}
	for len(data) > 0 {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			return c.NotAfter, true
		}
		break
	}
	return time.Time{}, false
}
