// Package httpexec performs a single HTTP request against a target, adding the
// credential on the gate side. The agent never sees the credential.
package httpexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jetsoft-cz/agent-gate/internal/exec"
)

type Spec struct {
	BaseURL        string
	Auth           string // bearer | basic | digest | header:<Name>
	Secret         []byte // token, or "user:password" for basic and digest
	TLSFingerprint string // optional SHA-256 of the leaf certificate (hex, colons allowed)
	// TLSServerName optionally replaces the host of BaseURL as the name sent
	// in SNI and verified in the certificate (CA verification stays on): for
	// targets reached by IP whose certificate carries only a DNS name. The
	// connection still goes to the host of BaseURL, and so does the Host header.
	TLSServerName string
	// TLSLegacyRSA also offers the TLS 1.2 RSA key exchange suites (old devices).
	TLSLegacyRSA bool
	Timeout      time.Duration
	MaxBody      int // 0 = 256 KiB
	// Dial opens the TCP connection (nil: the gate dials itself). TLS –
	// the CA check, TLSServerName, the pin – runs on top of it in the gate.
	Dial exec.Dialer
	// Idempotent: the request only reads (ro_http), so it may be sent again
	// when the connection broke after it was sent. A write leaves it false.
	Idempotent bool
}

type Request struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"` // relative to BaseURL, may include a query
	Body    string            `json:"body,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

type Response struct {
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers"`
	Body      string            `json:"body"`
	Truncated bool              `json:"truncated"`
	// Note is a remark of the gate about the call (not from the target),
	// e.g. that a rejected minted token was dropped.
	Note string `json:"note,omitempty"`
}

// Headers the agent may not set: credentials, routing and framing.
var deniedRequestHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "host": true,
	"connection": true, "transfer-encoding": true, "content-length": true, "te": true,
	"upgrade": true, "forwarded": true, "x-forwarded-for": true, "x-forwarded-host": true,
}

// DeniedRequestHeaders returns, sorted, the (lower-case) request headers an
// agent may not set (besides any "proxy-…" header): CheckHeaders refuses them.
func DeniedRequestHeaders() []string { return sortedKeys(deniedRequestHeaders) }

// DroppedResponseHeaders returns, sorted, the (lower-case) response headers
// that are never passed back.
func DroppedResponseHeaders() []string { return sortedKeys(droppedResponseHeaders) }

// Methods returns, sorted, the methods the gate can send.
func Methods() []string { return sortedKeys(methods) }

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Response headers never passed back to the agent.
var droppedResponseHeaders = map[string]bool{
	"set-cookie": true, "authorization": true, "proxy-authenticate": true, "www-authenticate": true,
}

// ResolvePath joins an agent-supplied path onto the base URL. It refuses
// anything that could leave the base URL: absolute URLs, scheme-relative
// paths, dot segments (also percent-encoded), backslashes and control chars.
func ResolvePath(base, p string) (*url.URL, error) {
	b, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("base url: %w", err)
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return nil, fmt.Errorf("path must start with a single '/': %q", p)
	}
	for _, r := range p {
		if r == '\\' || r == ' ' || !unicode.IsPrint(r) {
			return nil, fmt.Errorf("path contains an invalid character %q", r)
		}
	}
	lower := strings.ToLower(p)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return nil, errors.New("path must not contain encoded '.', '/' or '\\'")
	}
	u, err := url.Parse(p)
	if err != nil {
		return nil, fmt.Errorf("path: %w", err)
	}
	if u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("path must be relative to the target")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, errors.New("path must not contain '.' or '..' segments")
		}
	}
	out := *b
	out.Path = strings.TrimSuffix(b.Path, "/") + u.Path
	out.RawPath = ""
	out.RawQuery = u.RawQuery
	if !strings.HasPrefix(path.Clean(out.Path), path.Clean("/"+strings.TrimPrefix(b.Path, "/"))) {
		return nil, errors.New("path escapes the base URL")
	}
	return &out, nil
}

// Methods the gate can send.
var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// CheckMethod accepts the supported methods (any case).
func CheckMethod(m string) error {
	if !methods[strings.ToUpper(m)] {
		return fmt.Errorf("method %q is not supported", m)
	}
	return nil
}

// CheckHeaders refuses headers the agent may not set, and two names of the
// same header (names are case-insensitive: only one of the values would be
// sent, and which one is not defined).
func CheckHeaders(h map[string]string) error {
	for k, v := range h {
		lk := strings.ToLower(k)
		if deniedRequestHeaders[lk] || strings.HasPrefix(lk, "proxy-") {
			return fmt.Errorf("header %q may not be set by the agent", k)
		}
		if k == "" || strings.ContainsAny(k, " :") || strings.ContainsAny(k+v, "\r\n\x00") {
			return fmt.Errorf("header %q is malformed", k)
		}
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	slices.Sort(names)
	seen := make(map[string]string, len(names))
	for _, k := range names {
		ck := http.CanonicalHeaderKey(k)
		if other, ok := seen[ck]; ok {
			return fmt.Errorf("headers %q and %q are the same header (names are case-insensitive); give it once", other, k)
		}
		seen[ck] = k
	}
	return nil
}

// Do performs the request. Redirects are not followed (the credential must
// never reach another location); the 3xx response is returned as is.
func Do(ctx context.Context, s Spec, r Request) (*Response, error) {
	u, err := ResolvePath(s.BaseURL, r.Path)
	if err != nil {
		return nil, err
	}
	if err := CheckMethod(r.Method); err != nil {
		return nil, err
	}
	method := strings.ToUpper(r.Method)
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	max := s.MaxBody
	if max <= 0 {
		max = exec.DefaultMaxOutput
	}

	if err := CheckHeaders(r.Headers); err != nil {
		return nil, err
	}
	newReq := func() (*http.Request, error) {
		var body io.Reader
		if r.Body != "" {
			body = strings.NewReader(r.Body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
		if err != nil {
			return nil, err
		}
		for k, v := range r.Headers {
			req.Header.Set(k, v)
		}
		return req, nil
	}
	req, err := newReq()
	if err != nil {
		return nil, err
	}
	if s.Auth == "digest" {
		// Fail before anything is sent when the credential cannot answer a challenge.
		if !bytes.Contains(s.Secret, []byte(":")) {
			return nil, errors.New(`digest auth credential must be "user:password"`)
		}
	} else if err := setAuth(req, s.Auth, s.Secret); err != nil {
		return nil, err
	}

	client, err := newClient(s, timeout)
	if err != nil {
		return nil, err
	}
	resp, err := send(ctx, client, s.Idempotent, req, func() (*http.Request, error) {
		req, err := newReq()
		if err == nil && s.Auth != "digest" {
			err = setAuth(req, s.Auth, s.Secret)
		}
		return req, err
	})
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, u.Redacted(), err)
	}
	if s.Auth == "digest" && resp.StatusCode == http.StatusUnauthorized {
		// The first request carried no credential; answer the challenge once.
		c, ok := pickDigest(digestChallenges(resp.Header))
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if !ok {
			return nil, fmt.Errorf("%s %s: 401 without a supported Digest challenge (MD5 / SHA-256, qop auth)", method, u.Redacted())
		}
		if req, err = newReq(); err != nil {
			return nil, err
		}
		a, err := digestAuthorization(c, method, req.URL.RequestURI(), s.Secret)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", a)
		authorized := func() (*http.Request, error) {
			r, err := newReq()
			if err == nil {
				r.Header.Set("Authorization", a)
			}
			return r, err
		}
		if resp, err = send(ctx, client, s.Idempotent, req, authorized); err != nil {
			return nil, fmt.Errorf("%s %s: %w", method, u.Redacted(), err)
		}
	}
	defer resp.Body.Close()

	buf := &exec.LimitedBuffer{Max: max}
	if _, err := io.Copy(buf, io.LimitReader(resp.Body, int64(max)+1)); err != nil {
		// the target answered (it had the request) but the rest of its
		// answer did not arrive
		return nil, fmt.Errorf("%w: the connection was lost while the response (HTTP %d) was read; the request may have taken effect: reading response: %w", exec.ErrOutcomeUnknown, resp.StatusCode, err)
	}
	out := &Response{Status: resp.StatusCode, Headers: map[string]string{}, Body: buf.String(), Truncated: buf.Truncated}
	for k, v := range resp.Header {
		if !droppedResponseHeaders[strings.ToLower(k)] {
			out.Headers[k] = strings.Join(v, ", ")
		}
	}
	return out, nil
}

func setAuth(req *http.Request, auth string, secret []byte) error {
	switch {
	case auth == "bearer":
		req.Header.Set("Authorization", "Bearer "+string(secret))
	case auth == "basic":
		user, pass, ok := bytes.Cut(secret, []byte(":"))
		if !ok {
			return errors.New(`basic auth credential must be "user:password"`)
		}
		req.SetBasicAuth(string(user), string(pass))
	case strings.HasPrefix(auth, "header:"):
		name := strings.TrimPrefix(auth, "header:")
		if req.Header.Get(name) != "" {
			return fmt.Errorf("header %q is reserved for the credential", name)
		}
		req.Header.Set(name, string(secret))
	default:
		return fmt.Errorf("unknown auth %q", auth)
	}
	return nil
}

// rootCAs verifies target certificates; nil = the system roots. Only tests
// set it (a test CA for TLSServerName).
var rootCAs *x509.CertPool

func newClient(s Spec, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: rootCAs}
	if s.TLSLegacyRSA {
		// An explicit list is used as given: Go's secure suites plus the RSA
		// key exchange ones it dropped from the defaults (Go 1.22).
		for _, c := range tls.CipherSuites() {
			tlsCfg.CipherSuites = append(tlsCfg.CipherSuites, c.ID)
		}
		tlsCfg.CipherSuites = append(tlsCfg.CipherSuites, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384)
	}
	if s.TLSServerName != "" {
		if s.TLSFingerprint != "" {
			// two verification policies; config validation refuses this too
			return nil, errors.New("tls_server_name and tls_fingerprint cannot be combined")
		}
		// net/http keeps a ServerName that is set: it is sent as SNI and the
		// certificate is verified for it (chain, validity and name all checked).
		tlsCfg.ServerName = s.TLSServerName
	}
	if s.TLSFingerprint != "" {
		want, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(s.TLSFingerprint), ":", ""))
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("tls_fingerprint must be a SHA-256 hex digest")
		}
		// Pinning replaces CA verification (self-signed certificates on LAN devices).
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if !bytes.Equal(got[:], want) {
				return fmt.Errorf("certificate fingerprint mismatch: got %x", got)
			}
			return nil
		}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               nil, // never via an environment proxy
			DialContext:         exec.DialerOr(s.Dial).DialContext,
			TLSClientConfig:     tlsCfg,
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
