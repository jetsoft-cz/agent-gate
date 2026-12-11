// Package mint implements minted credentials: the gate holds a long-lived
// secret (from its vault) and exchanges it for a short-lived access token that
// is sent to an HTTP target as "Authorization: Bearer <token>".
//
// Providers:
//
//   - Entra ID client credentials (service principal → Azure Resource
//     Manager, Microsoft Graph, …), authenticated by a certificate (signed
//     client assertion; client secrets are deliberately not supported). See
//     NewEntraClientCredentials.
//   - GitHub App installation tokens, requested with an explicit permission
//     set and verified afterwards: if GitHub grants more than was requested,
//     minting fails closed. See NewGitHubApp.
//
// Cache keeps minted tokens in memory until shortly before they expire, mints
// at most once per provider configuration at a time and is wiped together
// with the vault.
//
// Secret handling: secrets and tokens are []byte so they can be overwritten.
// A Minter never retains or modifies the secret passed to it; the Token it
// returns is owned by the caller, who wipes it (or hands it to a Cache, which
// then owns it). Places where an API forces a conversion to a Go string, which
// cannot be wiped, are marked "string copy:" in the code. Parsed RSA private
// keys live in math/big integers; they are zeroed on a best-effort basis after
// use (crypto/rsa may keep internal copies). The gate VM therefore runs
// without swap, as already required by the vault.
//
// The package does not log. Errors never contain the secret, a signed
// assertion/JWT or a minted token.
package mint

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Token is a minted access token.
type Token struct {
	// Value is the bearer token. The receiver owns it and must wipe it
	// (Wipe) when done, unless it hands it to a Cache.
	Value []byte
	// Expires is when the provider stops accepting the token (clamped to at
	// most MaxLifetime after minting).
	Expires time.Time
}

// Minter exchanges a long-lived secret for a short-lived token.
type Minter interface {
	// Mint performs one exchange. secret is only read during the call; it is
	// neither modified nor retained.
	Mint(ctx context.Context, secret []byte) (Token, error)
	// Key is a stable identity of the provider configuration (no secrets),
	// used as the cache key. Two minters with equal keys are interchangeable.
	Key() string
}

const (
	// MaxLifetime caps the expiry accepted from a provider.
	MaxLifetime = 24 * time.Hour
	// DefaultTimeout is the total timeout of one token request.
	DefaultTimeout = 10 * time.Second
	// maxBody caps a provider response.
	maxBody = 64 << 10
	// maxDescription bounds the provider's error description kept in Error.
	maxDescription = 200
	// maxRetryAfter caps a Retry-After hint.
	maxRetryAfter = time.Hour
)

// Error kinds. Use errors.Is(err, ErrRejected) etc.; errors.As(err, &*Error)
// gives the details.
var (
	// ErrRejected: the provider refused the credential or the request (4xx).
	ErrRejected = errors.New("rejected by the provider")
	// ErrUnavailable: the provider could not be reached or is overloaded
	// (network error, timeout, 5xx, 429). Retrying later may succeed.
	ErrUnavailable = errors.New("provider unavailable")
	// ErrBadResponse: the provider answered, but the answer is unacceptable
	// (redirect, not JSON, too large, missing token, absurd expiry, wider
	// permissions than requested).
	ErrBadResponse = errors.New("unacceptable provider response")
	// ErrInvalidSecret: the secret from the vault cannot be used (malformed
	// PEM, missing certificate, key and certificate do not match, …). No
	// request was sent.
	ErrInvalidSecret = errors.New("invalid secret")
	// ErrWiped: the cache was wiped while the token was being minted, or
	// since the caller obtained its generation (Cache.GetAt), or the cache
	// is closed; no token is served.
	ErrWiped = errors.New("token cache wiped while minting")
	// ErrGrantExceeded marks an ErrBadResponse caused by a GitHub grant that
	// is wider than requested or cannot be verified: the App is
	// misconfigured. It is the Err of such an *Error, so errors.Is finds
	// both ErrBadResponse and ErrGrantExceeded.
	ErrGrantExceeded = errors.New("granted more than requested")
)

// Error describes a failed mint. It never contains secret material.
type Error struct {
	Kind     error  // ErrRejected, ErrUnavailable, ErrBadResponse or ErrInvalidSecret
	Provider string // "entra" or "github"
	Status   int    // HTTP status, 0 if no response
	// Code is the provider's machine-readable error code (Entra "error",
	// e.g. "invalid_client"), if any.
	Code string
	// Description is a bounded, sanitized description: the provider's
	// (Entra error_description up to the trace id, GitHub message) or ours.
	Description string
	// RetryAfter is the provider's Retry-After hint (ErrUnavailable), 0 if none.
	RetryAfter time.Duration
	// Err is the underlying cause (network error, context error), if any.
	Err error
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("mint")
	if e.Provider != "" {
		b.WriteString(" " + e.Provider)
	}
	b.WriteString(": ")
	b.WriteString(e.Kind.Error())
	var details []string
	if e.Status != 0 {
		details = append(details, "HTTP "+strconv.Itoa(e.Status))
	}
	if e.Code != "" {
		details = append(details, e.Code)
	}
	if e.RetryAfter > 0 {
		details = append(details, "retry after "+e.RetryAfter.String())
	}
	if len(details) > 0 {
		b.WriteString(" (" + strings.Join(details, ", ") + ")")
	}
	if e.Description != "" {
		b.WriteString(": " + e.Description)
	}
	if e.Err != nil {
		b.WriteString(": " + e.Err.Error())
	}
	return b.String()
}

// Unwrap returns the kind and the cause, so errors.Is works for both.
func (e *Error) Unwrap() []error {
	if e.Err != nil {
		return []error{e.Kind, e.Err}
	}
	return []error{e.Kind}
}

func newErr(kind error, provider, desc string) *Error {
	return &Error{Kind: kind, Provider: provider, Description: desc}
}

// Wipe overwrites b with zeros.
func Wipe(b []byte) {
	clear(b)
}

// --- HTTP ---------------------------------------------------------------

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// newHTTPClient returns the client used for token requests: a copy of c (or a
// default one) that never follows redirects, keeps no cookies and has a total
// timeout of at most DefaultTimeout. A client with TLS verification disabled
// is refused.
func newHTTPClient(c *http.Client) (*http.Client, error) {
	if c == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		return &http.Client{Transport: t, Timeout: DefaultTimeout, CheckRedirect: noRedirect}, nil
	}
	if t, ok := c.Transport.(*http.Transport); ok && t.TLSClientConfig != nil && t.TLSClientConfig.InsecureSkipVerify {
		return nil, errors.New("mint: an HTTP client with TLS verification disabled is not accepted")
	}
	cc := *c
	cc.CheckRedirect = noRedirect
	cc.Jar = nil
	if cc.Timeout <= 0 || cc.Timeout > DefaultTimeout {
		cc.Timeout = DefaultTimeout
	}
	return &cc, nil
}

// parseBaseURL validates an https base URL (no user info, query or fragment)
// and returns it without a trailing slash.
func parseBaseURL(name, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return "", fmt.Errorf("%s must be an absolute https URL", name)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%s must not contain user info, a query or a fragment", name)
	}
	return strings.TrimSuffix(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

// response is a provider response read in full (capped).
type response struct {
	status int
	header http.Header
	body   []byte // owned; wipe when done
}

// send performs req and reads the response. Network errors become
// ErrUnavailable; an oversized body ErrBadResponse.
func send(hc *http.Client, req *http.Request, provider string) (*response, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return nil, &Error{Kind: ErrUnavailable, Provider: provider, Err: err}
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, rerr := io.Copy(&buf, io.LimitReader(resp.Body, maxBody+1))
	body := buf.Bytes()
	if rerr != nil {
		Wipe(body)
		return nil, &Error{Kind: ErrUnavailable, Provider: provider, Status: resp.StatusCode, Err: rerr}
	}
	if len(body) > maxBody {
		Wipe(body)
		return nil, &Error{Kind: ErrBadResponse, Provider: provider, Status: resp.StatusCode, Description: "response body too large"}
	}
	return &response{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// classify turns a non-2xx response into an error. code and desc come from
// the provider's error body; sensitive values are redacted from desc.
func classify(provider string, r *response, code, desc string, sensitive ...[]byte) *Error {
	// Redact before sanitizing (exact echo) and after (echo that differed
	// only in whitespace).
	e := &Error{
		Provider:    provider,
		Status:      r.status,
		Code:        redact(sanitize(redact(code, sensitive...), 64), sensitive...),
		Description: redact(sanitize(redact(desc, sensitive...), maxDescription), sensitive...),
	}
	switch {
	case r.status >= 300 && r.status < 400:
		e.Kind = ErrBadResponse
		e.Code, e.Description = "", "redirect refused"
	case r.status == http.StatusTooManyRequests || r.status == http.StatusRequestTimeout || r.status >= 500:
		e.Kind = ErrUnavailable
		e.RetryAfter = retryAfter(r.header)
	case r.status >= 400:
		e.Kind = ErrRejected
	default:
		e.Kind = ErrBadResponse
		e.Description = "unexpected status"
	}
	return e
}

// isJSON checks the Content-Type loosely: absent, or a JSON media type.
func isJSON(h http.Header) bool {
	ct := h.Get("Content-Type")
	if ct == "" {
		return true
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// retryAfter parses Retry-After (seconds or HTTP date), capped.
func retryAfter(h http.Header) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	var d time.Duration
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n <= 0 {
			return 0
		}
		if n > int64(maxRetryAfter/time.Second) {
			return maxRetryAfter
		}
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = time.Until(t)
	}
	if d <= 0 {
		return 0
	}
	return min(d, maxRetryAfter)
}

// sanitize keeps printable ASCII, collapses whitespace and bounds the length.
func sanitize(s string, max int) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if b.Len() >= max {
			b.WriteString("…")
			break
		}
		switch {
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			space = true
			continue
		case r < 0x21 || r > 0x7e:
			r = '?'
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// redact removes any occurrence of a sensitive value (8 bytes or longer)
// from s, in case a provider echoes it.
func redact(s string, sensitive ...[]byte) string {
	for _, v := range sensitive {
		v = bytes.TrimSpace(v)
		if len(v) < 8 {
			continue
		}
		// string copy: needed for strings.ReplaceAll; the copy is garbage
		// only and never leaves this function.
		if sv := string(v); strings.Contains(s, sv) {
			s = strings.ReplaceAll(s, sv, "[redacted]")
		}
	}
	return s
}

// tokenBytes extracts a token from a raw JSON string value without creating
// a Go string. The token must be non-empty printable ASCII without spaces,
// quotes or backslashes (it is sent in an HTTP header). Returns a fresh copy.
func tokenBytes(raw json.RawMessage) ([]byte, bool) {
	if len(raw) < 3 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, false
	}
	in := raw[1 : len(raw)-1]
	for _, c := range in {
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return nil, false
		}
	}
	return bytes.Clone(in), true
}

// clampExpiry rejects expiry at or before now and caps it at MaxLifetime.
func clampExpiry(now, exp time.Time) (time.Time, bool) {
	if !exp.After(now) {
		return time.Time{}, false
	}
	if exp.Sub(now) > MaxLifetime {
		exp = now.Add(MaxLifetime)
	}
	return exp, true
}

// --- form encoding without strings ---------------------------------------

// formBuilder builds an application/x-www-form-urlencoded body in a byte
// buffer, so secret values never become Go strings.
type formBuilder struct{ buf []byte }

func (f *formBuilder) add(key string, value []byte) {
	if len(f.buf) > 0 {
		f.buf = append(f.buf, '&')
	}
	f.buf = appendEscaped(f.buf, []byte(key))
	f.buf = append(f.buf, '=')
	f.buf = appendEscaped(f.buf, value)
}

func appendEscaped(dst, v []byte) []byte {
	const hex = "0123456789ABCDEF"
	for _, c := range v {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			dst = append(dst, c)
		default:
			dst = append(dst, '%', hex[c>>4], hex[c&15])
		}
	}
	return dst
}
