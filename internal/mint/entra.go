package mint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultEntraAuthority is the public-cloud Entra ID authority.
	DefaultEntraAuthority = "https://login.microsoftonline.com"
	// assertionLifetime is the validity of a client assertion.
	assertionLifetime = 5 * time.Minute
	assertionType     = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

var guidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// EntraConfig configures the OAuth 2.0 client credentials grant against
// Entra ID (v2.0 endpoint). The client always authenticates with a
// certificate: the secret is a PEM bundle with the RSA private key (PKCS#1 or
// PKCS#8) and its certificate, from which a signed client assertion is built.
// Client secrets are deliberately not supported (they expire within two
// years at most and travel to the token endpoint on every request).
type EntraConfig struct {
	TenantID string // directory (tenant) id, a GUID
	ClientID string // application (client) id of the service principal, a GUID
	// Scope is one resource scope ending in "/.default", e.g.
	// "https://management.azure.com/.default".
	Scope string
	// Authority defaults to DefaultEntraAuthority (https only; a sovereign
	// cloud or a test server may be set).
	Authority string
	// HTTPClient is used for token requests (copied; redirects are never
	// followed, timeout at most DefaultTimeout). Nil: a default client.
	HTTPClient *http.Client
	// Now is the clock; nil: time.Now.
	Now func() time.Time
}

// EntraClientCredentials mints Entra ID access tokens for a service principal.
type EntraClientCredentials struct {
	cfg      EntraConfig
	endpoint string
	hc       *http.Client
	now      func() time.Time
}

// NewEntraClientCredentials validates cfg and returns the minter.
func NewEntraClientCredentials(cfg EntraConfig) (*EntraClientCredentials, error) {
	if !guidRe.MatchString(cfg.TenantID) {
		return nil, errors.New("mint entra: tenant_id must be a GUID")
	}
	if !guidRe.MatchString(cfg.ClientID) {
		return nil, errors.New("mint entra: client_id must be a GUID")
	}
	cfg.TenantID = strings.ToLower(cfg.TenantID)
	cfg.ClientID = strings.ToLower(cfg.ClientID)
	if err := checkScope(cfg.Scope); err != nil {
		return nil, fmt.Errorf("mint entra: %w", err)
	}
	if cfg.Authority == "" {
		cfg.Authority = DefaultEntraAuthority
	}
	auth, err := parseBaseURL("authority", cfg.Authority)
	if err != nil {
		return nil, fmt.Errorf("mint entra: %w", err)
	}
	cfg.Authority = auth
	hc, err := newHTTPClient(cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &EntraClientCredentials{
		cfg:      cfg,
		endpoint: auth + "/" + cfg.TenantID + "/oauth2/v2.0/token",
		hc:       hc,
		now:      now,
	}, nil
}

func checkScope(s string) error {
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return errors.New("scope must be exactly one URI")
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("scope: %w", err)
	}
	if (u.Scheme != "https" && u.Scheme != "api") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("scope must be an absolute https:// or api:// URI")
	}
	if !strings.HasSuffix(u.Path, "/.default") {
		return errors.New(`scope must end in "/.default"`)
	}
	return nil
}

// Key implements Minter.
func (m *EntraClientCredentials) Key() string {
	return "entra|" + m.endpoint + "|" + m.cfg.ClientID + "|" + m.cfg.Scope
}

// TokenEndpoint returns the token endpoint URL (also the assertion audience).
func (m *EntraClientCredentials) TokenEndpoint() string { return m.endpoint }

// Mint implements Minter.
func (m *EntraClientCredentials) Mint(ctx context.Context, secret []byte) (Token, error) {
	const provider = "entra"
	now := m.now()
	form := formBuilder{}
	defer func() { Wipe(form.buf) }()
	form.add("grant_type", []byte("client_credentials"))
	form.add("client_id", []byte(m.cfg.ClientID))
	form.add("scope", []byte(m.cfg.Scope))

	assertion, err := m.assertion(secret, now)
	if err != nil {
		return Token{}, err
	}
	defer Wipe(assertion)
	sensitive := [][]byte{secret, assertion}
	form.add("client_assertion_type", []byte(assertionType))
	form.add("client_assertion", assertion)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint, bytes.NewReader(form.buf))
	if err != nil {
		return Token{}, &Error{Kind: ErrUnavailable, Provider: provider, Err: err}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := send(m.hc, req, provider)
	if err != nil {
		return Token{}, err
	}
	defer Wipe(resp.body)
	if resp.status < 200 || resp.status > 299 {
		var e struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(resp.body, &e)
		desc := e.Description
		if i := strings.Index(desc, "Trace ID:"); i >= 0 {
			desc = desc[:i]
		}
		return Token{}, classify(provider, resp, e.Error, desc, sensitive...)
	}
	return parseEntraToken(resp, now)
}

// CertificateExpiry returns the expiry (NotAfter) of the certificate in an
// Entra PEM bundle – the one matching the bundle's private key – so a caller
// can warn before it expires. The bundle is parsed exactly as Mint parses it
// (ErrInvalidSecret for an unusable bundle) and is not modified.
func CertificateExpiry(secret []byte) (time.Time, error) {
	km, err := parseKeyPEM("entra", secret, true)
	if err != nil {
		return time.Time{}, err
	}
	defer km.wipe()
	return km.cert.NotAfter, nil
}

// assertion builds the signed client assertion from the PEM bundle. An
// expired certificate is refused before anything is sent.
func (m *EntraClientCredentials) assertion(secret []byte, now time.Time) ([]byte, error) {
	km, err := parseKeyPEM("entra", secret, true)
	if err != nil {
		return nil, err
	}
	defer km.wipe()
	if !now.Before(km.cert.NotAfter) {
		return nil, newErr(ErrInvalidSecret, "entra", "the certificate expired on "+km.cert.NotAfter.UTC().Format(time.DateOnly)+"; create a new one")
	}
	x5t, x5tS256 := thumbprints(km.cert)
	var jti [16]byte
	if _, err := rand.Read(jti[:]); err != nil {
		return nil, err
	}
	header := struct {
		Alg     string `json:"alg"`
		Typ     string `json:"typ"`
		X5t     string `json:"x5t"`
		X5tS256 string `json:"x5t#S256"`
	}{"RS256", "JWT", x5t, x5tS256}
	claims := struct {
		Aud string `json:"aud"`
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Jti string `json:"jti"`
		Nbf int64  `json:"nbf"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{m.endpoint, m.cfg.ClientID, m.cfg.ClientID, hex.EncodeToString(jti[:]), now.Unix(), now.Unix(), now.Add(assertionLifetime).Unix()}
	jwt, err := signRS256(km.key, header, claims)
	if err != nil {
		return nil, newErr(ErrInvalidSecret, "entra", "signing the client assertion failed")
	}
	return jwt, nil
}

func parseEntraToken(resp *response, now time.Time) (Token, error) {
	const provider = "entra"
	bad := func(desc string) (Token, error) {
		return Token{}, &Error{Kind: ErrBadResponse, Provider: provider, Status: resp.status, Description: desc}
	}
	if !isJSON(resp.header) {
		return bad("response is not JSON")
	}
	var r struct {
		AccessToken json.RawMessage `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		TokenType   string          `json:"token_type"`
	}
	if err := json.Unmarshal(resp.body, &r); err != nil {
		Wipe(r.AccessToken)
		return bad("response is not valid JSON")
	}
	defer Wipe(r.AccessToken)
	if !strings.EqualFold(r.TokenType, "Bearer") {
		return bad("token_type is not Bearer")
	}
	secs, ok := parseExpiresIn(r.ExpiresIn)
	if !ok {
		return bad("expires_in missing or not a positive integer")
	}
	exp, ok := clampExpiry(now, now.Add(time.Duration(min(secs, int64(MaxLifetime/time.Second)))*time.Second))
	if !ok {
		return bad("token already expired")
	}
	tok, ok := tokenBytes(r.AccessToken)
	if !ok {
		return bad("access_token missing or malformed")
	}
	return Token{Value: tok, Expires: exp}, nil
}

// parseExpiresIn accepts a JSON number or a numeric string (Entra v1 quirk).
func parseExpiresIn(raw json.RawMessage) (int64, bool) {
	s := string(raw) // not secret
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}
