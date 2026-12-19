// Package entra turns Microsoft Entra ID (workforce tenant) tokens into an
// identity for the gate.
//
// The gate is only an OAuth resource server for MCP: it validates v2 access
// tokens issued by the tenant for the gate's own application, serves the
// RFC 9728 protected-resource metadata and answers unauthenticated requests
// with a WWW-Authenticate challenge. It implements no /authorize, /token or
// /register endpoint. For the web UI it runs the authorization-code flow with
// PKCE against the same tenant and application.
//
// The package never decides which roles are sufficient; it only returns the
// roles carried by a verified token. Authorization is the caller's job.
package entra

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// DefaultAuthorityBase is the Entra ID authority host for the global cloud.
const DefaultAuthorityBase = "https://login.microsoftonline.com"

// DefaultMCPScope is the delegated scope an MCP access token must carry.
const DefaultMCPScope = "mcp"

// Config describes the single Entra tenant and the gate's app registration.
type Config struct {
	// TenantID is the directory (tenant) ID, a GUID.
	TenantID string
	// ClientID is the gate application's (client) ID, a GUID. It is the
	// audience of MCP access tokens and of UI ID tokens.
	ClientID string
	// MCPScope is the delegated scope MCP access tokens must contain.
	// Empty means DefaultMCPScope.
	MCPScope string
	// MCPURL is the public URL of the MCP endpoint, e.g.
	// https://gate.example.com:8443/mcp (https, no trailing slash, no query,
	// no fragment). It is also an identifier URI of the app registration.
	MCPURL string
	// AllowedClientIDs optionally restricts the client applications (azp) an
	// MCP access token may have been issued to. Empty means any client.
	AllowedClientIDs []string
	// AuthorityBase is the authority host. Empty means DefaultAuthorityBase.
	// It exists so tests can point the package at a fake issuer.
	AuthorityBase string
}

var guidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// normalized validates c and returns a copy with defaults applied and GUIDs
// lower-cased (Entra emits lower-case GUIDs in tokens).
func (c Config) normalized() (Config, error) {
	if !guidRE.MatchString(c.TenantID) {
		return c, errors.New("entra: tenant_id must be a GUID")
	}
	if !guidRE.MatchString(c.ClientID) {
		return c, errors.New("entra: client_id must be a GUID")
	}
	c.TenantID = strings.ToLower(c.TenantID)
	c.ClientID = strings.ToLower(c.ClientID)

	if c.MCPScope == "" {
		c.MCPScope = DefaultMCPScope
	}
	if strings.ContainsAny(c.MCPScope, " \t\r\n/\"\\,") {
		return c, fmt.Errorf("entra: invalid MCP scope %q", c.MCPScope)
	}

	if err := checkHTTPSURL(c.MCPURL, "mcp_url"); err != nil {
		return c, err
	}

	allowed := make([]string, 0, len(c.AllowedClientIDs))
	for _, id := range c.AllowedClientIDs {
		if !guidRE.MatchString(id) {
			return c, fmt.Errorf("entra: allowed client id %q is not a GUID", id)
		}
		allowed = append(allowed, strings.ToLower(id))
	}
	c.AllowedClientIDs = allowed

	if c.AuthorityBase == "" {
		c.AuthorityBase = DefaultAuthorityBase
	}
	c.AuthorityBase = strings.TrimSuffix(c.AuthorityBase, "/")
	if err := checkHTTPSURL(c.AuthorityBase, "authority"); err != nil {
		return c, err
	}
	return c, nil
}

// Validate reports whether c is a usable configuration.
func (c Config) Validate() error {
	_, err := c.normalized()
	return err
}

// Issuer returns the tenant-specific v2 issuer URL the configuration expects
// (the discovery document is required to report exactly this value).
func (c Config) Issuer() string {
	base := c.AuthorityBase
	if base == "" {
		base = DefaultAuthorityBase
	}
	return strings.TrimSuffix(base, "/") + "/" + strings.ToLower(c.TenantID) + "/v2.0"
}

// ScopeURI returns the fully qualified MCP scope, <MCPURL>/<MCPScope>, as
// advertised in the metadata and in the challenge.
func (c Config) ScopeURI() string {
	s := c.MCPScope
	if s == "" {
		s = DefaultMCPScope
	}
	return c.MCPURL + "/" + s
}

func checkHTTPSURL(raw, name string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("entra: %s: %v", name, err)
	}
	switch {
	case u.Scheme != "https":
		return fmt.Errorf("entra: %s must use https", name)
	case u.Host == "" || u.Hostname() == "":
		return fmt.Errorf("entra: %s has no host", name)
	case u.User != nil:
		return fmt.Errorf("entra: %s must not contain user info", name)
	case u.RawQuery != "" || u.ForceQuery:
		return fmt.Errorf("entra: %s must not contain a query", name)
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return fmt.Errorf("entra: %s must not contain a fragment", name)
	case strings.HasSuffix(raw, "/"):
		return fmt.Errorf("entra: %s must not end with a slash", name)
	}
	return nil
}

// Option adjusts how the package talks to the authority.
type Option func(*options)

type options struct {
	client *http.Client
	now    func() time.Time
}

// WithHTTPClient sets the HTTP client used for discovery, JWKS and the token
// endpoint (tests use it to trust a fake issuer's certificate).
func WithHTTPClient(c *http.Client) Option {
	return func(o *options) { o.client = c }
}

// WithClock sets the clock of the Verifier's signing-key cache: its age limits
// and the interval between key downloads (tests stop it so a long run falls
// into one interval). Token expiry is checked on the real clock regardless.
func WithClock(now func() time.Time) Option {
	return func(o *options) { o.now = now }
}

func collect(opts []Option) options {
	var o options
	for _, f := range opts {
		f(&o)
	}
	return o
}
