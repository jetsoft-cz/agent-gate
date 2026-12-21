package entra

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Sentinel errors. Errors returned by this package wrap exactly one of them;
// the wrapped detail is meant for server logs, never for the client.
var (
	// ErrNoToken: no token was presented.
	ErrNoToken = errors.New("entra: no token")
	// ErrInvalidToken: the token is malformed or failed cryptographic or
	// standard-claim validation (signature, key, issuer, audience, expiry,
	// not-before).
	ErrInvalidToken = errors.New("entra: invalid token")
	// ErrNotAcceptable: the token is authentic (valid signature, issuer,
	// audience, lifetime) but its claims are not acceptable to the gate
	// (tenant, scope, oid, client, claim shapes, nonce).
	ErrNotAcceptable = errors.New("entra: token not acceptable")
)

// signingAlgs: Entra signs with RS256 only; pinning it avoids trusting
// whatever the discovery document lists.
var signingAlgs = []string{oidc.RS256}

type provider struct {
	cfg      Config
	provider *oidc.Provider
	opts     options
}

func discover(ctx context.Context, cfg Config, opts []Option) (*provider, error) {
	cfg, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	o := collect(opts)
	if o.client != nil {
		ctx = oidc.ClientContext(ctx, o.client)
	}
	// NewProvider requires the discovery document's issuer to equal the URL
	// it was given, so a tenant-specific issuer is enforced here.
	p, err := oidc.NewProvider(ctx, cfg.Issuer())
	if err != nil {
		return nil, fmt.Errorf("entra: OIDC discovery: %w", err)
	}
	return &provider{cfg: cfg, provider: p, opts: o}, nil
}

// tokenClaims are the Entra v2 claims the gate reads. A claim of an
// unexpected JSON type makes decoding fail and the token is rejected.
type tokenClaims struct {
	TenantID          string   `json:"tid"`
	OID               string   `json:"oid"`
	Scope             *string  `json:"scp"`
	Roles             []string `json:"roles"`
	Name              string   `json:"name"`
	PreferredUsername string   `json:"preferred_username"`
	AuthorizedParty   string   `json:"azp"`
	AuthTime          *float64 `json:"auth_time"`
}

func (p *provider) principal(idt *oidc.IDToken) (Principal, tokenClaims, error) {
	var c tokenClaims
	if err := idt.Claims(&c); err != nil {
		return Principal{}, c, fmt.Errorf("%w: malformed claims: %v", ErrNotAcceptable, err)
	}
	if len(idt.Audience) != 1 {
		return Principal{}, c, fmt.Errorf("%w: expected a single audience", ErrNotAcceptable)
	}
	if !strings.EqualFold(c.TenantID, p.cfg.TenantID) {
		return Principal{}, c, fmt.Errorf("%w: tenant %q", ErrNotAcceptable, c.TenantID)
	}
	if c.OID == "" {
		return Principal{}, c, fmt.Errorf("%w: missing oid", ErrNotAcceptable)
	}
	var roles []string
	for _, r := range c.Roles {
		if r != "" && !slices.Contains(roles, r) {
			roles = append(roles, r)
		}
	}
	return Principal{
		OID:      strings.ToLower(c.OID),
		TenantID: strings.ToLower(c.TenantID),
		Name:     c.Name,
		Username: c.PreferredUsername,
		Roles:    roles,
	}, c, nil
}

// Verifier validates MCP access tokens. Create it once; discovery happens in
// NewVerifier. Signing keys are cached; a token that does not verify with the
// cached keys triggers a JWKS download at most once per keyRefetchInterval,
// process-wide (see keySet).
type Verifier struct {
	*provider
	keys     *keySet
	verifier *oidc.IDTokenVerifier
	metadata []byte

	// OnReject, if set before serving, is called by Middleware with the
	// detailed error of every rejected token (for server-side logging).
	OnReject func(r *http.Request, err error)
}

// NewVerifier performs OIDC discovery for the configured tenant and returns a
// Verifier for MCP access tokens.
func NewVerifier(ctx context.Context, cfg Config, opts ...Option) (*Verifier, error) {
	p, err := discover(ctx, cfg, opts)
	if err != nil {
		return nil, err
	}
	md, err := buildMetadata(p.cfg, p.issuer())
	if err != nil {
		return nil, err
	}
	var disc struct {
		JWKSURL string `json:"jwks_uri"`
	}
	if err := p.provider.Claims(&disc); err != nil || disc.JWKSURL == "" {
		return nil, fmt.Errorf("entra: OIDC discovery: no jwks_uri")
	}
	ks := newKeySet(disc.JWKSURL, p.opts.client)
	if p.opts.now != nil {
		ks.now = p.opts.now
	}
	return &Verifier{
		provider: p,
		keys:     ks,
		verifier: oidc.NewVerifier(p.issuer(), ks, &oidc.Config{
			ClientID:             p.cfg.ClientID,
			SupportedSigningAlgs: signingAlgs,
		}),
		metadata: md,
	}, nil
}

func (p *provider) issuer() string { return p.cfg.Issuer() }

// Issuer returns the tenant issuer (as confirmed by discovery).
func (v *Verifier) Issuer() string { return v.issuer() }

// Config returns the normalized configuration.
func (v *Verifier) Config() Config { return v.cfg }

// VerifyAccessToken validates a raw MCP bearer token and returns its
// Principal. It checks signature, issuer, audience (== ClientID), expiry and
// not-before, tid, that scp contains the MCP scope, a non-empty oid and the
// optional azp allow-list. Tokens without scp (app-only tokens) are rejected.
// Roles are returned as found; whether they suffice is not decided here.
func (v *Verifier) VerifyAccessToken(ctx context.Context, raw string) (Principal, error) {
	if raw == "" {
		return Principal{}, ErrNoToken
	}
	if err := checkTokenShape(raw); err != nil {
		return Principal{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	idt, err := v.verifier.Verify(ctx, raw)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	p, c, err := v.principal(idt)
	if err != nil {
		return Principal{}, err
	}
	if c.Scope == nil {
		return Principal{}, fmt.Errorf("%w: no scp (app-only token?)", ErrNotAcceptable)
	}
	if !slices.Contains(strings.Fields(*c.Scope), v.cfg.MCPScope) {
		return Principal{}, fmt.Errorf("%w: scope %q lacks %q", ErrNotAcceptable, *c.Scope, v.cfg.MCPScope)
	}
	azp := strings.ToLower(c.AuthorizedParty)
	if len(v.cfg.AllowedClientIDs) > 0 && !slices.Contains(v.cfg.AllowedClientIDs, azp) {
		return Principal{}, fmt.Errorf("%w: client %q not allowed", ErrNotAcceptable, c.AuthorizedParty)
	}
	p.ClientID = azp
	return p, nil
}
