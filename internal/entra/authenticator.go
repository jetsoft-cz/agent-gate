package entra

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Authenticator runs the UI sign-in: the OIDC authorization-code flow with
// PKCE (S256) against the tenant, as a public client of the gate's own
// application. The code is redeemed with client_id, code, redirect_uri and
// code_verifier only: no client secret, no client assertion, no HTTP Basic
// client authentication (an Entra secret always expires and would silently
// break the UI). PKCE binds the code to this gate, the redirect URI is fixed
// and the ID token is fully verified.
type Authenticator struct {
	*provider
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// NewAuthenticator performs discovery and returns an Authenticator for the
// gate application. redirectURL is the redirect URI registered as a public
// client ("Mobile and desktop applications") redirect URI, e.g.
// https://<gate>/admin/callback.
func NewAuthenticator(ctx context.Context, cfg Config, redirectURL string, opts ...Option) (*Authenticator, error) {
	if redirectURL == "" {
		return nil, errors.New("entra: redirect URL is empty")
	}
	p, err := discover(ctx, cfg, opts)
	if err != nil {
		return nil, err
	}
	// Public client: with AuthStyleInParams and an empty ClientSecret,
	// x/oauth2 puts client_id into the form, omits client_secret entirely and
	// never sets an Authorization header. AuthStyleAutoDetect would try Basic
	// first and AuthStyleInHeader always sends Basic, so neither is used.
	ep := p.provider.Endpoint()
	ep.AuthStyle = oauth2.AuthStyleInParams
	return &Authenticator{
		provider: p,
		oauth: oauth2.Config{
			ClientID:    p.cfg.ClientID,
			RedirectURL: redirectURL,
			Endpoint:    ep,
			Scopes:      []string{oidc.ScopeOpenID, "profile"},
		},
		verifier: p.provider.Verifier(&oidc.Config{
			ClientID:             p.cfg.ClientID,
			SupportedSigningAlgs: signingAlgs,
			// The lifetime is checked in Exchange, with idTokenLeeway.
			SkipExpiryCheck: true,
		}),
	}, nil
}

// idTokenLeeway is how long past its exp an ID token from the code exchange
// is still accepted. With max_age=0 (FreshLogin) Entra issues an ID token
// whose exp equals its iat, so a strict check refuses every step-up; the
// token comes straight from the token endpoint over TLS, in answer to our
// own code and PKCE verifier, so a short tolerance gives nothing away.
const idTokenLeeway = 30 * time.Second

// AuthOption modifies an authorization request (AuthCodeURL).
type AuthOption struct{ freshLogin bool }

// FreshLogin asks Entra for a new interactive authentication even if the
// browser has a session there: prompt=login and max_age=0 (OIDC: with
// max_age the ID token must carry auth_time). It is the step-up before
// sensitive actions; the caller must still check Principal.AuthTime – the
// parameters are a request to the IdP, not a guarantee.
func FreshLogin() AuthOption { return AuthOption{freshLogin: true} }

// AuthCodeURL returns the URL to send the browser to. verifier is the PKCE
// code verifier (its S256 challenge is sent); state and nonce are opaque
// values the caller stores and checks. Without options the account picker
// is shown (prompt=select_account); with FreshLogin a new interactive
// sign-in is requested (prompt=login, max_age=0).
func (a *Authenticator) AuthCodeURL(state, nonce, verifier string, opts ...AuthOption) string {
	fresh := false
	for _, o := range opts {
		fresh = fresh || o.freshLogin
	}
	params := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if fresh {
		params = append(params, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	} else {
		params = append(params, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	return a.oauth.AuthCodeURL(state, params...)
}

// Exchange redeems the authorization code and verifies the returned ID token
// (signature, issuer, aud == ClientID, lifetime, nonce, tid, non-empty oid).
// The Principal carries oid, name, preferred_username and the roles from the
// ID token. E-mail is not used. PKCE is mandatory: an empty verifier fails
// before any network call.
func (a *Authenticator) Exchange(ctx context.Context, code, nonce, verifier string) (Principal, error) {
	if nonce == "" {
		return Principal{}, errors.New("entra: empty nonce")
	}
	if verifier == "" {
		return Principal{}, errors.New("entra: empty PKCE code verifier")
	}
	if a.opts.client != nil {
		ctx = oidc.ClientContext(ctx, a.opts.client)
	}
	tok, err := a.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Principal{}, fmt.Errorf("entra: token exchange: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return Principal{}, fmt.Errorf("%w: no id_token in token response", ErrInvalidToken)
	}
	idt, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: id_token: %v", ErrInvalidToken, err)
	}
	if time.Now().After(idt.Expiry.Add(idTokenLeeway)) {
		return Principal{}, fmt.Errorf("%w: id_token: expired at %s", ErrInvalidToken, idt.Expiry.UTC().Format(time.RFC3339))
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(nonce)) != 1 {
		return Principal{}, fmt.Errorf("%w: id_token nonce mismatch", ErrNotAcceptable)
	}
	p, c, err := a.principal(idt)
	if err != nil {
		return Principal{}, err
	}
	// auth_time (seconds since the epoch) is optional in Entra ID tokens
	// (an optional claim of the app registration); a malformed value is
	// refused, an absent one leaves AuthTime zero.
	if c.AuthTime != nil {
		v := *c.AuthTime
		if v <= 0 || v > 1e11 || v != math.Trunc(v) {
			return Principal{}, fmt.Errorf("%w: malformed auth_time", ErrNotAcceptable)
		}
		p.AuthTime = time.Unix(int64(v), 0).UTC()
	}
	return p, nil
}
