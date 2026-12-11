package entra

import (
	"context"
	"time"
)

// Principal is the identity carried by a verified Entra token.
type Principal struct {
	// OID is the user's object ID in the tenant – the identity key.
	OID string
	// TenantID is the tenant the token was issued by (always the configured one).
	TenantID string
	// Name and Username (preferred_username) are display labels only.
	Name     string
	Username string
	// Roles are the app role values from the verified token's roles claim.
	Roles []string
	// ClientID is the client application (azp) of an MCP access token; empty
	// for a UI sign-in.
	ClientID string
	// AuthTime is the time of the user's last interactive authentication
	// (the ID token's auth_time claim) for a UI sign-in; zero if the token
	// does not carry it. Used for step-up checks (a fresh sign-in before
	// registering a passkey); never set from an MCP access token.
	AuthTime time.Time
}

type ctxKey struct{}

// NewContext returns ctx carrying p. Only server-side code that has verified a
// token should call it.
func NewContext(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

// FromContext returns the Principal stored by Middleware (or NewContext).
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}
