package entra

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// WellKnownPath is the RFC 9728 protected-resource metadata prefix.
const WellKnownPath = "/.well-known/oauth-protected-resource"

// resourceName is the human-readable name in the metadata.
const resourceName = "agent-gate"

// MetadataPath returns the RFC 9728 path for the resource at mcpURL: the
// well-known prefix followed by the resource's path, e.g.
// /.well-known/oauth-protected-resource/mcp for https://host:8443/mcp.
func MetadataPath(mcpURL string) (string, error) {
	u, err := url.Parse(mcpURL)
	if err != nil {
		return "", err
	}
	return WellKnownPath + strings.TrimSuffix(u.EscapedPath(), "/"), nil
}

// MetadataURL returns the absolute metadata URL for the resource at mcpURL,
// e.g. https://host:8443/.well-known/oauth-protected-resource/mcp.
func MetadataURL(mcpURL string) (string, error) {
	if err := checkHTTPSURL(mcpURL, "mcp_url"); err != nil {
		return "", err
	}
	u, _ := url.Parse(mcpURL)
	p, err := MetadataPath(mcpURL)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host + p, nil
}

type metadataDoc struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name"`
}

func buildMetadata(cfg Config, issuer string) ([]byte, error) {
	return json.Marshal(metadataDoc{
		Resource:               cfg.MCPURL,
		AuthorizationServers:   []string{issuer},
		ScopesSupported:        []string{cfg.ScopeURI()},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           resourceName,
	})
}

// MetadataHandler serves the protected-resource metadata document. It needs
// no authentication and answers only GET and HEAD.
func (v *Verifier) MetadataHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Cache-Control", "public, max-age=3600")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(v.metadata)
	})
}

// RegisterMetadata registers the metadata handler on mux at the
// path-suffixed RFC 9728 location and at the bare well-known path.
func (v *Verifier) RegisterMetadata(mux *http.ServeMux) {
	h := v.MetadataHandler()
	mux.Handle(WellKnownPath, h)
	if p, err := MetadataPath(v.cfg.MCPURL); err == nil && p != WellKnownPath {
		mux.Handle(p, h)
	}
}

// Challenge writes a 401 with the WWW-Authenticate header pointing to the
// metadata. invalidToken adds error="invalid_token" (a token was presented
// but rejected). No detail about the rejection is sent.
func (v *Verifier) Challenge(w http.ResponseWriter, invalidToken bool) {
	mdURL, _ := MetadataURL(v.cfg.MCPURL) // MCPURL was validated at construction
	ch := `Bearer resource_metadata="` + mdURL + `", scope="` + v.cfg.ScopeURI() + `"`
	if invalidToken {
		ch += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", ch)
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// b64token per RFC 6750 §2.1.
var b64tokenRE = regexp.MustCompile(`^[A-Za-z0-9\-._~+/]+=*$`)

// BearerToken extracts the token from a single "Authorization: Bearer <token>"
// header. The scheme is case-insensitive and may be followed by one or more
// spaces; anything else (no header, several Authorization headers, another
// scheme, a token with characters outside RFC 6750 b64token) yields false.
func BearerToken(r *http.Request) (string, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	v := strings.Trim(vals[0], " \t")
	scheme, rest, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok := strings.TrimLeft(rest, " ")
	if !b64tokenRE.MatchString(tok) {
		return "", false
	}
	return tok, true
}

// Middleware authenticates every request with an MCP access token and stores
// the Principal in the request context (see FromContext). A request without a
// token gets a plain challenge; a rejected token gets error="invalid_token".
// Identity comes only from the verified token, never from other headers.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := BearerToken(r)
		if !ok {
			// A malformed Authorization header counts as a presented token.
			v.Challenge(w, len(r.Header.Values("Authorization")) > 0)
			return
		}
		p, err := v.VerifyAccessToken(r.Context(), raw)
		if err != nil {
			if v.OnReject != nil {
				v.OnReject(r, err)
			}
			v.Challenge(w, !errors.Is(err, ErrNoToken))
			return
		}
		next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), p)))
	})
}
