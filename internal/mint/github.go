package mint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultGitHubAPIBase is the GitHub.com REST API.
	DefaultGitHubAPIBase = "https://api.github.com"
	gitHubAPIVersion     = "2022-11-28"
	// maxRepositories is GitHub's limit for one installation token.
	maxRepositories = 500
)

// Permission levels, ordered.
var permLevel = map[string]int{"read": 1, "write": 2, "admin": 3}

var (
	appIDRe   = regexp.MustCompile(`^[0-9A-Za-z.]{1,64}$`)
	numericRe = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	permRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// GitHubConfig configures GitHub App installation tokens.
type GitHubConfig struct {
	// AppID is the App's numeric id or its client id ("Iv1.…", "Iv23…"); it
	// becomes the "iss" claim of the app JWT.
	AppID string
	// InstallationID is the numeric id of the App's installation.
	InstallationID string
	// Permissions requested for the token, e.g. {"contents": "read",
	// "metadata": "read"}; levels read < write < admin. After minting, the
	// permissions GitHub reports must be a subset at the same or a lower
	// level, otherwise the token is discarded (ErrBadResponse). Required
	// unless Unrestricted.
	Permissions map[string]string
	// Unrestricted requests a token with all permissions of the
	// installation (no "permissions" in the request, nothing to verify).
	// Mutually exclusive with Permissions. Never use it for read-only access.
	Unrestricted bool
	// Repositories restricts the token to these repository names (optional).
	Repositories []string
	// APIBase defaults to DefaultGitHubAPIBase; GitHub Enterprise Server:
	// "https://<host>/api/v3". https only.
	APIBase string
	// HTTPClient: as in EntraConfig.
	HTTPClient *http.Client
	// Now is the clock; nil: time.Now.
	Now func() time.Time
}

// GitHubApp mints GitHub App installation access tokens.
type GitHubApp struct {
	cfg      GitHubConfig
	endpoint string
	body     []byte // request body (no secrets)
	hc       *http.Client
	now      func() time.Time
}

// NewGitHubApp validates cfg and returns the minter.
func NewGitHubApp(cfg GitHubConfig) (*GitHubApp, error) {
	if !appIDRe.MatchString(cfg.AppID) {
		return nil, errors.New("mint github: app_id must be a numeric app id or a client id")
	}
	if !numericRe.MatchString(cfg.InstallationID) {
		return nil, errors.New("mint github: installation_id must be numeric")
	}
	if cfg.Unrestricted && len(cfg.Permissions) > 0 {
		return nil, errors.New("mint github: permissions and unrestricted are mutually exclusive")
	}
	if !cfg.Unrestricted && len(cfg.Permissions) == 0 {
		return nil, errors.New("mint github: permissions are required (or set unrestricted explicitly)")
	}
	perms := make(map[string]string, len(cfg.Permissions))
	for k, v := range cfg.Permissions {
		if !permRe.MatchString(k) {
			return nil, fmt.Errorf("mint github: invalid permission name %q", k)
		}
		if _, ok := permLevel[v]; !ok {
			return nil, fmt.Errorf("mint github: permission %q: level must be read, write or admin", k)
		}
		perms[k] = v
	}
	cfg.Permissions = perms
	if len(cfg.Repositories) > maxRepositories {
		return nil, fmt.Errorf("mint github: at most %d repositories", maxRepositories)
	}
	repos := slices.Clone(cfg.Repositories)
	for _, r := range repos {
		if !repoRe.MatchString(r) || r == "." || r == ".." {
			return nil, fmt.Errorf("mint github: invalid repository name %q (name only, without owner)", r)
		}
	}
	slices.Sort(repos)
	repos = slices.Compact(repos)
	cfg.Repositories = repos
	if cfg.APIBase == "" {
		cfg.APIBase = DefaultGitHubAPIBase
	}
	base, err := parseBaseURL("api_base", cfg.APIBase)
	if err != nil {
		return nil, fmt.Errorf("mint github: %w", err)
	}
	cfg.APIBase = base
	hc, err := newHTTPClient(cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(struct {
		Permissions  map[string]string `json:"permissions,omitempty"`
		Repositories []string          `json:"repositories,omitempty"`
	}{cfg.Permissions, cfg.Repositories})
	if err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &GitHubApp{
		cfg:      cfg,
		endpoint: base + "/app/installations/" + cfg.InstallationID + "/access_tokens",
		body:     body,
		hc:       hc,
		now:      now,
	}, nil
}

// Key implements Minter.
func (m *GitHubApp) Key() string {
	var b strings.Builder
	b.WriteString("github|" + m.endpoint + "|" + m.cfg.AppID + "|")
	if m.cfg.Unrestricted {
		b.WriteString("unrestricted")
	}
	for i, k := range slices.Sorted(maps.Keys(m.cfg.Permissions)) {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k + ":" + m.cfg.Permissions[k])
	}
	b.WriteString("|" + strings.Join(m.cfg.Repositories, ","))
	return b.String()
}

// Mint implements Minter. secret is the App's private key PEM.
func (m *GitHubApp) Mint(ctx context.Context, secret []byte) (Token, error) {
	const provider = "github"
	now := m.now()
	jwt, err := m.appJWT(secret, now)
	if err != nil {
		return Token{}, err
	}
	defer Wipe(jwt)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint, bytes.NewReader(m.body))
	if err != nil {
		return Token{}, &Error{Kind: ErrUnavailable, Provider: provider, Err: err}
	}
	// string copy: net/http header values are strings; this copy of the
	// short-lived app JWT cannot be wiped.
	req.Header.Set("Authorization", "Bearer "+string(jwt))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", gitHubAPIVersion)
	req.Header.Set("Content-Type", "application/json")

	resp, err := send(m.hc, req, provider)
	if err != nil {
		return Token{}, err
	}
	defer Wipe(resp.body)
	if resp.status < 200 || resp.status > 299 {
		var e struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(resp.body, &e)
		ce := classify(provider, resp, "", e.Message, secret, jwt)
		// GitHub signals rate limits with 403 (secondary limits) too.
		if resp.status == http.StatusForbidden && (resp.header.Get("Retry-After") != "" || resp.header.Get("X-RateLimit-Remaining") == "0") {
			ce.Kind = ErrUnavailable
			ce.RetryAfter = retryAfter(resp.header)
		}
		return Token{}, ce
	}
	return m.parseToken(resp, now)
}

// appJWT signs the App JWT: iat = now-60s (clock skew), exp = now+9min
// (GitHub's maximum is 10 minutes).
func (m *GitHubApp) appJWT(secret []byte, now time.Time) ([]byte, error) {
	km, err := parseKeyPEM("github", secret, false)
	if err != nil {
		return nil, err
	}
	defer km.wipe()
	var iss any = m.cfg.AppID
	if n, err := strconv.ParseInt(m.cfg.AppID, 10, 64); err == nil {
		iss = n // numeric app id as a JSON number, as in GitHub's examples
	}
	header := struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{"RS256", "JWT"}
	claims := struct {
		Iat int64 `json:"iat"`
		Exp int64 `json:"exp"`
		Iss any   `json:"iss"`
	}{now.Add(-60 * time.Second).Unix(), now.Add(9 * time.Minute).Unix(), iss}
	jwt, err := signRS256(km.key, header, claims)
	if err != nil {
		return nil, newErr(ErrInvalidSecret, "github", "signing the app JWT failed")
	}
	return jwt, nil
}

func (m *GitHubApp) parseToken(resp *response, now time.Time) (Token, error) {
	bad := func(desc string) (Token, error) {
		return Token{}, &Error{Kind: ErrBadResponse, Provider: "github", Status: resp.status, Description: desc}
	}
	if resp.status != http.StatusCreated && resp.status != http.StatusOK {
		return bad("unexpected status")
	}
	if !isJSON(resp.header) {
		return bad("response is not JSON")
	}
	var r struct {
		Token               json.RawMessage   `json:"token"`
		ExpiresAt           string            `json:"expires_at"`
		Permissions         map[string]string `json:"permissions"`
		RepositorySelection string            `json:"repository_selection"`
		Repositories        []struct {
			Name string `json:"name"`
		} `json:"repositories"`
	}
	if err := json.Unmarshal(resp.body, &r); err != nil {
		Wipe(r.Token)
		return bad("response is not valid JSON")
	}
	defer Wipe(r.Token)
	if err := m.checkGrant(r.Permissions, r.RepositorySelection, func(yield func(string) bool) {
		for _, x := range r.Repositories {
			if !yield(x.Name) {
				return
			}
		}
	}); err != "" {
		return Token{}, &Error{Kind: ErrBadResponse, Provider: "github", Status: resp.status, Description: err, Err: ErrGrantExceeded}
	}
	t, err := time.Parse(time.RFC3339, r.ExpiresAt)
	if err != nil {
		return bad("expires_at missing or not RFC 3339")
	}
	exp, ok := clampExpiry(now, t)
	if !ok {
		return bad("token already expired")
	}
	tok, ok := tokenBytes(r.Token)
	if !ok {
		return bad("token missing or malformed")
	}
	return Token{Value: tok, Expires: exp}, nil
}

// checkGrant verifies that GitHub granted no more than requested. It returns
// a description of the violation, or "".
func (m *GitHubApp) checkGrant(got map[string]string, selection string, repos func(func(string) bool)) string {
	if !m.cfg.Unrestricted {
		if len(got) == 0 {
			return "response lists no permissions; cannot verify the grant"
		}
		for _, k := range slices.Sorted(maps.Keys(got)) {
			want, requested := m.cfg.Permissions[k]
			if !requested {
				return "granted permission " + sanitize(k, 64) + " was not requested"
			}
			lv, ok := permLevel[got[k]]
			if !ok {
				return "granted permission " + sanitize(k, 64) + " has an unknown level"
			}
			if lv > permLevel[want] {
				return "granted permission " + sanitize(k, 64) + " exceeds the requested level"
			}
		}
	}
	if len(m.cfg.Repositories) > 0 {
		if selection != "selected" {
			return "token is not restricted to the requested repositories"
		}
		for name := range repos {
			// GitHub repository names are case-insensitive.
			if !slices.ContainsFunc(m.cfg.Repositories, func(r string) bool { return strings.EqualFold(r, name) }) {
				return "token grants a repository that was not requested"
			}
		}
	}
	return ""
}
