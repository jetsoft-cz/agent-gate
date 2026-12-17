// Package config loads and validates the agent-gate configuration (TOML,
// schema version 2).
//
// The configuration contains no secrets: targets refer to credential names
// that are resolved from the gate's Passbolt folder after an activation, and
// the sealed Passbolt key is a systemd credential referred to by name (the UI
// sign-in is a public client and needs no Entra client secret). Who may use
// which target is not in this file either: assignments (permission role →
// target → ro|rw) live in assignments.json in the state directory
// (internal/access).
package config

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/mint"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

// Version is the only supported schema version.
const Version = 2

// MaxTTL is the hard upper bound for any activation.
const MaxTTL = 24 * time.Hour

// ro / rw modes.
const (
	ModeSSHTrusted   = "ssh-trusted"
	ModeSSHAllowlist = "ssh-allowlist"
	ModeHTTPGet      = "http-get"
	ModeHTTPTrusted  = "http-trusted"
)

// Passkey settings of [approval] passkey and targets.*.approval_passkey.
const (
	PasskeyOff      = "off"
	PasskeyRequired = "required"
)

type Config struct {
	Version    int                        `toml:"version"`
	Server     Server                     `toml:"server"`
	Entra      Entra                      `toml:"entra"`
	Passbolt   Passbolt                   `toml:"passbolt"`
	Vault      Vault                      `toml:"vault"`
	Unlock     Unlock                     `toml:"unlock"`
	Approval   Approval                   `toml:"approval"`
	Audit      Audit                      `toml:"audit"`
	Targets    map[string]Target          `toml:"targets"`
	Allowlists map[string]AllowlistConfig `toml:"allowlists"`
	// RWFilters are named rw filters: what a role may submit for writing on a
	// target, when its assignment refers to one (internal/access).
	RWFilters map[string]RWFilterConfig `toml:"rw_filters"`
	// Sources are repositories from which put_file steps take file content
	// (fetched by the gate through an http target's ro access).
	Sources map[string]Source `toml:"sources"`

	allowlists        map[string]*policy.Allowlist
	rwFilters         map[string]*RWFilter
	mcpAllowedSources []netip.Prefix
	uiAllowedSources  []netip.Prefix
}

// Values of [server] tls.
const (
	TLSOn  = "on"
	TLSOff = "off"
)

// MaxTrustedProxyHops bounds [server] trusted_proxy_hops (a larger value is a
// typo, not a topology).
const MaxTrustedProxyHops = 8

// TLSEnabled reports whether the gate terminates TLS itself.
func (c *Config) TLSEnabled() bool { return c.Server.TLS != TLSOff }

// The gate serves everything on one address: the MCP endpoint, its
// protected-resource metadata and the UI. These paths are fixed; the URLs are
// derived from [server] url.
const (
	// MCPPath is the path of the MCP endpoint (<url>/mcp is the identifier
	// URI of the Entra app registration).
	MCPPath = "/mcp"
	// UIPrefix is the path under which every page and action of the UI lives.
	UIPrefix = "/admin"
	// CallbackPath is the path of the UI sign-in redirect URI
	// (<url>/admin/callback is registered in Entra).
	CallbackPath = UIPrefix + "/callback"
)

type Server struct {
	// Listen is the one address (host:port) the gate listens on.
	Listen string `toml:"listen"`
	// URL is the public base URL of the gate: https and a host with an
	// optional port, nothing else (no path, query, fragment or trailing
	// slash). The MCP URL, the UI base and the OIDC redirect URI are derived
	// from it.
	URL string `toml:"url"`
	// TLS is "on" (default: the gate terminates TLS with tls_cert/tls_key)
	// or "off" (plain HTTP behind a TLS-terminating platform or reverse
	// proxy; tls_cert/tls_key must then be absent). URL stays https either
	// way: it is the public URL (Secure cookies, the WebAuthn origin).
	TLS string `toml:"tls"`
	// One publicly trusted certificate (hot-reloaded).
	TLSCert string `toml:"tls_cert"`
	TLSKey  string `toml:"tls_key"`
	// TrustedProxyHops is the number of reverse proxies in front of the gate
	// that append to X-Forwarded-For. 0 (default): forwarded headers are
	// ignored, the client is the connection's remote address. N >= 1: the
	// client is the N-th entry from the right of X-Forwarded-For
	// (ratelimit.ClientAddr); a request without it is refused.
	TrustedProxyHops int    `toml:"trusted_proxy_hops"`
	StateDir         string `toml:"state_dir"`
	AuditDir         string `toml:"audit_dir"`
	// MCPAllowedSources optionally restricts the MCP endpoint and the
	// protected-resource metadata to these CIDRs (empty = any source).
	MCPAllowedSources []string `toml:"mcp_allowed_sources"`
	// UIAllowedSources optionally restricts everything under /admin to these
	// CIDRs (empty = any source). An exposed deployment sets it to the
	// people's internal ranges.
	UIAllowedSources []string `toml:"ui_allowed_sources"`
	// UITargets lets administrators define targets on the settings page
	// (<state_dir>/targets.json). Off by default: then targets come only
	// from this file, the settings page shows them read-only and an existing
	// targets.json is ignored (not loaded, not changed).
	UITargets bool `toml:"ui_targets"`
}

type Entra struct {
	TenantID     string   `toml:"tenant_id"`
	ClientID     string   `toml:"client_id"`
	MCPScope     string   `toml:"mcp_scope"`      // default "mcp"
	MCPClientIDs []string `toml:"mcp_client_ids"` // required azp allow-list (MCP client applications)
	// No client secret: the UI sign-in is a public client (PKCE).
}

type Passbolt struct {
	URL        string `toml:"url"`
	Credential string `toml:"credential"` // systemd-creds name of the sealed key of the gate's account
	FolderID   string `toml:"folder_id"`
}

// Vault chooses where the gate's secrets are kept.
type Vault struct {
	// Backend is "passbolt" (default: the gate's Passbolt account, [passbolt],
	// activation with an OTP) or "local" (the gate's own encrypted store in
	// state_dir, activation with a passkey – internal/vault/local).
	Backend string `toml:"backend"`
	// Credential was the systemd-creds name of the sealed gate key of the
	// local store. Since 0006 the store opens with a person's passkey alone;
	// the key is still parsed only to refuse it with a clear message.
	Credential string `toml:"credential"`
}

// Vault backends.
const (
	VaultPassbolt = "passbolt"
	VaultLocal    = "local"
)

// LocalVault reports whether the gate keeps its secrets in its own store.
func (c *Config) LocalVault() bool { return c.Vault.Backend == VaultLocal }

type Unlock struct {
	DefaultTTL Duration `toml:"default_ttl"`
	MaxTTL     Duration `toml:"max_ttl"` // default and hard cap: MaxTTL
}

type Approval struct {
	Passkey string `toml:"passkey"` // off (default) | required
}

// Audit configures forwarding of the audit log to a remote syslog receiver
// (internal/audit Forwarder); the local files in server.audit_dir stay the
// primary record.
type Audit struct {
	// Forward is syslog+tls://host:port, syslog+tcp://host:port or
	// syslog+udp://host:port; empty = no forwarding.
	Forward string `toml:"forward"`
	// ForwardCA is an optional PEM CA bundle to verify the receiver's
	// certificate (syslog+tls only; default: the system roots).
	ForwardCA string `toml:"forward_ca"`
}

type Target struct {
	Kind           string `toml:"kind"` // ssh | http
	Description    string `toml:"description"`
	Host           string `toml:"host"`
	Port           int    `toml:"port"`
	HostKey        string `toml:"host_key"`
	BaseURL        string `toml:"base_url"`
	AllowPlainHTTP bool   `toml:"allow_plain_http"`
	TLSFingerprint string `toml:"tls_fingerprint"`
	// TLSServerName (https only) is the name sent in SNI and verified in the
	// certificate instead of the host of BaseURL – for a target reached by IP
	// whose certificate names only a DNS name. CA verification stays on.
	TLSServerName string `toml:"tls_server_name"`
	// TLSLegacyRSA (https only) also offers the TLS 1.2 RSA key exchange
	// suites Go no longer offers by default – for old devices (IP cameras)
	// that know nothing else. No forward secrecy; certificate checks unchanged.
	TLSLegacyRSA bool    `toml:"tls_legacy_rsa"`
	RO           *Access `toml:"ro"`
	RW           *Access `toml:"rw"`
	// UnlockTTL optionally shortens (or, up to max_ttl, lengthens) how long a
	// person's activation opens this target; 0 = [unlock] default_ttl.
	UnlockTTL Duration `toml:"unlock_ttl"`
	// ApprovalPasskey overrides [approval] passkey for this target; "" = inherit.
	ApprovalPasskey string `toml:"approval_passkey"`
	// AgentNotes is free text written by the operator for agents (e.g. "Home
	// Assistant REST API; states are under /api/states"), shown verbatim –
	// labelled as operator notes – in the target sheet of gate_help to the
	// people who can see the target. One paragraph of printable characters,
	// at most MaxAgentNotes bytes. It must not contain secrets.
	AgentNotes string `toml:"agent_notes"`
	// Put allows put_file steps on this target (ssh targets with rw only):
	// from which sources, into which directories, what is never written, and
	// the mode of new files. nil = put_file is refused.
	Put *Put `toml:"put"`

	// Origin is where the target is defined: OriginConfig (the configuration
	// file) or OriginUI (the administrators' settings page, uitargets.go).
	Origin string `toml:"-"`
}

// Source is one [sources.<name>] table: a repository whose files may be
// deployed with put_file. The gate fetches a file itself, at an exact
// commit, through the ro access of Target (an http target serving the
// provider's API).
type Source struct {
	Description string `toml:"description"`
	// Provider is the API shape of Target: only "github" (the GitHub REST
	// API) is supported; empty means "github".
	Provider string `toml:"provider"`
	Target   string `toml:"target"`
	Repo     string `toml:"repo"` // "owner/name"
	// Paths are the repository paths (globs, relative) that may be deployed
	// from this source; required.
	Paths []string `toml:"paths"`
}

// ProviderGitHub is the only source provider.
const ProviderGitHub = "github"

// Put is a target's [targets.<name>.put] table.
type Put struct {
	Sources []string `toml:"sources"` // names of [sources.*] that may be deployed here
	// Inline allows put_file steps that carry the content in the request
	// itself (no source): the gate reads the current file from the target and
	// the human approves the difference, as for a file from git – only the
	// provenance of the content is not checked.
	Inline    bool     `toml:"inline"`
	Roots     []string `toml:"roots"`      // dest must be inside one of these directories
	DenyPaths []string `toml:"deny_paths"` // dest globs never writable this way
	// Mode is the mode of NEW files ("0644" when empty); an existing file
	// keeps its mode.
	Mode string `toml:"mode"`
}

// DefaultPutMode is the mode of new files when put.mode is not set.
const DefaultPutMode = 0o644

// NewMode returns the mode for new files (validated: permission bits only).
func (p *Put) NewMode() uint32 {
	if p == nil || p.Mode == "" {
		return DefaultPutMode
	}
	v, err := strconv.ParseUint(p.Mode, 8, 32)
	if err != nil {
		return DefaultPutMode
	}
	return uint32(v)
}

// AllowsInline reports whether put_file steps with inline content may write
// to the target.
func (p *Put) AllowsInline() bool { return p != nil && p.Inline }

// AllowsSource reports whether source may be deployed to the target.
func (p *Put) AllowsSource(source string) bool {
	return p != nil && slices.Contains(p.Sources, source)
}

// MaxAgentNotes bounds targets.*.agent_notes (bytes).
const MaxAgentNotes = 600

// CheckAgentNotes validates targets.*.agent_notes: valid UTF-8, one paragraph
// of printable characters (no newlines, tabs, control or formatting
// characters, no invisible fillers or variation selectors), not only blanks,
// at most MaxAgentNotes bytes. Empty is allowed (no notes).
func CheckAgentNotes(s string) error {
	if s == "" {
		return nil
	}
	switch {
	case !utf8.ValidString(s):
		return errors.New("agent_notes is not valid UTF-8")
	case len(s) > MaxAgentNotes:
		return fmt.Errorf("agent_notes is longer than %d bytes", MaxAgentNotes)
	case strings.TrimSpace(s) == "":
		return errors.New("agent_notes is blank (leave it out instead)")
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			return fmt.Errorf("agent_notes must be one paragraph of printable characters (found %U); newlines, tabs, control, formatting and invisible characters are not allowed", r)
		}
	}
	return nil
}

type Access struct {
	Mode       string `toml:"mode"` // ro only
	User       string `toml:"user"`
	Credential string `toml:"credential"`
	Allowlist  string `toml:"allowlist"`
	Prefix     string `toml:"prefix"`
	// Auth is how an http target is authenticated: a static credential from
	// the vault ("token:<credential>") sent as bearer | basic | digest |
	// header:<Name>, or a minted token (AuthEntra, AuthGitHubApp) obtained
	// with the PEM key "key:<credential>" and sent as a bearer token.
	Auth        string   `toml:"auth"`
	ExtraRoutes []string `toml:"extra_routes"`
	// DenyRoutes (http-get ro only) are refused before GET/HEAD and
	// extra_routes are allowed: "METHOD /path" like extra_routes, and the
	// method may be "*" (any method) – policy.RouteDenied.
	DenyRoutes []string `toml:"deny_routes"`
	Why        string   `toml:"why"`

	// auth = "entra-client-credentials": a service principal authenticating
	// with a certificate (the vault resource is the PEM bundle of its private
	// key and certificate).
	TenantID      string `toml:"tenant_id"`
	ClientID      string `toml:"client_id"`
	Scope         string `toml:"scope"`          // one resource scope ending in "/.default"
	MintAuthority string `toml:"mint_authority"` // optional, https; default https://login.microsoftonline.com

	// auth = "github-app": installation tokens of a GitHub App (the vault
	// resource is the App's private key) with exactly these permissions.
	AppID          string            `toml:"app_id"`
	InstallationID string            `toml:"installation_id"`
	Permissions    map[string]string `toml:"permissions"`
	Repositories   []string          `toml:"repositories"` // optional: restrict the token to these repositories
	APIBase        string            `toml:"api_base"`     // optional, https; default https://api.github.com
}

// Auth values of an http access.
const (
	AuthBearer    = "bearer"
	AuthBasic     = "basic"
	AuthDigest    = "digest"
	AuthEntra     = "entra-client-credentials"
	AuthGitHubApp = "github-app"
)

// Minted reports whether the access authenticates with a minted token.
func (a *Access) Minted() bool {
	return a != nil && (a.Auth == AuthEntra || a.Auth == AuthGitHubApp)
}

// NewMinter returns the minter of a minted access; hc is the HTTP client for
// the token requests (nil: mint's default client). Construction validates
// the settings, so Validate uses it too.
func (a *Access) NewMinter(hc *http.Client) (mint.Minter, error) {
	switch a.Auth {
	case AuthEntra:
		return mint.NewEntraClientCredentials(mint.EntraConfig{
			TenantID: a.TenantID, ClientID: a.ClientID, Scope: a.Scope, Authority: a.MintAuthority, HTTPClient: hc,
		})
	case AuthGitHubApp:
		return mint.NewGitHubApp(mint.GitHubConfig{
			AppID: a.AppID, InstallationID: a.InstallationID, Permissions: a.Permissions,
			Repositories: a.Repositories, APIBase: a.APIBase, HTTPClient: hc,
		})
	}
	return nil, fmt.Errorf("auth %q is not a minted credential", a.Auth)
}

// entraFieldsSet / gitHubFieldsSet name the minted-credential fields set on a.
func (a *Access) entraFieldsSet() []string {
	var out []string
	for _, f := range []struct{ name, v string }{{"tenant_id", a.TenantID}, {"client_id", a.ClientID}, {"scope", a.Scope}, {"mint_authority", a.MintAuthority}} {
		if f.v != "" {
			out = append(out, f.name)
		}
	}
	return out
}

func (a *Access) gitHubFieldsSet() []string {
	var out []string
	for _, f := range []struct {
		name string
		set  bool
	}{{"app_id", a.AppID != ""}, {"installation_id", a.InstallationID != ""}, {"permissions", a.Permissions != nil},
		{"repositories", a.Repositories != nil}, {"api_base", a.APIBase != ""}} {
		if f.set {
			out = append(out, f.name)
		}
	}
	return out
}

// RWFilterConfig is one [rw_filters.<name>] table: a description and at
// least one rule – http routes ("METHOD /path/glob", matched like ro
// extra_routes by policy.RouteMatch) for http targets and/or the name of an
// [allowlists.*] entry (the shell-free argv engine of ssh-allowlist) for ssh
// targets.
type RWFilterConfig struct {
	Description  string   `toml:"description"`
	HTTP         []string `toml:"http"`
	SSHAllowlist string   `toml:"ssh_allowlist"`
	// SSHPrefix is prepended (followed by one space) to every ssh command
	// admitted under this filter, at execution – like the prefix of an
	// ssh-allowlist ro access (e.g. ". /etc/profile.d/homeassistant.sh;"
	// for `ha` in the Home Assistant SSH add-on). From the configuration
	// only, never from the agent; it is part of the stored, hashed request.
	SSHPrefix string `toml:"ssh_prefix"`
	// Put are destination globs ("/config/automations/**"): under this
	// filter a put_file step is admitted only if its dest matches one. A
	// filter without put admits no put_file step.
	Put []string `toml:"put"`
}

// RWFilter is a validated rw filter.
type RWFilter struct {
	Name         string
	Description  string
	HTTP         []string          // validated routes (policy.ValidateRoute)
	SSHAllowlist *policy.Allowlist // nil if the filter has no ssh rule
	SSHPrefix    string            // fixed prefix of admitted ssh commands ("" = none)
	Put          []string          // destination globs of admitted put_file steps (policy.MatchGlob)
}

// maxFilterDescription bounds an rw filter's description (shown to the
// agent and in the admin UI).
const maxFilterDescription = 200

type AllowlistConfig struct {
	DenyPaths []string              `toml:"deny_paths"`
	Programs  map[string]RuleConfig `toml:"programs"`
}

type RuleConfig struct {
	NoArgs         bool     `toml:"no_args"`
	FirstArgIn     []string `toml:"first_arg_in"`
	LastArgIn      []string `toml:"last_arg_in"`
	DenyWords      []string `toml:"deny_words"`
	DenyPrefixes   []string `toml:"deny_prefixes"`
	DenyOptions    []string `toml:"deny_options"`
	SingleDashLong bool     `toml:"single_dash_long"`
	DenyShortFlags string   `toml:"deny_short_flags"`
	ArgsPattern    string   `toml:"args_pattern"`
}

// Duration is a time.Duration written as "8h", "30m" in TOML.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// Load reads, decodes and validates a configuration file.
func Load(path string) (*Config, error) { return LoadEnv(path, os.Getenv) }

// LoadEnv is Load with the environment given by getenv (see ApplyEnv).
func LoadEnv(path string, getenv func(string) string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := checkKeyCase(md); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("%s: unknown keys: %s", path, strings.Join(keys, ", "))
	}
	if err := ApplyEnv(&c, getenv); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Allowlist returns the compiled allowlist; valid only after Validate.
func (c *Config) Allowlist(name string) *policy.Allowlist { return c.allowlists[name] }

// MCPAllowedSources returns the parsed server.mcp_allowed_sources (empty =
// any source); valid only after Validate.
func (c *Config) MCPAllowedSources() []netip.Prefix { return slices.Clone(c.mcpAllowedSources) }

// UIAllowedSources returns the parsed server.ui_allowed_sources (empty = any
// source); valid only after Validate.
func (c *Config) UIAllowedSources() []netip.Prefix { return slices.Clone(c.uiAllowedSources) }

// MCPURL is the public URL of the MCP endpoint, <url>/mcp: what the
// protected-resource metadata advertises, and the identifier URI of the
// gate's Entra app registration.
func (c *Config) MCPURL() string { return c.Server.URL + MCPPath }

// UIURL is the base URL of the UI, <url>/admin (a request's page is
// <UIURL>/rw/<id>).
func (c *Config) UIURL() string { return c.Server.URL + UIPrefix }

// RedirectURL is the UI sign-in redirect URI registered in Entra,
// <url>/admin/callback.
func (c *Config) RedirectURL() string { return c.Server.URL + CallbackPath }

// AccessTargets returns the target catalogue for internal/access.
func (c *Config) AccessTargets() access.Targets {
	t := make(access.Targets, len(c.Targets))
	for name, tg := range c.Targets {
		t[name] = access.TargetInfo{HasRW: tg.RW != nil, Kind: tg.Kind}
	}
	return t
}

// AccessFilters returns the rw filter catalogue for internal/access; valid
// only after Validate.
func (c *Config) AccessFilters() access.Filters {
	f := make(access.Filters, len(c.rwFilters))
	for name, rf := range c.rwFilters {
		f[name] = access.FilterInfo{Description: rf.Description, HTTP: len(rf.HTTP) > 0, SSH: rf.SSHAllowlist != nil, Put: len(rf.Put) > 0}
	}
	return f
}

// RWFilter returns the compiled rw filter (nil if there is none of that
// name); valid only after Validate.
func (c *Config) RWFilter(name string) *RWFilter { return c.rwFilters[name] }

// Source returns the source of that name (nil if there is none).
func (c *Config) Source(name string) *Source {
	s, ok := c.Sources[name]
	if !ok {
		return nil
	}
	return &s
}

// TargetTTL is how long after an activation the target stays open for that
// person (before the activation's own TTL caps it): the target's unlock_ttl
// or [unlock] default_ttl. 0 for an unknown target.
func (c *Config) TargetTTL(name string) time.Duration {
	t, ok := c.Targets[name]
	if !ok {
		return 0
	}
	if t.UnlockTTL.Duration > 0 {
		return t.UnlockTTL.Duration
	}
	return c.Unlock.DefaultTTL.Duration
}

// PasskeyRPName is the relying-party name shown by authenticators.
const PasskeyRPName = "agent-gate"

// PasskeyConfig returns the WebAuthn relying party of the gate: RP ID = the
// host of server.url, origin = server.url. Changing server.url's host makes
// every registered passkey unusable.
func (c *Config) PasskeyConfig() passkey.Config {
	host := ""
	if u, err := url.Parse(c.Server.URL); err == nil {
		host = u.Hostname()
	}
	return passkey.Config{RPID: host, RPOrigin: c.Server.URL, RPName: PasskeyRPName}
}

// AnyPasskeyRequired reports whether any setting (global or a target) is
// "required".
func (c *Config) AnyPasskeyRequired() bool {
	if c.Approval.Passkey == PasskeyRequired {
		return true
	}
	for _, t := range c.Targets {
		if t.ApprovalPasskey == PasskeyRequired {
			return true
		}
	}
	return false
}

// PasskeyRequired reports whether approving a request touching these targets
// needs a passkey: per target, its approval_passkey wins over [approval]
// passkey in both directions, and the strictest target decides (a request
// touching several targets needs one if any of them does). Enforced by the
// gate at approval (gate.Approve).
func (c *Config) PasskeyRequired(targets ...string) bool {
	for _, name := range targets {
		v := c.Targets[name].ApprovalPasskey
		if v == "" {
			v = c.Approval.Passkey
		}
		if v == PasskeyRequired {
			return true
		}
	}
	return false
}

// EntraConfig returns the settings for internal/entra.
func (c *Config) EntraConfig() entra.Config {
	return entra.Config{
		TenantID:         c.Entra.TenantID,
		ClientID:         c.Entra.ClientID,
		MCPScope:         c.Entra.MCPScope,
		MCPURL:           c.MCPURL(),
		AllowedClientIDs: c.Entra.MCPClientIDs,
	}
}

var (
	reName    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	reUser    = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	reHost    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	reHostKey = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]+={0,2}$`)
	reRoute   = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE) /[^\s]*$`)
	reHeader  = regexp.MustCompile(`^header:[A-Za-z0-9-]+$`)
	reFolder  = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
)

// Validate checks the whole configuration and compiles the allowlists.
// All problems are reported at once.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if c.Version != Version {
		add("version = %d is required (got %d); there is no compatibility with older files", Version, c.Version)
	}

	// server
	s := c.Server
	if _, _, err := net.SplitHostPort(s.Listen); err != nil {
		add("server.listen: want host:port, got %q", s.Listen)
	}
	urlOK := checkBaseURL(s.URL)
	if urlOK != nil {
		add("server.url: %v (e.g. \"https://agent-gate.example.com\")", urlOK)
	}
	isAbs := func(p string) bool { return filepath.IsAbs(p) || strings.HasPrefix(p, "/") }
	type namedPath struct{ name, path string }
	paths := []namedPath{{"state_dir", s.StateDir}, {"audit_dir", s.AuditDir}}
	switch s.TLS {
	case "", TLSOn:
		c.Server.TLS = TLSOn
		paths = append(paths, namedPath{"tls_cert", s.TLSCert}, namedPath{"tls_key", s.TLSKey})
	case TLSOff:
		if s.TLSCert != "" || s.TLSKey != "" {
			add("server.tls is \"off\" but tls_cert/tls_key are set: remove them (the gate would not use them)")
		}
	default:
		add("server.tls must be %q or %q, got %q", TLSOn, TLSOff, s.TLS)
	}
	for _, p := range paths {
		if !isAbs(p.path) {
			add("server.%s must be an absolute path", p.name)
		}
	}
	if s.TrustedProxyHops < 0 || s.TrustedProxyHops > MaxTrustedProxyHops {
		add("server.trusted_proxy_hops must be between 0 and %d, got %d", MaxTrustedProxyHops, s.TrustedProxyHops)
	}
	parseSources := func(name string, list []string) []netip.Prefix {
		var out []netip.Prefix
		for _, src := range list {
			p, err := netip.ParsePrefix(src)
			if err != nil {
				add("server.%s: %q is not a CIDR (e.g. \"160.79.104.0/21\")", name, src)
				continue
			}
			if p != p.Masked() {
				add("server.%s: %q has host bits set (did you mean %s?)", name, src, p.Masked())
				continue
			}
			out = append(out, p)
		}
		return out
	}
	c.mcpAllowedSources = parseSources("mcp_allowed_sources", s.MCPAllowedSources)
	c.uiAllowedSources = parseSources("ui_allowed_sources", s.UIAllowedSources)

	// entra (the MCP URL is derived from server.url, checked above)
	if c.Entra.MCPScope == "" {
		c.Entra.MCPScope = entra.DefaultMCPScope
	}
	if err := c.EntraConfig().Validate(); err != nil && !(urlOK != nil && strings.Contains(err.Error(), "mcp_url")) {
		add("entra: %v", strings.TrimPrefix(err.Error(), "entra: "))
	}
	// Without an allow-list any client application of the tenant could obtain
	// a token for the gate; the client ID is entered on the Claude side anyway.
	if len(c.Entra.MCPClientIDs) == 0 {
		add("entra.mcp_client_ids is required: the client ID(s) of the MCP client application(s) allowed to call the gate (e.g. the Claude client registration)")
	}

	// vault: where the secrets are kept. Passbolt unless said otherwise, so
	// a configuration from before [vault] existed means what it meant.
	if c.Vault.Backend == "" {
		c.Vault.Backend = VaultPassbolt
	}
	if c.Vault.Credential != "" {
		add("vault.credential is no longer used: the local store opens with a person's passkey alone (no sealed gate key), and the Passbolt key is passbolt.credential – remove it")
	}
	switch c.Vault.Backend {
	case VaultPassbolt:
		if u, err := url.Parse(c.Passbolt.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			add("passbolt.url must be an https URL, got %q", c.Passbolt.URL)
		}
		if !reName.MatchString(c.Passbolt.Credential) {
			add("passbolt.credential: invalid name %q", c.Passbolt.Credential)
		}
		if !reFolder.MatchString(c.Passbolt.FolderID) {
			add("passbolt.folder_id is required (the folder's ID)")
		}
	case VaultLocal:
		if c.Passbolt != (Passbolt{}) {
			add("[passbolt] is set but vault.backend is \"local\": remove the section (the gate would not use it)")
		}
		// The store is opened with a passkey, so the gate must be a valid
		// WebAuthn relying party.
		if urlOK == nil {
			if err := c.PasskeyConfig().Validate(); err != nil {
				add("vault.backend \"local\" unlocks with a passkey: %v", err)
			}
		}
	default:
		add("vault.backend must be %q or %q, got %q", VaultPassbolt, VaultLocal, c.Vault.Backend)
	}

	// unlock
	if c.Unlock.MaxTTL.Duration == 0 {
		c.Unlock.MaxTTL.Duration = MaxTTL
	}
	maxTTL := c.Unlock.MaxTTL.Duration
	if maxTTL < time.Minute || maxTTL > MaxTTL {
		add("unlock.max_ttl must be between 1m and %s", MaxTTL)
	}
	if d := c.Unlock.DefaultTTL.Duration; d < time.Minute || d > maxTTL {
		add("unlock.default_ttl is required, between 1m and max_ttl (%s)", maxTTL)
	}

	// approval
	switch c.Approval.Passkey {
	case "":
		c.Approval.Passkey = PasskeyOff
	case PasskeyOff:
	case PasskeyRequired:
	default:
		add("approval.passkey must be %q or %q, got %q", PasskeyOff, PasskeyRequired, c.Approval.Passkey)
	}

	// audit forwarding
	if f := c.Audit.Forward; f != "" {
		scheme, _, err := audit.ParseForward(f)
		switch {
		case err != nil:
			add("audit.forward: %v (e.g. \"syslog+tls://logs.example.com:6514\")", err)
		case c.Audit.ForwardCA != "" && scheme != audit.SchemeTLS:
			add("audit.forward_ca is only for %s", audit.SchemeTLS)
		}
	} else if c.Audit.ForwardCA != "" {
		add("audit.forward_ca is set but audit.forward is not")
	}
	if p := c.Audit.ForwardCA; p != "" && !isAbs(p) {
		add("audit.forward_ca must be an absolute path")
	}

	// allowlists
	c.allowlists = map[string]*policy.Allowlist{}
	for _, name := range sortedKeys(c.Allowlists) {
		al, aerrs := compileAllowlist(name, c.Allowlists[name])
		errs = append(errs, aerrs...)
		c.allowlists[name] = al
	}

	// rw filters (after the allowlists they refer to)
	c.rwFilters = map[string]*RWFilter{}
	for _, name := range sortedKeys(c.RWFilters) {
		rf, ferrs := c.compileRWFilter(name, c.RWFilters[name])
		errs = append(errs, ferrs...)
		if len(ferrs) == 0 {
			c.rwFilters[name] = rf
		}
	}

	// targets
	if len(c.Targets) == 0 {
		add("at least one target is required")
	}
	for _, name := range sortedKeys(c.Targets) {
		errs = append(errs, c.validateTarget(name, c.Targets[name], maxTTL)...)
	}

	// sources of put_file (after the targets they refer to)
	for _, name := range sortedKeys(c.Sources) {
		errs = append(errs, c.validateSource(name, c.Sources[name])...)
	}
	for _, name := range sortedKeys(c.Targets) {
		if p := c.Targets[name].Put; p != nil {
			errs = append(errs, c.validatePut(name, c.Targets[name], p)...)
		}
	}

	// passkeys: where any setting is "required", the RP ID (the host of
	// server.url) must be usable by WebAuthn
	if urlOK == nil && c.AnyPasskeyRequired() {
		if err := c.PasskeyConfig().Validate(); err != nil {
			add("approval passkey is required, but server.url cannot serve as the WebAuthn relying party: %v", strings.TrimPrefix(err.Error(), "invalid passkey argument: "))
		}
	}

	return errors.Join(errs...)
}

func (c *Config) validateTarget(name string, t Target, maxTTL time.Duration) []error {
	var errs []error
	where := "targets." + name
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(where+": "+format, a...)) }

	if err := access.ValidateTarget(name); err != nil || !reName.MatchString(name) {
		add("invalid target name")
	}
	if t.RO == nil {
		add("ro is required")
	}
	if d := t.UnlockTTL.Duration; d != 0 && (d < time.Minute || d > maxTTL) {
		add("unlock_ttl must be between 1m and unlock.max_ttl (%s)", maxTTL)
	}
	switch t.ApprovalPasskey {
	case "", PasskeyOff, PasskeyRequired:
	default:
		add("approval_passkey must be %q or %q, got %q", PasskeyOff, PasskeyRequired, t.ApprovalPasskey)
	}
	if err := CheckAgentNotes(t.AgentNotes); err != nil {
		add("%v", err)
	}

	switch t.Kind {
	case "ssh":
		if !reHost.MatchString(t.Host) {
			add("host %q is invalid", t.Host)
		}
		if t.Port != 0 && (t.Port < 1 || t.Port > 65535) {
			add("port %d is out of range", t.Port)
		}
		if !reHostKey.MatchString(t.HostKey) {
			add("host_key must be a pinned public key (\"ssh-ed25519 AAAA…\")")
		}
		if t.BaseURL != "" || t.AllowPlainHTTP || t.TLSFingerprint != "" || t.TLSServerName != "" || t.TLSLegacyRSA {
			add("base_url / allow_plain_http / tls_fingerprint / tls_server_name / tls_legacy_rsa are for http targets")
		}
		if t.RO != nil {
			switch t.RO.Mode {
			case ModeSSHTrusted:
				if strings.TrimSpace(t.RO.Why) == "" {
					add("ro.why is required for %s (why can this account not write?)", ModeSSHTrusted)
				}
				if t.RO.Allowlist != "" || t.RO.Prefix != "" {
					add("ro.allowlist / ro.prefix are only for %s", ModeSSHAllowlist)
				}
			case ModeSSHAllowlist:
				if _, ok := c.Allowlists[t.RO.Allowlist]; !ok {
					add("ro.allowlist: unknown allowlist %q", t.RO.Allowlist)
				}
				// An allowlist that admits writes under approval must never
				// admit them as reads, without approval.
				for _, fname := range sortedKeys(c.RWFilters) {
					if t.RO.Allowlist != "" && c.RWFilters[fname].SSHAllowlist == t.RO.Allowlist {
						add("ro.allowlist: allowlist %q is the ssh_allowlist of rw_filters.%s (a write allowlist); an ro access needs an allowlist of its own", t.RO.Allowlist, fname)
					}
				}
				if strings.ContainsAny(t.RO.Prefix, "\n\r") {
					add("ro.prefix must be a single line")
				}
			default:
				add("ro.mode must be %s or %s, got %q", ModeSSHTrusted, ModeSSHAllowlist, t.RO.Mode)
			}
			errs = append(errs, sshAccess(where+".ro", t.RO)...)
		}
		if t.RW != nil {
			if t.RW.Mode != "" || t.RW.Allowlist != "" || t.RW.Prefix != "" {
				add("rw takes only user and credential")
			}
			errs = append(errs, sshAccess(where+".rw", t.RW)...)
		}
	case "http":
		u, err := url.Parse(t.BaseURL)
		switch {
		case err != nil || u.Host == "":
			add("base_url %q is invalid", t.BaseURL)
		case u.Scheme == "http" && !t.AllowPlainHTTP:
			add("base_url uses plain http; set allow_plain_http = true to accept that")
		case u.Scheme != "http" && u.Scheme != "https":
			add("base_url scheme must be http or https")
		case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
			add("base_url must not contain a query, fragment or credentials")
		}
		if t.TLSLegacyRSA && err == nil && u.Scheme != "https" {
			add("tls_legacy_rsa needs an https base_url")
		}
		if t.TLSServerName != "" {
			if err == nil && u.Scheme != "https" {
				add("tls_server_name needs an https base_url (it names the certificate the target must present)")
			}
			if t.TLSFingerprint != "" {
				add("tls_server_name and tls_fingerprint cannot be combined (CA verification for a name vs. a pinned certificate)")
			}
			if nerr := CheckTLSServerName(t.TLSServerName); nerr != nil {
				add("tls_server_name %q: %v", t.TLSServerName, nerr)
			}
		}
		if t.Host != "" || t.Port != 0 || t.HostKey != "" {
			add("host / port / host_key are for ssh targets")
		}
		if t.RO != nil {
			switch t.RO.Mode {
			case ModeHTTPGet:
			case ModeHTTPTrusted:
				if strings.TrimSpace(t.RO.Why) == "" {
					add("ro.why is required for %s (why can this token not write?)", ModeHTTPTrusted)
				}
				if len(t.RO.ExtraRoutes) > 0 {
					add("ro.extra_routes is only for %s", ModeHTTPGet)
				}
				if len(t.RO.DenyRoutes) > 0 {
					add("ro.deny_routes is only for %s", ModeHTTPGet)
				}
			default:
				add("ro.mode must be %s or %s, got %q", ModeHTTPGet, ModeHTTPTrusted, t.RO.Mode)
			}
			for _, r := range t.RO.ExtraRoutes {
				if !reRoute.MatchString(r) {
					add("ro.extra_routes: %q must look like \"POST /api/template\"", r)
				}
			}
			for _, r := range t.RO.DenyRoutes {
				if err := policy.ValidateDenyRoute(r); err != nil {
					add("ro.deny_routes: %v (e.g. \"* /goform/*\")", err)
				}
			}
			errs = append(errs, httpAccess(where+".ro", t.RO, true)...)
		}
		if t.RW != nil {
			if t.RW.Mode != "" || len(t.RW.ExtraRoutes) > 0 || len(t.RW.DenyRoutes) > 0 || t.RW.Why != "" {
				add("rw takes no mode, extra_routes, deny_routes or why (only the credential and its auth)")
			}
			errs = append(errs, httpAccess(where+".rw", t.RW, false)...)
		}
		if (t.RO.Minted() || t.RW.Minted()) && err == nil && u.Scheme != "https" {
			add("a minted token is sent only over https; base_url must be https")
		}
		errs = append(errs, separateMinters(where, t.RO, t.RW)...)
	default:
		add("kind must be ssh or http, got %q", t.Kind)
	}
	return errs
}

var (
	reRepo    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)
	rePutMode = regexp.MustCompile(`^0?[0-7]{3}$`)
)

// validateSource checks one [sources.<name>] table: a valid name, a
// single-line description, the github provider, an existing http target
// with an ro access, "owner/name" and at least one relative path glob.
func (c *Config) validateSource(name string, s Source) []error {
	var errs []error
	where := "sources." + name
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(where+": "+format, a...)) }
	if !reName.MatchString(name) {
		add("invalid source name (want ^[a-z0-9][a-z0-9-]{0,62}$)")
	}
	switch d := strings.TrimSpace(s.Description); {
	case d == "":
		add("description is required (it is shown to the approver and to agents)")
	case len(s.Description) > maxFilterDescription || strings.ContainsFunc(s.Description, func(r rune) bool { return !unicode.IsPrint(r) }):
		add("description must be a single line of at most %d printable characters", maxFilterDescription)
	}
	if s.Provider != "" && s.Provider != ProviderGitHub {
		add("provider must be %q (the only one supported), got %q", ProviderGitHub, s.Provider)
	}
	switch t, ok := c.Targets[s.Target]; {
	case s.Target == "":
		add("target is required: the http target whose API serves the repository")
	case !ok:
		add("target: unknown target %q", s.Target)
	case t.Kind != "http":
		add("target %q must be an http target (the provider's API)", s.Target)
	}
	if !reRepo.MatchString(s.Repo) || strings.Contains(s.Repo, "..") {
		add("repo must be \"owner/name\", got %q", s.Repo)
	}
	if len(s.Paths) == 0 {
		add("paths is required: the repository paths (globs) that may be deployed from this source, e.g. [\"ha/site/**\"]")
	}
	for _, p := range s.Paths {
		if err := policy.ValidPathGlob(p, false); err != nil {
			add("paths: %q: %v", p, err)
		}
	}
	return errs
}

// validatePut checks a target's put section: an ssh target with rw, existing
// sources, absolute normalised roots, valid deny globs and a mode of
// permission bits.
func (c *Config) validatePut(name string, t Target, p *Put) []error {
	var errs []error
	where := "targets." + name + ".put"
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(where+": "+format, a...)) }
	if t.Kind != "ssh" {
		add("put_file is only for ssh targets")
	}
	if t.RW == nil {
		add("put needs an rw access on the target (files are written with it)")
	}
	if len(p.Sources) == 0 && !p.Inline {
		add("sources or inline = true is required: the [sources.*] that may be deployed to this target, or content sent in the request")
	}
	for _, s := range p.Sources {
		if _, ok := c.Sources[s]; !ok {
			add("sources: unknown source %q", s)
		}
	}
	if len(p.Roots) == 0 {
		add("roots is required: the directories files may be written into, e.g. [\"/config\"]")
	}
	for _, r := range p.Roots {
		if r == "/" {
			continue
		}
		if err := policy.CleanAbs(r); err != nil {
			add("roots: %q %v", r, err)
		}
	}
	for _, g := range p.DenyPaths {
		if err := policy.ValidPathGlob(g, true); err != nil {
			add("deny_paths: %q: %v", g, err)
		}
	}
	if p.Mode != "" && !rePutMode.MatchString(p.Mode) {
		add("mode must be octal permission bits like \"0644\" (no setuid, setgid or sticky bit), got %q", p.Mode)
	}
	return errs
}

// checkBaseURL accepts https://host[:port] and nothing else.
func checkBaseURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return errors.New("not a URL")
	case u.Scheme != "https":
		return errors.New("must use https")
	case u.User != nil:
		return errors.New("must not contain user info")
	case u.Opaque != "" || u.Hostname() == "" || (!reHost.MatchString(u.Hostname()) && !isIPLiteral(u.Hostname())):
		return errors.New("needs a host name")
	case u.Path != "" || u.RawPath != "":
		return errors.New("must not have a path, not even a trailing slash (the MCP endpoint is <url>/mcp, the UI <url>/admin)")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#"):
		return errors.New("must not contain a query or fragment")
	case strings.HasSuffix(u.Host, ":"):
		return errors.New("empty port")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("port out of range")
		}
	}
	return nil
}

// CheckTLSServerName accepts a DNS host name as a target's tls_server_name:
// dot-separated labels of letters, digits and inner hyphens (1–63 bytes each,
// at most 253 in all), the last not all digits – no scheme, port, path, IP
// address, wildcard or trailing dot.
func CheckTLSServerName(name string) error {
	switch {
	case strings.Contains(name, "://"):
		return errors.New("must be a host name, without a scheme")
	case strings.ContainsAny(name, "/?#@"):
		return errors.New("must be a host name, without a path or user info")
	case strings.Contains(name, ":") && !isIPLiteral(name):
		return errors.New("must be a host name, without a port")
	case isIPLiteral(name):
		return errors.New("must be a DNS name, not an IP address (base_url already holds the address)")
	case len(name) > 253:
		return errors.New("is longer than 253 bytes")
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !reDNSLabel.MatchString(l) {
			return errors.New("must be a DNS host name (labels of letters, digits and inner hyphens, no wildcard or trailing dot)")
		}
	}
	if reDigits.MatchString(labels[len(labels)-1]) {
		return errors.New("must be a DNS host name; the last label cannot be all digits")
	}
	return nil
}

var (
	reDNSLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	reDigits   = regexp.MustCompile(`^[0-9]+$`)
)

func isIPLiteral(h string) bool {
	_, err := netip.ParseAddr(h)
	return err == nil
}

func sshAccess(where string, a *Access) []error {
	var errs []error
	if !reUser.MatchString(a.User) {
		errs = append(errs, fmt.Errorf("%s.user %q is invalid", where, a.User))
	}
	if !reName.MatchString(a.Credential) {
		errs = append(errs, fmt.Errorf("%s.credential %q is invalid", where, a.Credential))
	}
	if a.Auth != "" || len(a.ExtraRoutes) > 0 || len(a.DenyRoutes) > 0 {
		errs = append(errs, fmt.Errorf("%s: auth / extra_routes / deny_routes are for http targets", where))
	}
	if f := append(a.entraFieldsSet(), a.gitHubFieldsSet()...); len(f) > 0 {
		errs = append(errs, fmt.Errorf("%s: %s are minted-credential settings of http targets", where, strings.Join(f, " / ")))
	}
	return errs
}

func httpAccess(where string, a *Access, ro bool) []error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(where+format, args...)) }
	if !reName.MatchString(a.Credential) {
		add(".credential %q is invalid", a.Credential)
	}
	if a.User != "" || a.Allowlist != "" || a.Prefix != "" {
		add(": user / allowlist / prefix are for ssh targets")
	}
	entraF, ghF := a.entraFieldsSet(), a.gitHubFieldsSet()
	switch {
	case a.Auth == AuthEntra:
		if len(ghF) > 0 {
			add(": %s are for auth = %q", strings.Join(ghF, " / "), AuthGitHubApp)
		}
	case a.Auth == AuthGitHubApp:
		if len(entraF) > 0 {
			add(": %s are for auth = %q", strings.Join(entraF, " / "), AuthEntra)
		}
		if ro {
			// http-trusted on a GitHub App target rests on this: the ro token
			// is requested with read permissions only, and mint verifies that
			// GitHub granted no more than requested.
			for _, k := range sortedKeys(a.Permissions) {
				if a.Permissions[k] != "read" {
					add(".permissions.%s = %q: every ro permission must be \"read\"", k, a.Permissions[k])
				}
			}
		}
	case a.Auth == AuthBearer || a.Auth == AuthBasic || a.Auth == AuthDigest || reHeader.MatchString(a.Auth):
		if f := append(entraF, ghF...); len(f) > 0 {
			add(": %s are only for auth = %q or %q", strings.Join(f, " / "), AuthEntra, AuthGitHubApp)
		}
	default:
		add(".auth must be bearer, basic, digest, header:<Name>, %s or %s, got %q", AuthEntra, AuthGitHubApp, a.Auth)
	}
	if a.Minted() {
		if _, err := a.NewMinter(nil); err != nil {
			msg := strings.TrimPrefix(strings.TrimPrefix(err.Error(), "mint entra: "), "mint github: ")
			add(": %s", msg)
		}
	}
	return errs
}

// separateMinters enforces that ro and rw of a target never share a minter:
// different service principals for Entra (client_id and vault key), a
// different permission set for a GitHub App.
func separateMinters(where string, ro, rw *Access) []error {
	if !ro.Minted() || !rw.Minted() {
		return nil
	}
	var errs []error
	if ro.Auth == AuthEntra && rw.Auth == AuthEntra {
		if strings.EqualFold(ro.ClientID, rw.ClientID) {
			errs = append(errs, fmt.Errorf("%s: ro and rw must use different service principals (client_id)", where))
		}
		if ro.Credential == rw.Credential {
			errs = append(errs, fmt.Errorf("%s: ro and rw must use different credentials (each service principal has its own key)", where))
		}
	}
	rm, err1 := ro.NewMinter(nil)
	wm, err2 := rw.NewMinter(nil)
	if err1 == nil && err2 == nil && rm.Key() == wm.Key() {
		errs = append(errs, fmt.Errorf("%s: ro and rw would mint the same token; give rw its own identity or permission set", where))
	}
	return errs
}

// compileRWFilter validates one rw filter: a valid name, a single-line
// description, at least one rule, every http route strict
// (policy.ValidateRoute), ssh_allowlist naming a defined allowlist.
func (c *Config) compileRWFilter(name string, fc RWFilterConfig) (*RWFilter, []error) {
	var errs []error
	where := "rw_filters." + name
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(where+": "+format, a...)) }
	if !reName.MatchString(name) {
		add("invalid filter name (want ^[a-z0-9][a-z0-9-]{0,62}$)")
	}
	switch d := strings.TrimSpace(fc.Description); {
	case d == "":
		add("description is required (it tells administrators and agents what the filter allows)")
	case len(fc.Description) > maxFilterDescription || strings.ContainsFunc(fc.Description, func(r rune) bool { return !unicode.IsPrint(r) }):
		add("description must be a single line of at most %d printable characters", maxFilterDescription)
	}
	if len(fc.HTTP) == 0 && fc.SSHAllowlist == "" && len(fc.Put) == 0 {
		add("define http routes, ssh_allowlist and/or put (a filter without a rule would allow nothing)")
	}
	if fc.Put != nil && len(fc.Put) == 0 {
		add("put must not be empty when given")
	}
	for _, g := range fc.Put {
		if err := policy.ValidPathGlob(g, true); err != nil {
			add("put: %q: %v", g, err)
		}
	}
	if fc.HTTP != nil && len(fc.HTTP) == 0 {
		add("http must not be empty when given")
	}
	for _, r := range fc.HTTP {
		if err := policy.ValidateRoute(r); err != nil {
			add("http: %v", err)
		}
	}
	// ssh_prefix: validated like the prefix of an ssh-allowlist ro access
	if fc.SSHPrefix != "" {
		if fc.SSHAllowlist == "" {
			add("ssh_prefix needs ssh_allowlist (it is prepended to the ssh commands the filter admits)")
		}
		if strings.ContainsAny(fc.SSHPrefix, "\n\r") {
			add("ssh_prefix must be a single line")
		}
	}
	rf := &RWFilter{Name: name, Description: strings.TrimSpace(fc.Description), HTTP: slices.Clone(fc.HTTP), SSHPrefix: fc.SSHPrefix, Put: slices.Clone(fc.Put)}
	if fc.SSHAllowlist != "" {
		if _, ok := c.Allowlists[fc.SSHAllowlist]; !ok {
			add("ssh_allowlist: unknown allowlist %q", fc.SSHAllowlist)
		} else {
			rf.SSHAllowlist = c.allowlists[fc.SSHAllowlist]
		}
	}
	return rf, errs
}

func compileAllowlist(name string, ac AllowlistConfig) (*policy.Allowlist, []error) {
	var errs []error
	where := "allowlists." + name
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(where+": "+format, a...)) }

	if !reName.MatchString(name) {
		add("invalid allowlist name")
	}
	if len(ac.Programs) == 0 {
		add("programs must not be empty")
	}
	al := &policy.Allowlist{Name: name, Programs: map[string]policy.Rule{}, DenyPaths: ac.DenyPaths}
	for _, p := range ac.DenyPaths {
		if !policy.ValidGlob(p) {
			add("deny_paths: invalid glob %q", p)
		}
	}
	for _, prog := range sortedKeys(ac.Programs) {
		rc := ac.Programs[prog]
		if prog == "" || strings.ContainsAny(prog, "/ \t") {
			add("program %q must be a bare command name", prog)
		}
		r := policy.Rule{
			NoArgs:         rc.NoArgs,
			FirstArgIn:     rc.FirstArgIn,
			LastArgIn:      rc.LastArgIn,
			DenyWords:      rc.DenyWords,
			DenyPrefixes:   rc.DenyPrefixes,
			DenyOptions:    rc.DenyOptions,
			SingleDashLong: rc.SingleDashLong,
			DenyShortFlags: rc.DenyShortFlags,
		}
		for _, o := range rc.DenyOptions {
			if o == "" || strings.HasPrefix(o, "-") {
				add("programs.%s.deny_options: write names without dashes, got %q", prog, o)
			}
		}
		if slices.Contains(rc.DenyPrefixes, "") {
			add("programs.%s.deny_prefixes: empty prefix would deny everything", prog)
		}
		if rc.ArgsPattern != "" {
			re, err := regexp.Compile(`^(?:` + rc.ArgsPattern + `)$`)
			if err != nil {
				add("programs.%s.args_pattern: %v", prog, err)
			}
			r.ArgsPattern = re
		}
		al.Programs[prog] = r
	}
	return al, errs
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
