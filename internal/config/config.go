// Package config loads and validates the agent-gate configuration (TOML,
// schema version 2).
//
// Since 0006 the configuration has two parts (policy.go):
//
//   - bootstrap: what the gate needs to start – its public URL, Entra, the
//     listen address, TLS, trusted proxy hops, the state and audit
//     directories. It comes from the environment (env.go), optionally from a
//     file holding only these settings (LoadBootstrap).
//   - policy: everything else – allowlists, rw filters, sources, targets,
//     unlock times, audit forwarding, source restrictions, the Passbolt
//     connection and role → target assignments. It is stored in the state
//     directory, edited by administrators in the UI and sealed (gate
//     package). This package keeps the one schema and the one set of rules
//     for it: the stored items are TOML bodies of the same tables, validated
//     together with Validate.
//
// The configuration contains no secrets: targets refer to credential names
// that are resolved from the gate's secret store after an activation (the UI
// sign-in is a public client and needs no Entra client secret).
package config

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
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
	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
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
	ModeHTTPRules    = "http-rules"
)

type Config struct {
	Version  int      `toml:"version"`
	Server   Server   `toml:"server"`
	Entra    Entra    `toml:"entra"`
	Passbolt Passbolt `toml:"passbolt"`
	Vault    Vault    `toml:"vault"`
	Unlock   Unlock   `toml:"unlock"`
	// Approval is the former [approval] table; it is parsed only to refuse
	// it (Validate) or to drop it with a note (ParseImport): approving a
	// write always needs the approver's passkey since 0006.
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
	// Runners are the approved runners (0006 §7): name → public key. A
	// target names one in via to be reached through it.
	Runners map[string]Runner `toml:"runners"`
	// Assignments are permission role → target → "ro" | "rw" | "rw:<filter>"
	// (access.Grant). Only an imported or exported policy carries them
	// (ParseImport, ExportTOML); the gate keeps them in assignments.json.
	Assignments map[string]map[string]string `toml:"assignments"`

	allowlists        map[string]*policy.Allowlist
	rwFilters         map[string]*RWFilter
	mcpAllowedSources []netip.Prefix
	uiAllowedSources  []netip.Prefix
}

// Values of [server] tls.
const (
	TLSOn   = "on"
	TLSOff  = "off"
	TLSACME = "acme"
)

// DefaultACMEDirectory is [server] acme_directory when none is given: Let's
// Encrypt production (a test keeps it equal to autocert's).
const DefaultACMEDirectory = "https://acme-v02.api.letsencrypt.org/directory"

// ACMECacheDirName is the directory of the built-in issuance under state_dir:
// the certificate, its private key and the ACME account key.
const ACMECacheDirName = "acme"

// MaxTrustedProxyHops bounds [server] trusted_proxy_hops (a larger value is a
// typo, not a topology).
const MaxTrustedProxyHops = 8

// Values of [server] auth.
const (
	ServerAuthEntra      = "entra"
	ServerAuthSingleUser = "single-user"
)

// SingleUser reports whether the gate runs without an identity provider, as
// a single-user gate (auth = "single-user", 0008). Anything else – the
// default included – is Entra; Validate refuses unknown values.
func (c *Config) SingleUser() bool { return c.Server.Auth == ServerAuthSingleUser }

// TLSEnabled reports whether the gate terminates TLS itself.
func (c *Config) TLSEnabled() bool { return c.Server.TLS != TLSOff }

// ACME reports whether the gate obtains and renews its own certificate
// (tls = "acme").
func (c *Config) ACME() bool { return c.Server.TLS == TLSACME }

// ACMEHost is the one name a certificate is issued for: the host of server.url.
func (c *Config) ACMEHost() string {
	if u, err := url.Parse(c.Server.URL); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

// ACMECacheDir is where the issued certificate and the keys are kept.
func (c *Config) ACMECacheDir() string { return filepath.Join(c.Server.StateDir, ACMECacheDirName) }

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
	// Auth is how the gate knows people: "entra" (default: Microsoft Entra
	// sign-in for the UI, Entra access tokens on /mcp) or "single-user"
	// (0008: no identity provider – one owner, signed in to the UI with a
	// passkey; /mcp takes no token and acts as the owner). With
	// "single-user" the [entra] table must be absent.
	Auth string `toml:"auth"`
	// Listen is the one address (host:port) the gate listens on.
	Listen string `toml:"listen"`
	// URL is the public base URL of the gate: https and a host with an
	// optional port, nothing else (no path, query, fragment or trailing
	// slash). The MCP URL, the UI base and the OIDC redirect URI are derived
	// from it.
	URL string `toml:"url"`
	// TLS is "on" (default: the gate terminates TLS with tls_cert/tls_key),
	// "acme" (the gate obtains and renews its own certificate for the host of
	// url, TLS-ALPN-01 on port 443; setting it accepts the CA's subscriber
	// agreement) or "off" (plain HTTP behind a TLS-terminating platform or reverse
	// proxy; tls_cert/tls_key must then be absent). URL stays https either
	// way: it is the public URL (Secure cookies, the WebAuthn origin).
	TLS string `toml:"tls"`
	// One publicly trusted certificate (hot-reloaded).
	TLSCert string `toml:"tls_cert"`
	TLSKey  string `toml:"tls_key"`
	// ACMEDirectory and ACMEEmail are for tls = "acme" only: the ACME directory
	// (default Let's Encrypt production; the staging endpoint is for a first
	// try) and an optional contact address the CA writes to about the certificate.
	ACMEDirectory string `toml:"acme_directory"`
	ACMEEmail     string `toml:"acme_email"`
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
	// UITargets was the switch of targets defined in the UI (0002). Since
	// 0006 every target is defined on the settings page; it is parsed only to
	// refuse it with a clear message.
	UITargets bool `toml:"ui_targets"`
}

type Entra struct {
	TenantID     string   `toml:"tenant_id"`
	ClientID     string   `toml:"client_id"`
	MCPScope     string   `toml:"mcp_scope"`      // default "mcp"
	MCPClientIDs []string `toml:"mcp_client_ids"` // required azp allow-list (MCP client applications)
	// No client secret: the UI sign-in is a public client (PKCE).
}

// Passbolt is the optional Passbolt folder the gate loads credentials from,
// in addition to its own store (0006 §5.5). The account's key is a record of
// that store (added on the settings page), not part of the
// configuration.
type Passbolt struct {
	URL      string `toml:"url,omitempty"`
	FolderID string `toml:"folder_id,omitempty"`
	// Credential was the systemd-creds name of the sealed Passbolt key; it is
	// still parsed only to refuse it with a clear message.
	Credential string `toml:"credential,omitempty"`
}

// Vault was the choice of where the gate's secrets are kept (0004). Since
// 0006 the gate always keeps them in its own store, opened with a passkey;
// both keys are still parsed only to refuse them with a clear message.
type Vault struct {
	Backend    string `toml:"backend"`
	Credential string `toml:"credential"`
}

// PassboltEnabled reports whether the gate also loads credentials from a
// Passbolt folder ([passbolt] is set): then an activation is the passkey
// followed by an OTP of the gate's Passbolt account.
func (c *Config) PassboltEnabled() bool { return c.Passbolt.URL != "" || c.Passbolt.FolderID != "" }

type Unlock struct {
	DefaultTTL Duration `toml:"default_ttl,omitempty"`
	MaxTTL     Duration `toml:"max_ttl,omitempty"` // default and hard cap: MaxTTL
}

// Approval is the former [approval] table (see Config.Approval).
type Approval struct {
	Passkey string `toml:"passkey"`
}

// Audit configures forwarding of the audit log to a remote syslog receiver
// (internal/audit Forwarder); the local files in server.audit_dir stay the
// primary record.
type Audit struct {
	// Forward is syslog+tls://host:port, syslog+tcp://host:port or
	// syslog+udp://host:port; empty = no forwarding.
	Forward string `toml:"forward,omitempty"`
	// ForwardCA is an optional PEM CA bundle to verify the receiver's
	// certificate (syslog+tls only; default: the system roots).
	ForwardCA string `toml:"forward_ca,omitempty"`
	// ForwardContent also sends the content of writes (headers, bodies,
	// files) and outputs. Default false: they stay in the local files only.
	ForwardContent bool `toml:"forward_content,omitempty"`
}

type Target struct {
	Kind           string `toml:"kind,omitempty"` // ssh | http
	Description    string `toml:"description,omitempty"`
	Host           string `toml:"host,omitempty"`
	Port           int    `toml:"port,omitzero"`
	HostKey        string `toml:"host_key,omitempty"`
	BaseURL        string `toml:"base_url,omitempty"`
	AllowPlainHTTP bool   `toml:"allow_plain_http,omitempty"`
	TLSFingerprint string `toml:"tls_fingerprint,omitempty"`
	// TLSServerName (https only) is the name sent in SNI and verified in the
	// certificate instead of the host of BaseURL – for a target reached by IP
	// whose certificate names only a DNS name. CA verification stays on.
	TLSServerName string `toml:"tls_server_name,omitempty"`
	// TLSLegacyRSA (https only) also offers the TLS 1.2 RSA key exchange
	// suites Go no longer offers by default – for old devices (IP cameras)
	// that know nothing else. No forward secrecy; certificate checks unchanged.
	TLSLegacyRSA bool    `toml:"tls_legacy_rsa,omitempty"`
	RO           *Access `toml:"ro,omitempty"`
	RW           *Access `toml:"rw,omitempty"`
	// UnlockTTL optionally shortens (or, up to max_ttl, lengthens) how long a
	// person's activation opens this target; 0 = [unlock] default_ttl.
	UnlockTTL Duration `toml:"unlock_ttl,omitempty"`
	// ApprovalPasskey is whether approving a write on this target needs the
	// approver's passkey gesture, bound to the request: "required", or ""
	// (the default) – then approving is a click of the signed-in requester
	// with a live activation of the target. Changing it is a policy change,
	// which always needs a passkey (PasskeyAtApproval).
	ApprovalPasskey string `toml:"approval_passkey,omitempty"`
	// AgentNotes is free text written by the operator for agents (e.g. "Home
	// Assistant REST API; states are under /api/states"), shown verbatim –
	// labelled as operator notes – in the target sheet of gate_help to the
	// people who can see the target. One paragraph of printable characters,
	// at most MaxAgentNotes bytes. It must not contain secrets.
	AgentNotes string `toml:"agent_notes,omitempty"`
	// Via is how the gate reaches the target (0006 §7.3): "" or ViaInternal
	// – the gate dials it itself – or the name of a runner in [runners] that
	// opens the TCP connection inside its network. SSH and TLS still end in
	// the gate. Never shown to agents.
	Via string `toml:"via,omitempty"`
	// Put allows put_file steps on this target (ssh targets with rw only):
	// from which sources, into which directories, what is never written, and
	// the mode of new files. nil = put_file is refused.
	Put *Put `toml:"put,omitempty"`
}

// Source is one [sources.<name>] table: a repository whose files may be
// deployed with put_file. The gate fetches a file itself, at an exact
// commit, through the ro access of Target (an http target serving the
// provider's API).
type Source struct {
	Description string `toml:"description,omitempty"`
	// Provider is the API shape of Target: only "github" (the GitHub REST
	// API) is supported; empty means "github".
	Provider string `toml:"provider,omitempty"`
	Target   string `toml:"target,omitempty"`
	Repo     string `toml:"repo,omitempty"` // "owner/name"
	// Paths are the repository paths (globs, relative) that may be deployed
	// from this source; required.
	Paths []string `toml:"paths,omitempty"`
}

// ProviderGitHub is the only source provider.
const ProviderGitHub = "github"

// Put is a target's [targets.<name>.put] table.
type Put struct {
	Sources []string `toml:"sources,omitempty"` // names of [sources.*] that may be deployed here
	// Inline allows put_file steps that carry the content in the request
	// itself (no source): the gate reads the current file from the target and
	// the human approves the difference, as for a file from git – only the
	// provenance of the content is not checked.
	Inline    bool     `toml:"inline,omitempty"`
	Roots     []string `toml:"roots,omitempty"`      // dest must be inside one of these directories
	DenyPaths []string `toml:"deny_paths,omitempty"` // dest globs never writable this way
	// Mode is the mode of NEW files ("0644" when empty); an existing file
	// keeps its mode.
	Mode string `toml:"mode,omitempty"`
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
	Mode       string `toml:"mode,omitempty"` // ro only
	User       string `toml:"user,omitempty"`
	Credential string `toml:"credential,omitempty"`
	Allowlist  string `toml:"allowlist,omitempty"`
	Prefix     string `toml:"prefix,omitempty"`
	// Auth is how an http target is authenticated: a static credential from
	// the vault ("token:<credential>") sent as bearer | basic | digest |
	// header:<Name>, or a minted token (AuthEntra, AuthGitHubApp) obtained
	// with the PEM key "key:<credential>" and sent as a bearer token. For an
	// ssh target: AuthPassword, or empty for a private key.
	Auth        string   `toml:"auth,omitempty"`
	ExtraRoutes []string `toml:"extra_routes,omitempty"`
	// DenyRoutes (http-get and http-rules ro) are refused before GET/HEAD,
	// extra_routes or reads are allowed: "METHOD /path" like extra_routes, and the
	// method may be "*" (any method) – policy.RouteDenied.
	DenyRoutes []string `toml:"deny_routes,omitempty"`
	Why        string   `toml:"why,omitempty"`
	// Reads (http-rules ro only) are the requests that are reads; nothing
	// else is, GET included – policy.CheckRead.
	Reads []policy.ReadRule `toml:"reads,omitempty"`

	// auth = "entra-client-credentials": a service principal authenticating
	// with a certificate (the vault resource is the PEM bundle of its private
	// key and certificate).
	TenantID      string `toml:"tenant_id,omitempty"`
	ClientID      string `toml:"client_id,omitempty"`
	Scope         string `toml:"scope,omitempty"`          // one resource scope ending in "/.default"
	MintAuthority string `toml:"mint_authority,omitempty"` // optional, https; default https://login.microsoftonline.com

	// auth = "github-app": installation tokens of a GitHub App (the vault
	// resource is the App's private key) with exactly these permissions.
	AppID          string            `toml:"app_id,omitempty"`
	InstallationID string            `toml:"installation_id,omitempty"`
	Permissions    map[string]string `toml:"permissions,omitempty"`
	Repositories   []string          `toml:"repositories,omitempty"` // optional: restrict the token to these repositories
	APIBase        string            `toml:"api_base,omitempty"`     // optional, https; default https://api.github.com
}

// AuthPassword is the auth of an ssh access that logs in with a password
// ("ssh-password:<credential>") instead of a private key ("ssh:<credential>",
// no auth). There is no fallback from one to the other.
const AuthPassword = "password"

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
	Description  string   `toml:"description,omitempty"`
	HTTP         []string `toml:"http,omitempty"`
	SSHAllowlist string   `toml:"ssh_allowlist,omitempty"`
	// SSHPrefix is prepended (followed by one space) to every ssh command
	// admitted under this filter, at execution – like the prefix of an
	// ssh-allowlist ro access (e.g. ". /etc/profile.d/homeassistant.sh;"
	// for `ha` in the Home Assistant SSH add-on). From the configuration
	// only, never from the agent; it is part of the stored, hashed request.
	SSHPrefix string `toml:"ssh_prefix,omitempty"`
	// Put are destination globs ("/config/automations/**"): under this
	// filter a put_file step is admitted only if its dest matches one. A
	// filter without put admits no put_file step.
	Put []string `toml:"put,omitempty"`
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
	DenyPaths []string              `toml:"deny_paths,omitempty"`
	Programs  map[string]RuleConfig `toml:"programs,omitempty"`
}

type RuleConfig struct {
	NoArgs         bool     `toml:"no_args,omitempty"`
	FirstArgIn     []string `toml:"first_arg_in,omitempty"`
	LastArgIn      []string `toml:"last_arg_in,omitempty"`
	DenyWords      []string `toml:"deny_words,omitempty"`
	DenyPrefixes   []string `toml:"deny_prefixes,omitempty"`
	DenyOptions    []string `toml:"deny_options,omitempty"`
	SingleDashLong bool     `toml:"single_dash_long,omitempty"`
	DenyShortFlags string   `toml:"deny_short_flags,omitempty"`
	ArgsPattern    string   `toml:"args_pattern,omitempty"`
}

// Duration is a time.Duration written as "8h", "30m" in TOML.
type Duration struct{ time.Duration }

// MarshalText writes the duration in the form UnmarshalText reads ("1h0m0s"
// is written as "1h").
func (d Duration) MarshalText() ([]byte, error) {
	s := d.Duration.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return []byte(s), nil
}

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// Load reads, decodes and validates a complete configuration file: bootstrap
// and policy in one (tests, and the pre-0006 file form). The gate itself
// starts from LoadBootstrap and keeps the policy in its state directory;
// an existing file's policy is moved there with an import (ParseImport).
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

// Validate checks the whole configuration – bootstrap and policy – and
// compiles the allowlists. All problems are reported at once.
func (c *Config) Validate() error {
	errs := c.bootstrapErrors()
	errs = append(errs, c.policyErrors()...)
	return errors.Join(errs...)
}

// ValidateBootstrap checks the bootstrap part only (LoadBootstrap).
func (c *Config) ValidateBootstrap() error { return errors.Join(c.bootstrapErrors()...) }

// ValidatePolicy checks the policy part only and compiles it: what an
// import or a stored policy holds, before it is combined with a gate's
// bootstrap (ParseImport, WithItems).
func (c *Config) ValidatePolicy() error { return errors.Join(c.policyErrors()...) }

func (c *Config) bootstrapErrors() []error {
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
	case TLSACME:
		if s.TLSCert != "" || s.TLSKey != "" {
			add("server.tls is \"acme\" but tls_cert/tls_key are set: remove them (the gate gets its own certificate)")
		}
		if s.TrustedProxyHops != 0 {
			add("server.tls is \"acme\" with trusted_proxy_hops = %d: a proxy in front would end TLS, and the CA must reach the gate itself on port 443 – use tls = \"off\" behind a proxy", s.TrustedProxyHops)
		}
		if urlOK == nil {
			u, _ := url.Parse(s.URL)
			if p := u.Port(); p != "" && p != "443" {
				add("server.url has port %s: with tls = \"acme\" the CA validates the name on port 443, so the public URL must be on 443 (leave the port out; listen may be another port behind a port forward)", p)
			}
			if h := u.Hostname(); !isIPLiteral(h) && (!strings.Contains(h, ".") || CheckTLSServerName(h) != nil) {
				add("server.url host %q: tls = \"acme\" needs a fully qualified DNS name (e.g. gate.example.com) that resolves to this machine", h)
			}
		}
		if s.ACMEDirectory == "" {
			c.Server.ACMEDirectory = DefaultACMEDirectory
		} else if u, err := url.Parse(s.ACMEDirectory); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			add("server.acme_directory must be an https URL, got %q", s.ACMEDirectory)
		}
		if s.ACMEEmail != "" {
			if a, err := mail.ParseAddress(s.ACMEEmail); err != nil || a.Address != s.ACMEEmail {
				add("server.acme_email must be a plain e-mail address, got %q", s.ACMEEmail)
			}
		}
	default:
		add("server.tls must be %q, %q or %q, got %q", TLSOn, TLSACME, TLSOff, s.TLS)
	}
	if s.TLS != TLSACME && (s.ACMEDirectory != "" || s.ACMEEmail != "") {
		add("server.acme_directory / acme_email are set but server.tls is not \"acme\": remove them (the gate would not use them)")
	}
	for _, p := range paths {
		if !isAbs(p.path) {
			add("server.%s must be an absolute path", p.name)
		}
	}
	if s.TrustedProxyHops < 0 || s.TrustedProxyHops > MaxTrustedProxyHops {
		add("server.trusted_proxy_hops must be between 0 and %d, got %d", MaxTrustedProxyHops, s.TrustedProxyHops)
	}
	if s.UITargets {
		add("server.ui_targets is no longer used: every target is defined on the settings page (0006) – remove it")
	}

	switch s.Auth {
	case "", ServerAuthEntra:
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
	case ServerAuthSingleUser:
		// No identity provider (0008). An Entra setting next to it is a
		// configuration that means two things: refused, never ignored – an
		// operator must not believe Entra protects a gate that takes no token.
		if f := c.entraSettingsSet(); len(f) > 0 {
			add("server.auth is %q: the gate uses no identity provider, so %s must be absent – remove the [entra] table and the AGENT_GATE_ENTRA_* / AGENT_GATE_MCP_CLIENT_IDS variables, or set auth = %q",
				ServerAuthSingleUser, strings.Join(f, ", "), ServerAuthEntra)
		}
	default:
		add("server.auth must be %q or %q, got %q", ServerAuthEntra, ServerAuthSingleUser, s.Auth)
	}

	// Secrets (0006 §5.5): the gate's own store is always there and opens
	// with a person's passkey, so the gate must be a valid WebAuthn relying
	// party.
	if c.Vault.Backend != "" {
		add("vault.backend is no longer used: the gate always keeps its secrets in its own store, unlocked with a passkey; [passbolt], if set, is an additional source behind the passkey – remove it")
	}
	if c.Vault.Credential != "" {
		add("vault.credential is no longer used: the gate's store opens with a person's passkey alone (no sealed gate key) – remove it")
	}
	if urlOK == nil {
		if err := c.PasskeyConfig().Validate(); err != nil {
			add("the gate is unlocked with a passkey: %v", err)
		}
	}
	return errs
}

// entraSettingsSet names the [entra] settings that are set (in the file or
// the environment).
func (c *Config) entraSettingsSet() []string {
	var f []string
	for _, e := range []struct {
		name string
		set  bool
	}{
		{"entra.tenant_id", c.Entra.TenantID != ""}, {"entra.client_id", c.Entra.ClientID != ""},
		{"entra.mcp_scope", c.Entra.MCPScope != ""}, {"entra.mcp_client_ids", len(c.Entra.MCPClientIDs) > 0},
	} {
		if e.set {
			f = append(f, e.name)
		}
	}
	return f
}

func isAbs(p string) bool { return filepath.IsAbs(p) || strings.HasPrefix(p, "/") }

// DefaultUnlockTTL is [unlock] default_ttl when the policy does not set it.
const DefaultUnlockTTL = time.Hour

func (c *Config) policyErrors() []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	// source restrictions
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
	c.mcpAllowedSources = parseSources("mcp_allowed_sources", c.Server.MCPAllowedSources)
	c.uiAllowedSources = parseSources("ui_allowed_sources", c.Server.UIAllowedSources)

	// Passbolt is an optional additional source behind the passkey.
	if c.Passbolt.Credential != "" {
		add("passbolt.credential is no longer used: the Passbolt account key is a record of the gate's secret store (added on the settings page), nothing is sealed – remove it")
	}
	if c.PassboltEnabled() {
		if u, err := url.Parse(c.Passbolt.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			add("passbolt.url must be an https URL, got %q", c.Passbolt.URL)
		}
		if !reFolder.MatchString(c.Passbolt.FolderID) {
			add("passbolt.folder_id is required (the folder's ID)")
		}
	}

	// unlock
	if c.Unlock.MaxTTL.Duration == 0 {
		c.Unlock.MaxTTL.Duration = MaxTTL
	}
	maxTTL := c.Unlock.MaxTTL.Duration
	if maxTTL < time.Minute || maxTTL > MaxTTL {
		add("unlock.max_ttl must be between 1m and %s", MaxTTL)
	}
	if c.Unlock.DefaultTTL.Duration == 0 {
		c.Unlock.DefaultTTL.Duration = min(DefaultUnlockTTL, maxTTL)
	}
	if d := c.Unlock.DefaultTTL.Duration; d < time.Minute || d > maxTTL {
		add("unlock.default_ttl must be between 1m and max_ttl (%s)", maxTTL)
	}

	// approval: always with the approver's passkey (0006)
	if c.Approval.Passkey != "" {
		add("approval.passkey is no longer used: approving a write always needs the approver's passkey (0006) – remove it")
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
	} else {
		if c.Audit.ForwardCA != "" {
			add("audit.forward_ca is set but audit.forward is not")
		}
		if c.Audit.ForwardContent {
			add("audit.forward_content is set but audit.forward is not")
		}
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

	// runners (before the targets that name them)
	keys := map[string]string{}
	for _, name := range sortedKeys(c.Runners) {
		r := c.Runners[name]
		errs = append(errs, validateRunner(name, r)...)
		if k, err := proto.ParseKey(r.PublicKey); err == nil {
			if other, dup := keys[string(k)]; dup {
				add("runners.%s: the same public key as runners.%s (one key is one runner)", name, other)
			}
			keys[string(k)] = name
		}
	}

	// targets (an empty policy is valid: a new gate has none)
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

	// assignments (of an imported policy; the gate keeps them in
	// assignments.json): names and values only – an assignment of a target
	// that is not defined is kept and ignored, as in the file
	for _, role := range sortedKeys(c.Assignments) {
		if err := access.ValidateRole(role); err != nil {
			add("assignments.%s: %v", role, err)
			continue
		}
		for _, target := range sortedKeys(c.Assignments[role]) {
			if err := access.ValidateTarget(target); err != nil {
				add("assignments.%s.%s: %v", role, target, err)
				continue
			}
			if _, err := access.ParseGrant(c.Assignments[role][target]); err != nil || c.Assignments[role][target] == "none" {
				add("assignments.%s.%s: want \"ro\", \"rw\" or \"rw:<rw filter>\", got %q", role, target, c.Assignments[role][target])
			}
		}
	}
	return errs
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
	if t.ApprovalPasskey != "" && t.ApprovalPasskey != PasskeyRequired {
		add("approval_passkey must be %q or left out (approving with a click), got %q", PasskeyRequired, t.ApprovalPasskey)
	}
	if err := CheckAgentNotes(t.AgentNotes); err != nil {
		add("%v", err)
	}
	if r := t.ViaRunner(); r != "" {
		if _, ok := c.Runners[r]; !ok {
			add("via: unknown runner %q (approve it on Settings → Runners first, or use \"internal\")", r)
		}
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
		case u.Scheme == "http" && t.ViaRunner() != "":
			// H6: the runner would see the credential and could change the request
			add("base_url uses plain http, which is refused through a runner (it would see the credential and could change the request): use https, or via = \"internal\" on a gate inside that network")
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
					add("ro.deny_routes is only for %s and %s", ModeHTTPGet, ModeHTTPRules)
				}
			case ModeHTTPRules:
				if strings.TrimSpace(t.RO.Why) == "" {
					add("ro.why is required for %s (how do you know that the listed requests only read? the gate cannot check it)", ModeHTTPRules)
				}
				if len(t.RO.ExtraRoutes) > 0 {
					add("ro.extra_routes is only for %s (write them as ro.reads)", ModeHTTPGet)
				}
				for _, err := range policy.ValidateReadRules(t.RO.Reads) {
					add("ro.reads: %v", err)
				}
			default:
				add("ro.mode must be %s, %s or %s, got %q", ModeHTTPGet, ModeHTTPRules, ModeHTTPTrusted, t.RO.Mode)
			}
			if t.RO.Mode != ModeHTTPRules && t.RO.Reads != nil {
				add("ro.reads is only for %s", ModeHTTPRules)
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
			if t.RW.Mode != "" || len(t.RW.ExtraRoutes) > 0 || len(t.RW.DenyRoutes) > 0 || t.RW.Reads != nil || t.RW.Why != "" {
				add("rw takes no mode, extra_routes, deny_routes, reads or why (only the credential and its auth)")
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
	case t.RO != nil && t.RO.Mode == ModeHTTPRules:
		// put_file fetches with GETs of its own, which the rules do not cover
		add("target %q reads by rules (%s); a source needs a target with %s or %s", s.Target, ModeHTTPRules, ModeHTTPGet, ModeHTTPTrusted)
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
	if a.Auth != "" && a.Auth != AuthPassword {
		errs = append(errs, fmt.Errorf("%s.auth must be %q or absent (a private key) for ssh targets, got %q", where, AuthPassword, a.Auth))
	}
	if len(a.ExtraRoutes) > 0 || len(a.DenyRoutes) > 0 || a.Reads != nil {
		errs = append(errs, fmt.Errorf("%s: extra_routes / deny_routes / reads are for http targets", where))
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

// ViaInternal is the via of a target the gate dials itself (the default).
const ViaInternal = "internal"

// Runner is one [runners.<name>] table: an approved runner (0006 §7.2). Its
// public key authenticates every connection it makes; a disabled runner is
// refused (and its connections are closed at once). The name is what targets
// name in via.
type Runner struct {
	// PublicKey is the runner's Ed25519 public key, "ed25519:<base64>"
	// (proto.FormatKey); its id is derived from it (proto.RunnerID).
	PublicKey string `toml:"public_key"`
	// Disabled refuses the runner without forgetting it.
	Disabled bool `toml:"disabled,omitempty"`
	// Description is a note of the administrator (one line).
	Description string `toml:"description,omitempty"`
}

// PasskeyRequired is the value of targets.*.approval_passkey that makes
// approving a write on the target need the approver's passkey.
const PasskeyRequired = "required"

// PasskeyAtApproval reports whether approving a write on this target needs
// the approver's passkey gesture (approval_passkey = "required"); without it
// the signed-in requester approves with a click during a live activation.
func (t Target) PasskeyAtApproval() bool { return t.ApprovalPasskey == PasskeyRequired }

// ViaRunner returns the runner a target is reached through ("" for the
// gate's own dial).
func (t Target) ViaRunner() string {
	if t.Via == "" || t.Via == ViaInternal {
		return ""
	}
	return t.Via
}

// Dest is the TCP destination of a target: the host and port the gate (or
// its runner) connects to – ssh: host and port (22), http: the host and
// port (443 / 80) of base_url. ok is false for a target without one.
func (t Target) Dest() (host string, port int, ok bool) {
	switch t.Kind {
	case "ssh":
		port = t.Port
		if port == 0 {
			port = 22
		}
		return t.Host, port, t.Host != ""
	case "http":
		u, err := url.Parse(t.BaseURL)
		if err != nil || u.Hostname() == "" {
			return "", 0, false
		}
		port = 443
		if u.Scheme == "http" {
			port = 80
		}
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return "", 0, false
			}
			port = n
		}
		return u.Hostname(), port, true
	}
	return "", 0, false
}

// validateRunner checks one [runners.<name>] table.
func validateRunner(name string, r Runner) []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("runners."+name+": "+format, a...)) }
	if !reName.MatchString(name) || name == ViaInternal {
		add("invalid runner name (lower-case letters, digits and '-', at most 63 characters; %q is reserved)", ViaInternal)
	}
	if _, err := proto.ParseKey(r.PublicKey); err != nil {
		add("public_key: %v", err)
	}
	if len(r.Description) > maxFilterDescription || strings.ContainsFunc(r.Description, func(c rune) bool { return !unicode.IsPrint(c) }) {
		add("description must be a single line of at most %d printable characters", maxFilterDescription)
	}
	return errs
}
