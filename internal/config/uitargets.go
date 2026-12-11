package config

// Targets defined in the UI.
//
// Besides the targets of the configuration file, administrators may define
// targets on the settings page. Such a target is written exactly like a
// [targets.<name>] table of the file (its body, without the header) and is
// validated by the same rules, plus these:
//
//   - its name must not be one of the file's targets;
//   - no minted credentials (auth = entra-client-credentials | github-app):
//     they stay in the file;
//   - its credentials are used only where their Passbolt resources allow it
//     (CheckBinding): the resource's URI must name the target's address, its
//     username the access's user (ssh), and a trusted read (ssh-trusted,
//     http-trusted) needs a resource marked read-only. So what a target in
//     the UI can reach with a credential is decided in Passbolt, by whoever
//     stores the credential – the UI only connects names.
//
// Allowlists, rw filters and sources stay in the file; a UI target refers to
// them by name.

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// Origins of a target.
const (
	OriginConfig = ""   // the configuration file
	OriginUI     = "ui" // the settings page
)

// ReadOnlyMarker is the line in a Passbolt resource's description that
// declares its account or token unable to write (see vault.MetaOf).
const ReadOnlyMarker = "agent-gate:read-only"

// MaxTargetText bounds the TOML text of one UI target (bytes).
const MaxTargetText = 16 << 10

// ParseTargetText decodes the body of a [targets.<name>] table (TOML, without
// the header). Unknown keys are errors, like in the file. The result is not
// validated yet (WithUITargets does that, with the rest of the
// configuration).
func ParseTargetText(text string) (Target, error) {
	var t Target
	if len(text) > MaxTargetText {
		return t, fmt.Errorf("the definition is longer than %d bytes", MaxTargetText)
	}
	if strings.TrimSpace(text) == "" {
		return t, errors.New("the definition is empty")
	}
	md, err := toml.Decode(text, &t)
	if err != nil {
		return Target{}, fmt.Errorf("not valid TOML: %v", err)
	}
	if err := checkKeyCase(md); err != nil {
		return Target{}, err
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return Target{}, fmt.Errorf("unknown keys: %s", strings.Join(keys, ", "))
	}
	return t, nil
}

// checkKeyCase refuses two keys of one table that differ only in case. The
// decoder matches a key to a struct field case-insensitively, so "host" and
// "HOST" would both set the same field, and which one wins varies from one
// decoding to the next.
func checkKeyCase(md toml.MetaData) error {
	byParent := map[string][]string{}
	for _, k := range md.Keys() {
		parent := strings.Join(k[:len(k)-1], "\x00")
		last := k[len(k)-1]
		for _, other := range byParent[parent] {
			if other != last && strings.EqualFold(other, last) {
				return fmt.Errorf("keys %s and %s differ only in case", append(k[:len(k)-1:len(k)-1], other), k)
			}
		}
		byParent[parent] = append(byParent[parent], last)
	}
	return nil
}

// TargetProblem is a UI target that is not in effect because it does not
// validate against the configuration file as it is now (e.g. an allowlist it
// names was removed from the file).
type TargetProblem struct {
	Name string
	Err  error
}

// WithUITargets returns a copy of c (the configuration file, validated) with
// the UI targets added, validated as a whole. Each UI target that does not
// validate is left out and reported as a problem; the file's own targets are
// never affected. c is not changed.
func (c *Config) WithUITargets(ui map[string]Target) (*Config, []TargetProblem) {
	var problems []TargetProblem
	good := map[string]Target{}
	names := make([]string, 0, len(ui))
	for name := range ui {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, err := c.withTargets(map[string]Target{name: ui[name]}); err != nil {
			problems = append(problems, TargetProblem{name, err})
			continue
		}
		good[name] = ui[name]
	}
	n, err := c.withTargets(good)
	if err != nil { // each passed alone; together they cannot fail – but never serve an unvalidated config
		for _, name := range names {
			problems = append(problems, TargetProblem{name, err})
		}
		n, _ = c.withTargets(nil)
	}
	return n, problems
}

// CheckUITarget validates one UI target (name and definition) against c, the
// configuration file: the same checks WithUITargets applies.
func (c *Config) CheckUITarget(name string, t Target) error {
	_, err := c.withTargets(map[string]Target{name: t})
	return err
}

func (c *Config) withTargets(ui map[string]Target) (*Config, error) {
	n := *c
	n.Targets = make(map[string]Target, len(c.Targets)+len(ui))
	for name, t := range c.Targets {
		if t.Origin == OriginConfig {
			n.Targets[name] = t
		}
	}
	var errs []error
	for name, t := range ui {
		if _, dup := n.Targets[name]; dup {
			errs = append(errs, fmt.Errorf("targets.%s: the configuration file defines a target of that name", name))
			continue
		}
		t.Origin = OriginUI
		for _, err := range uiOnlyRules(t) {
			errs = append(errs, fmt.Errorf("targets.%s: %v", name, err))
		}
		n.Targets[name] = t
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return &n, nil
}

// reUIPrefix is the only ro.prefix a UI target may have: sourcing a file on
// the target under /etc (". /etc/profile.d/homeassistant.sh;"), optionally
// with its stderr discarded. A free prefix would run anything before the
// allowlisted command, with a credential that is not marked read-only; /etc
// keeps it away from files an approved put_file may have placed (no path
// segment starts with ".", so no "..").
var reUIPrefix = regexp.MustCompile(`^\. /etc(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+( 2>/dev/null)?;$`)

// uiOnlyRules are the rules a UI target obeys beyond those of the file: none
// of them may widen what a credential does beyond what its Passbolt
// resource allows (CheckBinding), nor weaken the approval of writes.
func uiOnlyRules(t Target) []error {
	var errs []error
	if t.RO.Minted() || t.RW.Minted() {
		errs = append(errs, fmt.Errorf("minted credentials (auth = %s | %s) are defined only in the configuration file", AuthEntra, AuthGitHubApp))
	}
	if t.RO != nil && t.RO.Prefix != "" && !reUIPrefix.MatchString(t.RO.Prefix) {
		errs = append(errs, fmt.Errorf("ro.prefix of a UI target can only source a file under /etc, like %q", ". /etc/profile.d/homeassistant.sh;"))
	}
	if t.TLSFingerprint != "" {
		errs = append(errs, errors.New("tls_fingerprint replaces the verification of the server's identity and is set only in the configuration file"))
	}
	if t.ApprovalPasskey != "" && t.ApprovalPasskey != PasskeyRequired {
		errs = append(errs, fmt.Errorf("approval_passkey of a UI target can only be %q (or left out, to follow [approval])", PasskeyRequired))
	}
	return errs
}

// ── credential binding ──────────────────────────────────────────────────────

// CheckBinding reports whether a credential may be used by access a of the UI
// target t (ro: a is t's ro access), given what its Passbolt resource says:
//
//   - ssh: the URI is ssh://host[:port] or host[:port] and names t's host and
//     port (default 22); the resource's username is a's user;
//   - http: the URI is a URL with the scheme, host and port of t's base_url
//     (default ports 80 / 443; the path does not matter); with
//     tls_server_name, its host is that name – the identity the server's
//     certificate is verified for – instead of base_url's host;
//   - a trusted read (ssh-trusted, http-trusted) and a read with
//     extra_routes (http-get with routes beyond GET) need readOnly – the
//     resource's description carries the read-only marker.
//
// Hosts are compared case-insensitively and literally: a name and its IP
// address are different hosts.
func CheckBinding(t Target, a *Access, ro bool, uri, username string, readOnly bool) error {
	if a == nil {
		return errors.New("no access")
	}
	uri = strings.TrimSpace(uri)
	if uri == "" {
		return errors.New("the Passbolt resource has no URI; set it to the target's address")
	}
	switch t.Kind {
	case "ssh":
		host, port, err := parseSSHURI(uri)
		if err != nil {
			return err
		}
		want := t.Port
		if want == 0 {
			want = 22
		}
		if !strings.EqualFold(host, t.Host) || port != want {
			return fmt.Errorf("the resource's URI %q names %s, the target is %s", uri, net.JoinHostPort(host, strconv.Itoa(port)), net.JoinHostPort(t.Host, strconv.Itoa(want)))
		}
		if strings.TrimSpace(username) != a.User {
			return fmt.Errorf("the resource's username %q is not the access's user %q", strings.TrimSpace(username), a.User)
		}
	case "http":
		got, err := origin(uri)
		if err != nil {
			return fmt.Errorf("the resource's URI %q: %v", uri, err)
		}
		want, err := origin(t.BaseURL)
		if err == nil && t.TLSServerName != "" {
			want, err = withHost(want, t.TLSServerName)
		}
		if err != nil {
			return fmt.Errorf("base_url: %v", err)
		}
		if got != want {
			return fmt.Errorf("the resource's URI %q names %s, the target is %s", uri, got, want)
		}
	default:
		return fmt.Errorf("unknown kind %q", t.Kind)
	}
	if ro && !readOnly {
		switch {
		case a.Mode == ModeSSHTrusted || a.Mode == ModeHTTPTrusted:
			return fmt.Errorf("a %s read needs a resource marked read-only (a line \"%s\" in its description)", a.Mode, ReadOnlyMarker)
		case len(a.ExtraRoutes) > 0:
			return fmt.Errorf("ro.extra_routes need a resource marked read-only (a line \"%s\" in its description)", ReadOnlyMarker)
		}
	}
	return nil
}

// parseSSHURI reads ssh://host[:port] (a user part is ignored – the username
// field is compared) or host[:port].
func parseSSHURI(s string) (string, int, error) {
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "ssh" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return "", 0, fmt.Errorf("the resource's URI %q is not ssh://host[:port]", s)
		}
		return u.Hostname(), portOr(u.Port(), 22), nil
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		n := portOr(p, 0)
		if h == "" || n == 0 {
			return "", 0, fmt.Errorf("the resource's URI %q is not host[:port]", s)
		}
		return h, n, nil
	}
	if strings.ContainsAny(s, "/:@ ") {
		return "", 0, fmt.Errorf("the resource's URI %q is not ssh://host[:port]", s)
	}
	return s, 22, nil
}

func portOr(p string, def int) int {
	if p == "" {
		return def
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

// withHost replaces the host of an origin (scheme://host:port).
func withHost(o, host string) (string, error) {
	u, err := url.Parse(o)
	if err != nil || host == "" {
		return "", errors.New("invalid tls_server_name")
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(host), u.Port()), nil
}

// origin is scheme://host:port of an http(s) URL, with the default port made
// explicit and the host in lower case.
func origin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("not an http(s) URL")
	}
	def := 443
	if u.Scheme == "http" {
		def = 80
	}
	port := portOr(u.Port(), def)
	if port == 0 {
		return "", errors.New("invalid port")
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), strconv.Itoa(port)), nil
}
