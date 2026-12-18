package config

// Credential binding (I5 of design §4.5, kept by 0006 for every target).
//
// A target's credentials are used only where their records in the gate's
// secret store (or its Passbolt folder) allow it (CheckBinding): the
// record's URI must name the target's address, its username the access's
// user (ssh), and reads whose guarantee rests on the account – a trusted
// read, extra routes, a free ro prefix – need a record marked read-only. So
// what a target can reach with a credential is decided by whoever stores
// the credential; the policy only connects names. Since 0006 every target
// is policy edited in the UI (with a passkey per change, sealed), and the
// binding applies to all of them alike.

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// ReadOnlyMarker is the line in a record's description that declares its
// account or token unable to write (see vault.MetaOf).
const ReadOnlyMarker = "agent-gate:read-only"

// PinMarker starts the line in a record's description that names the one
// certificate a target with tls_fingerprint may present when it gets the
// credential ("agent-gate:tls-fingerprint <sha-256 hex>", see vault.MetaOf).
const PinMarker = "agent-gate:tls-fingerprint"

// MaxTargetText bounds the TOML text of one policy item (bytes).
const MaxTargetText = 16 << 10

// ParseTargetText decodes the body of a [targets.<name>] table (TOML, without
// the header). Unknown keys are errors, like in the file. The result is not
// validated yet (Validate does that, with the rest of the policy).
func ParseTargetText(text string) (Target, error) {
	var t Target
	err := decodeItem(text, &t, false)
	return t, err
}

// decodeItem decodes the TOML body of one policy item into v, strictly:
// bounded, not empty (unless emptyOK), no unknown keys, no keys differing
// only in case.
func decodeItem(text string, v any, emptyOK bool) error {
	if len(text) > MaxTargetText {
		return fmt.Errorf("the definition is longer than %d bytes", MaxTargetText)
	}
	if strings.TrimSpace(text) == "" && !emptyOK {
		return errors.New("the definition is empty")
	}
	md, err := toml.Decode(text, v)
	if err != nil {
		return fmt.Errorf("not valid TOML: %v", err)
	}
	if err := checkKeyCase(md); err != nil {
		return err
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return fmt.Errorf("unknown keys: %s", strings.Join(keys, ", "))
	}
	return nil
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

// ── credential binding ──────────────────────────────────────────────────────

// Binding is what a credential's record says about its use. None of it is
// secret.
type Binding struct {
	URI      string // where the credential may be sent
	Username string // as which account (ssh)
	ReadOnly bool   // the record carries ReadOnlyMarker
	// Pins are the certificate fingerprints the record names (PinMarker
	// lines), normalised (NormalizePin).
	Pins []string
}

// NormalizePin is a SHA-256 fingerprint in lower-case hex without colons.
func NormalizePin(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
}

// reSafePrefix is the ro.prefix a read may have with a credential that is
// not marked read-only: sourcing a file on the target under /etc (".
// /etc/profile.d/homeassistant.sh;"), optionally with its stderr discarded.
// Any other prefix runs whatever it says before every allowlisted command,
// so it rests on the account as a trusted read does; /etc keeps it away
// from files an approved put_file may have placed (no path segment starts
// with ".", so no "..").
var reSafePrefix = regexp.MustCompile(`^\. /etc(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+( 2>/dev/null)?;$`)

// CheckBinding reports whether a credential may be used by access a of target
// t (ro: a is t's ro access), given what its record says (b):
//
//   - ssh: the URI is ssh://host[:port] or host[:port] and names t's host and
//     port (default 22); the record's username is a's user;
//   - http (static and minted credentials): the URI is a URL with the scheme,
//     host and port of t's base_url (default ports 80 / 443; the path does
//     not matter) – where every request, and every minted token, is sent;
//     with tls_server_name its host is that name, the identity the server's
//     certificate is verified for, instead of base_url's host;
//   - with tls_fingerprint, which replaces the verification of the server's
//     identity by a pinned certificate, the record must name that pin
//     (PinMarker), so whoever stored the credential also chose the
//     certificate it may be sent to;
//   - github-app: the host of api_base (default api.github.com), where the
//     App's signed token requests go, is the host the URI names;
//   - reads whose guarantee rests on the account need b.ReadOnly: a trusted
//     read (ssh-trusted, http-trusted; not a GitHub App's, whose read-only
//     token is enforced by its permission set), an http-get read with
//     extra_routes, an ssh-allowlist read with a prefix other than sourcing
//     a file under /etc.
//
// Hosts are compared case-insensitively and literally: a name and its IP
// address are different hosts.
func CheckBinding(t Target, a *Access, ro bool, b Binding) error {
	if a == nil {
		return errors.New("no access")
	}
	uri := strings.TrimSpace(b.URI)
	if uri == "" {
		return errors.New("the record has no URI; set it to the target's address")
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
			return fmt.Errorf("the record's URI %q names %s, the target is %s", uri, net.JoinHostPort(host, strconv.Itoa(port)), net.JoinHostPort(t.Host, strconv.Itoa(want)))
		}
		if strings.TrimSpace(b.Username) != a.User {
			return fmt.Errorf("the record's username %q is not the access's user %q", strings.TrimSpace(b.Username), a.User)
		}
	case "http":
		got, err := origin(uri)
		if err != nil {
			return fmt.Errorf("the record's URI %q: %v", uri, err)
		}
		want, err := origin(t.BaseURL)
		if err == nil && t.TLSServerName != "" {
			want, err = withHost(want, t.TLSServerName)
		}
		if err != nil {
			return fmt.Errorf("base_url: %v", err)
		}
		if got != want {
			return fmt.Errorf("the record's URI %q names %s, the target is %s", uri, got, want)
		}
		if t.TLSFingerprint != "" && !containsPin(b.Pins, NormalizePin(t.TLSFingerprint)) {
			return fmt.Errorf("the target pins a certificate (tls_fingerprint); the record must name the same one – a line \"%s %s\" in its description", PinMarker, NormalizePin(t.TLSFingerprint))
		}
		if a.Auth == AuthGitHubApp {
			api := a.APIBase
			if api == "" {
				api = "https://api.github.com"
			}
			au, err := url.Parse(api)
			gu, _ := url.Parse(got)
			if err != nil || gu == nil || !strings.EqualFold(au.Hostname(), gu.Hostname()) {
				return fmt.Errorf("the App's token requests go to %s; the record's URI %q names another host", api, uri)
			}
		}
	default:
		return fmt.Errorf("unknown kind %q", t.Kind)
	}
	if ro && !b.ReadOnly {
		switch {
		case (a.Mode == ModeSSHTrusted || a.Mode == ModeHTTPTrusted) && a.Auth != AuthGitHubApp:
			return fmt.Errorf("a %s read needs a record marked read-only (a line \"%s\" in its description)", a.Mode, ReadOnlyMarker)
		case len(a.ExtraRoutes) > 0:
			return fmt.Errorf("ro.extra_routes need a record marked read-only (a line \"%s\" in its description)", ReadOnlyMarker)
		case a.Prefix != "" && !reSafePrefix.MatchString(a.Prefix):
			return fmt.Errorf("ro.prefix other than sourcing a file under /etc (like %q) needs a record marked read-only (a line \"%s\" in its description)", ". /etc/profile.d/homeassistant.sh;", ReadOnlyMarker)
		}
	}
	return nil
}

func containsPin(pins []string, want string) bool {
	for _, p := range pins {
		if p == want {
			return true
		}
	}
	return false
}

// parseSSHURI reads ssh://host[:port] (a user part is ignored – the username
// field is compared) or host[:port].
func parseSSHURI(s string) (string, int, error) {
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "ssh" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return "", 0, fmt.Errorf("the record's URI %q is not ssh://host[:port]", s)
		}
		return u.Hostname(), portOr(u.Port(), 22), nil
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		n := portOr(p, 0)
		if h == "" || n == 0 {
			return "", 0, fmt.Errorf("the record's URI %q is not host[:port]", s)
		}
		return h, n, nil
	}
	if strings.ContainsAny(s, "/:@ ") {
		return "", 0, fmt.Errorf("the record's URI %q is not ssh://host[:port]", s)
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
