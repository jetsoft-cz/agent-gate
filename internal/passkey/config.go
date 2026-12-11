package passkey

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Config describes the relying party (the gate) towards authenticators.
type Config struct {
	// RPID is the host of the gate's public URL, without a port, e.g.
	// "gate.example.com". It must equal the host of RPOrigin. Credentials are
	// scoped to it: changing it makes every registered passkey unusable.
	RPID string
	// RPOrigin is exactly the public base URL the browser shows, e.g.
	// "https://gate.example.com" or "https://gate.example.com:8443" – https,
	// no path, no default port.
	RPOrigin string
	// RPName is shown by some authenticators ("agent-gate"); at most 64
	// characters, no control characters.
	RPName string
}

// Validate checks the configuration. Only https origins with a DNS host name
// are accepted (no IP addresses: WebAuthn does not allow them as RP ID), and
// RPID must be exactly the origin's host – a registrable parent domain would
// be legal WebAuthn but would let every sibling host use the same passkeys.
func (c Config) Validate() error {
	if c.RPOrigin == "" {
		return fmt.Errorf("%w: passkey RP origin is empty", ErrInvalid)
	}
	u, err := url.Parse(c.RPOrigin)
	if err != nil {
		return fmt.Errorf("%w: passkey RP origin: %v", ErrInvalid, err)
	}
	switch {
	case u.Scheme != "https":
		return fmt.Errorf("%w: passkey RP origin %q must use https", ErrInvalid, c.RPOrigin)
	case u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.ForceQuery:
		return fmt.Errorf("%w: passkey RP origin %q must be scheme://host[:port] only", ErrInvalid, c.RPOrigin)
	case u.Hostname() == "":
		return fmt.Errorf("%w: passkey RP origin %q has no host", ErrInvalid, c.RPOrigin)
	case u.Port() == "443" || strings.HasSuffix(u.Host, ":"):
		return fmt.Errorf("%w: passkey RP origin %q: omit the default port (browsers send the origin without it)", ErrInvalid, c.RPOrigin)
	case net.ParseIP(u.Hostname()) != nil:
		return fmt.Errorf("%w: passkey RP origin %q: an IP address cannot be a WebAuthn RP ID", ErrInvalid, c.RPOrigin)
	case u.Hostname() != strings.ToLower(u.Hostname()):
		return fmt.Errorf("%w: passkey RP origin %q: write the host in lower case", ErrInvalid, c.RPOrigin)
	}
	if c.RPID != u.Hostname() {
		return fmt.Errorf("%w: passkey RP ID %q must equal the host of the RP origin (%q)", ErrInvalid, c.RPID, u.Hostname())
	}
	if c.RPName == "" || utf8.RuneCountInString(c.RPName) > 64 || sanitizeText(c.RPName, 64) != c.RPName {
		return fmt.Errorf("%w: passkey RP name must be 1-64 printable characters", ErrInvalid)
	}
	return nil
}
