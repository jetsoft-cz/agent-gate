package passkey

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxLabelLen is the maximum length of a credential label, in characters.
	MaxLabelLen = 64
	// MaxOIDLen is the maximum length of a person key, in bytes. The oid is
	// used as the WebAuthn user handle, which is limited to 64 bytes.
	MaxOIDLen = 64
	// DefaultLabel is used when a label is empty after sanitising.
	DefaultLabel = "passkey"
)

// SanitizeLabel returns the label as it will be stored: invalid UTF-8,
// control and format characters (including bidirectional overrides) removed,
// runs of white space collapsed to one space, trimmed, at most MaxLabelLen
// characters, DefaultLabel if nothing is left. The result is plain text: it is
// not HTML-escaped when stored (encoding/json escapes <, > and & in the
// file), and the renderer must escape it like any other text (html/template
// does).
func SanitizeLabel(label string) string {
	s := sanitizeText(label, MaxLabelLen)
	if s == "" {
		return DefaultLabel
	}
	return s
}

// sanitizeText is SanitizeLabel without the default.
func sanitizeText(s string, max int) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			continue
		case unicode.IsSpace(r):
			space = n > 0
			continue
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r),
			unicode.Is(unicode.Cs, r):
			continue
		}
		if space {
			if n+1 >= max {
				break
			}
			b.WriteByte(' ')
			n++
			space = false
		}
		if n >= max {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// validateOID checks a person key: 1–MaxOIDLen bytes of printable text.
func validateOID(oid string) error {
	if oid == "" || len(oid) > MaxOIDLen || !utf8.ValidString(oid) {
		return fmt.Errorf("%w: person id must be 1-%d bytes of UTF-8", ErrInvalid, MaxOIDLen)
	}
	for _, r := range oid {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return fmt.Errorf("%w: person id contains a space or non-printable character", ErrInvalid)
		}
	}
	return nil
}
