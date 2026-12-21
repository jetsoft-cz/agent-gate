package entra

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Limits of a token before any JOSE library sees it.
const (
	// maxTokenLen bounds a raw token. Entra access tokens are 1–3 KiB (more
	// with many group or role claims); the server's header limit is 16 KiB.
	maxTokenLen = 12 << 10
	// maxJOSEHeaderLen bounds the decoded protected header: typ, alg, kid,
	// x5t and a nonce are a few hundred bytes.
	maxJOSEHeaderLen = 1024
)

// keyHeaders are protected-header parameters that carry or point to key
// material, or switch on extensions. A token of the tenant never has them
// (its key is named by kid and comes from the tenant's JWKS), and parsing
// them is work done for whoever sent the token, before any signature is
// checked: an embedded "jwk" made go-jose compute on attacker-chosen numbers
// for minutes (GO-2026-6810, review 2026-12-21 A1-1).
var keyHeaders = []string{"jwk", "jku", "x5c", "x5u", "crit"}

// checkTokenShape refuses, cheaply and before any JOSE parsing, what cannot
// be a token of the tenant: not three non-empty base64url parts, too long, a
// protected header that is not a small JSON object, or one with a parameter
// of keyHeaders.
func checkTokenShape(raw string) error {
	if len(raw) > maxTokenLen {
		return fmt.Errorf("the token is longer than %d bytes", maxTokenLen)
	}
	return checkJOSEHeader(raw)
}

// checkJOSEHeader is checkTokenShape without the bound on the whole token
// (an ID token from the tenant's token endpoint may be longer).
func checkJOSEHeader(raw string) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return errors.New("not a compact JWS of three parts")
	}
	if base64.RawURLEncoding.DecodedLen(len(parts[0])) > maxJOSEHeaderLen {
		return fmt.Errorf("the protected header is longer than %d bytes", maxJOSEHeaderLen)
	}
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("the protected header is not base64url")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(hdr, &fields); err != nil {
		return errors.New("the protected header is not a JSON object")
	}
	for name := range fields {
		for _, k := range keyHeaders {
			if strings.EqualFold(name, k) {
				return fmt.Errorf("the protected header has %q", k)
			}
		}
	}
	return nil
}
