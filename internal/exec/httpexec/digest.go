package httpexec

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"strings"
)

// HTTP Digest access authentication (RFC 7616, also the older RFC 2617 /
// RFC 2069 forms many devices still speak – IP cameras, NVRs, printers).
//
// The gate sends the request without credentials, reads the Digest challenge
// of the 401 answer and sends the request once more with the answer to it.
// The password itself never goes over the wire. Supported: algorithms MD5,
// MD5-sess, SHA-256, SHA-256-sess; qop "auth" or no qop. Not supported (the
// request fails with a clear error): qop "auth-int" only, userhash, SHA-512-256.

type digestChallenge struct {
	realm, nonce, opaque, algorithm string
	qop                             bool // the server offers qop="auth"
}

// parseAuthParams splits the parameters of one challenge: name=token or
// name="quoted string" (with \-escapes), separated by commas.
func parseAuthParams(s string) map[string]string {
	out := map[string]string{}
	for {
		s = strings.TrimLeft(s, " \t,")
		if s == "" {
			return out
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			return out
		}
		name := strings.ToLower(strings.TrimSpace(s[:eq]))
		s = strings.TrimLeft(s[eq+1:], " \t")
		var val strings.Builder
		if strings.HasPrefix(s, `"`) {
			i := 1
			for ; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				val.WriteByte(s[i])
			}
			s = s[min(i+1, len(s)):]
		} else {
			end := strings.IndexByte(s, ',')
			if end < 0 {
				end = len(s)
			}
			val.WriteString(strings.TrimSpace(s[:end]))
			s = s[end:]
		}
		out[name] = val.String()
	}
}

// digestChallenges returns the Digest challenges of a response. Each
// WWW-Authenticate line is taken as one challenge (servers that offer several
// schemes send one line each).
func digestChallenges(h http.Header) []digestChallenge {
	var out []digestChallenge
	for _, line := range h.Values("Www-Authenticate") {
		scheme, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		if !strings.EqualFold(scheme, "Digest") {
			continue
		}
		p := parseAuthParams(rest)
		c := digestChallenge{realm: p["realm"], nonce: p["nonce"], opaque: p["opaque"], algorithm: p["algorithm"]}
		if c.algorithm == "" {
			c.algorithm = "MD5"
		}
		for _, q := range strings.Split(p["qop"], ",") {
			if strings.EqualFold(strings.TrimSpace(q), "auth") {
				c.qop = true
			}
		}
		if p["qop"] != "" && !c.qop {
			continue // auth-int only
		}
		if strings.EqualFold(p["userhash"], "true") || c.nonce == "" || digestHash(c.algorithm) == nil {
			continue
		}
		out = append(out, c)
	}
	return out
}

// digestHash returns the hash of an algorithm name, nil when unsupported.
func digestHash(alg string) func() hash.Hash {
	switch strings.ToUpper(strings.TrimSuffix(strings.ToUpper(alg), "-SESS")) {
	case "MD5":
		return md5.New
	case "SHA-256":
		return sha256.New
	}
	return nil
}

// pickDigest prefers SHA-256 over MD5 when the server offers both.
func pickDigest(cs []digestChallenge) (digestChallenge, bool) {
	if len(cs) == 0 {
		return digestChallenge{}, false
	}
	best := cs[0]
	for _, c := range cs[1:] {
		if strings.HasPrefix(strings.ToUpper(c.algorithm), "SHA-256") && !strings.HasPrefix(strings.ToUpper(best.algorithm), "SHA-256") {
			best = c
		}
	}
	return best, true
}

// randomCnonce is replaced in tests.
var randomCnonce = func() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// digestAuthorization computes the Authorization header answering c for
// method and uri (the request-target, path and query) with "user:password".
func digestAuthorization(c digestChallenge, method, uri string, secret []byte) (string, error) {
	user, pass, ok := bytes.Cut(secret, []byte(":"))
	if !ok {
		return "", errors.New(`digest auth credential must be "user:password"`)
	}
	if strings.ContainsAny(string(user), "\"\\\r\n") {
		return "", errors.New("digest auth user name must not contain quotes, backslashes or line breaks")
	}
	newHash := digestHash(c.algorithm)
	if newHash == nil {
		return "", fmt.Errorf("digest algorithm %q is not supported", c.algorithm)
	}
	h := func(parts ...string) string {
		x := newHash()
		x.Write([]byte(strings.Join(parts, ":")))
		return hex.EncodeToString(x.Sum(nil))
	}
	cnonce, err := randomCnonce()
	if err != nil {
		return "", err
	}
	const nc = "00000001"
	ha1 := h(string(user), c.realm, string(pass))
	if strings.HasSuffix(strings.ToUpper(c.algorithm), "-SESS") {
		ha1 = h(ha1, c.nonce, cnonce)
	}
	ha2 := h(method, uri)
	var resp string
	if c.qop {
		resp = h(ha1, c.nonce, nc, cnonce, "auth", ha2)
	} else {
		resp = h(ha1, c.nonce, ha2)
	}
	q := func(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }
	parts := []string{
		"username=" + q(string(user)),
		"realm=" + q(c.realm),
		"nonce=" + q(c.nonce),
		"uri=" + q(uri),
		"algorithm=" + c.algorithm,
		"response=" + q(resp),
	}
	if c.qop {
		parts = append(parts, "qop=auth", "nc="+nc, "cnonce="+q(cnonce))
	}
	if c.opaque != "" {
		parts = append(parts, "opaque="+q(c.opaque))
	}
	return "Digest " + strings.Join(parts, ", "), nil
}
