package mint

import (
	"bytes"
	"strings"
	"testing"
)

// A key and certificate pasted into a single-line vault field (Passbolt's web
// UI) lose their line breaks, or get spaces instead; the bundle must still be
// read, whatever the key format and the order of the blocks.
func TestParseKeyPEMLostLineBreaks(t *testing.T) {
	testKeys(t)
	mangle := map[string]func([]byte) []byte{
		"proper":    func(b []byte) []byte { return b },
		"crlf":      func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")) },
		"no-breaks": func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), nil) },
		"spaces":    func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte(" ")) },
		"double-spaces": func(b []byte) []byte {
			return bytes.ReplaceAll(b, []byte("\n"), []byte("  "))
		},
	}
	bundles := map[string][]byte{
		"pkcs1 key, cert":  join(pemPKCS1(key1), pemCert(cert1)),
		"pkcs8 key, cert":  join(pemPKCS8(key1), pemCert(cert1)),
		"cert, pkcs1 key":  join(pemCert(cert1), pemPKCS1(key1)),
		"cert, pkcs8 key":  join(pemCert(cert1), pemPKCS8(key1)),
		"other cert first": join(pemCert(cert2), pemPKCS8(key1), pemCert(cert1)),
	}
	for bn, bundle := range bundles {
		for mn, m := range mangle {
			secret := m(bytes.Clone(bundle))
			if _, err := parseKeyBlocks("entra", secret, true); (err == nil) != (mn == "proper" || mn == "crlf") {
				t.Fatalf("%s, %s: precondition – encoding/pem reads it itself: %v", bn, mn, err)
			}
			before := bytes.Clone(secret)
			km, err := parseKeyPEM("entra", secret, true)
			if err != nil {
				t.Fatalf("%s, %s: %v", bn, mn, err)
			}
			if !km.key.PublicKey.Equal(&key1.PublicKey) || km.cert == nil || !bytes.Equal(km.cert.Raw, cert1.Raw) {
				t.Fatalf("%s, %s: wrong key or certificate", bn, mn)
			}
			km.wipe()
			if !bytes.Equal(secret, before) {
				t.Fatalf("%s, %s: the secret was modified", bn, mn)
			}
		}
	}
	// a GitHub App key alone
	for mn, m := range mangle {
		km, err := parseKeyPEM("github", m(pemPKCS1(key1)), false)
		if err != nil || !km.key.PublicKey.Equal(&key1.PublicKey) {
			t.Fatalf("github key, %s: %v", mn, err)
		}
		km.wipe()
	}
}

// A rebuilt bundle is checked like any other: the errors are the same, and
// carry no key material.
func TestParseKeyPEMLostLineBreaksErrors(t *testing.T) {
	testKeys(t)
	flat := func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), nil) }
	for _, tc := range []struct {
		name   string
		secret []byte
		want   string
	}{
		{"missing cert", flat(pemPKCS1(key1)), "no certificate"},
		{"missing key", flat(pemCert(cert1)), "no private key"},
		{"mismatched", flat(join(pemPKCS8(key2), pemCert(cert1))), "matches the private key"},
		{"ec key", flat(join(pemPKCS8(ecKey), pemCert(cert1))), "not an RSA key"},
		{"begin/end differ", []byte(strings.Replace(string(flat(join(pemPKCS1(key1), pemCert(cert1)))), "END RSA PRIVATE KEY", "END PRIVATE KEY", 1)), "no PEM blocks"},
		{"truncated", flat(join(pemPKCS1(key1), pemCert(cert1)))[:500], "no PEM blocks"},
	} {
		_, err := parseKeyPEM("entra", tc.secret, true)
		wantKind(t, err, ErrInvalidSecret)
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q, want %q", tc.name, err, tc.want)
		}
		assertNoLeak(t, err, tc.secret, pemPKCS1(key1), pemPKCS8(key2))
	}
}
