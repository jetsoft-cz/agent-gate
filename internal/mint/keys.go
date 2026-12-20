package mint

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"

	"github.com/jetsoft-cz/agent-gate/internal/pemtext"
)

// minRSABits is the smallest RSA key accepted for signing.
const minRSABits = 2048

// signRS256 returns a compact JWS (RS256) over header and claims as bytes.
// The caller owns the result and wipes it after use.
func signRS256(key *rsa.PrivateKey, header, claims any) ([]byte, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding
	out := make([]byte, 0, enc.EncodedLen(len(h))+enc.EncodedLen(len(c))+enc.EncodedLen(key.Size())+2)
	out = enc.AppendEncode(out, h)
	out = append(out, '.')
	out = enc.AppendEncode(out, c)
	digest := sha256.Sum256(out)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	out = append(out, '.')
	return enc.AppendEncode(out, sig), nil
}

// keyMaterial is what a PEM secret yields.
type keyMaterial struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate // nil unless requested
}

// wipe zeroes the private key's integers (best effort: crypto/rsa may hold
// internal copies we cannot reach).
func (k *keyMaterial) wipe() {
	if k == nil || k.key == nil {
		return
	}
	zero := func(n *big.Int) {
		if n != nil {
			clear(n.Bits())
		}
	}
	zero(k.key.D)
	for _, p := range k.key.Primes {
		zero(p)
	}
	zero(k.key.Precomputed.Dp)
	zero(k.key.Precomputed.Dq)
	zero(k.key.Precomputed.Qinv)
	k.key = nil
}

// parseKeyPEM parses a PEM secret holding exactly one RSA private key (PKCS#1
// "RSA PRIVATE KEY" or PKCS#8 "PRIVATE KEY") and, if wantCert, the certificate
// for that key ("CERTIFICATE"; with several, the one whose public key matches
// is chosen). Blocks may come in any order. A secret pasted into a single-line
// vault field (Passbolt's web UI) loses its line breaks or gets spaces instead;
// when no PEM block is found, the blocks are rebuilt (pemtext) and parsed
// again. Error descriptions never contain key material. secret is not
// modified.
func parseKeyPEM(provider string, secret []byte, wantCert bool) (*keyMaterial, error) {
	km, err := parseKeyBlocks(provider, secret, wantCert)
	var e *Error
	if err == nil || !errors.As(err, &e) || e.Description != descNoBlocks {
		return km, err
	}
	fixed, ok := pemtext.Rewrap(secret)
	if !ok {
		return nil, err
	}
	defer Wipe(fixed)
	return parseKeyBlocks(provider, fixed, wantCert)
}

const descNoBlocks = "the secret contains no PEM blocks"

// parseKeyBlocks is parseKeyPEM without the rebuilding of lost line breaks.
func parseKeyBlocks(provider string, secret []byte, wantCert bool) (*keyMaterial, error) {
	bad := func(desc string) error { return newErr(ErrInvalidSecret, provider, desc) }
	var (
		km     keyMaterial
		certs  []*x509.Certificate
		blocks int
	)
	fail := func(desc string) (*keyMaterial, error) {
		km.wipe()
		return nil, bad(desc)
	}
	rest := secret
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		blocks++
		switch block.Type {
		case "RSA PRIVATE KEY", "PRIVATE KEY":
			if km.key != nil {
				Wipe(block.Bytes)
				return fail("more than one private key in the PEM secret")
			}
			var parsed any
			var err error
			if block.Type == "RSA PRIVATE KEY" {
				parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes)
			} else {
				parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
			}
			Wipe(block.Bytes)
			if err != nil {
				// The parser's message describes the structure, not the key,
				// but it is dropped anyway.
				return fail("the private key cannot be parsed (" + block.Type + ")")
			}
			rk, ok := parsed.(*rsa.PrivateKey)
			if !ok {
				return fail("the private key is not an RSA key (only RSA is supported)")
			}
			km.key = rk
		case "EC PRIVATE KEY", "OPENSSH PRIVATE KEY":
			Wipe(block.Bytes)
			return fail("the private key is not an RSA key (only RSA PKCS#1 or PKCS#8 is supported)")
		case "ENCRYPTED PRIVATE KEY":
			Wipe(block.Bytes)
			return fail("encrypted private keys are not supported")
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return fail("a certificate cannot be parsed")
			}
			certs = append(certs, c)
		default:
			Wipe(block.Bytes)
		}
	}
	if blocks == 0 {
		return fail(descNoBlocks)
	}
	if km.key == nil {
		return fail("the PEM secret contains no private key")
	}
	if km.key.N.BitLen() < minRSABits {
		return fail("the RSA key is shorter than 2048 bits")
	}
	if !wantCert {
		return &km, nil
	}
	if len(certs) == 0 {
		return fail("the PEM secret contains no certificate")
	}
	for _, c := range certs {
		if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && pub.Equal(&km.key.PublicKey) {
			km.cert = c
			return &km, nil
		}
	}
	return fail("no certificate in the PEM secret matches the private key")
}

// thumbprints returns base64url SHA-1 and SHA-256 thumbprints of a
// certificate's DER encoding (JWS "x5t" and "x5t#S256").
func thumbprints(c *x509.Certificate) (x5t, x5tS256 string) {
	s1 := sha1.Sum(c.Raw)
	s256 := sha256.Sum256(c.Raw)
	return base64.RawURLEncoding.EncodeToString(s1[:]), base64.RawURLEncoding.EncodeToString(s256[:])
}
