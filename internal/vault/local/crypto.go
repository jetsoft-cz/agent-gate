package local

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// Sizes of the key material.
const (
	// KeySize is the size of an X25519 key (public or private) and of a PRF
	// output, in bytes.
	KeySize = 32
	// maxCredentialIDLen: WebAuthn credential ids are at most 1023 bytes.
	maxCredentialIDLen = 1023
)

// Labels that separate the uses of the keys. Every ciphertext is bound to
// its purpose and to what it belongs to (a record's name, a person and
// credential) through the HPKE info or the AEAD's additional data, so a
// ciphertext moved to another place in the file does not open there.
//
// Version 2 of the file (0006) changed only the KEK: it is derived from the
// PRF output alone, without the gate key of version 1. Its label says so, so
// that a version 1 entry can never be taken for a version 2 one. Version 3
// (0006 §5.3) changed only the records: a record's binding – name, kind,
// username, URI, description, public half, who added it and when – is the
// associated data of its encryption (recordAAD, store.go), under a label of
// its own. Version 4 (the review of 0006) binds a person's wrapped key to the
// store's public key as well (personAAD), under a new label.
// The other constructions are unchanged and keep their labels.
const (
	labelRecord   = "agent-gate local v3 record\x00"
	labelStoreKey = "agent-gate local v1 store key\x00"
	labelRecovery = "agent-gate local v1 recovery\x00"
	labelPerson   = "agent-gate local v4 person key\x00"
	labelKEK      = "agent-gate local v2 kek\x00"
)

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	return b
}

// keyPair returns a new X25519 key pair as raw bytes.
func keyPair() (priv, pub []byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

// publicOf returns the public half of a raw X25519 private key.
func publicOf(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// sealTo encrypts plaintext to a raw X25519 public key: HPKE (RFC 9180) base
// mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, one shot.
// Nobody needs a secret to do it. The result is enc || ciphertext.
func sealTo(pub []byte, info string, plaintext []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	pk, err := hpke.NewDHKEMPublicKey(k)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(info), plaintext)
}

// openWith decrypts what sealTo produced for the public half of priv, with
// the same info.
func openWith(priv []byte, info string, ciphertext []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	sk, err := hpke.NewDHKEMPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(info), ciphertext)
}

// hpkeEncSize is the size of the encapsulated key of DHKEM(X25519).
const hpkeEncSize = 32

// sealWithAAD is sealTo with associated data: the same HPKE suite, one
// message of a single-use context, aad authenticated but not encrypted.
// The result is enc || ciphertext.
func sealWithAAD(pub []byte, info string, aad, plaintext []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	pk, err := hpke.NewDHKEMPublicKey(k)
	if err != nil {
		return nil, err
	}
	enc, snd, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(info))
	if err != nil {
		return nil, err
	}
	ct, err := snd.Seal(aad, plaintext)
	if err != nil {
		return nil, err
	}
	return append(enc, ct...), nil
}

// openWithAAD reverses sealWithAAD; a change of aad, info or the ciphertext
// makes it fail.
func openWithAAD(priv []byte, info string, aad, box []byte) ([]byte, error) {
	if len(box) < hpkeEncSize {
		return nil, errWrongKey
	}
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	sk, err := hpke.NewDHKEMPrivateKey(k)
	if err != nil {
		return nil, err
	}
	rcp, err := hpke.NewRecipient(box[:hpkeEncSize], sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(info))
	if err != nil {
		return nil, err
	}
	return rcp.Open(aad, box[hpkeEncSize:])
}

// kek derives the key that wraps a person's private key:
//
//	HKDF-SHA256( ikm = PRF output, salt = credential id,
//	             info = "agent-gate local v2 kek" || 0x00 || oid )
//
// The PRF output exists only while the person's authenticator answers (after
// user verification); nothing on the server takes part (0006 §5.1). The
// caller wipes the result.
func kek(prf, credentialID []byte, oid string) ([]byte, error) {
	if len(prf) != KeySize {
		return nil, fmt.Errorf("%w: the PRF output must be %d bytes", ErrInvalid, KeySize)
	}
	return hkdf.Key(sha256.New, prf, credentialID, labelKEK+oid, KeySize)
}

// personAAD binds a wrapped person key to its person, its passkey and the
// store's public key (base64url, as in the file). The last one is what makes
// the store's identity something the file alone cannot change (version 4):
// whoever can write secrets.json can put another public key and, for every
// person, another store key encrypted to their (public) person key – but the
// wrapped person keys were made by the people's passkeys for the real store
// key and no longer open, so such a file unlocks nothing and nothing new is
// sealed to the substituted key (Holder, the gate's checks at a change).
func personAAD(oid string, credentialID []byte, storePub string) []byte {
	return []byte(labelPerson + oid + "\x00" + b64(credentialID) + "\x00" + storePub)
}

func personInfo(oid string, credentialID []byte) string {
	return labelStoreKey + oid + "\x00" + b64(credentialID)
}

// wrap encrypts plaintext under key with AES-256-GCM: nonce || ciphertext.
func wrap(key, aad, plaintext []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := random(gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

// unwrap reverses wrap; any failure is errWrongKey (the caller knows which
// key it tried).
func unwrap(key, aad, box []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(box) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errWrongKey
	}
	out, err := gcm.Open(nil, box[:gcm.NonceSize()], box[gcm.NonceSize():], aad)
	if err != nil {
		return nil, errWrongKey
	}
	return out, nil
}

var errWrongKey = errors.New("the key does not open this")

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// unb64 decodes canonical unpadded base64url of 1 to max bytes.
func unb64(s, what string, max int) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > max || b64(b) != s {
		return nil, fmt.Errorf("%s must be 1-%d bytes in canonical unpadded base64url", what, max)
	}
	return b, nil
}

// Fingerprint is a short form of a public key for people to compare: the
// first 8 bytes of its SHA-256, in hex groups.
func Fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	return fmt.Sprintf("%x-%x-%x-%x", sum[0:2], sum[2:4], sum[4:6], sum[6:8])
}

// The recovery key is shown to the operator once, as text.
const recoveryPrefix = "AGENT-GATE-RECOVERY-1-"

// FormatRecoveryKey renders a recovery private key for the operator.
func FormatRecoveryKey(priv []byte) string { return recoveryPrefix + b64(priv) }

// ParseRecoveryKey reads what FormatRecoveryKey wrote. The caller wipes the
// result.
func ParseRecoveryKey(s string) ([]byte, error) {
	if len(s) <= len(recoveryPrefix) || s[:len(recoveryPrefix)] != recoveryPrefix {
		return nil, fmt.Errorf("%w: not a recovery key (it starts with %s)", ErrInvalid, recoveryPrefix)
	}
	b, err := unb64(s[len(recoveryPrefix):], "recovery key", KeySize)
	if err != nil || len(b) != KeySize {
		return nil, fmt.Errorf("%w: malformed recovery key", ErrInvalid)
	}
	return b, nil
}
