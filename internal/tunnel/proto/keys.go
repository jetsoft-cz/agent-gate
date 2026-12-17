// Package proto is the wire protocol between the gate and its runners
// (0006 §7): the key formats, the runner id, the messages of the control and
// stream connections and the exact byte strings that are signed. It holds no
// state and does no I/O beyond encoding; the gate side is internal/tunnel,
// the runner side internal/runner.
package proto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// KeyPrefix starts the text form of every public key of the protocol – a
// runner's and the gate's identity key: "ed25519:<base64 of 32 bytes>".
const KeyPrefix = "ed25519:"

// FormatKey is the text form of an Ed25519 public key.
func FormatKey(pub ed25519.PublicKey) string {
	return KeyPrefix + base64.StdEncoding.EncodeToString(pub)
}

// ParseKey reads the text form of an Ed25519 public key (surrounding blanks
// are ignored).
func ParseKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	rest, ok := strings.CutPrefix(s, KeyPrefix)
	if !ok {
		return nil, fmt.Errorf("a key must look like %q", KeyPrefix+"AAAA…")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(rest)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("the key is not 32 bytes of base64 after \"ed25519:\"")
	}
	return ed25519.PublicKey(b), nil
}

// RunnerID is a runner's id: the first 16 hex characters of the SHA-256 of
// its public key (the runner prints it; the administrator compares it before
// approving).
func RunnerID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ValidRunnerID reports whether s has the form of a runner id.
func ValidRunnerID(s string) bool {
	if len(s) != 16 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// KeyFingerprint is a short form of a key for logs and pages: the runner id
// construction applied to any key.
func KeyFingerprint(pub ed25519.PublicKey) string { return RunnerID(pub) }
