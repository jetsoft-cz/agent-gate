package passkey

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// MaxPendingSize bounds the pending blob returned by Begin* (and accepted by
// Finish*), in bytes. The worst case is an approval of a person with
// MaxPerPerson credentials of the maximum id length.
const MaxPendingSize = 32 << 10

const (
	kindRegister = "register"
	kindApprove  = "approve"
	kindVault    = "vault"
	kindLogin    = "login"

	pendingMagic    = "agpk1."
	pendingMACLabel = "agent-gate passkey pending v1\x00"
	approvalLabel   = "agent-gate approval v1"
	vaultLabel      = "agent-gate vault v1"
	loginLabel      = "agent-gate login v1"
)

// pendingData is the content of a pending blob.
type pendingData struct {
	Kind        string               `json:"kind"`
	ID          string               `json:"id"` // ceremony id, 32 hex digits
	OID         string               `json:"oid"`
	RequestID   string               `json:"request_id,omitempty"`
	ContentHash string               `json:"content_hash,omitempty"`
	Nonce       []byte               `json:"nonce,omitempty"` // approval: the random part of the challenge
	Expires     time.Time            `json:"expires"`
	Session     webauthn.SessionData `json:"session"` // as returned by the library, verbatim
}

// sealPending encodes p as magic || JSON || HMAC-SHA256(key, label || JSON).
//
// The MAC makes the blob tamper-evident even if a caller's session store
// were not as private as it should be; the key is random per process, so a
// blob does not survive a restart and cannot be forged without the process's
// memory. The blob is NOT encrypted (it holds nothing secret: the challenge
// is sent to the browser anyway) and the MAC does not prevent replay of the
// same blob – one-time use is the caller's job (see the package doc).
func sealPending(key []byte, p *pendingData) ([]byte, error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(pendingMagic)+len(payload)+sha256.Size)
	out = append(out, pendingMagic...)
	out = append(out, payload...)
	out = append(out, pendingMAC(key, payload)...)
	if len(out) > MaxPendingSize {
		return nil, fmt.Errorf("%w: pending ceremony state too large (%d bytes)", ErrLimit, len(out))
	}
	return out, nil
}

func pendingMAC(key, payload []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(pendingMACLabel))
	m.Write(payload)
	return m.Sum(nil)
}

// openPending checks the MAC and the kind and decodes the blob. Expiry and
// binding are checked by the caller of openPending.
func openPending(key, blob []byte, kind string) (*pendingData, error) {
	if len(blob) > MaxPendingSize || len(blob) < len(pendingMagic)+sha256.Size+2 ||
		!bytes.HasPrefix(blob, []byte(pendingMagic)) {
		return nil, fmt.Errorf("%w: pending ceremony state is malformed", ErrVerification)
	}
	payload := blob[len(pendingMagic) : len(blob)-sha256.Size]
	mac := blob[len(blob)-sha256.Size:]
	if !hmac.Equal(mac, pendingMAC(key, payload)) {
		return nil, fmt.Errorf("%w: pending ceremony state was altered or comes from another process", ErrVerification)
	}
	var p pendingData
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, fmt.Errorf("%w: pending ceremony state: %v", ErrVerification, err)
	}
	if p.Kind != kind {
		return nil, fmt.Errorf("%w: pending ceremony is a %q, not a %q ceremony", ErrVerification, p.Kind, kind)
	}
	return &p, nil
}

// newCeremonyID returns 16 random bytes in hex.
func newCeremonyID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// approvalChallenge derives the WebAuthn challenge of an approval ceremony:
//
//	SHA-256( "agent-gate approval v1" || 0x00 ||
//	         len32(nonce) || nonce || len32(oid) || oid ||
//	         len32(requestID) || requestID || len32(contentHash) || contentHash )
//
// with nonce = 32 bytes from crypto/rand, fresh for every ceremony.
//
// Why derive the challenge instead of only remembering the binding in the
// pending state: the authenticator signs clientDataJSON, which contains the
// challenge, so the assertion itself commits to (person, request id, content
// hash). An assertion obtained for request A can then not verify for request
// B even if a caller mixed up pending states (two tabs, a session that keeps
// one slot, a bug), and an audit record holding the assertion can be checked
// later against the request it claims to approve. The nonce keeps the
// challenge unpredictable and unique (SHA-256 preserves its 256 bits of
// entropy), so the library's advice against challenges derived from user
// input does not apply, and an old assertion can never match a new ceremony
// for the same request. Length prefixes make the encoding injective. The
// binding is ALSO kept in the pending state and compared (constant time) at
// finish, which gives a clear ErrBindingMismatch instead of a generic
// signature failure.
func approvalChallenge(nonce []byte, oid string, b Binding) []byte {
	return labelledChallenge(approvalLabel, nonce, oid, b)
}

// ceremonyChallenge is the challenge of an assertion ceremony of the given
// kind: an approval's (approvalChallenge) or, each with its own label, a
// vault ceremony's or a sign-in's – so an assertion made for one kind never
// verifies for another, whatever the binding says.
func ceremonyChallenge(kind string, nonce []byte, oid string, b Binding) []byte {
	switch kind {
	case kindVault:
		return labelledChallenge(vaultLabel, nonce, oid, b)
	case kindLogin:
		return labelledChallenge(loginLabel, nonce, oid, b)
	}
	return approvalChallenge(nonce, oid, b)
}

func labelledChallenge(label string, nonce []byte, oid string, b Binding) []byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write([]byte{0})
	for _, part := range [][]byte{nonce, []byte(oid), []byte(b.RequestID), []byte(b.ContentHash)} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	return h.Sum(nil)
}

// equalString compares in constant time (for equal lengths).
func equalString(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
