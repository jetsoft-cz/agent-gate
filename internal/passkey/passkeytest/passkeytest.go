// Package passkeytest is a minimal software WebAuthn authenticator for tests
// of internal/passkey and the layers built on it (gate, UI): an ES256 key,
// "none" attestation, authenticator data and clientDataJSON built by hand, so
// the ceremonies run end to end without a browser. CBOR encoding uses the
// WebAuthn library's own wrapper around the CBOR package it depends on.
//
// It is test support only: it imports "testing" and is never linked into the
// gate binary (cmd/agent-gate has a test asserting that).
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Authenticator flags.
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	FlagAT = 0x40
)

// Authenticator is one software passkey.
type Authenticator struct {
	Key      *ecdsa.PrivateKey
	CredID   []byte
	AAGUID   []byte
	Counting bool   // the authenticator increments a signature counter
	Counter  uint32 // current counter
	Backup   bool   // BE and BS set (a synced passkey)
	// Origin is the origin the "browser" reports in clientDataJSON
	// (default: "https://" + the RP ID from the options).
	Origin string
	// PRFKey is the credential's secret of the PRF extension (hmac-secret).
	PRFKey []byte
}

// PRF evaluates the PRF extension the way an authenticator does for the
// options of a vault ceremony: HMAC-SHA256 over the salt in
// extensions.prf.eval.first with the credential's own secret. It returns the
// output as the browser hands it on (base64url), "" if the options ask for no
// PRF.
func (a *Authenticator) PRF(t testing.TB, optionsJSON []byte) string {
	t.Helper()
	var o struct {
		PublicKey struct {
			Extensions struct {
				PRF struct {
					Eval struct {
						First string `json:"first"`
					} `json:"eval"`
				} `json:"prf"`
			} `json:"extensions"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		t.Fatalf("options: %v\n%s", err, optionsJSON)
	}
	if o.PublicKey.Extensions.PRF.Eval.First == "" {
		return ""
	}
	salt, err := base64.RawURLEncoding.DecodeString(o.PublicKey.Extensions.PRF.Eval.First)
	if err != nil {
		t.Fatalf("prf salt: %v", err)
	}
	m := hmac.New(sha256.New, a.PRFKey)
	m.Write(salt)
	return B64(m.Sum(nil))
}

// New returns a fresh authenticator with a random key and credential id.
func New(t testing.TB, counting bool) *Authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	aaguid := make([]byte, 16)
	rand.Read(aaguid)
	prf := make([]byte, 32)
	rand.Read(prf)
	return &Authenticator{Key: key, CredID: id, AAGUID: aaguid, Counting: counting, PRFKey: prf}
}

// Tweak changes one aspect of a generated response; the zero value changes
// nothing.
type Tweak struct {
	Origin       string // clientData origin
	RPID         string // rpIdHash input
	Flags        int    // authenticator flags (without AT); 0 = UP|UV
	Challenge    string // clientData challenge override (base64url)
	SignOther    bool   // sign over a different clientDataJSON
	Counter      *uint32
	ResponseType string // clientData type override
}

func (tw Tweak) flagByte(a *Authenticator) byte {
	f := byte(FlagUP | FlagUV)
	if tw.Flags != 0 {
		f = byte(tw.Flags)
	}
	if a.Backup {
		f |= FlagBE | FlagBS
	}
	return f
}

// Options is the part of the options JSON the authenticator reads.
type Options struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		RPID string `json:"rpId"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		AllowCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
	} `json:"publicKey"`
}

// ParseOptions decodes options JSON from Begin*.
func ParseOptions(t testing.TB, optionsJSON []byte) Options {
	t.Helper()
	var o Options
	if err := json.Unmarshal(optionsJSON, &o); err != nil {
		t.Fatalf("options: %v\n%s", err, optionsJSON)
	}
	return o
}

// B64 is base64url without padding.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

func (a *Authenticator) authData(rpID string, flags byte, counter uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], counter)
	out = append(out, c[:]...)
	return append(out, attested...)
}

func (a *Authenticator) nextCounter(tw Tweak) uint32 {
	if tw.Counter != nil {
		return *tw.Counter
	}
	if a.Counting {
		a.Counter++
	}
	return a.Counter
}

func (a *Authenticator) coseKey(t testing.TB) []byte {
	t.Helper()
	pub, err := a.Key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	k, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        pub[1:33],
		YCoord:        pub[33:65],
	})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (a *Authenticator) origin(rpID string, tw Tweak) string {
	switch {
	case tw.Origin != "":
		return tw.Origin
	case a.Origin != "":
		return a.Origin
	}
	return "https://" + rpID
}

// Register answers BeginRegistration options.
func (a *Authenticator) Register(t testing.TB, optionsJSON []byte, tw Tweak) []byte {
	t.Helper()
	o := ParseOptions(t, optionsJSON)
	rpID, chal, typ := o.PublicKey.RP.ID, o.PublicKey.Challenge, "webauthn.create"
	origin := a.origin(rpID, tw)
	if tw.RPID != "" {
		rpID = tw.RPID
	}
	if tw.Challenge != "" {
		chal = tw.Challenge
	}
	if tw.ResponseType != "" {
		typ = tw.ResponseType
	}
	cd := clientData(typ, chal, origin)
	attested := append([]byte{}, a.AAGUID...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(a.CredID)))
	attested = append(attested, l[:]...)
	attested = append(attested, a.CredID...)
	attested = append(attested, a.coseKey(t)...)
	ad := a.authData(rpID, tw.flagByte(a)|FlagAT, a.nextCounter(tw), attested)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := json.Marshal(map[string]any{
		"id": B64(a.CredID), "rawId": B64(a.CredID), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    B64(cd),
			"attestationObject": B64(att),
			"transports":        []string{"internal", "hybrid", "carrier-pigeon"},
		},
	})
	return resp
}

// Assert answers BeginApproval options. userHandle may be nil.
func (a *Authenticator) Assert(t testing.TB, optionsJSON []byte, userHandle []byte, tw Tweak) []byte {
	t.Helper()
	o := ParseOptions(t, optionsJSON)
	rpID, chal, typ := o.PublicKey.RPID, o.PublicKey.Challenge, "webauthn.get"
	origin := a.origin(rpID, tw)
	if tw.RPID != "" {
		rpID = tw.RPID
	}
	if tw.Challenge != "" {
		chal = tw.Challenge
	}
	if tw.ResponseType != "" {
		typ = tw.ResponseType
	}
	cd := clientData(typ, chal, origin)
	ad := a.authData(rpID, tw.flagByte(a), a.nextCounter(tw), nil)
	signed := cd
	if tw.SignOther {
		signed = clientData(typ, B64(make([]byte, 32)), origin)
	}
	h := sha256.Sum256(signed)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.Key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	r := map[string]any{
		"clientDataJSON":    B64(cd),
		"authenticatorData": B64(ad),
		"signature":         B64(sig),
	}
	if userHandle != nil {
		r["userHandle"] = B64(userHandle)
	}
	resp, _ := json.Marshal(map[string]any{
		"id": B64(a.CredID), "rawId": B64(a.CredID), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               r,
	})
	return resp
}
