package entra

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func compact(header string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30.c2ln"
}

func TestCheckTokenShape(t *testing.T) {
	ok := []string{
		compact(`{"typ":"JWT","alg":"RS256","kid":"k1","x5t":"k1"}`),
		compact(`{"typ":"JWT","alg":"RS256","kid":"k1","nonce":"n"}`),
	}
	for _, raw := range ok {
		if err := checkTokenShape(raw); err != nil {
			t.Errorf("refused %q: %v", raw, err)
		}
	}
	bad := map[string]string{
		"jwk":           compact(`{"alg":"RS256","jwk":{"kty":"RSA"}}`),
		"jwk upper":     compact(`{"alg":"RS256","JWK":{"kty":"RSA"}}`),
		"jwk escaped":   compact(`{"alg":"RS256","jw\u006b":{"kty":"RSA"}}`),
		"jku":           compact(`{"alg":"RS256","jku":"https://x"}`),
		"x5c":           compact(`{"alg":"RS256","x5c":["a"]}`),
		"x5u":           compact(`{"alg":"RS256","x5u":"https://x"}`),
		"crit":          compact(`{"alg":"RS256","crit":["b64"]}`),
		"not an object": compact(`[1]`),
		"not json":      compact(`{`),
		"two parts":     "e30.e30",
		"five parts":    "e30.e30.e30.e30.e30",
		"empty part":    "e30..c2ln",
		"not base64url": "e30=.e30.c2ln",
		"long header":   compact(`{"alg":"RS256","kid":"` + strings.Repeat("k", maxJOSEHeaderLen) + `"}`),
		"long token":    compact(`{"alg":"RS256"}`) + strings.Repeat("A", maxTokenLen),
	}
	for name, raw := range bad {
		if err := checkTokenShape(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A token with an embedded RSA key of a huge prime must be refused at once,
// without the key ever being parsed (A1-1).
func TestHostileJWKIsRefusedFast(t *testing.T) {
	p := base64.RawURLEncoding.EncodeToString(append([]byte{0xff}, make([]byte, 4095)...))
	raw := compact(`{"alg":"RS256","jwk":{"kty":"RSA","n":"AQ","e":"AQAB","d":"AQ","p":"` + p + `","q":"Aw"}}`)
	ks := newKeySet("http://127.0.0.1:1/keys", nil)
	start := time.Now()
	_, err := ks.VerifySignature(context.Background(), raw)
	if err == nil {
		t.Fatal("accepted")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("refusing took %s", d)
	}
	v := &Verifier{}
	if _, err := v.VerifyAccessToken(context.Background(), raw); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("VerifyAccessToken: %v", err)
	}
}
