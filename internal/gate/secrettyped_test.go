package gate

import (
	"bytes"
	"encoding/pem"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/mint"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// A key copied from a single-line field (Passbolt's web UI) has lost its line
// breaks or has spaces instead; entered in the gate it is accepted and sealed
// as a normal PEM, so its certificate is shown and downloadable as for any
// other record.
func TestCheckTypedLostLineBreaks(t *testing.T) {
	bundle, certPEM, err := generateCert("sp", time.Now(), 1)
	if err != nil {
		t.Fatal(err)
	}
	sshKey, sshPub := generateSSH("srv")
	for _, tc := range []struct {
		kind   vault.Kind
		secret []byte
		public string
	}{
		{vault.KindKey, bundle, certPEM},
		{vault.KindSSH, sshKey, sshPub},
	} {
		for name, mangled := range map[string][]byte{
			"proper":    bytes.Clone(tc.secret),
			"crlf":      bytes.ReplaceAll(tc.secret, []byte("\n"), []byte("\r\n")),
			"no-breaks": bytes.ReplaceAll(tc.secret, []byte("\n"), nil),
			"spaces":    bytes.ReplaceAll(tc.secret, []byte("\n"), []byte(" ")),
		} {
			value, public, err := checkTyped(tc.kind, "x", mangled)
			if err != nil {
				t.Fatalf("%s %s: %v", tc.kind, name, err)
			}
			if b, _ := pem.Decode(value); b == nil {
				t.Fatalf("%s %s: the sealed value is not a readable PEM", tc.kind, name)
			}
			switch tc.kind {
			case vault.KindKey:
				if public != tc.public {
					t.Fatalf("%s %s: certificate %q", tc.kind, name, public)
				}
				if _, err := mint.CertificateExpiry(value); err != nil {
					t.Fatalf("%s %s: %v", tc.kind, name, err)
				}
			case vault.KindSSH:
				// the comment differs; the key must not
				if want := tc.public[:bytes.LastIndexByte([]byte(tc.public), ' ')]; public[:len(want)] != want {
					t.Fatalf("%s %s: public key %q", tc.kind, name, public)
				}
			}
			if name == "proper" && !bytes.Equal(value, bytes.TrimSpace(tc.secret)) {
				t.Fatalf("%s: a proper PEM was changed", tc.kind)
			}
		}
	}
}
