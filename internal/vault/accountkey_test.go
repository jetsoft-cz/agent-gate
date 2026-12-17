package vault

import (
	"strings"
	"testing"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

func TestNewAccountKey(t *testing.T) {
	const pass = "correct horse battery staple"
	pgp := crypto.PGP()
	key, err := pgp.KeyGeneration().AddUserId("gate", "gate@example.com").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	locked, err := pgp.LockKey(key, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	armor := func(k *crypto.Key) string {
		s, err := k.Armor()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	pub, err := key.GetArmoredPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key, pass, want string
	}{
		{"", pass, "both needed"},
		{armor(locked), "", "both needed"},
		{"not a key", pass, "not an armored OpenPGP key"},
		{pub, pass, "public key"},
		{armor(key), pass, "not protected by a passphrase"},
		{armor(locked), "wrong", "does not open the key"},
	} {
		if _, _, err := NewAccountKey([]byte(c.key), []byte(c.pass)); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), pass) {
			t.Errorf("%q: %v", c.want, err)
		}
	}
	value, fp, err := NewAccountKey([]byte(armor(locked)), []byte(pass))
	if err != nil || fp != key.GetFingerprint() {
		t.Fatalf("%q %v", fp, err)
	}
	k, err := ParseAccountKey(value)
	if err != nil || k.Passphrase != pass || k.PrivateKey != armor(locked) {
		t.Fatalf("value: %v", err)
	}
}
