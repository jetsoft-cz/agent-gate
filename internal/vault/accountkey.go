package vault

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
)

// NewAccountKey checks a Passbolt account key before it goes into the store
// (the settings page, 0006 §5.5): armored must be an armored OpenPGP private
// key protected by a passphrase, and passphrase must open it. The check is
// offline; nothing is sent anywhere. It returns the record's value
// (AccountKey as JSON), which the caller wipes, and the key's fingerprint
// (not secret). Errors never contain key material. armored and passphrase are
// not modified; the caller wipes them.
func NewAccountKey(armored, passphrase []byte) (value []byte, fingerprint string, err error) {
	if len(armored) == 0 || len(passphrase) == 0 {
		return nil, "", errors.New("the armored private key and its passphrase are both needed")
	}
	key, err := crypto.NewKeyFromArmored(string(armored))
	switch {
	case err != nil:
		return nil, "", errors.New("this is not an armored OpenPGP key")
	case !key.IsPrivate():
		return nil, "", errors.New("this is a public key – the Passbolt account's private key is needed")
	}
	defer key.ClearPrivateParams()
	if locked, err := key.IsLocked(); err != nil || !locked {
		return nil, "", errors.New("the key is not protected by a passphrase – export the Passbolt account key as Passbolt gives it (with its passphrase)")
	}
	unlocked, err := key.Unlock(passphrase)
	if err != nil {
		return nil, "", errors.New("the passphrase does not open the key")
	}
	unlocked.ClearPrivateParams()
	value, err = json.Marshal(AccountKey{PrivateKey: string(armored), Passphrase: string(passphrase)})
	if err != nil {
		return nil, "", err
	}
	if _, err := ParseAccountKey(value); err != nil {
		Wipe(value)
		return nil, "", fmt.Errorf("the key cannot be used: %w", err)
	}
	return value, key.GetFingerprint(), nil
}
