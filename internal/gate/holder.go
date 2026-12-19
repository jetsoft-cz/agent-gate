package gate

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// ── a gesture with a passkey that holds the store ───────────────────────────
//
// Every gesture that changes something that matters – a policy change, a
// secret change, approving a write, removing people or passkeys – is made
// with a passkey that HOLDS the gate's secret store, and the gate checks that
// cryptographically, not by what a file says: the ceremony also evaluates the
// passkey's PRF (as an unlock does), and the gate opens the store key S
// through that passkey's grant (local.Store.Holder). Only a passkey that was
// granted S by somebody who had it can do that.
//
// Why: passkeys.json and secrets.json are integrity-relevant files outside
// the policy seal. Somebody who can write the state directory can register a
// passkey of their own for an administrator's oid in passkeys.json (and an
// entry for it in secrets.json); with an agent driving that administrator's
// signed-in browser they could then answer an ordinary assertion themselves
// and confirm a policy change or approve a write – I4′ and I3 would rest on
// the files. A planted passkey has no grant that opens S, so here it fails.
//
// Where a seal key is held (somebody is activated), the S opened here must
// also be the one in effect: a store substituted in the file (another key
// with every grant re-encrypted) is refused even before personAAD's binding
// would catch it at the next unlock.
//
// A gate without its store (tests only: every gate that serves has one) uses
// the plain assertion of a registered passkey.

// beginHolder starts a ceremony bound to b offering only p's passkeys that
// hold the store, with the PRF of the store's salt.
func (g *Gate) beginHolder(p access.Principal, b passkey.Binding) (options, pending []byte, err error) {
	if g.lv == nil {
		svc, err := g.passkeyService()
		if err != nil {
			return nil, nil, errPasskeyUnavailable(err)
		}
		options, pending, err = svc.BeginApproval(p.OID, b)
		if err != nil {
			return nil, nil, g.passkeyError(err)
		}
		return options, pending, nil
	}
	info, err := g.lv.store.Info()
	if err != nil {
		return nil, nil, g.vaultError(err)
	}
	only := holderCreds(info, p.OID)
	if len(only) == 0 {
		return nil, nil, errNotHolderGesture()
	}
	return g.beginVault(p, b, info.PRFSalt, only)
}

func errNotHolderGesture() *Error {
	return errf(CodePasskeyRequired, "this needs a passkey of yours that holds the secret store – enrol one and have it granted first (My passkeys)")
}

// verifyHolder verifies the material of a ceremony begun by beginHolder for
// b as p (one use; the assertion; the PRF output opens the store key through
// the answering passkey's grant; that key is the one in effect, if one is
// held). It returns the passkey's use and the store's public key (base64url;
// "" for a gate without its store).
func (g *Gate) verifyHolder(ctx context.Context, p access.Principal, b passkey.Binding, target, request string, proof *PasskeyProof) (passkey.CredentialUse, string, error) {
	if g.lv == nil {
		use, err := g.verifyCeremony(ctx, p, b, target, request, proof)
		return use, "", err
	}
	use, storePub, _, _, err := g.verifyHolderWith(ctx, p, b, target, request, proof, nil)
	return use, storePub, err
}

// verifyHolderOpen is verifyHolder that also decrypts the records want names
// (0007 §3.3) – only after the store key proved to be the one in effect. The
// caller wipes the values. It needs the gate's store.
func (g *Gate) verifyHolderOpen(ctx context.Context, p access.Principal, b passkey.Binding, target, request string, proof *PasskeyProof, want func(string) bool) (passkey.CredentialUse, map[string]vault.Resource, []local.BrokenRecord, error) {
	use, _, recs, broken, err := g.verifyHolderWith(ctx, p, b, target, request, proof, want)
	return use, recs, broken, err
}

func (g *Gate) verifyHolderWith(ctx context.Context, p access.Principal, b passkey.Binding, target, request string, proof *PasskeyProof, want func(string) bool) (passkey.CredentialUse, string, map[string]vault.Resource, []local.BrokenRecord, error) {
	if proof == nil || len(proof.Pending) == 0 || len(proof.Response) == 0 {
		return passkey.CredentialUse{}, "", nil, nil, errPasskeyMissing()
	}
	use, credentialID, prf, err := g.verifyVault(ctx, p, b, &VaultProof{Pending: proof.Pending, Response: proof.Response, PRF: proof.PRF, target: target, request: request})
	if err != nil {
		return use, "", nil, nil, err
	}
	defer vault.Wipe(prf)
	// The store key the gesture opened must be the one in effect, if one is
	// held – checked before any record is decrypted.
	var mismatch error
	storePub, sealKey, recs, broken, err := g.lv.store.HolderOpen(ctx, p.OID, credentialID, prf, func(sealKey []byte) (func(string) bool, error) {
		_ = g.pol.withKey(func(held []byte) error {
			if held != nil && !hmac.Equal(held, sealKey) {
				mismatch = errors.New("the store key opened by the passkey is not the one in effect")
			}
			return nil
		})
		if mismatch != nil {
			return nil, mismatch
		}
		return want, nil
	})
	vault.Wipe(sealKey)
	if mismatch != nil {
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "vault_substituted", Message: "a passkey gesture opened a secret store whose key is not the one in effect since the last unlock – secrets.json was changed outside the gate; nothing was done"})
		return use, "", nil, nil, &Error{Code: CodeUnavailable, err: mismatch, Msg: "the secret store on disk is not the one in effect – it was changed outside the gate; nothing was done (the operator must look at it)"}
	}
	if err != nil {
		ge := g.vaultError(err)
		return use, "", nil, nil, &Error{Code: CodePasskeyFailed, err: err, Msg: "this passkey does not open the secret store: " + ge.Msg}
	}
	return use, storePub, recs, broken, nil
}

// actionBinding binds a gesture to an administrative action and what it
// acts on: the request id names the action, the content hash is SHA-256
// over the length-prefixed fields.
func actionBinding(action string, fields ...string) passkey.Binding {
	h := sha256.New()
	for _, f := range append([]string{"agent-gate action v1", action}, fields...) {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f))))
		h.Write([]byte(f))
	}
	return passkey.Binding{RequestID: "action:" + action, ContentHash: hex.EncodeToString(h.Sum(nil))}
}
