package gate

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"

	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// vaultGet asks the vault for name as p would through any target that uses
// it (since 0007 the vault serves a credential only for a target of the
// person's need set). Tests that look into the vault use it; ErrNotLoaded
// when no target of the configuration uses the credential.
func (g *Gate) vaultGet(oid string, kind vault.Kind, name string) ([]byte, vault.Meta, error) {
	err := error(vault.ErrNotLoaded)
	cfg := g.conf()
	for _, tn := range sortedKeys(cfg.Targets) {
		t := cfg.Targets[tn]
		for _, side := range []int{0, 1} {
			a := t.RO
			if side == 1 {
				a = t.RW
			}
			if a == nil {
				continue
			}
			if k, n := credentialName(t, a); k != kind || n != name {
				continue
			}
			var b []byte
			var m vault.Meta
			if b, m, err = g.vault.GetWithMeta(oid, tn, time.Hour, kind, name); err == nil {
				return b, m, nil
			}
		}
	}
	return nil, vault.Meta{}, err
}

func (g *Gate) vaultValue(oid string, kind vault.Kind, name string) ([]byte, error) {
	b, _, err := g.vaultGet(oid, kind, name)
	return b, err
}

// openRecord opens one record of the store with a gesture of root's passkey
// – the way an approval loads a write key (0007 §3.3) – for tests that look
// at a record no target uses (an unlock no longer opens such a record).
func (e *polEnv) openRecord(t *testing.T, name string) (vault.Resource, bool) {
	t.Helper()
	ctx := context.Background()
	b := actionBinding("test-open", name)
	opts, pend, err := e.g.beginHolder(root, b)
	if err != nil {
		t.Fatal(err)
	}
	proof := &PasskeyProof{Pending: pend, Response: e.rootKey.Assert(t, opts, []byte(root.OID), passkeytest.Tweak{}), PRF: e.rootKey.PRF(t, opts)}
	_, recs, _, err := e.g.verifyHolderOpen(ctx, root, b, "", "", proof, func(n string) bool { return n == name })
	if err != nil {
		t.Fatal(err)
	}
	r, ok := recs[name]
	return r, ok
}

// httpTarget adds an http target that reads with credential cred, read by
// the role of root.
func (e *polEnv) httpTarget(t *testing.T, name, base, cred string) {
	t.Helper()
	e.must(t, name, e.item(t, config.KindTarget, name, fmt.Sprintf("kind = \"http\"\nbase_url = %q\nallow_plain_http = true\nro = { mode = \"http-get\", credential = %q, auth = \"bearer\" }\n", base, cred)))
	e.must(t, "assign "+name, func() (*PolicyChange, error) {
		return e.g.PrepareAssignment(context.Background(), root, adminAddr, "agent-gate-scope-ops", name, access.Grant{Right: access.RO}, access.Grant{})
	})
}
