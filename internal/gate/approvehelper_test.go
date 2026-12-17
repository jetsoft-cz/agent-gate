package gate

import (
	"context"
	"sync"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

// testKeys are the passkeys approveT registered for the people of one gate.
type testKeys struct {
	mu   sync.Mutex
	auth map[string]*passkeytest.Authenticator
}

var approveKeys sync.Map // *Gate → *testKeys

// approveT approves request id as p the way the UI does: approval always
// needs a passkey (0006), so p gets one registered (once per gate; a
// person who may not sign in gets none) and the ceremony is run for the
// request. Where the ceremony cannot begin, the approval is tried without
// a proof, so that the gate's own refusal (and its code) is what the test
// sees.
func approveT(t testing.TB, g *Gate, ctx context.Context, p access.Principal, id, hash string) (<-chan struct{}, error) {
	t.Helper()
	v, loaded := approveKeys.LoadOrStore(g, &testKeys{auth: map[string]*passkeytest.Authenticator{}})
	k := v.(*testKeys)
	k.mu.Lock()
	if !loaded {
		g.pk.mu.Lock()
		unset := g.pk.svc == nil && g.pk.dir == g.conf().Server.StateDir
		g.pk.mu.Unlock()
		if unset {
			g.SetPasskeyStateDir(t.TempDir())
		}
	}
	a := k.auth[p.OID]
	if a == nil && access.MaySignIn(p) {
		a = passkeytest.New(t, false)
		if opts, pend, err := g.BeginPasskeyRegistration(ctx, p); err == nil {
			if _, err := g.FinishPasskeyRegistration(ctx, p, pend, a.Register(t, opts, passkeytest.Tweak{}), "test"); err == nil {
				k.auth[p.OID] = a
			}
		}
		a = k.auth[p.OID]
	}
	k.mu.Unlock()
	if a == nil {
		return g.ApproveWithPasskey(ctx, p, id, hash, nil)
	}
	opts, pend, _, err := g.beginPasskeyApproval(p, id) // not audited: the approval below is
	if err != nil {
		return g.ApproveWithPasskey(ctx, p, id, hash, nil)
	}
	return g.ApproveWithPasskey(ctx, p, id, hash, &PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(p.OID), passkeytest.Tweak{})})
}
