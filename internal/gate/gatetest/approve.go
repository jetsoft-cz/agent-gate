package gatetest

import (
	"context"
	"sync"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

type keys struct {
	mu   sync.Mutex
	auth map[string]*passkeytest.Authenticator
}

var approveKeys sync.Map // *gate.Gate → *keys

// Approve approves request id as p the way the UI does: approval always
// needs a passkey (0006), so p gets one registered (once per gate) and the
// ceremony is run for the request. Where the ceremony cannot begin, the
// approval is tried without a proof, so that the gate's own refusal is
// what the caller sees. The gate's passkey store must be usable
// (SetPasskeyStateDir; New sets one).
func Approve(t testing.TB, g *gate.Gate, ctx context.Context, p access.Principal, id, hash string) (<-chan struct{}, error) {
	t.Helper()
	v, _ := approveKeys.LoadOrStore(g, &keys{auth: map[string]*passkeytest.Authenticator{}})
	k := v.(*keys)
	k.mu.Lock()
	a := k.auth[p.OID]
	if a == nil && access.MaySignIn(p) {
		n := passkeytest.New(t, false)
		if opts, pend, err := g.BeginPasskeyRegistration(ctx, p); err == nil {
			if _, err := g.FinishPasskeyRegistration(ctx, p, pend, n.Register(t, opts, passkeytest.Tweak{}), "test"); err == nil {
				k.auth[p.OID], a = n, n
			}
		}
	}
	k.mu.Unlock()
	if a == nil {
		return g.ApproveWithPasskey(ctx, p, id, hash, nil)
	}
	opts, pend, err := g.BeginPasskeyApproval(ctx, p, id)
	if err != nil {
		return g.ApproveWithPasskey(ctx, p, id, hash, nil)
	}
	return g.ApproveWithPasskey(ctx, p, id, hash, &gate.PasskeyProof{Pending: pend, Response: a.Assert(t, opts, []byte(p.OID), passkeytest.Tweak{}), PRF: a.PRF(t, opts)})
}
