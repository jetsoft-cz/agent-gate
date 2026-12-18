package ui

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

// uiKeys are the passkeys approveForm registered, by env and person.
var uiKeys sync.Map // uiKey → *passkeytest.Authenticator

type uiKey struct {
	e   *env
	oid string
}

// approveForm prepares an approval the way the browser does it: approval
// always needs a passkey (0006), so the browser's person gets one
// registered (once per env, directly at the gate), the ceremony is begun on
// the request's page route and answered; the returned form carries the
// response. Where the ceremony cannot begin, the form has none and the
// gate's refusal is what the approval shows.
func (b *browser) approveForm(t *testing.T, id string, form url.Values) url.Values {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	p := b.session(t).p
	a := b.passkey(t)
	if a == nil {
		return form
	}
	if resp, opts := b.beginApproval(t, id); resp.StatusCode == http.StatusOK {
		form.Set("passkey", string(a.Assert(t, []byte(opts), []byte(p.OID), passkeytest.Tweak{})))
		form.Set("prf", a.PRF(t, []byte(opts)))
	}
	return form
}

// passkey registers a passkey for the browser's person directly at the gate
// (once per env) and returns it; nil where the gate refuses one.
func (b *browser) passkey(t *testing.T) *passkeytest.Authenticator {
	t.Helper()
	p := b.session(t).p
	k := uiKey{b.e, p.OID}
	if v, ok := uiKeys.Load(k); ok {
		return v.(*passkeytest.Authenticator)
	}
	a := passkeytest.New(t, false)
	ctx := context.Background()
	opts, pend, err := b.e.Gate.BeginPasskeyRegistration(ctx, p)
	if err != nil {
		return nil
	}
	if _, err := b.e.Gate.FinishPasskeyRegistration(ctx, p, pend, a.Register(t, opts, passkeytest.Tweak{}), "test"); err != nil {
		return nil
	}
	uiKeys.Store(k, a)
	return a
}

// approve approves request id in the browser (approveForm, then the post).
func (b *browser) approve(t *testing.T, id string, form url.Values) *http.Response {
	t.Helper()
	return b.action(t, "/rw/"+id+"/approve", b.approveForm(t, id, form))
}
