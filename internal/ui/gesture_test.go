package ui

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

// gestureForm runs a gesture ceremony the way ui.js does: the form's fields
// (kv) go to the begin route, the authenticator answers (with its PRF
// output), and the returned values are the form to post to the finish
// route.
func (b *browser) gestureForm(t *testing.T, a *passkeytest.Authenticator, u entratest.User, begin string, kv ...string) url.Values {
	t.Helper()
	resp, opts := b.do(t, "POST", begin, b.form(kv...), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("begin %s: %d %s", begin, resp.StatusCode, opts)
	}
	f := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	f.Set("passkey", string(a.Assert(t, []byte(opts), []byte(principalOf(u).OID), passkeytest.Tweak{})))
	f.Set("prf", a.PRF(t, []byte(opts)))
	return f
}
