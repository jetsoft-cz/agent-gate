package gate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// A record from the secret source (Passbolt here) whose description has no
// agent-gate: lines serves a trusted read, extra routes and a pinned target:
// the sealed policy decides those, the record only names the address and
// the user (0006 §12.7). A record naming another address is still refused
// (credential_binding) with the generic error.
func TestCredentialBindingWithoutMarkers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	e := newEnv(t, srv.URL)
	rec := &memAudit{}
	e.g.Audit = rec
	e.src.mu.Lock()
	e.src.meta = map[string]vault.Resource{
		"token:cam": {Username: "viewer", URI: srv.URL, Description: "camera viewer"},
		"token:api": {URI: srv.URL + "/somewhere"},
	}
	e.src.mu.Unlock()
	activate(t, e.g, alice)
	ctx := context.Background()

	if _, err := e.g.ROHTTP(ctx, alice, "api-trusted", httpexec.Request{Method: "GET", Path: "/"}); err != nil {
		t.Fatalf("trusted read, record without the read-only line: %v", err)
	}
	if _, err := e.g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "POST", Path: "/api/template"}); err != nil {
		t.Fatalf("extra route, record without the read-only line: %v", err)
	}

	e.src.mu.Lock()
	e.src.meta["token:cam"] = vault.Resource{Username: "viewer", URI: "http://elsewhere.test", Description: vault.ReadOnlyMarker}
	e.src.mu.Unlock()
	e.g.Lock(ctx, alice)
	activate(t, e.g, alice)
	_, err := e.g.ROHTTP(ctx, alice, "api-trusted", httpexec.Request{Method: "GET", Path: "/"})
	if code(err) != CodeTarget || !strings.Contains(err.Error(), "credential for this target is not available") {
		t.Fatalf("record of another address: %v", err)
	}
	var seen bool
	for _, ev := range rec.all() {
		if ev.Type == audit.TypeError && ev.Code == "credential_binding" && strings.Contains(ev.Message, "elsewhere.test") {
			seen = true
		}
	}
	if !seen {
		t.Fatal("the refused binding was not audited as credential_binding")
	}
}

// A target with tls_fingerprint gets the credential from a record that does
// not repeat the pin; the pin in the policy still decides which certificate
// the request is sent to.
func TestCredentialBindingPinNotInRecord(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("pinned ok")) }))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	e := newEnv(t, srv.URL)
	e.src.mu.Lock()
	e.src.meta = map[string]vault.Resource{"token:cam": {Username: "viewer", URI: srv.URL}}
	e.src.mu.Unlock()
	setPin := func(pin string) {
		tg := e.g.conf().Targets["api-trusted"]
		tg.BaseURL, tg.TLSFingerprint, tg.AllowPlainHTTP = srv.URL, pin, false
		e.g.conf().Targets["api-trusted"] = tg
	}
	setPin(hex.EncodeToString(sum[:]))
	activate(t, e.g, alice)
	ctx := context.Background()

	res, err := e.g.ROHTTP(ctx, alice, "api-trusted", httpexec.Request{Method: "GET", Path: "/"})
	if err != nil || !strings.Contains(res.Body, "pinned ok") {
		t.Fatalf("pinned target, record without the pin: %v %+v", err, res)
	}
	setPin(strings.Repeat("ab", 32))
	if _, err := e.g.ROHTTP(ctx, alice, "api-trusted", httpexec.Request{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("a certificate other than the policy's pin was accepted")
	}
}
