package gate_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/mint/minttest"
)

// People of the minted-credential tests.
var (
	mAlice   = access.Principal{OID: "oid-alice", Name: "Alice", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	mCarol   = access.Principal{OID: "oid-carol", Name: "Carol", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	mBob     = access.Principal{OID: "oid-bob", Name: "Bob", Roles: []string{access.RoleMember, "agent-gate-scope-viewer"}}
	mMallory = access.Principal{OID: "oid-mallory", Name: "Mallory", Roles: []string{access.RoleMember}}
)

func errCode(err error) string {
	var e *gate.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func get(path string) httpexec.Request { return httpexec.Request{Method: "GET", Path: path} }

func ro(t *testing.T, e *gatetest.MintedEnv, p access.Principal, target, path string) (*httpexec.Response, error) {
	t.Helper()
	return e.Gate.ROHTTP(context.Background(), p, target, get(path))
}

func mustRO(t *testing.T, e *gatetest.MintedEnv, p access.Principal, target, path string) *httpexec.Response {
	t.Helper()
	res, err := ro(t, e, p, target, path)
	if err != nil {
		t.Fatalf("ro %s %s: %v", target, path, err)
	}
	return res
}

// noLeak fails if any audit record, or any of texts, contains a minted token
// or a part of the long-lived key material.
func noLeak(t *testing.T, e *gatetest.MintedEnv, texts ...string) {
	t.Helper()
	sensitive := append(e.Entra.Issued(), e.GitHub.Issued()...)
	for _, k := range [][]byte{minttest.KeyPEM()} {
		for _, line := range strings.Split(string(k), "\n") {
			if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
				sensitive = append(sensitive, line)
			}
		}
	}
	all := texts
	for _, ev := range e.Audit.All() {
		all = append(all, ev.Command+"|"+ev.Message+"|"+ev.Path+"|"+ev.Output+"|"+ev.Code)
	}
	for _, s := range sensitive {
		for _, txt := range all {
			if strings.Contains(txt, s) {
				t.Fatalf("leak of %.20q… in %.200q", s, txt)
			}
		}
	}
}

// ro_http on an Entra-minted and on a GitHub-minted target: the target
// receives the minted bearer token, never the key; the second call reuses
// the cached token; token and key appear nowhere in results or audit.
func TestMintedROEndToEnd(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	e.Activate(t, mAlice)

	r1 := mustRO(t, e, mAlice, "arm", "/subscriptions")
	r2 := mustRO(t, e, mAlice, "arm", "/subscriptions")
	if e.Entra.Mints() != 1 || len(e.Entra.Clients()) != 1 || e.Entra.Clients()[0] != gatetest.ARMReader {
		t.Fatalf("entra mints %d, clients %v", e.Entra.Mints(), e.Entra.Clients())
	}
	tok := e.Entra.Issued()[0]
	hits := e.Target.Hits()
	if len(hits) != 2 || hits[0].Auth != "Bearer "+tok || hits[1].Auth != "Bearer "+tok || hits[0].Path != "/arm/subscriptions" {
		t.Fatalf("target saw %+v", hits)
	}
	for _, r := range []*httpexec.Response{r1, r2} {
		if r.Body != "auth=Bearer "+gate.Masked || r.Note != "" {
			t.Fatalf("result not masked: %+v", r)
		}
	}
	for _, b := range e.Entra.Bodies() { // only the signed assertion travels, never the key
		if strings.Contains(b, "PRIVATE") || strings.Contains(b, "client_secret") {
			t.Fatalf("key material sent to the token endpoint: %.100q", b)
		}
	}

	g1 := mustRO(t, e, mAlice, "gh", "/repos/org/x")
	mustRO(t, e, mAlice, "gh", "/repos/org/y")
	if e.GitHub.Mints() != 1 {
		t.Fatalf("github mints %d", e.GitHub.Mints())
	}
	if req := e.GitHub.Requested()[0]; len(req) != 2 || req["contents"] != "read" || req["metadata"] != "read" {
		t.Fatalf("ro permission set %v", req)
	}
	ghTok := e.GitHub.Issued()[0]
	if h := e.Target.Hits()[2]; h.Auth != "Bearer "+ghTok || h.Path != "/repos/org/x" {
		t.Fatalf("target saw %+v", h)
	}
	if g1.Body != "auth=Bearer "+gate.Masked {
		t.Fatalf("github result not masked: %q", g1.Body)
	}

	// one mint record per new token, with the principal and the expiry
	mints := e.Audit.Find(audit.TypeMint, "")
	if len(mints) != 2 || mints[0].Principal != mAlice.OID || mints[0].Target != "arm" || mints[0].Code != "ro" || !strings.Contains(mints[0].Message, "expires") {
		t.Fatalf("mint records %+v", mints)
	}
	if n := len(e.Audit.Find(audit.TypeRO, "")); n != 4 {
		t.Fatalf("%d ro records", n)
	}
	noLeak(t, e, r1.Body, r2.Body, g1.Body)
}

// Authorization before anything is minted: no role → not_found, role without
// activation → locked, another person's activation does not count, a target
// whose time has passed is locked while another one still works.
func TestMintedAuthorization(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	nothingMinted := func(when string) {
		t.Helper()
		if n := e.Entra.Requests() + e.GitHub.Requests(); n != 0 {
			t.Fatalf("%s: %d token requests", when, n)
		}
		if len(e.Target.Hits()) != 0 {
			t.Fatalf("%s: target called", when)
		}
	}
	// without a role: not_found, before and after somebody activated
	for _, target := range []string{"arm", "gh", "arm-short"} {
		if _, err := ro(t, e, mMallory, target, "/x"); errCode(err) != gate.CodeNotFound {
			t.Fatalf("mallory %s: %v", target, err)
		}
	}
	// role, no activation: locked
	if _, err := ro(t, e, mBob, "arm", "/x"); errCode(err) != gate.CodeLocked {
		t.Fatalf("bob without activation: %v", err)
	}
	if _, err := ro(t, e, mAlice, "gh", "/x"); errCode(err) != gate.CodeLocked {
		t.Fatalf("alice without activation: %v", err)
	}
	nothingMinted("before any activation")

	// Carol's activation does not let Alice (same roles) mint.
	e.Activate(t, mCarol)
	for _, target := range []string{"arm", "gh", "arm-short"} {
		if _, err := ro(t, e, mAlice, target, "/x"); errCode(err) != gate.CodeLocked {
			t.Fatalf("alice on carol's activation, %s: %v", target, err)
		}
		if _, err := ro(t, e, mMallory, target, "/x"); errCode(err) != gate.CodeNotFound {
			t.Fatalf("mallory during carol's activation, %s: %v", target, err)
		}
	}
	if _, err := ro(t, e, mBob, "arm", "/x"); errCode(err) != gate.CodeLocked {
		t.Fatalf("bob on carol's activation: %v", err)
	}
	if e.Source.Logins() != 1 {
		t.Fatalf("logins %d", e.Source.Logins())
	}
	nothingMinted("carol active, others calling")

	// Alice activates; arm-short closes after 10 minutes, arm stays open.
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "arm-short", "/x")
	mustRO(t, e, mAlice, "arm", "/x")
	before := e.Entra.Requests()
	e.Clock.Add(11 * time.Minute)
	if _, err := ro(t, e, mAlice, "arm-short", "/x"); errCode(err) != gate.CodeLocked {
		t.Fatalf("expired target: %v", err)
	}
	// arm-short's key was wiped when its time passed (0007 §3.2), and with
	// it every cached token (0007 D5): arm mints once more, then is served
	// from the cache again; arm-short's token is never asked for again.
	mustRO(t, e, mAlice, "arm", "/y")
	mustRO(t, e, mAlice, "arm", "/z")
	if e.Entra.Requests() != before+1 {
		t.Fatalf("token requests after the target's time had passed: %d → %d, want one re-mint of arm", before, e.Entra.Requests())
	}
	// read-only person cannot submit writes on a minted target
	if _, err := e.Gate.RWRequest(context.Background(), mBob, "arm", []approval.Step{{HTTP: &httpexec.Request{Method: "PUT", Path: "/x"}}}, "r"); errCode(err) != gate.CodeForbidden {
		t.Fatalf("bob rw: %v", err)
	}
}

// ro uses the ro minter, rw (after approval) the rw minter: the reader
// service principal / the read permission set for ro, the writer / the write
// set for rw – and the rw token is obtained only when the approved step runs.
func TestMintedROAndRWUseDifferentMinters(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	ctx := context.Background()
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "arm", "/r")
	mustRO(t, e, mAlice, "gh", "/r")

	steps := func(path string) []approval.Step {
		return []approval.Step{{HTTP: &httpexec.Request{Method: "PUT", Path: path, Body: `{"x":1}`}}}
	}
	for _, target := range []string{"arm", "gh"} {
		entraBefore, ghBefore := e.Entra.Mints(), e.GitHub.Mints()
		r, err := e.Gate.RWRequest(ctx, mAlice, target, steps("/w"), "write")
		if err != nil {
			t.Fatal(err)
		}
		if e.Entra.Mints() != entraBefore || e.GitHub.Mints() != ghBefore {
			t.Fatalf("rw token minted before approval: %v %v", e.Entra.Clients(), e.GitHub.Requested())
		}
		hitsBefore := len(e.Target.Hits())
		done, err := gatetest.Approve(t, e.Gate, ctx, mAlice, r.ID, r.Hash)
		if err != nil {
			t.Fatal(err)
		}
		<-done
		st, err := e.Gate.RWStatus(ctx, mAlice, r.ID, 0)
		if err != nil || st.State != approval.Done || !st.Results[0].OK {
			t.Fatalf("%s: %+v %v", target, st, err)
		}
		if strings.Contains(st.Results[0].Output, "Bearer ") && !strings.Contains(st.Results[0].Output, gate.Masked) {
			t.Fatalf("rw output not masked: %q", st.Results[0].Output)
		}
		h := e.Target.Hits()[hitsBefore]
		if h.Method != "PUT" {
			t.Fatalf("target saw %+v", h)
		}
		switch target {
		case "arm":
			if got := e.Entra.Clients(); len(got) != 2 || got[0] != gatetest.ARMReader || got[1] != gatetest.ARMWriter {
				t.Fatalf("entra clients %v", got)
			}
			if h.Auth != "Bearer "+e.Entra.Issued()[1] {
				t.Fatalf("rw step used %q", h.Auth)
			}
		case "gh":
			req := e.GitHub.Requested()
			if len(req) != 2 || req[0]["contents"] != "read" || req[1]["contents"] != "write" || req[1]["metadata"] != "read" {
				t.Fatalf("github permission sets %v", req)
			}
			if h.Auth != "Bearer "+e.GitHub.Issued()[1] {
				t.Fatalf("rw step used %q", h.Auth)
			}
		}
	}
	if m := e.Audit.Find(audit.TypeMint, "rw"); len(m) != 2 {
		t.Fatalf("rw mint records %+v", m)
	}
	noLeak(t, e)
}

// The cache is emptied whenever the vault wipes or reloads its secrets: the
// next call after re-activation mints again.
func TestMintedWipe(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	ctx := context.Background()
	mints := func(want int, when string) {
		t.Helper()
		if n := e.Entra.Mints(); n != want {
			t.Fatalf("%s: %d mints, want %d", when, n, want)
		}
	}
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "arm", "/x")
	mustRO(t, e, mAlice, "arm", "/x")
	mints(1, "cached")

	// the last person locks
	if err := e.Gate.Lock(ctx, mAlice); err != nil {
		t.Fatal(err)
	}
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "arm", "/x")
	mints(2, "after Lock of the last person")

	// a further activation reloads the secrets
	e.Activate(t, mCarol)
	mustRO(t, e, mAlice, "arm", "/x")
	mints(3, "after a reload")

	// one of two locks: the key stays loaded for the other, but the tokens
	// go (0007 D5: a token minted from a key shared by ro and rw must not
	// outlive the reach it was minted for – the cache is not tracked per
	// person, it is wiped whole)
	if err := e.Gate.Lock(ctx, mCarol); err != nil {
		t.Fatal(err)
	}
	mustRO(t, e, mAlice, "arm", "/x")
	mints(4, "after Lock of one of two")
	mustRO(t, e, mAlice, "arm", "/x")
	mints(4, "cached again")

	// LockAll
	admin := access.Principal{OID: "oid-admin", Name: "Admin", Roles: []string{access.RoleAdmin}}
	if err := e.Gate.LockAll(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := ro(t, e, mAlice, "arm", "/x"); errCode(err) != gate.CodeLocked {
		t.Fatalf("after LockAll: %v", err)
	}
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "arm", "/x")
	mints(5, "after LockAll")

	// expiry of the last activation
	e.Clock.Add(2 * time.Hour)
	if _, err := ro(t, e, mAlice, "arm", "/x"); errCode(err) != gate.CodeLocked {
		t.Fatalf("after expiry: %v", err)
	}
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "arm", "/x")
	mints(6, "after expiry")
	// the masker no longer knows wiped tokens (nothing stale is kept)
	old := e.Entra.Issued()[0]
	if got := e.Gate.Mask("x" + old + "x"); got != "x"+old+"x" {
		t.Fatalf("a wiped token is still known: %q", got)
	}
}

// A mint in flight while everything is locked does not leave a token behind.
func TestMintedInFlightDuringLockAll(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	ctx := context.Background()
	admin := access.Principal{OID: "oid-admin", Name: "Admin", Roles: []string{access.RoleAdmin}}
	e.Activate(t, mAlice)
	e.Entra.Hold()
	done := make(chan error, 1)
	go func() {
		_, err := ro(t, e, mAlice, "arm", "/x")
		done <- err
	}()
	<-e.Entra.Started()
	if err := e.Gate.LockAll(ctx, admin); err != nil {
		t.Fatal(err)
	}
	e.Entra.Release()
	if err := <-done; errCode(err) != gate.CodeLocked {
		t.Fatalf("in-flight call: %v", err)
	}
	if len(e.Target.Hits()) != 0 {
		t.Fatal("target called with a token minted across LockAll")
	}
	first := e.Entra.Issued()
	if len(first) != 1 {
		t.Fatalf("issued %v", first)
	}
	if got := e.Gate.Mask(first[0]); got != first[0] {
		t.Fatal("the discarded token is cached")
	}
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "arm", "/x")
	if e.Entra.Mints() != 2 || e.Target.Hits()[0].Auth != "Bearer "+e.Entra.Issued()[1] {
		t.Fatalf("after re-activation: mints %d, hits %+v", e.Entra.Mints(), e.Target.Hits())
	}
}

// Every mint error kind maps to a generic error for the agent; details go to
// the audit log only.
func TestMintedErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name     string
		target   string
		setup    func(e *gatetest.MintedEnv)
		code     string
		msg      string
		auditTyp string
		audit    string
		detail   string
	}{
		{"entra rejected", "arm", func(e *gatetest.MintedEnv) {
			e.Entra.Fail(&minttest.Failure{Status: 401, Body: `{"error":"invalid_client","error_description":"AADSTS700027: bad assertion"}`})
		}, gate.CodeCredentialRejected, "rejected by the provider; tell the operator", audit.TypeError, "mint_rejected", "invalid_client"},
		{"github rejected", "gh", func(e *gatetest.MintedEnv) {
			e.GitHub.Fail(&minttest.Failure{Status: 401, Body: `{"message":"A JSON web token could not be decoded"}`})
		}, gate.CodeCredentialRejected, "rejected by the provider", audit.TypeError, "mint_rejected", "JSON web token"},
		{"unavailable with retry-after", "arm", func(e *gatetest.MintedEnv) {
			e.Entra.Fail(&minttest.Failure{Status: 503, Header: map[string]string{"Retry-After": "30"}})
		}, gate.CodeUnavailable, "try again in 30 seconds", audit.TypeError, "mint_unavailable", "HTTP 503"},
		{"unavailable", "gh", func(e *gatetest.MintedEnv) {
			e.GitHub.Fail(&minttest.Failure{Status: 500, Body: `{"message":"boom"}`})
		}, gate.CodeUnavailable, "try again later", audit.TypeError, "mint_unavailable", "HTTP 500"},
		{"bad response", "arm", func(e *gatetest.MintedEnv) {
			e.Entra.Fail(&minttest.Failure{Status: 200, Body: `{"token_type":"Bearer"`})
		}, gate.CodeTarget, "unexpected answer from the token provider", audit.TypeError, "mint_bad_response", "not valid JSON"},
		{"escalated grant", "gh", func(e *gatetest.MintedEnv) {
			e.GitHub.Grant(map[string]string{"contents": "write", "metadata": "read"})
		}, gate.CodeTarget, "unexpected answer from the token provider", audit.TypeError, "mint_escalated_grant", "exceeds the requested level"},
		{"timeout", "arm", func(e *gatetest.MintedEnv) {
			e.Entra.Hold()
			e.Gate.Timeout = 300 * time.Millisecond
		}, gate.CodeUnavailable, "did not answer in time", audit.TypeError, "mint_timeout", "deadline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := gatetest.NewMinted(t, nil)
			e.Activate(t, mAlice)
			tc.setup(e)
			start := time.Now()
			_, err := ro(t, e, mAlice, tc.target, "/x")
			e.Entra.Release()
			if errCode(err) != tc.code || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("error %v, want %s / %q", err, tc.code, tc.msg)
			}
			if time.Since(start) > 4*time.Second {
				t.Fatalf("call took %v", time.Since(start))
			}
			if tc.detail != "" && strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("detail reached the agent: %v", err)
			}
			recs := e.Audit.Find(tc.auditTyp, tc.audit)
			if len(recs) != 1 || recs[0].Principal != mAlice.OID || recs[0].Target != tc.target || !strings.Contains(recs[0].Message, tc.detail) {
				t.Fatalf("audit %s/%s: %+v", tc.auditTyp, tc.audit, recs)
			}
			if len(e.Target.Hits()) != 0 || len(e.Audit.Find(audit.TypeMint, "")) != 0 {
				t.Fatal("target called / mint recorded despite the failure")
			}
			noLeak(t, e, err.Error())
		})
	}
}

// An unusable key and an expired certificate are refused before anything is
// sent; a certificate expiring soon is audited as a warning, once.
func TestMintedKeyAndCertificate(t *testing.T) {
	t.Run("invalid key", func(t *testing.T) {
		e := gatetest.NewMinted(t, []byte("this is not a PEM bundle"))
		e.Activate(t, mAlice)
		_, err := ro(t, e, mAlice, "arm", "/x")
		if errCode(err) != gate.CodeCredentialRejected || e.Entra.Requests() != 0 {
			t.Fatalf("%v (requests %d)", err, e.Entra.Requests())
		}
		if r := e.Audit.Find(audit.TypeError, "mint_rejected"); len(r) != 1 || !strings.Contains(r[0].Message, "no PEM blocks") {
			t.Fatalf("audit %+v", r)
		}
	})
	t.Run("expired certificate", func(t *testing.T) {
		e := gatetest.NewMinted(t, minttest.Bundle(time.Now().Add(-time.Hour)))
		e.Activate(t, mAlice)
		for range 2 {
			_, err := ro(t, e, mAlice, "arm", "/x")
			if errCode(err) != gate.CodeCredentialRejected || strings.Contains(err.Error(), "expired") {
				t.Fatalf("%v", err)
			}
		}
		if e.Entra.Requests() != 0 {
			t.Fatal("expired certificate used")
		}
		if r := e.Audit.Find(audit.TypeError, "credential_expired"); len(r) != 2 || !strings.Contains(r[0].Message, "key:azure-reader expired on") {
			t.Fatalf("audit %+v", r)
		}
	})
	t.Run("expiring soon", func(t *testing.T) {
		e := gatetest.NewMinted(t, minttest.Bundle(time.Now().Add(30*24*time.Hour)))
		e.Activate(t, mAlice)
		mustRO(t, e, mAlice, "arm", "/x")
		mustRO(t, e, mAlice, "arm", "/x")
		e.Activate(t, mAlice) // reload: the expiry is learnt again, but warned once
		mustRO(t, e, mAlice, "arm", "/x")
		w := e.Audit.Find(audit.TypeWarning, "certificate_expiring")
		if len(w) != 1 || w[0].Target != "arm" || !strings.Contains(w[0].Message, "key:azure-reader expires on") || !strings.Contains(w[0].Message, "(in 29 days)") {
			t.Fatalf("warnings %+v", w)
		}
		// the rw minter (another service principal) warns separately
		r, err := e.Gate.RWRequest(context.Background(), mAlice, "arm", []approval.Step{{HTTP: &httpexec.Request{Method: "PUT", Path: "/w"}}}, "w")
		if err != nil {
			t.Fatal(err)
		}
		done, err := gatetest.Approve(t, e.Gate, context.Background(), mAlice, r.ID, r.Hash)
		if err != nil {
			t.Fatal(err)
		}
		<-done
		if w := e.Audit.Find(audit.TypeWarning, "certificate_expiring"); len(w) != 2 {
			t.Fatalf("warnings %+v", w)
		}
	})
	t.Run("valid long", func(t *testing.T) {
		e := gatetest.NewMinted(t, nil)
		e.Activate(t, mAlice)
		mustRO(t, e, mAlice, "arm", "/x")
		if w := e.Audit.Find(audit.TypeWarning, ""); len(w) != 0 {
			t.Fatalf("warnings %+v", w)
		}
	})
}

// A 401 from the target drops the cached token; the call is not retried and
// says so; the next call mints afresh.
func TestMinted401DropsToken(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	e.Activate(t, mAlice)
	res := mustRO(t, e, mAlice, "arm", "/401")
	if res.Status != 401 || !strings.Contains(res.Note, "not retried") || len(e.Target.Hits()) != 1 {
		t.Fatalf("401: %+v, hits %d", res, len(e.Target.Hits()))
	}
	if strings.Contains(res.Body, e.Entra.Issued()[0]) {
		t.Fatal("dropped token not masked in the result")
	}
	if r := e.Audit.Find(audit.TypeError, "minted_token_rejected"); len(r) != 1 {
		t.Fatalf("audit %+v", r)
	}
	mustRO(t, e, mAlice, "arm", "/x")
	if e.Entra.Mints() != 2 || e.Target.Hits()[1].Auth != "Bearer "+e.Entra.Issued()[1] {
		t.Fatalf("mints %d, hits %+v", e.Entra.Mints(), e.Target.Hits())
	}
	// the same in rw: the step fails with the note
	r, err := e.Gate.RWRequest(context.Background(), mAlice, "arm", []approval.Step{{HTTP: &httpexec.Request{Method: "PUT", Path: "/401"}}}, "w")
	if err != nil {
		t.Fatal(err)
	}
	done, err := gatetest.Approve(t, e.Gate, context.Background(), mAlice, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	st, _ := e.Gate.RWStatus(context.Background(), mAlice, r.ID, 0)
	if st.Results[0].OK || !strings.Contains(st.Results[0].Error, "HTTP 401") || !strings.Contains(st.Results[0].Error, "not retried") {
		t.Fatalf("rw result %+v", st.Results[0])
	}
	noLeak(t, e)
}

// The approval check refuses an rw request that contains the currently
// cached minted token of its own target.
func TestMintedTokenInRequestRefused(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	ctx := context.Background()
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "gh", "/x")
	tok := e.GitHub.Issued()[0]
	own, err := e.Gate.RWRequest(ctx, mAlice, "gh", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Body: `{"t":"` + tok + `"}`}}}, "r")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Gate.MayApprove(mAlice, own); errCode(err) != gate.CodeDenied || !strings.Contains(err.Error(), "stored credential") {
		t.Fatalf("MayApprove: %v", err)
	}
	if _, err := gatetest.Approve(t, e.Gate, ctx, mAlice, own.ID, own.Hash); errCode(err) != gate.CodeDenied {
		t.Fatalf("Approve: %v", err)
	}
	// another target's token does not block (the check is per target)
	other, err := e.Gate.RWRequest(ctx, mAlice, "arm", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Body: tok}}}, "r")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Gate.MayApprove(mAlice, other); err != nil {
		t.Fatalf("another target's token blocks: %v", err)
	}
	// the submission audit record masks the token
	for _, ev := range e.Audit.Find(audit.TypeRWRequest, "") {
		if strings.Contains(ev.Command+ev.Message, tok) {
			t.Fatalf("rw_request record contains the token: %+v", ev)
		}
	}
	if len(e.Target.Hits()) != 1 {
		t.Fatal("refused request executed")
	}
}

// GitHub GraphQL is refused in ro on a github-app target (in any mode and
// spelling) before anything is minted; in rw it can be submitted.
func TestMintedGraphQLRefusedInRO(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	e.Activate(t, mAlice)
	for _, req := range []httpexec.Request{
		{Method: "POST", Path: "/graphql", Body: `{"query":"query { viewer { login } }"}`},
		{Method: "POST", Path: "/GraphQL/"},
		{Method: "GET", Path: "/graphql?query=x"},
	} {
		_, err := e.Gate.ROHTTP(context.Background(), mAlice, "gh", req)
		if errCode(err) != gate.CodeDenied || !strings.Contains(err.Error(), "GraphQL is not offered") {
			t.Fatalf("%s %s: %v", req.Method, req.Path, err)
		}
	}
	if e.GitHub.Requests() != 0 || len(e.Target.Hits()) != 0 {
		t.Fatal("minted or called")
	}
	r, err := e.Gate.RWRequest(context.Background(), mAlice, "gh", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/graphql", Body: `{"query":"mutation { x }"}`}}}, "mutation")
	if err != nil || r.State != approval.Pending {
		t.Fatalf("rw graphql: %+v %v", r, err)
	}
}

// Shutdown ends a mint in flight and returns without waiting for the
// provider.
func TestMintedShutdownEndsMintInFlight(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	e.Activate(t, mAlice)
	e.Entra.Hold()
	defer e.Entra.Release()
	done := make(chan error, 1)
	go func() {
		_, err := ro(t, e, mAlice, "arm", "/x")
		done <- err
	}()
	<-e.Entra.Started()
	stopped := make(chan struct{})
	go func() { e.Gate.Shutdown(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(4 * time.Second):
		t.Fatal("Shutdown waited for the provider")
	}
	if err := <-done; errCode(err) != gate.CodeLocked {
		t.Fatalf("in-flight call after shutdown: %v", err)
	}
}

// A key: record that mints both sides of a target (the GitHub App with
// contents:read and contents:write) stays loaded while anybody reads with
// it; the write-scoped token minted from it must not stay cached once its
// person cannot write any more – after Back to read-only, and after a Lock
// while a colleague still holds the key at read-only (0007 D5).
func TestMintedSharedKeyWriteTokenGoes(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	ctx := context.Background()
	// only gh: no other key of theirs is wiped (which would empty the cache
	// for another reason)
	dan := access.Principal{OID: "oid-dan", Name: "Dan", Roles: []string{access.RoleMember, "agent-gate-scope-ghw"}}
	erin := access.Principal{OID: "oid-erin", Name: "Erin", Roles: []string{access.RoleMember, "agent-gate-scope-ghw"}}
	if _, err := e.Store.Set(e.Config.AccessTargets(), "agent-gate-scope-ghw", "gh", access.RW); err != nil {
		t.Fatal(err)
	}
	write := func() string {
		t.Helper()
		r, err := e.Gate.RWRequest(ctx, dan, "gh", []approval.Step{{HTTP: &httpexec.Request{Method: "PUT", Path: "/w", Body: `{"x":1}`}}}, "write")
		if err != nil {
			t.Fatal(err)
		}
		done, err := gatetest.Approve(t, e.Gate, ctx, dan, r.ID, r.Hash)
		if err != nil {
			t.Fatal(err)
		}
		<-done
		if st, err := e.Gate.RWStatus(ctx, dan, r.ID, 0); err != nil || st.State != approval.Done {
			t.Fatalf("write: %+v %v", st, err)
		}
		req := e.GitHub.Requested()
		if req[len(req)-1]["contents"] != "write" {
			t.Fatalf("last mint %v", req[len(req)-1])
		}
		issued := e.GitHub.Issued()
		return issued[len(issued)-1]
	}
	cached := func(tok string) bool { return e.Gate.Mask("x"+tok+"x") != "x"+tok+"x" }

	// Back to read-only: the key stays (dan reads with it), the token goes
	e.Activate(t, dan)
	tok := write()
	if !cached(tok) {
		t.Fatal("the write token is not cached after the write (the test proves nothing)")
	}
	if err := e.Gate.Downgrade(ctx, dan); err != nil {
		t.Fatal(err)
	}
	mustRO(t, e, dan, "gh", "/r") // the shared key is still served for reading
	if cached(tok) {
		t.Fatal("the write token outlived Back to read-only")
	}

	// Lock while erin holds the same key at read-only
	e.Activate(t, dan)
	if _, err := e.Gate.ActivateLevel(ctx, erin, gatetest.OTP, 0, gate.OpenAll, gate.LevelRO); err != nil {
		t.Fatal(err)
	}
	tok = write()
	if !cached(tok) {
		t.Fatal("the write token is not cached after the write")
	}
	if err := e.Gate.Lock(ctx, dan); err != nil {
		t.Fatal(err)
	}
	mustRO(t, e, erin, "gh", "/r")
	if cached(tok) {
		t.Fatal("the write token outlived its person's Lock")
	}
}

// What needs no gesture must not empty the token cache for everybody (0007
// review, round two): a Downgrade that narrows nothing and closing a closed
// target wipe nothing, and closing a target wipes only that target's tokens.
func TestMintedNoOpNarrowingWipesNothing(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	ctx := context.Background()
	e.Activate(t, mAlice)
	if _, err := e.Gate.ActivateLevel(ctx, mBob, gatetest.OTP, 0, gate.OpenAll, gate.LevelRO); err != nil {
		t.Fatal(err)
	}
	mustRO(t, e, mAlice, "arm", "/x")
	mustRO(t, e, mAlice, "gh", "/r")
	mints := func() [2]int { return [2]int{e.Entra.Mints(), e.GitHub.Mints()} }
	if got := mints(); got != [2]int{1, 1} {
		t.Fatalf("mints before: %v", got)
	}
	for range 3 { // bob is read-only already
		if err := e.Gate.Downgrade(ctx, mBob); err != nil {
			t.Fatal(err)
		}
	}
	mustRO(t, e, mAlice, "arm", "/x")
	mustRO(t, e, mAlice, "gh", "/r")
	if got := mints(); got != [2]int{1, 1} {
		t.Fatalf("a downgrade that narrows nothing wiped the cache: mints %v", got)
	}
	// closing an open target: that target's tokens only
	if err := e.Gate.SetTargetOpen(ctx, mBob, "arm", false); err != nil {
		t.Fatal(err)
	}
	mustRO(t, e, mAlice, "gh", "/r")
	mustRO(t, e, mAlice, "arm", "/x")
	if got := mints(); got != [2]int{2, 1} {
		t.Fatalf("after closing arm: mints %v, want arm minted again and gh kept", got)
	}
	// closing it again changes nothing
	for range 3 {
		if err := e.Gate.SetTargetOpen(ctx, mBob, "arm", false); err != nil {
			t.Fatal(err)
		}
	}
	mustRO(t, e, mAlice, "arm", "/x")
	if got := mints(); got != [2]int{2, 1} {
		t.Fatalf("closing a closed target wiped tokens: mints %v", got)
	}
}

// A colleague's lock during a mint does not look like the caller being
// locked: the call reads its key again and mints again.
func TestMintedColleagueLockDuringMint(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	ctx := context.Background()
	e.Activate(t, mAlice)
	if _, err := e.Gate.ActivateLevel(ctx, mBob, gatetest.OTP, 0, gate.OpenAll, gate.LevelRO); err != nil {
		t.Fatal(err)
	}
	e.Entra.Hold()
	done := make(chan error, 1)
	go func() {
		_, err := ro(t, e, mAlice, "arm", "/x")
		done <- err
	}()
	<-e.Entra.Started()
	if err := e.Gate.Lock(ctx, mBob); err != nil {
		t.Fatal(err)
	}
	e.Entra.Release()
	if err := <-done; err != nil {
		t.Fatalf("alice's call across bob's lock: %v", err)
	}
	issued, hits := e.Entra.Issued(), e.Target.Hits()
	if len(issued) != 2 || len(hits) != 1 || hits[0].Auth != "Bearer "+issued[1] {
		t.Fatalf("issued %d, hits %+v: want the call served with a token minted after the wipe", len(issued), hits)
	}
	if got := e.Gate.Mask(issued[0]); got != issued[0] {
		t.Fatal("the token minted across the wipe is cached")
	}
}
