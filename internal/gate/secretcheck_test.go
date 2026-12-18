package gate

import (
	"context"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

const secretMsg = "this request contains a value matching the target's stored credential and cannot be approved – reject it"

func secretDenials(m *memAudit) []audit.Event {
	var out []audit.Event
	for _, ev := range m.all() {
		if ev.Type == audit.TypeDenied && ev.Code == "secret_in_request" {
			out = append(out, ev)
		}
	}
	return out
}

// Submitting never reveals anything about secret values: a request carrying
// another target's secret, its own target's secret or nothing at all is
// accepted the same way, and nothing is audited as a secret.
func TestRWSubmitIsNoSecretOracle(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g := e.g
	mem := &memAudit{}
	g.Audit = mem
	tg := g.conf().Targets["box"]
	tg.RW = &config.Access{User: "root", Credential: "box"}
	g.conf().Targets["box"] = tg
	g.access.SetTargets(g.conf().AccessTargets())
	if _, err := g.access.Set("agent-gate-scope-ops", "box", access.RW); err != nil {
		t.Fatal(err)
	}
	activate(t, g, alice) // secrets loaded

	h := func(r httpexec.Request) []approval.Step { return []approval.Step{{HTTP: &r}} }
	cases := map[string]struct {
		target string
		steps  []approval.Step
		reason string
	}{
		"nothing":           {"api", h(httpexec.Request{Method: "POST", Path: "/x", Body: `{"t":"guess-1234"}`}), "r"},
		"other target":      {"api", h(httpexec.Request{Method: "POST", Path: "/x", Body: `{"t":"viewer:campass"}`}), "r"},
		"other target ssh":  {"api", h(httpexec.Request{Method: "POST", Path: "/x", Body: "not-a-real-key"}), "r"},
		"own target body":   {"api", h(httpexec.Request{Method: "POST", Path: "/x", Body: `{"t":"SECRET-TOKEN"}`}), "r"},
		"own target header": {"api", h(httpexec.Request{Method: "POST", Path: "/x", Headers: map[string]string{"X-K": "SECRET-TOKEN"}}), "r"},
		"own target reason": {"api", h(httpexec.Request{Method: "POST", Path: "/x"}), "use SECRET-TOKEN"},
		"own target exec":   {"box", []approval.Step{{Exec: "echo not-a-real-key > /etc/x"}}, "r"},
	}
	for name, c := range cases {
		r, err := g.RWRequest(context.Background(), alice, c.target, c.steps, c.reason)
		if err != nil || r.State != approval.Pending || len(r.Results) != 0 || r.Note != "" {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	if n := len(secretDenials(mem)); n != 0 {
		t.Fatalf("%d secret records at submission", n)
	}
	if len(hits()) != 0 {
		t.Fatal("target called")
	}
}

// A request containing its own target's credential cannot be approved: the
// human sees why, the refusal is audited once (without the secret), the
// request stays pending for the agent. Another target's secret does not block.
func TestRWRefusesOwnSecretAtApproval(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g, ctx := e.g, context.Background()
	mem := &memAudit{}
	g.Audit = mem
	own, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "token=SECRET-TOKEN")}, "r")
	if err != nil {
		t.Fatal(err)
	}
	other, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "viewer:campass")}, "r")
	if err != nil {
		t.Fatal(err)
	}
	activate(t, g, alice)
	for i := 0; i < 3; i++ { // the UI asks on every page view
		if err := g.MayApprove(alice, own); code(err) != CodeDenied || err.(*Error).Msg != secretMsg {
			t.Fatalf("MayApprove: %v", err)
		}
	}
	if _, err := approveT(t, g, ctx, alice, own.ID, own.Hash); err != errSecretInRequest {
		t.Fatalf("Approve: %v", err)
	}
	recs := secretDenials(mem)
	if len(recs) != 1 || recs[0].Principal != alice.OID || recs[0].Request != own.ID {
		t.Fatalf("secret records: %+v", recs)
	}
	for _, ev := range mem.all() {
		if strings.Contains(ev.Command+ev.Message+ev.Path+ev.Output, "SECRET-TOKEN") {
			t.Errorf("record contains the secret: %+v", ev)
		}
	}
	st, err := g.RWStatus(ctx, alice, own.ID, 0)
	if err != nil || st.State != approval.Pending || st.Note != "" || len(st.Results) != 0 || st.DecidedBy != "" {
		t.Fatalf("agent sees a change: %+v %v", st, err)
	}
	if err := g.MayApprove(alice, other); err != nil {
		t.Fatalf("another target's secret blocks approval: %v", err)
	}
	if err := g.Reject(ctx, alice, own.ID, "contains a secret"); err != nil {
		t.Fatal(err)
	}
	if len(hits()) != 0 {
		t.Fatal("request with a secret ran")
	}
}

// Credentials shorter than minSecretMatch bytes (also the password part of
// user:password) are not matched; a long password part is.
func TestRWSecretMatchLength(t *testing.T) {
	srv, _ := recorder(t, func(string) int { return 200 })
	for _, c := range []struct {
		cred, content string
		blocked       bool
	}{
		{"short7x", "v=short7x", false},
		{"svc:pass7xx", "pass7xx", false},
		{"svc:long-password", "long-password", true},
		{"exactly8", "exactly8", true},
	} {
		e := newEnv(t, srv.URL)
		e.src.data["token:api"] = []byte(c.cred)
		r, err := e.g.RWRequest(context.Background(), alice, "api", []approval.Step{httpStep("POST", "/x", c.content)}, "r")
		if err != nil {
			t.Fatal(err)
		}
		activate(t, e.g, alice)
		if blocked := e.g.MayApprove(alice, r) != nil; blocked != c.blocked {
			t.Errorf("credential %q, content %q: blocked=%v", c.cred, c.content, blocked)
		}
	}
}

// Approved, but the credential changed before execution so that it now
// matches: the step is not executed, the agent reads only "refused by policy",
// the audit log has the reason.
func TestRWRefusesSecretsBeforeExecution(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g := e.g
	mem := &memAudit{}
	g.Audit = mem
	activate(t, g, alice)
	r, err := g.Queue.Add(approval.Request{Requester: alice.OID, Target: "api", Kind: "http",
		Steps: []approval.Step{httpStep("POST", "/x", "token=SECRET-TOKEN")}, Reason: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if r, err = g.Queue.Approve(r.ID, r.Hash, approval.Person{OID: alice.OID}); err != nil {
		t.Fatal(err)
	}
	g.execute(context.Background(), alice, r)
	got, _ := g.RWStatus(context.Background(), alice, r.ID, 0)
	if got.State != approval.Failed || len(got.Results) != 1 || got.Results[0].Error != "refused by policy" {
		t.Fatalf("executed despite a secret: %+v", got)
	}
	if len(hits()) != 0 {
		t.Fatalf("target called: %v", hits())
	}
	if recs := secretDenials(mem); len(recs) != 1 || recs[0].Principal != alice.OID || recs[0].Message != "execute" {
		t.Fatalf("secret records: %+v", recs)
	}
}

// A credential missing in Passbolt: the agent gets a generic message, the
// resource name goes only to the audit log.
func TestMissingCredentialIsGeneric(t *testing.T) {
	srv, _ := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g := e.g
	mem := &memAudit{}
	g.Audit = mem
	delete(e.src.data, "token:cam")
	activate(t, g, alice)
	_, err := g.ROHTTP(context.Background(), alice, "api-trusted", httpexec.Request{Method: "GET", Path: "/"})
	if code(err) != CodeTarget || strings.Contains(err.Error(), "cam") || strings.Contains(err.Error(), "Passbolt") ||
		!strings.Contains(err.Error(), "credential for this target is not available; tell the operator") {
		t.Fatalf("missing credential: %v", err)
	}
	found := false
	for _, ev := range mem.all() {
		if strings.Contains(ev.Message, `"token:cam"`) {
			found = true
		}
	}
	if !found {
		t.Fatal("resource name not in the audit log")
	}
}
