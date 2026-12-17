package gate

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
)

func httpStep(method, path, body string) approval.Step {
	return approval.Step{HTTP: &httpexec.Request{Method: method, Path: path, Body: body}}
}

type hit struct{ method, path, body, auth string }

func recorder(t *testing.T, status func(path string) int) (*httptest.Server, func() []hit) {
	var mu sync.Mutex
	var hits []hit
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits = append(hits, hit{r.Method, r.URL.Path, string(b), r.Header.Get("Authorization")})
		mu.Unlock()
		w.WriteHeader(status(r.URL.Path))
		w.Write([]byte("ok, token was " + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []hit { mu.Lock(); defer mu.Unlock(); return append([]hit(nil), hits...) }
}

func TestRWValidation(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	ctx := context.Background()
	long := strings.Repeat("x", MaxCommandLen+1)
	tests := []struct {
		name, target, reason string
		steps                []approval.Step
		want                 string
	}{
		{"ro-only target", "box", "r", []approval.Step{{Exec: "reboot"}}, CodeForbidden},
		{"target without rw access", "api-trusted", "r", []approval.Step{httpStep("POST", "/x", "")}, CodeForbidden},
		{"unknown target", "nope", "r", []approval.Step{{Exec: "x"}}, CodeNotFound},
		{"target without right", "hidden", "r", []approval.Step{httpStep("POST", "/x", "")}, CodeNotFound},
		{"no reason", "api", " ", []approval.Step{httpStep("POST", "/x", "")}, CodeBadRequest},
		{"no steps", "api", "r", nil, CodeBadRequest},
		{"too many steps", "api", "r", make([]approval.Step, MaxSteps+1), CodeBadRequest},
		{"exec on http target", "api", "r", []approval.Step{{Exec: "x"}}, CodeBadRequest},
		{"bad method", "api", "r", []approval.Step{httpStep("TRACE", "/x", "")}, CodeBadRequest},
		{"path escape", "api", "r", []approval.Step{httpStep("POST", "//evil/x", "")}, CodeBadRequest},
		{"dot segment", "api", "r", []approval.Step{httpStep("POST", "/a/../b", "")}, CodeBadRequest},
		{"auth header", "api", "r", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Headers: map[string]string{"Authorization": "x"}}}}, CodeBadRequest},
		{"cookie header", "api", "r", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Headers: map[string]string{"Cookie": "x"}}}}, CodeBadRequest},
		{"header injection", "api", "r", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Headers: map[string]string{"X-A": "1\r\nX-B: 2"}}}}, CodeBadRequest},
		{"header twice in two cases", "api", "r", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Headers: map[string]string{"X-A": "1", "x-a": "2"}}}}, CodeBadRequest},
		{"body too long", "api", "r", []approval.Step{httpStep("POST", "/x", strings.Repeat("x", MaxBodyLen+1))}, CodeBadRequest},
	}
	for _, tt := range tests {
		if _, err := g.RWRequest(ctx, alice, tt.target, tt.steps, tt.reason); code(err) != tt.want {
			t.Errorf("%s: want %s, got %v", tt.name, tt.want, err)
		}
	}
	// exec content checks (on an ssh target with rw)
	g.conf().Targets["box"] = func() config.Target {
		tg := g.conf().Targets["box"]
		tg.RW = &config.Access{User: "root", Credential: "box"}
		return tg
	}()
	g.access.SetTargets(g.conf().AccessTargets())
	if _, err := g.access.Set("agent-gate-scope-ops", "box", access.RW); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"", " \n ", long, "echo a\x00b", "echo \x1b[2Jhidden", "echo a\rb", "echo ‮hidden"} {
		if _, err := g.RWRequest(ctx, alice, "box", []approval.Step{{Exec: cmd}}, "r"); code(err) != CodeBadRequest {
			t.Errorf("exec %q: want bad_request, got %v", cmd, err)
		}
	}
	if _, err := g.RWRequest(ctx, alice, "box", []approval.Step{{HTTP: &httpexec.Request{Method: "GET", Path: "/"}}}, "r"); code(err) != CodeBadRequest {
		t.Errorf("http step on ssh target: %v", err)
	}
	// multi-line scripts are fine: the target shell interprets them and the human sees all of it
	r, err := g.RWRequest(ctx, alice, "box", []approval.Step{{Exec: "cd /config\n\tgit pull | tee /tmp/log; echo $?"}}, "deploy")
	if err != nil || r.State != approval.Pending || r.Requester != alice.OID || r.RequesterName != "Alice" {
		t.Fatalf("script: %+v %v", r, err)
	}
	if len(g.Queue.ListAll()) != 1 {
		t.Error("rejected requests must not be queued")
	}
}

func TestRWApproveFlow(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	g := newGate(t, srv.URL)
	rec := &memAudit{}
	g.Audit = rec
	agent := WithCaller(context.Background(), Caller{Session: "sess-1"})
	ui := context.Background()

	r, err := g.RWRequest(agent, alice, "api", []approval.Step{
		httpStep("post", "/api/services/light/turn_on", `{"entity_id":"light.a"}`),
		httpStep("DELETE", "/api/x", ""),
	}, "turn on the light")
	if err != nil {
		t.Fatal(err)
	}
	if r.Session != "sess-1" || r.Steps[0].HTTP.Method != "POST" {
		t.Errorf("request %+v", r)
	}
	if len(hits()) != 0 {
		t.Fatal("executed before approval")
	}

	// not activated: cannot approve
	if _, err := approveT(t, g, ui, alice, r.ID, r.Hash); code(err) != CodeLocked {
		t.Fatalf("approve without activation: %v", err)
	}
	activate(t, g, alice)
	if _, err := approveT(t, g, ui, alice, r.ID, "0000"); code(err) != CodeBadRequest {
		t.Errorf("approve with wrong hash: %v", err)
	}
	done, err := approveT(t, g, ui, alice, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approveT(t, g, ui, alice, r.ID, r.Hash); code(err) != CodeNotPending {
		t.Errorf("double approve: %v", err)
	}
	<-done

	h := hits()
	if len(h) != 2 || h[0].method != "POST" || h[0].path != "/api/services/light/turn_on" || h[0].body != `{"entity_id":"light.a"}` || h[0].auth != "Bearer SECRET-TOKEN" || h[1].method != "DELETE" {
		t.Fatalf("target saw %+v", h)
	}
	st, err := g.RWStatus(agent, alice, r.ID, 0)
	if err != nil || st.State != approval.Done || len(st.Results) != 2 || st.DecidedBy != "Alice" || st.DecidedByOID != alice.OID {
		t.Fatalf("status %+v %v", st, err)
	}
	if strings.Contains(st.Results[0].Output, "SECRET-TOKEN") || !strings.Contains(st.Results[0].Output, Masked) {
		t.Errorf("result not masked: %q", st.Results[0].Output)
	}

	var types []string
	var ev, denials []audit.Event
	for _, e := range rec.all() {
		if e.Type == audit.TypePasskeyRegistered { // approveT's passkey
			continue
		}
		if e.Type == audit.TypeDenied { // the refused approvals above
			denials = append(denials, e)
			continue
		}
		ev = append(ev, e)
		types = append(types, e.Type)
	}
	if len(denials) != 3 {
		t.Errorf("refused approvals audited: %+v", denials)
	}
	want := []string{audit.TypeRWRequest, audit.TypeActivate, audit.TypeRWDecision, audit.TypeRWResult, audit.TypeRWResult}
	if strings.Join(types, ",") != strings.Join(want, ",") {
		t.Fatalf("audit %v", types)
	}
	if d := ev[2]; d.Principal != alice.OID || d.Code != "approved" || d.Request != r.ID {
		t.Errorf("decision event %+v", d)
	}
	if res := ev[4]; res.Step != 2 || res.Session != "sess-1" || res.Principal != alice.OID || res.Status != 200 {
		t.Errorf("result event %+v", res)
	}
}

func TestRWStopsAtFirstFailure(t *testing.T) {
	srv, hits := recorder(t, func(p string) int {
		if p == "/fail" {
			return 500
		}
		return 200
	})
	g := newGate(t, srv.URL)
	ctx := context.Background()
	activate(t, g, alice)
	r, _ := g.RWRequest(ctx, alice, "api", []approval.Step{
		httpStep("POST", "/ok", ""), httpStep("POST", "/fail", ""), httpStep("POST", "/never", ""),
	}, "batch")
	done, err := approveT(t, g, ctx, alice, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	st, _ := g.RWStatus(ctx, alice, r.ID, 0)
	if st.State != approval.Failed || len(st.Results) != 2 || st.Results[1].Error != "HTTP 500" {
		t.Fatalf("status %+v", st)
	}
	if len(hits()) != 2 {
		t.Errorf("%d requests, want 2", len(hits()))
	}
}

func TestRWRejectAndWait(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	ctx := context.Background()
	r, _ := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "r")
	go func() {
		time.Sleep(50 * time.Millisecond)
		g.Reject(ctx, alice, r.ID, "not now")
	}()
	st, err := g.RWStatus(ctx, alice, r.ID, 5*time.Second)
	if err != nil || st.State != approval.Rejected || st.Note != "not now" {
		t.Fatalf("status %+v %v", st, err)
	}
	if err := g.Reject(ctx, alice, r.ID, ""); code(err) != CodeNotPending {
		t.Errorf("reject twice: %v", err)
	}
	if _, err := approveT(t, g, ctx, alice, "nope", ""); code(err) != CodeNotFound {
		t.Errorf("approve unknown: %v", err)
	}
}

func TestQueueLimitPerPerson(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	g.Queue.MaxPending = 2
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "r"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "r"); code(err) != CodeQueueFull {
		t.Fatalf("third: %v", err)
	}
	// another person has their own limit
	carol := access.Principal{OID: "oid-carol", Name: "Carol", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	if _, err := g.RWRequest(ctx, carol, "api", []approval.Step{httpStep("POST", "/x", "")}, "r"); err != nil {
		t.Fatalf("limit must be per person: %v", err)
	}
}

// TestSSHEndToEnd runs ro and rw against an in-process SSH server: ro arguments
// arrive re-quoted, an approved rw script arrives verbatim, and a failing step
// stops the batch.
func TestSSHEndToEnd(t *testing.T) {
	key, pub := sshtest.ClientKey(t)
	srv := sshtest.Start(t, pub)
	e := newEnv(t, "http://127.0.0.1:1")
	g := e.g
	e.src.data = map[string][]byte{"ssh:box": key, "ssh:box-rw": key}
	host, port := srv.HostPort()
	tg := g.conf().Targets["box"]
	tg.Host, tg.Port, tg.HostKey = host, port, srv.HostKeyLine()
	tg.RW = &config.Access{User: "root", Credential: "box-rw"}
	g.conf().Targets["box"] = tg
	g.access.SetTargets(g.conf().AccessTargets())
	if _, err := g.access.Set("agent-gate-scope-ops", "box", access.RW); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	activate(t, g, alice)

	res, err := g.ROExec(ctx, alice, "box", `cat "/config/it's.yaml"`)
	if err != nil {
		t.Fatal(err)
	}
	if got := srv.Received()[0]; got != `'cat' '/config/it'\''s.yaml'` {
		t.Fatalf("ro sent %q", got)
	}
	if res.ExitCode != 0 {
		t.Errorf("ro result %+v", res)
	}

	script := "cd /config && git pull\nha core check"
	r, err := g.RWRequest(ctx, alice, "box", []approval.Step{{Exec: script}, {Exec: "exit 4"}, {Exec: "never"}}, "deploy")
	if err != nil {
		t.Fatal(err)
	}
	done, err := approveT(t, g, ctx, alice, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	got := srv.Received()
	if len(got) != 3 || got[1] != script || got[2] != "exit 4" {
		t.Fatalf("server received %q", got)
	}
	if st, _ := g.RWStatus(ctx, alice, "box-unused", 0); st != nil {
		t.Fatal("unknown id returned a request")
	}
	st, _ := g.RWStatus(ctx, alice, r.ID, 0)
	if st.State != approval.Failed || len(st.Results) != 2 || *st.Results[1].ExitCode != 4 || st.Results[0].Output != "ran: "+script {
		t.Fatalf("status %+v", st)
	}
}
