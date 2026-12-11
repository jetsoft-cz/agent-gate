package gate

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
)

// leaked reports whether s contains one of the test secrets.
func leaked(s string) bool {
	return strings.Contains(s, "SECRET-TOKEN") || strings.Contains(s, "campass")
}

// An activation that ends while an ro call runs (the last live one: the
// vault's secrets are wiped) does not unmask the call's output, neither for
// the agent nor in the audit record.
func TestMaskedWhenLockedDuringCall(t *testing.T) {
	var g *Gate
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.Lock(context.Background(), alice)
		w.Header().Set("X-Echo", "viewer:campass")
		w.Write([]byte("token=SECRET-TOKEN cam=viewer:campass"))
	}))
	defer srv.Close()
	e := newEnv(t, srv.URL)
	g = e.g
	mem := &memAudit{}
	g.Audit = mem
	ctx := context.Background()

	activate(t, g, alice)
	res, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/api/states"})
	if err != nil {
		t.Fatal(err)
	}
	if leaked(res.Body) || leaked(res.Headers["X-Echo"]) || !strings.Contains(res.Body, Masked) {
		t.Fatalf("ro_http output not masked: %+v", res)
	}

	key, pub := sshtest.ClientKey(t)
	ssh := sshtest.StartWith(t, pub, func(cmd string, _ []byte) (string, string, int) {
		g.Lock(context.Background(), alice)
		return "token=SECRET-TOKEN", "cam=viewer:campass", 0
	})
	e.src.data["ssh:box"] = key
	tg := g.conf().Targets["box"]
	tg.Host, tg.Port = ssh.HostPort()
	tg.HostKey = ssh.HostKeyLine()
	g.conf().Targets["box"] = tg

	activate(t, g, alice)
	out, err := g.ROExec(ctx, alice, "box", "cat /x")
	if err != nil {
		t.Fatal(err)
	}
	if leaked(out.Stdout) || leaked(out.Stderr) {
		t.Fatalf("ro_exec output not masked: %+v", out)
	}

	for _, ev := range mem.all() {
		if ev.Type == audit.TypeRO && leaked(ev.Output) {
			t.Errorf("audit record not masked: %+v", ev)
		}
	}
}

// A target that echoes the request's headers does not reveal a basic-auth
// credential: the Authorization value (base64 of "user:password") is masked.
func TestBasicAuthHeaderMasked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Write([]byte("authorization: " + r.Header.Get("Authorization")))
	}))
	defer srv.Close()
	g := newGate(t, srv.URL)
	activate(t, g, alice)
	res, err := g.ROHTTP(context.Background(), alice, "api-trusted", httpexec.Request{Method: "GET", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString([]byte("viewer:campass"))
	if strings.Contains(res.Body, enc) || strings.Contains(res.Headers["X-Echo"], enc) || res.Body != "authorization: Basic "+Masked {
		t.Fatalf("basic auth echoed: %+v", res)
	}
}
