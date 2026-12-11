package gate

import (
	"context"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

// Headers that make many servers treat a GET as another method or route are
// refused in ro (the agent must use rw), and allowed in rw.
func TestROMethodOverrideHeadersRefused(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g := e.g
	activate(t, g, alice)
	for _, h := range []string{"X-HTTP-Method", "x-http-method-override", "X-Method-Override", "X-ORIGINAL-URL", "X-Rewrite-URL", "X-Original-Method"} {
		for _, target := range []string{"api", "api-trusted"} {
			_, err := g.ROHTTP(context.Background(), alice, target, httpexec.Request{Method: "GET", Path: "/", Headers: map[string]string{h: "DELETE"}})
			if code(err) != CodeDenied {
				t.Errorf("%s on %s: %v", h, target, err)
			}
		}
		if _, err := g.RWRequest(context.Background(), alice, "api", []approval.Step{{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Headers: map[string]string{h: "DELETE"}}}}, "r"); err != nil {
			t.Errorf("%s in rw: %v", h, err)
		}
	}
	if len(hits()) != 0 {
		t.Fatal("a refused request reached the target")
	}
	if _, err := g.ROHTTP(context.Background(), alice, "api", httpexec.Request{Method: "GET", Path: "/", Headers: map[string]string{"Accept": "application/json"}}); err != nil {
		t.Fatalf("ordinary header: %v", err)
	}
}
