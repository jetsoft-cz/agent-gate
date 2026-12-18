package gate

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
)

// Concurrent approvals of one request: exactly one succeeds and the steps run
// exactly once.
func TestConcurrentApprovalsExecuteOnce(t *testing.T) {
	srv, hits := recorder(t, func(string) int { return 200 })
	e := newEnv(t, srv.URL)
	g := e.g
	activate(t, g, alice)
	r, err := g.RWRequest(context.Background(), alice, "api", []approval.Step{httpStep("POST", "/a", ""), httpStep("POST", "/b", "")}, "r")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var dones []<-chan struct{}
	start := make(chan struct{})
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if done, err := approveT(t, g, context.Background(), alice, r.ID, r.Hash); err == nil {
				mu.Lock()
				dones = append(dones, done)
				mu.Unlock()
			} else if code(err) != CodeNotPending {
				t.Errorf("unexpected refusal: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if len(dones) != 1 {
		t.Fatalf("%d approvals succeeded", len(dones))
	}
	<-dones[0]
	if h := hits(); len(h) != 2 {
		t.Fatalf("target saw %d requests: %+v", len(h), h)
	}
}

// The activation ends by time in the middle of a batch: the step before runs,
// the step after is not executed, and the result says so.
func TestActivationEndsMidBatch(t *testing.T) {
	var e *env
	srv, hits := recorder(t, func(path string) int {
		if path == "/one" {
			e.clock.add(11 * time.Minute) // "short" opens for 10 minutes
		}
		return 200
	})
	e = newEnv(t, srv.URL)
	g := e.g
	activate(t, g, alice)
	r, err := g.RWRequest(context.Background(), alice, "short", []approval.Step{httpStep("POST", "/one", ""), httpStep("POST", "/two", "")}, "r")
	if err != nil {
		t.Fatal(err)
	}
	done, err := approveT(t, g, context.Background(), alice, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	got, _ := g.RWGet(alice, r.ID)
	if got.State != approval.Failed || len(got.Results) != 2 || !got.Results[0].OK || got.Results[1].OK ||
		!strings.Contains(got.Results[1].Error, "not executed") || !strings.Contains(got.Results[1].Error, CodeLocked) {
		t.Fatalf("result %+v", got.Results)
	}
	if h := hits(); len(h) != 1 || h[0].path != "/one" {
		t.Fatalf("target saw %+v", h)
	}
}
