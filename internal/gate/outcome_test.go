package gate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

// dropper answers like recorder, but drops the connection of the first
// request to a path in drop without answering (the request did arrive).
func dropper(t *testing.T, drop ...string) (*httptest.Server, func() []string) {
	var mu sync.Mutex
	var hits []string
	dropped := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.Method+" "+r.URL.Path)
		first := !dropped[r.URL.Path]
		dropped[r.URL.Path] = true
		mu.Unlock()
		for _, p := range drop {
			if p == r.URL.Path && first {
				if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
					c.Close()
				}
				return
			}
		}
		w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), hits...) }
}

// A write step whose connection is lost after it was sent is not a failure
// and not repeated: its outcome is unknown, the request ends in state
// "unknown", later steps do not run, and the audit says outcome_unknown.
func TestRWOutcomeUnknown(t *testing.T) {
	srv, hits := dropper(t, "/lost")
	g := newGate(t, srv.URL)
	rec := &memAudit{}
	g.Audit = rec
	ctx := context.Background()
	activate(t, g, alice)
	r, err := g.RWRequest(ctx, alice, "api", []approval.Step{
		httpStep("POST", "/ok", ""), httpStep("POST", "/lost", ""), httpStep("POST", "/never", ""),
	}, "batch")
	if err != nil {
		t.Fatal(err)
	}
	done, err := approveT(t, g, ctx, alice, r.ID, r.Hash)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	st, _ := g.RWStatus(ctx, alice, r.ID, 0)
	if st.State != approval.Unknown || len(st.Results) != 2 || st.Results[1].OK || st.Results[1].Outcome != approval.OutcomeUnknown ||
		!strings.Contains(st.Results[1].Error, "not a failure") || st.Results[0].Outcome != "" {
		t.Fatalf("status %+v", st)
	}
	if !st.Final() {
		t.Error("state unknown must be final")
	}
	if got := hits(); len(got) != 2 || got[1] != "POST /lost" {
		t.Errorf("target got %q – the lost step must not be sent again", got)
	}
	found := false
	for _, e := range rec.all() {
		if e.Type == audit.TypeRWResult && e.Step == 2 {
			found = e.Code == CodeOutcomeUnknown
		}
	}
	if !found {
		t.Errorf("no rw_result with code %s in %+v", CodeOutcomeUnknown, rec.all())
	}
}

// A read whose connection is lost after it was sent is sent again; a read
// route with another method is not, and its error is outcome_unknown.
func TestROOutcomeUnknown(t *testing.T) {
	srv, hits := dropper(t, "/api/states", "/api/template")
	g := newGate(t, srv.URL)
	ctx := context.Background()
	activate(t, g, alice)
	res, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/api/states"})
	if err != nil || res.Body != "ok" {
		t.Fatalf("GET: %v %+v", err, res)
	}
	_, err = g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "POST", Path: "/api/template", Body: "{}"})
	if code(err) != CodeOutcomeUnknown {
		t.Fatalf("POST read route: want %s, got %v", CodeOutcomeUnknown, err)
	}
	if got := hits(); len(got) != 3 {
		t.Errorf("target got %q", got)
	}
}
