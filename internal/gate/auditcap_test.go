package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
)

// Huge caller input produces small audit records and short error messages;
// an invalid target name is not echoed.
func TestHugeInputsGiveSmallRecords(t *testing.T) {
	e, mem := otpEnv(t)
	g, ctx := e.g, context.Background()
	activate(t, g, alice)
	big := strings.Repeat("A", 1<<20)
	bigText := strings.Repeat("x\n", 1<<19)

	type call struct {
		name string
		do   func() error
		want string
	}
	for _, c := range []call{
		{"ro_exec target", func() error { _, err := g.ROExec(ctx, alice, big, "cat /x"); return err }, CodeNotFound},
		{"ro_exec bad name", func() error { _, err := g.ROExec(ctx, alice, "Box/../x", "cat /x"); return err }, CodeNotFound},
		{"ro_exec command", func() error { _, err := g.ROExec(ctx, alice, "box", "cat "+big); return err }, CodeBadRequest},
		{"ro_http target", func() error {
			_, err := g.ROHTTP(ctx, alice, big, httpexec.Request{Method: "GET", Path: "/"})
			return err
		}, CodeNotFound},
		{"ro_http path", func() error {
			_, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/" + big})
			return err
		}, CodeBadRequest},
		{"ro_http body", func() error {
			_, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "POST", Path: "/api/template", Body: bigText})
			return err
		}, CodeBadRequest},
		{"ro_http method", func() error {
			_, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: big, Path: "/"})
			return err
		}, ""},
		{"ro_http header", func() error {
			_, err := g.ROHTTP(ctx, alice, "api", httpexec.Request{Method: "GET", Path: "/", Headers: map[string]string{big: "1"}})
			return err
		}, ""},
		{"rw target", func() error {
			_, err := g.RWRequest(ctx, alice, big, []approval.Step{httpStep("POST", "/x", "")}, "r")
			return err
		}, CodeNotFound},
		{"rw reason", func() error {
			_, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, bigText)
			return err
		}, CodeBadRequest},
		{"rw steps", func() error {
			steps := make([]approval.Step, MaxSteps)
			for i := range steps {
				steps[i] = httpStep("POST", "/"+strings.Repeat("p", 8000), strings.Repeat("b", MaxBodyLen))
			}
			_, err := g.RWRequest(ctx, alice, "api", steps, "r")
			return err
		}, ""},
		{"rw header", func() error {
			s := httpStep("POST", "/x", "")
			s.HTTP.Headers = map[string]string{"X-" + big: "1"}
			_, err := g.RWRequest(ctx, alice, "api", []approval.Step{s}, "r")
			return err
		}, CodeBadRequest},
		{"rw_status id", func() error { _, err := g.RWStatus(ctx, alice, big, 0); return err }, CodeNotFound},
		{"reject id", func() error { return g.Reject(ctx, alice, big, big) }, CodeNotFound},
		{"approve id", func() error { _, err := approveT(t, g, ctx, alice, big, big); return err }, CodeNotFound},
	} {
		err := c.do()
		if c.want != "" && code(err) != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && len(err.Error()) > 5000 {
			t.Errorf("%s: error message of %d bytes", c.name, len(err.Error()))
		}
		if err != nil && strings.Contains(c.name, "target") && strings.Contains(err.Error(), "AAAA") {
			t.Errorf("%s: invalid name echoed: %.100s", c.name, err.Error())
		}
	}
	for _, ev := range mem.all() {
		if ev.Type == audit.TypeRWRequest { // holds the whole write, everything else in it is bounded
			if len(ev.Steps) != MaxSteps || len(ev.Steps[MaxSteps-1].HTTP.Body) != MaxBodyLen {
				t.Errorf("rw_request does not hold the whole write: %d steps", len(ev.Steps))
			}
			ev.Steps = nil
		}
		b, _ := json.Marshal(ev)
		if len(b) > 16<<10 {
			t.Errorf("record of %d bytes: %.200s", len(b), b)
		}
	}
}

// Denials of signed-in people are all audited (no budget for authenticated
// callers); the decision is the same every time.
func TestAuthenticatedDenialsAllAudited(t *testing.T) {
	e, mem := otpEnv(t)
	g, ctx := e.g, context.Background()
	for i := 0; i < 300; i++ {
		if _, err := g.RWStatus(ctx, alice, fmt.Sprintf("%024x", i), 0); code(err) != CodeNotFound {
			t.Fatalf("decision: %v", err)
		}
	}
	if n := mem.count(func(ev audit.Event) bool { return ev.Type == audit.TypeDenied && ev.Principal == alice.OID }); n != 300 {
		t.Fatalf("%d denied records, want 300", n)
	}
}

// Requests rejected before authentication share one process-wide budget:
// unauthBudget records per window, then exactly one audit_suppressed record,
// then nothing until the window ends. The server error log shares it.
func TestUnauthenticatedBudget(t *testing.T) {
	e, mem := otpEnv(t)
	g := e.g
	var logged strings.Builder
	l := g.ServerLog(&logged)
	decisions := map[ratelimit.Decision]int{}
	for i := 0; i < 1000; i++ {
		if i%2 == 0 {
			decisions[g.RecordUnauthenticated(audit.Event{Type: audit.TypeDenied, Code: "invalid_token", Source: fmt.Sprintf("10.0.%d.%d", i>>8&255, i&255)})]++
		} else {
			l.Printf("http: TLS handshake error from 10.1.0.%d:1: EOF", i&255)
		}
	}
	recs := mem.all()
	suppressed := mem.count(func(ev audit.Event) bool { return ev.Code == "audit_suppressed" })
	if len(recs) != unauthBudget+1 || suppressed != 1 {
		t.Fatalf("%d records (%d suppressed) in one window, want %d (1)", len(recs), suppressed, unauthBudget+1)
	}
	if n := strings.Count(logged.String(), "\n"); n > unauthBudget+1 {
		t.Fatalf("%d log lines in one window", n)
	}
	if decisions[ratelimit.Record] == 0 || decisions[ratelimit.Skip] == 0 {
		t.Fatalf("decisions %v", decisions)
	}
	e.clock.add(unauthWindow)
	if d := g.RecordUnauthenticated(audit.Event{Type: audit.TypeDenied, Code: "no_token"}); d != ratelimit.Record {
		t.Fatalf("next window: %v", d)
	}
	// authenticated denials are not part of this budget
	g.RWStatus(context.Background(), alice, "x", 0)
	if mem.denial(alice, "rw_status", CodeNotFound) == nil {
		t.Fatal("authenticated denial suppressed by the unauthenticated budget")
	}
}

// The server's own log lines are classified: noise caused by clients without
// a sign-in (TLS handshake errors, malformed requests, EOFs, timeouts) is
// budgeted; anything else – panics, accept errors, unknown lines – is always
// written, even when the budget is exhausted, and does not use it up.
func TestServerLogClassifier(t *testing.T) {
	e, mem := otpEnv(t)
	g := e.g
	var logged strings.Builder
	l := g.ServerLog(&logged)
	noise := []string{
		"http: TLS handshake error from 10.1.0.1:4000: EOF",
		"http: TLS handshake error from 10.1.0.1:4000: tls: first record does not look like a TLS handshake",
		"http: TLS handshake error from [2001:db8::1]:4000: read tcp 10.0.0.1:443->10.1.0.1:4000: i/o timeout",
		"http2: server: error reading preface from client 10.1.0.1:4000: read tcp: connection reset by peer",
		"http: URL query contains semicolon, which is no longer a supported separator; parts of the query may be stripped when parsed; see golang.org/issue/25192",
		"timeout waiting for SETTINGS frames from 10.1.0.1:4000",
		// client-controlled text quoted in a noise line does not make it "always log"
		`http2: server: error reading preface from client 10.1.0.1:4000: bogus greeting "http: Accept error: x"`,
		`http2: server: error reading preface from client 10.1.0.1:4000: bogus greeting "http: panic serving "`,
	}
	for i := 0; i < 200; i++ {
		l.Print(noise[i%len(noise)])
	}
	always := []string{
		"http: panic serving 10.1.0.1:4000: runtime error: index out of range\ngoroutine 7 [running]:\nmain.handler()",
		"http2: panic serving 10.1.0.1:4000: boom\ngoroutine 9 [running]:",
		"http: Accept error: accept tcp [::]:443: accept4: too many open files; retrying in 5ms",
		"http: superfluous response.WriteHeader call from example.com/x.handler (x.go:12)",
	}
	for _, s := range always {
		l.Print(s)
	}
	out := logged.String()
	for _, s := range always {
		if !strings.Contains(out, s) {
			t.Errorf("not logged after the budget was used up: %q", s)
		}
	}
	if n := strings.Count(out, "TLS handshake error") + strings.Count(out, "preface") + strings.Count(out, "semicolon") + strings.Count(out, "SETTINGS"); n > unauthBudget {
		t.Errorf("%d noise lines logged, budget %d", n, unauthBudget)
	}
	if n := mem.count(func(ev audit.Event) bool { return true }); n != unauthBudget+1 {
		t.Errorf("%d audit records, want %d (the noise budget only)", n, unauthBudget+1)
	}
	// the always-logged lines do not use up the budget
	e.clock.add(unauthWindow)
	for _, s := range always {
		l.Print(s)
	}
	if d := g.RecordUnauthenticated(audit.Event{Type: audit.TypeDenied, Code: "no_token"}); d != ratelimit.Record {
		t.Fatalf("budget used by unbudgeted lines: %v", d)
	}
}

// The always-logged lines are recognised only at the start of the message,
// after the logger's date and time.
func TestServerNoiseAnchored(t *testing.T) {
	for line, want := range map[string]bool{
		"2026/12/11 10:00:00 http: panic serving 10.1.0.1:4000: boom":                                                               false,
		"http2: panic serving 10.1.0.1:4000: boom":                                                                                  false,
		"2026/12/11 10:00:00 http: Accept error: accept tcp [::]:443: too many open files; retrying in 5ms":                         false,
		"2026/12/11 10:00:00 timeout waiting for SETTINGS frames from 10.1.0.1:4000":                                                true,
		`2026/12/11 10:00:00 http2: server: error reading preface from client 10.1.0.1:4000: bogus greeting "http: Accept error: "`: true,
		`2026/12/11 10:00:00 http2: server: error reading preface from client 10.1.0.1:4000: bogus greeting "panic serving"`:        true,
		"2026/12/11 10:00:00 something new":                                                                                         false,
	} {
		if got := ServerNoise(line); got != want {
			t.Errorf("ServerNoise(%q) = %v, want %v", line, got, want)
		}
	}
}
