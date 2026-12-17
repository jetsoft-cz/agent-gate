package gate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
	"github.com/jetsoft-cz/agent-gate/internal/runner"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel/tunneltest"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// fastRetry is the runner's retry policy with every wait divided by 1000.
func fastRetry(st runner.RetryState, a runner.Attempt, rnd float64) runner.Retry {
	r := runner.NextRetry(st, a, rnd)
	r.Wait /= 1000
	return r
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type runnerEnv struct {
	*polEnv
	gate *tunneltest.Gate
}

func newRunnerEnv(t *testing.T) *runnerEnv {
	t.Helper()
	e := newPolicyEnv(t)
	e.importDoc(t)
	t.Cleanup(e.g.hub.Close)
	return &runnerEnv{polEnv: e, gate: tunneltest.StartGate(t, "gate.test", e.g.RunnerHandler())}
}

func (e *runnerEnv) identity(t *testing.T) string {
	t.Helper()
	v, err := e.g.Runners(root)
	if err != nil || v.Identity == "" || !v.IdentityReady {
		t.Fatalf("identity: %+v %v", v, err)
	}
	return v.Identity
}

type testRunner struct {
	*runner.Runner
	log    *syncBuf
	dials  chan string
	stop   context.CancelFunc
	done   chan struct{}
	dir    string
	mu     sync.Mutex
	routes map[string]string
}

func (tr *testRunner) route(dest, to string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.routes[dest] = to
}

// startRunner runs a runner for the env's gate with dests; routes sends a
// destination to a loopback address (the gate itself could not reach the
// destination's name).
func (e *runnerEnv) startRunner(t *testing.T, dir, gateKey string, dests []string, routes map[string]string) *testRunner {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}
	cfg, err := runner.ConfigFromFields(runner.Config{GateURL: "https://gate.test", GateKey: gateKey, Destinations: dests}, dir)
	if err != nil {
		t.Fatal(err)
	}
	tr := &testRunner{log: &syncBuf{}, dials: make(chan string, 64), done: make(chan struct{}), dir: dir, routes: map[string]string{}}
	for k, v := range routes {
		tr.routes[k] = v
	}
	r, err := runner.New(cfg, runner.Options{RootCAs: e.gate.Roots, DialGate: e.gate.Dial, Out: tr.log, Retry: fastRetry,
		Machine: "test-host", Version: "test",
		DialDest: func(ctx context.Context, network, addr string) (net.Conn, error) {
			select {
			case tr.dials <- addr:
			default:
			}
			tr.mu.Lock()
			to, ok := tr.routes[addr]
			tr.mu.Unlock()
			if !ok {
				return nil, fmt.Errorf("no route to %s", addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, to)
		}})
	if err != nil {
		t.Fatal(err)
	}
	tr.Runner = r
	ctx, cancel := context.WithCancel(context.Background())
	tr.stop = func() { cancel(); <-tr.done }
	go func() { defer close(tr.done); r.Run(ctx) }()
	t.Cleanup(tr.stop)
	return tr
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// approve waits for r to be pending and approves it as name.
func (e *runnerEnv) approve(t *testing.T, r *testRunner, name string) {
	t.Helper()
	waitFor(t, "pending", func() bool { _, ok := e.g.hub.PendingByID(r.ID()); return ok })
	waitState(t, r, runner.StatePendingApproval)
	e.must(t, "approve", func() (*PolicyChange, error) {
		return e.g.PrepareRunnerApproval(context.Background(), root, adminAddr, r.ID(), name, "test site")
	})
}

func waitState(t *testing.T, r *testRunner, want string) {
	t.Helper()
	waitFor(t, "runner state "+want, func() bool { return r.State() == want })
}

// sshBox generates the key of target name in the store, starts an SSH server
// for it and defines the target at host:22 via runner (the gate cannot
// resolve host: only the runner's route reaches the server).
func (e *runnerEnv) sshBox(t *testing.T, name, host, via string) *sshtest.Server {
	t.Helper()
	c, err := e.g.PrepareSecret(context.Background(), root, SecretForm{Op: SecretGenerateSSH, Name: "ssh:" + name, Username: "root",
		URI: "ssh://" + host + ":22", ReadOnly: true, Secret: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.confirmSecret(t, root, e.rootKey, c); err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.Record.Public))
	if err != nil {
		t.Fatal(err)
	}
	srv := sshtest.Start(t, pub)
	e.defineBox(t, name, host, via, srv.HostKeyLine())
	return srv
}

func (e *runnerEnv) defineBox(t *testing.T, name, host, via, hostKey string) {
	t.Helper()
	e.must(t, "target "+name, e.item(t, config.KindTarget, name, fmt.Sprintf("kind = \"ssh\"\nhost = %q\nport = 22\nvia = %q\nhost_key = %q\nro = { mode = \"ssh-allowlist\", user = \"root\", credential = %q, allowlist = \"read\" }\n", host, via, hostKey, name)))
	e.unlockRoot(t)
}

// noLeak fails if an agent-facing text names the runner or a destination.
func noLeak(t *testing.T, what, s string, words ...string) {
	t.Helper()
	for _, w := range words {
		if strings.Contains(s, w) {
			t.Fatalf("%s leaks %q: %s", what, w, s)
		}
	}
}

func (e *runnerEnv) openRecords() []audit.Event {
	var out []audit.Event
	for _, ev := range e.rec.all() {
		if ev.Code == "runner_open" {
			out = append(out, ev)
		}
	}
	return out
}

// The whole path: a new runner is pending, an administrator approves it with
// a passkey, it connects and the gate proves itself; an ro call to an SSH
// target reachable only through the runner works, its audit record names
// the runner, and nothing the agent sees does.
func TestRunnerEndToEnd(t *testing.T) {
	e := newRunnerEnv(t)
	ctx := context.Background()
	id := e.identity(t)
	r := e.startRunner(t, "", id, []string{"box.internal:22"}, nil)
	e.approve(t, r, "site-a")
	waitState(t, r, runner.StateConnected)

	srv := e.sshBox(t, "box", "box.internal", "site-a")
	r.route("box.internal:22", srv.Addr)
	res, err := e.g.ROExec(ctx, root, "box", "cat /etc/hostname")
	if err != nil || res.ExitCode != 0 || len(srv.Received()) != 1 {
		t.Fatalf("ro through the runner: %+v %v", res, err)
	}
	var ro *audit.Event
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypeRO && ev.Target == "box" {
			ro = &ev
		}
	}
	if ro == nil || ro.Via != "site-a" {
		t.Fatalf("the ro record must name the runner: %+v", ro)
	}
	if !strings.Contains(r.log.String(), "open box.internal:22") {
		t.Fatalf("the runner's local log must record the connection:\n%s", r.log.String())
	}
	waitFor(t, "close logged with bytes", func() bool { return strings.Contains(r.log.String(), "close box.internal:22: closed,") })

	waitFor(t, "both connections", func() bool { return e.g.hub.Runners()["site-a"].Connections == 2 })
	// The Runners page
	v, _ := e.g.Runners(root)
	if len(v.Runners) != 1 || v.Runners[0].State != "connected" || v.Runners[0].ID != r.ID() || v.Runners[0].Reported == nil ||
		len(v.Runners[0].UsedBy) != 1 || v.Runners[0].Reported.Destinations[0] != "box.internal:22" || v.Runners[0].Connections != 2 {
		t.Fatalf("runners page: %+v", v.Runners)
	}
	// the agent's views of targets never name via
	st, err := e.g.Status(root)
	if err != nil {
		t.Fatal(err)
	}
	noLeak(t, "list_targets", fmt.Sprintf("%+v", st), "site-a")
	sh, err := e.g.TargetSheet(ctx, root, "box")
	if err != nil {
		t.Fatal(err)
	}
	noLeak(t, "the target sheet", fmt.Sprintf("%+v", sh), "site-a", "runner")

	// A runner still referenced cannot be removed.
	if _, err := e.g.PrepareRunnerRemoval(ctx, root, adminAddr, "site-a"); err == nil || !strings.Contains(err.Error(), "box") {
		t.Fatalf("removing a runner in use: %v", err)
	}
}

// A destination not on the runner's list is refused by the runner; the
// agent gets "unavailable" without detail, the audit log has the reason.
func TestRunnerRefusesUnlistedDestination(t *testing.T) {
	e := newRunnerEnv(t)
	r := e.startRunner(t, "", e.identity(t), []string{"box.internal:22"}, nil)
	e.approve(t, r, "site-a")
	waitState(t, r, runner.StateConnected)
	srv := e.sshBox(t, "box", "nas.internal", "site-a")
	r.route("nas.internal:22", srv.Addr)
	_, err := e.g.ROExec(context.Background(), root, "box", "cat /etc/hostname")
	var ge *Error
	if !errors.As(err, &ge) || ge.Code != CodeUnavailable {
		t.Fatalf("want unavailable, got %v", err)
	}
	noLeak(t, "the agent's error", err.Error(), "site-a", "nas.internal", "not_allowed", "runner")
	recs := e.openRecords()
	if len(recs) != 1 || recs[0].Via != "site-a" || !strings.Contains(recs[0].Message, proto.ReasonNotAllowed) || !strings.Contains(recs[0].Message, "nas.internal:22") {
		t.Fatalf("audit: %+v", recs)
	}
	if len(srv.Received()) != 0 {
		t.Fatal("the destination must not be reached")
	}
	if !strings.Contains(r.log.String(), "refused nas.internal:22: not on the destination list") {
		t.Fatalf("runner log:\n%s", r.log.String())
	}
}

// A runner that is not connected: unavailable, neutral.
func TestRunnerOffline(t *testing.T) {
	e := newRunnerEnv(t)
	r := e.startRunner(t, "", e.identity(t), []string{"box.internal:22"}, nil)
	e.approve(t, r, "site-a")
	waitState(t, r, runner.StateConnected)
	e.sshBox(t, "box", "box.internal", "site-a")
	r.stop()
	waitFor(t, "offline", func() bool { return e.g.hub.Runners()["site-a"].Connections == 0 })
	_, err := e.g.ROExec(context.Background(), root, "box", "cat /etc/hostname")
	var ge *Error
	if !errors.As(err, &ge) || ge.Code != CodeUnavailable {
		t.Fatalf("want unavailable, got %v", err)
	}
	noLeak(t, "the agent's error", err.Error(), "site-a", "box.internal", "offline")
	if recs := e.openRecords(); len(recs) != 1 || !strings.Contains(recs[0].Message, "offline") {
		t.Fatalf("audit: %+v", recs)
	}
}

// Host keys are verified through the tunnel: a runner that sends the
// connection to another SSH server is caught by the gate.
func TestRunnerHostKeyStillVerified(t *testing.T) {
	e := newRunnerEnv(t)
	r := e.startRunner(t, "", e.identity(t), []string{"box.internal:22"}, nil)
	e.approve(t, r, "site-a")
	waitState(t, r, runner.StateConnected)
	srv := e.sshBox(t, "box", "box.internal", "site-a")
	_, otherPub := sshtest.ClientKey(t)
	other := sshtest.Start(t, otherPub) // another host key
	r.route("box.internal:22", other.Addr)
	_, err := e.g.ROExec(context.Background(), root, "box", "cat /etc/hostname")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "host key") {
		t.Fatalf("a redirected connection must fail the host key check: %v", err)
	}
	if len(srv.Received())+len(other.Received()) != 0 {
		t.Fatal("no command may run")
	}
}

// Disabling a runner closes its live streams at once; enabling lets it
// back in; a disabled runner's state is disabled.
func TestRunnerDisableClosesStreams(t *testing.T) {
	e := newRunnerEnv(t)
	echo := echoServer(t)
	r := e.startRunner(t, "", e.identity(t), []string{"echo.internal:7"}, map[string]string{"echo.internal:7": echo})
	e.approve(t, r, "site-a")
	waitState(t, r, runner.StateConnected)
	c, err := e.g.hub.Dial(context.Background(), "site-a", "echo.internal", 7)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := c.Read(buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	e.must(t, "disable", func() (*PolicyChange, error) {
		return e.g.PrepareRunnerState(context.Background(), root, adminAddr, "site-a", true)
	})
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(buf); err == nil || errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		t.Fatalf("the stream must be closed at once: %v", err)
	}
	waitState(t, r, runner.StateDisabled)
	if _, err := e.g.hub.Dial(context.Background(), "site-a", "echo.internal", 7); err == nil {
		t.Fatal("a disabled runner opens nothing")
	}
	e.must(t, "enable", func() (*PolicyChange, error) {
		return e.g.PrepareRunnerState(context.Background(), root, adminAddr, "site-a", false)
	})
	// disabled retries after 5 min (scaled: 300 ms)
	waitState(t, r, runner.StateConnected)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// Locking the gate (the last activation ended) closes streams and leaves the
// runners waiting for the gate; the next unlock proves it again.
func TestRunnerWaitsWhileGateLocked(t *testing.T) {
	e := newRunnerEnv(t)
	echo := echoServer(t)
	r := e.startRunner(t, "", e.identity(t), []string{"echo.internal:7"}, map[string]string{"echo.internal:7": echo})
	e.approve(t, r, "site-a")
	waitState(t, r, runner.StateConnected)
	c, err := e.g.hub.Dial(context.Background(), "site-a", "echo.internal", 7)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e.g.vault.LockAll()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("locking must close the streams: %v", err)
	}
	waitState(t, r, runner.StateWaitingForGate)
	if _, err := e.g.hub.Dial(context.Background(), "site-a", "echo.internal", 7); err == nil || !strings.Contains(err.(interface{ Detail() string }).Detail(), "gate_locked") {
		t.Fatalf("a locked gate opens nothing: %v", err)
	}
	e.unlockRoot(t)
	waitState(t, r, runner.StateConnected)
	if c, err := e.g.hub.Dial(context.Background(), "site-a", "echo.internal", 7); err != nil {
		t.Fatalf("after the unlock: %v", err)
	} else {
		c.Close()
	}
}

// A runner configured with another gate key (or talking to an imposter that
// has the gate's address and certificate but not its identity key) opens
// nothing and says so.
func TestRunnerRefusesGateWithoutIdentity(t *testing.T) {
	e := newRunnerEnv(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	r := e.startRunner(t, "", proto.FormatKey(pub), []string{"box.internal:22"}, nil)
	e.approve(t, r, "site-a")
	waitFor(t, "the proof failure", func() bool {
		return strings.Contains(r.log.String(), "SECURITY: the gate failed to prove its identity")
	})
	if r.State() == runner.StateConnected {
		t.Fatal("the runner must not consider itself connected")
	}
	e.sshBox(t, "box", "box.internal", "site-a")
	if _, err := e.g.ROExec(context.Background(), root, "box", "cat /etc/hostname"); err == nil {
		t.Fatal("nothing can be opened")
	}
	select {
	case d := <-r.dials:
		t.Fatalf("the runner dialed %s", d)
	default:
	}
}

// One key is one runner: a second process with the same key replaces the
// first (audited).
func TestRunnerSameKeyReplaces(t *testing.T) {
	e := newRunnerEnv(t)
	id := e.identity(t)
	dir := t.TempDir()
	r1 := e.startRunner(t, dir, id, nil, nil)
	e.approve(t, r1, "site-a")
	waitState(t, r1, runner.StateConnected)
	r2 := e.startRunner(t, dir, id, nil, nil)
	if r2.ID() != r1.ID() {
		t.Fatal("same key file, same id")
	}
	waitFor(t, "replaced", func() bool {
		for _, ev := range e.records(audit.TypeRunner) {
			if ev.Code == "replaced" {
				return true
			}
		}
		return false
	})
	r1.stop()
	waitState(t, r2, runner.StateConnected)
}

// Changing a target to plain HTTP through a runner is refused (H6).
func TestRunnerPlainHTTPRefused(t *testing.T) {
	e := newRunnerEnv(t)
	r := e.startRunner(t, "", e.identity(t), nil, nil)
	e.approve(t, r, "site-a")
	_, err := e.item(t, config.KindTarget, "web", "kind = \"http\"\nbase_url = \"http://web.internal\"\nallow_plain_http = true\nvia = \"site-a\"\nro = { mode = \"http-get\", credential = \"api\", auth = \"bearer\" }\n")()
	if err == nil || !strings.Contains(err.Error(), "http") {
		t.Fatalf("plain http via a runner: %v", err)
	}
	_, err = e.item(t, config.KindTarget, "web", "kind = \"http\"\nbase_url = \"https://web.internal\"\nvia = \"nope\"\nro = { mode = \"http-get\", credential = \"api\", auth = \"bearer\" }\n")()
	if err == nil || !strings.Contains(err.Error(), "unknown runner") {
		t.Fatalf("unknown runner: %v", err)
	}
}

// The identity record cannot be substituted by whoever writes the store's
// file: a record sealed to the store's public key without the store's MAC is
// not used.
func TestGateIdentitySubstituted(t *testing.T) {
	e := newRunnerEnv(t)
	good := e.identity(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := e.store.Put(local.Entry{Name: vault.GateIdentityRecord, Secret: priv.Seed(), Public: proto.FormatKey(pub),
		Description: "agent-gate:identity-mac " + strings.Repeat("0", 64)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	e.g.vault.LockAll()
	e.unlockRoot(t)
	v, _ := e.g.Runners(root)
	if v.IdentityReady || v.IdentityProblem == "" || v.Identity == good {
		t.Fatalf("a substituted identity must not be used: %+v", v)
	}
}

// The identity record is not a secret of the Secrets page: not listed, not
// removable, not replaceable there.
func TestGateIdentityHiddenFromSecrets(t *testing.T) {
	e := newPolicyEnv(t)
	v, err := e.g.Secrets(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range v.Records {
		if r.Name == vault.GateIdentityRecord {
			t.Fatal("the identity record is listed")
		}
	}
	if _, err := e.g.PrepareSecretRemove(context.Background(), root, vault.GateIdentityRecord); err == nil {
		t.Fatal("the identity record must not be removable as a secret")
	}
	if _, err := e.g.PrepareSecret(context.Background(), root, SecretForm{Op: SecretPut, Name: vault.GateIdentityRecord, Secret: []byte("x")}); err == nil {
		t.Fatal("the identity record must not be replaceable as a secret")
	}
	if _, err := e.g.SecretPublic(root, vault.GateIdentityRecord); err == nil {
		t.Fatal("not downloadable")
	}
}
