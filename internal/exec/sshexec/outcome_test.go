package sshexec

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/exec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
)

// flakyDialer breaks its first `broken` connections at once (the peer
// closes before the SSH banner – what a dropped tunnel looks like) and dials
// the server for real afterwards. It keeps the real connections.
type flakyDialer struct {
	mu     sync.Mutex
	broken int
	dials  int
	conns  []net.Conn
}

func (d *flakyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dials++
	if d.broken > 0 {
		d.broken--
		d.mu.Unlock()
		// the client's banner gets through, then the connection ends: the
		// client reads EOF, like a stream through a runner that broke
		client, server := net.Pipe()
		go func() {
			server.Read(make([]byte, 256))
			server.Close()
		}()
		return client, nil
	}
	d.mu.Unlock()
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err == nil {
		d.mu.Lock()
		d.conns = append(d.conns, c)
		d.mu.Unlock()
	}
	return c, err
}

func (d *flakyDialer) count() int { d.mu.Lock(); defer d.mu.Unlock(); return d.dials }

// A connection that breaks during the SSH handshake is opened again; the
// command runs exactly once.
func TestRetryBrokenHandshake(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	d := &flakyDialer{broken: 2}
	sp := spec(t, s, key)
	sp.Dial = d
	res, err := Run(context.Background(), sp, "echo-cmd")
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "echo-cmd" || res.Attempts != 3 || d.count() != 3 || len(s.Received()) != 1 {
		t.Fatalf("res %+v, dials %d, received %q", res, d.count(), s.Received())
	}
}

// After the last attempt the failure is "not started" – nothing ran.
func TestRetryGivesUp(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	d := &flakyDialer{broken: 10}
	sp := spec(t, s, key)
	sp.Dial = d
	_, err := Run(context.Background(), sp, "echo-cmd")
	if !errors.Is(err, exec.ErrNotStarted) || errors.Is(err, exec.ErrOutcomeUnknown) {
		t.Fatalf("want ErrNotStarted, got %v", err)
	}
	if d.count() != len(exec.RetryDelays)+1 || len(s.Received()) != 0 {
		t.Fatalf("dials %d, received %q", d.count(), s.Received())
	}
}

// A host key mismatch or a refused key is final: no second attempt.
func TestNoRetryOnRefusal(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	other := startServer(t, pub)

	d := &flakyDialer{}
	sp := spec(t, s, key)
	sp.HostKey, sp.Dial = other.HostKeyLine(), d
	if _, err := Run(context.Background(), sp, "x"); !errors.Is(err, ErrHostKey) || !errors.Is(err, exec.ErrNotStarted) {
		t.Fatalf("host key: %v", err)
	}
	if d.count() != 1 {
		t.Fatalf("host key: %d dials", d.count())
	}

	otherKey, _ := clientKey(t)
	d = &flakyDialer{}
	sp = spec(t, s, otherKey)
	sp.Dial = d
	if _, err := Run(context.Background(), sp, "x"); !errors.Is(err, exec.ErrNotStarted) {
		t.Fatalf("auth: %v", err)
	}
	if d.count() != 1 {
		t.Fatalf("auth: %d dials", d.count())
	}
}

// The connection is lost while the command runs: the outcome is unknown,
// and the command is not sent again.
func TestConnectionLostWhileRunning(t *testing.T) {
	key, pub := clientKey(t)
	started := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	s := sshtest.StartWith(t, pub, func(cmd string, _ []byte) (string, string, int) {
		close(started)
		<-release
		return "", "", 0
	})
	d := &flakyDialer{}
	sp := spec(t, s, key)
	sp.Dial = d
	go func() {
		<-started
		d.mu.Lock()
		for _, c := range d.conns {
			c.Close()
		}
		d.mu.Unlock()
	}()
	_, err := Run(context.Background(), sp, "write-something")
	if !errors.Is(err, exec.ErrOutcomeUnknown) || errors.Is(err, exec.ErrNotStarted) {
		t.Fatalf("want ErrOutcomeUnknown, got %v", err)
	}
	if d.count() != 1 || len(s.Received()) != 1 {
		t.Fatalf("dials %d, received %q", d.count(), s.Received())
	}
}

// A read (Idempotent) whose connection broke while it ran runs again.
func TestReadRunsAgainAfterLostConnection(t *testing.T) {
	key, pub := clientKey(t)
	var mu sync.Mutex
	calls := 0
	started := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	s := sshtest.StartWith(t, pub, func(cmd string, _ []byte) (string, string, int) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			close(started)
			<-release
		}
		return "up", "", 0
	})
	d := &flakyDialer{}
	sp := spec(t, s, key)
	sp.Dial, sp.Idempotent = d, true
	go func() {
		<-started
		d.mu.Lock()
		d.conns[0].Close()
		d.mu.Unlock()
	}()
	res, err := Run(context.Background(), sp, "uptime")
	if err != nil || res.Stdout != "up" || res.Attempts != 2 || d.count() != 2 {
		t.Fatalf("%v %+v dials %d", err, res, d.count())
	}
}

// The time runs out while the command runs: unknown too.
func TestTimeoutWhileRunningIsUnknown(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	sp := spec(t, s, key)
	sp.Timeout = 200 * time.Millisecond
	if _, err := Run(context.Background(), sp, "sleep"); !errors.Is(err, exec.ErrOutcomeUnknown) {
		t.Fatalf("want ErrOutcomeUnknown, got %v", err)
	}
}

// A target that closes the channel without an exit status, on a live
// connection, still gives exit code -1 (not an unknown outcome).
func TestExitMissingOnLiveConnection(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	res, err := Run(context.Background(), spec(t, s, key), "no-status")
	if err != nil || res.ExitCode != -1 || res.Stdout != "partial" {
		t.Fatalf("%v %+v", err, res)
	}
}
