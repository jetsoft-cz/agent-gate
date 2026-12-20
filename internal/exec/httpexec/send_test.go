package httpexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/exec"
)

// brokenFirst hands out connections that are already closed for its first
// `broken` dials (nothing of the request can be written), then dials for real.
type brokenFirst struct {
	mu     sync.Mutex
	broken int
	dials  int
}

func (d *brokenFirst) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dials++
	if d.broken > 0 {
		d.broken--
		d.mu.Unlock()
		client, server := net.Pipe()
		server.Close()
		return client, nil
	}
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

// A connection that breaks before the request is written (here in the TLS
// handshake) is opened again; the request reaches the target once.
//
// Over plain HTTP net/http reports a request as written (WroteRequest) even
// when the connection was already dead, so there such a break counts as an
// unknown outcome – the safe side for a write.
func TestHTTPRetryBeforeWrite(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	sum := sha256.Sum256(srv.Certificate().Raw)
	pin := hex.EncodeToString(sum[:])
	d := &brokenFirst{broken: 2}
	res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), Dial: d, TLSFingerprint: pin},
		Request{Method: "POST", Path: "/x", Body: "{}"})
	if err != nil || res.Status != 200 || res.Body != "ok" {
		t.Fatalf("%v %+v", err, res)
	}
	if d.dials != 3 || hits.Load() != 1 {
		t.Fatalf("dials %d, hits %d", d.dials, hits.Load())
	}

	d = &brokenFirst{broken: 10}
	_, err = Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), Dial: d, TLSFingerprint: pin},
		Request{Method: "POST", Path: "/x", Body: "{}"})
	if !errors.Is(err, exec.ErrNotStarted) || errors.Is(err, exec.ErrOutcomeUnknown) || d.dials != len(exec.RetryDelays)+1 {
		t.Fatalf("%v, dials %d", err, d.dials)
	}
}

// The target received the request and the connection broke before the
// answer: the outcome is unknown and the request is not sent again.
func TestHTTPLostAfterWrite(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		c, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			c.Close()
		}
	}))
	t.Cleanup(srv.Close)
	_, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T")},
		Request{Method: "POST", Path: "/x", Body: "{}"})
	if !errors.Is(err, exec.ErrOutcomeUnknown) || errors.Is(err, exec.ErrNotStarted) {
		t.Fatalf("want ErrOutcomeUnknown, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("the request reached the target %d times", hits.Load())
	}
}

// A read (Idempotent) whose connection broke after it was sent is sent again.
func TestHTTPReadSentAgain(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				c.Close()
			}
			return
		}
		w.Write([]byte("state"))
	}))
	t.Cleanup(srv.Close)
	res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "bearer", Secret: []byte("T"), Idempotent: true},
		Request{Method: "GET", Path: "/api/states"})
	if err != nil || res.Body != "state" || hits.Load() != 2 {
		t.Fatalf("%v %+v hits %d", err, res, hits.Load())
	}
}
