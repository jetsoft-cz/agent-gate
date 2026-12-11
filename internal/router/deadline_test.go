package router

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/listen"
)

// Time scale of these tests: 1 minute = 100 ms, so the UI bound of 3 minutes
// is 300 ms and a 70 s activation takes ~117 ms.
const (
	oldBound       = 100 * time.Millisecond // the old server-wide 1 minute
	uiBound        = 3 * oldBound           // UIWriteTimeout
	slowActivation = oldBound * 7 / 6       // 70 s
)

func slowPage(d time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(d)
		w.Write([]byte("activated"))
	})
}

// stream writes a chunk every 50 ms for d (an MCP SSE response).
func stream(d time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		for end := time.Now().Add(d); time.Now().Before(end); {
			if _, err := w.Write([]byte("data: x\n\n")); err != nil {
				return
			}
			rc.Flush()
			time.Sleep(50 * time.Millisecond)
		}
		w.Write([]byte("data: end\n\n"))
	})
}

func start(t *testing.T, h http.Handler, writeTimeout time.Duration) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	ts.Config = listen.NewServer("", h, nil, log.New(io.Discard, "", 0))
	ts.Config.WriteTimeout = writeTimeout
	ts.StartTLS() // HTTP/1.1: a write deadline outlives the request on a keep-alive connection
	t.Cleanup(ts.Close)
	return ts
}

func get(c *http.Client, url string) (string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// E: a slow activation (70 s) still returns its page under the per-route UI
// bound (3 minutes), where the old server-wide write timeout of one minute
// cut it off; the UI bound still applies; and /mcp streams beyond it, also on
// a keep-alive connection that served a UI page first.
func TestWriteDeadlines(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/admin/activate", slowPage(slowActivation))
	mux.Handle("/admin/stuck", slowPage(2*uiBound))
	h := New(Options{MCP: stream(3 * uiBound), UI: mux, UIWriteTimeout: uiBound})

	// the old layout: the UI listener had WriteTimeout = 1 minute
	old := start(t, mux, oldBound)
	if body, err := get(old.Client(), old.URL+"/admin/activate"); err == nil && body == "activated" {
		t.Fatal("test setup: the old one-minute write timeout did not cut off a 70 s activation")
	}

	ts := start(t, h, 0)
	c := ts.Client()
	if body, err := get(c, ts.URL+"/admin/activate"); err != nil || body != "activated" {
		t.Fatalf("70 s activation: %q %v", body, err)
	}
	if body, err := get(c, ts.URL+"/admin/stuck"); err == nil && body == "activated" {
		t.Fatal("a UI response beyond the UI bound was not cut off")
	}
	// same client, keep-alive: a UI page, then a long MCP stream
	if body, err := get(c, ts.URL+"/admin/activate"); err != nil || body != "activated" {
		t.Fatalf("UI page before the stream: %q %v", body, err)
	}
	body, err := get(c, ts.URL+"/mcp")
	if err != nil || len(body) < 11 || body[len(body)-11:] != "data: end\n\n" {
		t.Fatalf("MCP stream longer than the UI bound cut off: %v (%d bytes)", err, len(body))
	}
}
