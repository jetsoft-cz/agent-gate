package tunnel

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
)

// Connections that never send a hello hold only the handshake slots: beyond
// them a request is refused before the upgrade, and an approved runner is
// served again as soon as a slot is free (A12-1).
func TestHubBoundsSilentHandshakes(t *testing.T) {
	e := newHub(t, Limits{MaxHandshakes: 3, MaxHandshakesPerSource: 2})
	url := "ws" + strings.TrimPrefix(e.srv.URL, "http") + proto.ControlPath
	dial := func() (*websocket.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return websocket.Dial(ctx, url, &websocket.DialOptions{Subprotocols: []string{proto.Subprotocol}})
	}
	var held []*websocket.Conn
	for range 2 {
		ws, _, err := dial()
		if err != nil {
			t.Fatalf("within the limit: %v", err)
		}
		held = append(held, ws)
	}
	_, resp, err := dial()
	if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("over the source's limit: err %v, response %v", err, resp)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	held[0].CloseNow()
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.h.mu.Lock()
		n := e.h.shakingN
		e.h.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d handshakes still counted after one connection closed", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// a runner that says its hello does not keep a slot
	r := newFakeRunner()
	e.approve(r)
	e.control(t, r)
	e.h.mu.Lock()
	n := e.h.shakingN
	e.h.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d handshakes counted with one silent connection and one served runner", n)
	}
	held[1].CloseNow()
}
