package proto

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// The side that closes a stream while its own Read is in progress (the
// runner, when the destination ends the connection) must end the stream with
// a close frame: the peer reads everything written and then io.EOF. With
// websocket.NetConn's Close the TCP connection was sometimes torn down first
// and the peer got "failed to read frame header: EOF" (2026-12-18, a runner
// behind Azure App Service lost responses that way).
func TestStreamConnCloseEndsCleanly(t *testing.T) {
	type result struct {
		data string
		err  error
	}
	got := make(chan result, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		b, err := io.ReadAll(StreamConn(r.Context(), ws))
		got <- result{string(b), err}
	}))
	defer srv.Close()
	url := "ws" + strings.TrimPrefix(srv.URL, "http")
	for i := range 200 {
		ws, _, err := websocket.Dial(context.Background(), url, nil)
		if err != nil {
			t.Fatal(err)
		}
		nc := StreamConn(context.Background(), ws)
		reading := make(chan struct{})
		go func() { close(reading); nc.Read(make([]byte, 16)) }() // as the runner's copy towards the destination
		<-reading
		time.Sleep(time.Millisecond)
		if _, err := nc.Write([]byte("the response")); err != nil {
			t.Fatal(err)
		}
		if err := nc.Close(); err != nil {
			t.Fatal(err)
		}
		r := <-got
		if r.err != nil || r.data != "the response" {
			t.Fatalf("round %d: read %q, %v – want the whole response and a clean end", i, r.data, r.err)
		}
	}
}
