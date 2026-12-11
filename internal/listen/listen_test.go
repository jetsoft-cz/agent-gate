package listen

import (
	"net"
	"testing"
	"time"
)

// At most n connections are open at a time; one more is closed at once
// (Accept does not block), and closing one admits the next.
func TestLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := Limit(ln, 2, 10)
	defer l.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var open []net.Conn
	for i := 0; i < 2; i++ {
		c := dialFrom(t, "127.0.0.1", ln.Addr().String())
		defer c.Close()
		open = append(open, <-accepted)
	}
	extra := dialFrom(t, "127.0.0.1", ln.Addr().String())
	defer extra.Close()
	if !closedByServer(extra, time.Second) {
		t.Fatal("a third connection was not closed at once")
	}
	select {
	case <-accepted:
		t.Fatal("more than 2 connections accepted")
	case <-time.After(100 * time.Millisecond):
	}
	open[0].Close()
	open[0].Close() // a second Close does not release twice
	next := dialFrom(t, "127.0.0.1", ln.Addr().String())
	defer next.Close()
	select {
	case c := <-accepted:
		defer c.Close() // kept open: two are open again
	case <-time.After(2 * time.Second):
		t.Fatal("closing a connection did not admit the next")
	}
	if o, s, _ := l.counts(); o != 2 || s != 1 {
		t.Fatalf("open %d, sources %d", o, s)
	}
}

func TestNewServerLimits(t *testing.T) {
	s := NewServer(":0", nil, nil, nil)
	if s.MaxHeaderBytes != MaxHeaderBytes || s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.IdleTimeout == 0 || s.WriteTimeout != 0 {
		t.Fatalf("limits not set: %+v", s)
	}
}
