package proto

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/coder/websocket"
)

// ReadMsg reads one control message (a text frame of at most
// MaxControlMessage bytes, as set on c) and checks its type when want is not
// "". Binary frames are refused.
func ReadMsg(ctx context.Context, c *websocket.Conn, want string) (*Msg, error) {
	typ, b, err := c.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageText {
		return nil, errors.New("unexpected binary frame")
	}
	var m Msg
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("malformed message: %v", err)
	}
	if want != "" && m.T != want {
		return nil, fmt.Errorf("expected %q, got %q", want, m.T)
	}
	return &m, nil
}

// WriteMsg writes one control message as a text frame.
func WriteMsg(ctx context.Context, c *websocket.Conn, m *Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) > MaxControlMessage {
		return fmt.Errorf("message longer than %d bytes", MaxControlMessage)
	}
	return c.Write(ctx, websocket.MessageText, b)
}

// Nonce returns NonceSize random bytes.
func Nonce() []byte {
	b := make([]byte, NonceSize)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	return b
}

// CloseCode returns the WebSocket close code and reason of err (-1 if err
// is not a close).
func CloseCode(err error) (int, string) {
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		return int(ce.Code), ce.Reason
	}
	return -1, ""
}

// StreamConn is the byte stream of a stream connection (binary frames) as a
// net.Conn, for both sides. Its Close ends the WebSocket with a close
// handshake before it lets go of the connection.
//
// websocket.NetConn's own Close cancels the context of a Read in progress
// first, and that tears the TCP connection down at once: then the peer can
// see "failed to read frame header: EOF" instead of the end of the stream,
// and a proxy in between (Azure App Service) may drop frames it has not
// passed on yet – the last bytes of a response that the destination sent
// just before it closed.
func StreamConn(ctx context.Context, ws *websocket.Conn) net.Conn {
	return &streamConn{Conn: websocket.NetConn(ctx, ws, websocket.MessageBinary), ws: ws}
}

type streamConn struct {
	net.Conn
	ws   *websocket.Conn
	once sync.Once
	err  error
}

func (c *streamConn) Close() error {
	c.once.Do(func() {
		// A close frame after everything written so far, and wait (bounded by
		// the library) for the peer's: it ends the peer's reads with io.EOF.
		c.err = c.ws.Close(websocket.StatusNormalClosure, "")
		// releases the NetConn's contexts; the WebSocket is already closed,
		// so its "use of closed network connection" says nothing new
		c.Conn.Close()
	})
	return c.err
}
