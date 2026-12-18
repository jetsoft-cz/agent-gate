package proto

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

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
