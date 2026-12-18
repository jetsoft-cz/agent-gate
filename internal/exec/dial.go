package exec

import (
	"context"
	"net"
)

// Dialer opens the TCP connection an executor speaks SSH or HTTP(S) over.
// The gate passes one per target (0006 §7): the direct dial of the gate
// itself (via = "internal") or a stream through a runner. Host-key and TLS
// verification stay in the executor, on top of whatever connection the
// dialer returns: a runner sees only ciphertext and cannot impersonate the
// target. Cancelling ctx aborts the dial; the executors close the returned
// connection when their own context ends.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Direct is the gate's own dial (via = "internal").
var Direct Dialer = &net.Dialer{}

// DialerOr returns d, or Direct when d is nil.
func DialerOr(d Dialer) Dialer {
	if d == nil {
		return Direct
	}
	return d
}
