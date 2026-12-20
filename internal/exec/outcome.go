package exec

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"time"
)

// An executor marks every failure with the phase it happened in, so that the
// gate can tell the agent (and the human, for a write) whether the call can
// have had an effect on the target:
//
//   - ErrNotStarted: the call failed before the command or request was sent
//     (connect, TLS / SSH handshake, authentication, the target refused to
//     start it). Nothing ran; it may be tried again.
//   - ErrOutcomeUnknown: the connection was lost (or the time ran out) after
//     the command or request was sent and before its result arrived. It may
//     have run, completely or in part. It must never be repeated
//     automatically; the state has to be read first.
//
// A result from the target (an exit code, an HTTP status) is not an error.
var (
	ErrNotStarted     = errors.New("not started, nothing ran")
	ErrOutcomeUnknown = errors.New("outcome unknown")
)

// Transient is implemented by dial errors worth another attempt: a stream
// through a runner that broke while it was being opened.
type Transient interface{ Transient() bool }

// IsTransient reports whether err is a broken or reset connection (or a
// Transient dial error) – what a dropped tunnel, a restarted runner or a
// proxy produces – rather than a refusal, a mismatch or a timeout.
func IsTransient(err error) bool {
	var t Transient
	if errors.As(err, &t) {
		return t.Transient()
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE)
}

// RetryDelays are the pauses before the second and third attempt of a call
// that failed transiently before it was started.
var RetryDelays = []time.Duration{300 * time.Millisecond, time.Second}

// Pause waits d or until ctx ends; it reports whether d elapsed.
func Pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
