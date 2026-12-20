package httpexec

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"

	"github.com/jetsoft-cz/agent-gate/internal/exec"
)

// send performs req and marks a failure with its phase (exec.ErrNotStarted
// or exec.ErrOutcomeUnknown): whether the request had been written to the
// target when the connection failed. A connection that breaks before the
// request is written (a dropped tunnel, a restarted runner) is opened again
// with a fresh request from again, up to len(exec.RetryDelays)+1 times; a
// written request is sent again only when idempotent (a read).
//
// net/http may report a request as written although the connection was
// already dead (plain HTTP); such a break counts as an unknown outcome –
// the safe side for a write.
func send(ctx context.Context, client *http.Client, idempotent bool, req *http.Request, again func() (*http.Request, error)) (*http.Response, error) {
	for attempt := 1; ; attempt++ {
		var wrote atomic.Bool
		trace := &httptrace.ClientTrace{WroteRequest: func(i httptrace.WroteRequestInfo) {
			if i.Err == nil {
				wrote.Store(true)
			}
		}}
		resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if err == nil {
			return resp, nil
		}
		phase := exec.ErrNotStarted
		if wrote.Load() {
			phase = exec.ErrOutcomeUnknown
		}
		retry := ctx.Err() == nil && exec.IsTransient(err) && (phase == exec.ErrNotStarted || idempotent)
		if !retry || attempt > len(exec.RetryDelays) || !exec.Pause(ctx, exec.RetryDelays[attempt-1]) {
			if attempt > 1 {
				err = fmt.Errorf("%w (%d attempts)", err, attempt)
			}
			if phase == exec.ErrOutcomeUnknown {
				return nil, fmt.Errorf("%w: the connection was lost after the request was sent; it may have taken effect: %w", phase, err)
			}
			return nil, fmt.Errorf("%w: %w", phase, err)
		}
		if req, err = again(); err != nil {
			return nil, fmt.Errorf("%w: %w", exec.ErrNotStarted, err)
		}
	}
}
