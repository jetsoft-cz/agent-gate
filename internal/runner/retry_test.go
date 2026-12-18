package runner

import (
	"testing"
	"time"
)

func TestNextRetry(t *testing.T) {
	s := time.Second
	cases := []struct {
		name      string
		st        RetryState
		a         Attempt
		rnd       float64
		wait      time.Duration
		admission bool
		backoff   time.Duration
	}{
		{"never connected, unreachable: 60 s", RetryState{}, Attempt{Outcome: Unreachable}, 0, 60 * s, true, 0},
		{"never connected, jitter +10 %", RetryState{}, Attempt{Outcome: Unreachable}, 0.5, 63 * s, true, 0},
		{"dropped first time: 1 s", RetryState{EverConnected: true}, Attempt{Outcome: Dropped, Up: time.Minute}, 0, s, false, s},
		{"dropped, jitter -20 % at most", RetryState{EverConnected: true}, Attempt{Outcome: Dropped, Up: time.Minute}, 0.999, 800*time.Millisecond + 200*time.Microsecond, false, s},
		{"flapping doubles", RetryState{EverConnected: true, Backoff: 4 * s}, Attempt{Outcome: Dropped, Up: 10 * s}, 0, 8 * s, false, 8 * s},
		{"doubling stops at 60 s", RetryState{EverConnected: true, Backoff: 40 * s}, Attempt{Outcome: Dropped, Up: s}, 0, 60 * s, false, 60 * s},
		{"up 30 s resets", RetryState{EverConnected: true, Backoff: 60 * s}, Attempt{Outcome: Dropped, Up: 30 * s}, 0, s, false, s},
		{"unreachable after having connected: exponential", RetryState{EverConnected: true, Backoff: 2 * s}, Attempt{Outcome: Unreachable}, 0, 4 * s, false, 4 * s},
		{"pending: 60 s, admission", RetryState{EverConnected: true}, Attempt{Outcome: Pending}, 0, 60 * s, true, 0},
		{"invalid: 60 s", RetryState{}, Attempt{Outcome: Invalid}, 0, 60 * s, true, 0},
		{"rejected: 60 s", RetryState{}, Attempt{Outcome: Rejected}, 0, 60 * s, true, 0},
		{"disabled: 5 min", RetryState{EverConnected: true}, Attempt{Outcome: Disabled}, 0, 5 * time.Minute, true, 0},
		{"disabled, jitter", RetryState{}, Attempt{Outcome: Disabled}, 1, 330 * s, true, 0},
		{"429 without Retry-After: 60 s", RetryState{}, Attempt{Outcome: RateLimited}, 0, 60 * s, true, 0},
		{"429 with a short Retry-After: still 60 s", RetryState{}, Attempt{Outcome: RateLimited, RetryAfter: 5 * s}, 0, 60 * s, true, 0},
		{"429 honours a longer Retry-After", RetryState{}, Attempt{Outcome: RateLimited, RetryAfter: 10 * time.Minute}, 0, 10 * time.Minute, true, 0},
		{"429 at most 1 h, jitter included", RetryState{}, Attempt{Outcome: RateLimited, RetryAfter: 5 * time.Hour}, 0.9, time.Hour, true, 0},
	}
	for _, c := range cases {
		got := NextRetry(c.st, c.a, c.rnd)
		if got.Wait != c.wait || got.Admission != c.admission || got.Next.Backoff != c.backoff {
			t.Errorf("%s: got wait %v admission %v backoff %v, want %v %v %v", c.name, got.Wait, got.Admission, got.Next.Backoff, c.wait, c.admission, c.backoff)
		}
	}
	// the fixed delays reset the exponential backoff; a drop remembers connecting
	if r := NextRetry(RetryState{}, Attempt{Outcome: Dropped, Up: s}, 0); !r.Next.EverConnected {
		t.Error("a drop means the gate accepted a connection")
	}
}
