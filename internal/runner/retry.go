package runner

import "time"

// The reconnect and admission policy, as JetHub's tunnel (0006 §7.5):
//
//   - admission: until the gate has accepted a first connection – and again
//     after a 401-like refusal (pending, invalid, disabled, rejected) or a 429
//     – only slot 0 tries; the other slots wait, then join 250 ms × index
//     apart once it is accepted;
//   - a connection that was up and ended: exponential 1 s → 60 s, jitter
//     taking off up to 20 %; the backoff resets only after a connection that
//     lasted at least 30 s (flapping protection);
//   - the gate not reachable since the start (never connected): every 60 s,
//     for ever;
//   - pending / invalid / rejected → 60 s, disabled → 5 min, 429 → at least
//     60 s and a longer Retry-After, at most 1 h;
//   - fixed intervals get up to +10 % jitter.
const (
	backoffMin    = time.Second
	backoffMax    = 60 * time.Second
	backoffResetU = 30 * time.Second
	fixedRetry    = 60 * time.Second
	disabledRetry = 5 * time.Minute
	maxRetryAfter = time.Hour
	// Stagger is the delay between slots joining after admission.
	Stagger = 250 * time.Millisecond
)

// Outcome is how one connection attempt ended.
type Outcome int

const (
	// Dropped: the gate accepted the connection and it ended later.
	Dropped Outcome = iota
	// Unreachable: no connection (network, TLS, an HTTP error, a broken
	// handshake).
	Unreachable
	// Pending: unknown key, waiting for approval.
	Pending
	// Invalid: the gate refused the handshake (bad signature, wrong URL).
	Invalid
	// Rejected: dismissed, removed, replaced, or the gate failed to prove
	// its identity.
	Rejected
	// Disabled: the runner is disabled on the gate.
	Disabled
	// RateLimited: 429, or the gate's limit of new runners.
	RateLimited
)

// RetryState is what the policy remembers between attempts of one slot,
// plus whether the gate ever accepted a connection of this process.
type RetryState struct {
	EverConnected bool
	Backoff       time.Duration // the last exponential delay (0: none yet)
}

// Attempt is one ended attempt.
type Attempt struct {
	Outcome    Outcome
	Up         time.Duration // Dropped: how long the connection was up
	RetryAfter time.Duration // RateLimited: the gate's Retry-After
}

// Retry is the decision after an attempt.
type Retry struct {
	Wait time.Duration
	// Admission: the runner goes (back) to trying on slot 0 only.
	Admission bool
	Next      RetryState
}

// NextRetry decides when slot retries after a. rnd is uniform in [0, 1)
// (the jitter); the function is pure.
func NextRetry(st RetryState, a Attempt, rnd float64) Retry {
	fixed := func(d time.Duration, admission bool) Retry {
		w := d + time.Duration(float64(d)*0.1*rnd)
		if w > maxRetryAfter {
			w = maxRetryAfter
		}
		return Retry{Wait: w, Admission: admission, Next: RetryState{EverConnected: st.EverConnected}}
	}
	exp := func(up time.Duration) Retry {
		base := backoffMin
		if up < backoffResetU && st.Backoff > 0 {
			base = min(2*st.Backoff, backoffMax)
		}
		w := base - time.Duration(float64(base)*0.2*rnd)
		return Retry{Wait: w, Next: RetryState{EverConnected: st.EverConnected, Backoff: base}}
	}
	switch a.Outcome {
	case Dropped:
		st.EverConnected = true
		return exp(a.Up)
	case Unreachable:
		if !st.EverConnected {
			return fixed(fixedRetry, true)
		}
		return exp(0)
	case Pending, Invalid, Rejected:
		return fixed(fixedRetry, true)
	case Disabled:
		return fixed(disabledRetry, true)
	case RateLimited:
		d := max(a.RetryAfter, fixedRetry)
		return fixed(min(d, maxRetryAfter), true)
	}
	return fixed(fixedRetry, true)
}
