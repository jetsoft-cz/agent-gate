package mint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeMinter mints "tok-<n>" valid for life; it can block on gate and fail.
type fakeMinter struct {
	key     string
	life    time.Duration
	now     func() time.Time
	calls   atomic.Int32
	started chan struct{} // receives once per call, if non-nil
	gate    chan struct{} // if non-nil, each call waits for a receive
	fail    func(n int32) error

	mu      sync.Mutex
	issued  [][]byte // every Value returned, to check wiping
	secrets [][]byte // copies of the secrets seen
}

func (f *fakeMinter) Key() string { return f.key }

func (f *fakeMinter) Mint(ctx context.Context, secret []byte) (Token, error) {
	n := f.calls.Add(1)
	if f.started != nil {
		f.started <- struct{}{}
	}
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return Token{}, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets = append(f.secrets, append([]byte(nil), secret...))
	if f.fail != nil {
		if err := f.fail(n); err != nil {
			return Token{}, err
		}
	}
	v := []byte(fmt.Sprintf("tok-%d", n))
	f.issued = append(f.issued, v)
	return Token{Value: v, Expires: f.now().Add(f.life)}, nil
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestCache() (*Cache, *testClock) {
	clk := &testClock{t: t0}
	return NewCache(CacheOptions{Now: clk.Now}), clk
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
		time.Sleep(time.Millisecond)
	}
}

func (c *Cache) waiters() int { c.mu.Lock(); defer c.mu.Unlock(); return c.waiting }

func TestCacheSingleFlight(t *testing.T) {
	c, clk := newTestCache()
	m := &fakeMinter{key: "k", life: time.Hour, now: clk.Now, gate: make(chan struct{})}
	const n = 50
	var wg sync.WaitGroup
	results := make([][]byte, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = c.Get(context.Background(), m, []byte("secret"))
		}()
	}
	waitFor(t, func() bool { return c.waiters() == n })
	close(m.gate)
	wg.Wait()
	if m.calls.Load() != 1 {
		t.Fatalf("mints = %d, want 1", m.calls.Load())
	}
	for i := range n {
		if errs[i] != nil || string(results[i]) != "tok-1" {
			t.Fatalf("caller %d: %q %v", i, results[i], errs[i])
		}
	}
	// Copies: mutating one result affects neither the cache nor other callers.
	results[0][0] = 'X'
	if string(results[1]) != "tok-1" {
		t.Error("results share memory")
	}
	again, err := c.Get(context.Background(), m, []byte("secret"))
	if err != nil || string(again) != "tok-1" || m.calls.Load() != 1 {
		t.Errorf("cached get: %q %v calls %d", again, err, m.calls.Load())
	}
	again[0] = 'Y'
	if string(c.entries["k"].value) != "tok-1" {
		t.Error("caller's copy aliases the cache")
	}
}

func TestCacheSharedFailureNotCached(t *testing.T) {
	c, clk := newTestCache()
	boom := errors.New("boom")
	m := &fakeMinter{key: "k", life: time.Hour, now: clk.Now, gate: make(chan struct{}),
		fail: func(n int32) error {
			if n == 1 {
				return boom
			}
			return nil
		}}
	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = c.Get(context.Background(), m, []byte("secret"))
		}()
	}
	waitFor(t, func() bool { return c.waiters() == n })
	m.gate <- struct{}{}
	wg.Wait()
	for i, err := range errs {
		if !errors.Is(err, boom) {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	if len(c.entries) != 0 {
		t.Fatal("failure cached")
	}
	close(m.gate)
	v, err := c.Get(context.Background(), m, []byte("secret"))
	if err != nil || string(v) != "tok-2" || m.calls.Load() != 2 {
		t.Fatalf("retry: %q %v calls %d", v, err, m.calls.Load())
	}
}

func TestCacheRefreshMargin(t *testing.T) {
	for _, tc := range []struct {
		name    string
		life    time.Duration
		reuseAt time.Duration // still served from cache
		mintAt  time.Duration // re-minted
	}{
		{"hour token, 2m margin", time.Hour, 57*time.Minute + 59*time.Second, 58 * time.Minute},
		{"short token, half lifetime", 2 * time.Minute, 59 * time.Second, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, clk := newTestCache()
			m := &fakeMinter{key: "k", life: tc.life, now: clk.Now}
			get := func() string {
				v, err := c.Get(context.Background(), m, []byte("secret"))
				if err != nil {
					t.Fatal(err)
				}
				return string(v)
			}
			if get() != "tok-1" {
				t.Fatal("first")
			}
			first := c.entries["k"].value
			clk.Add(tc.reuseAt)
			if get() != "tok-1" || m.calls.Load() != 1 {
				t.Fatal("not reused before the margin")
			}
			clk.Add(tc.mintAt - tc.reuseAt)
			if get() != "tok-2" || m.calls.Load() != 2 {
				t.Fatal("not refreshed inside the margin")
			}
			if !isZero(first) {
				t.Error("replaced token not wiped")
			}
		})
	}
}

func TestCacheExpiredNeverServed(t *testing.T) {
	c, clk := newTestCache()
	// A minter returning an already expired token.
	m := &fakeMinter{key: "k", life: -time.Second, now: clk.Now}
	if _, err := c.Get(context.Background(), m, nil); !errors.Is(err, ErrBadResponse) {
		t.Fatalf("expired mint: %v", err)
	}
	if !isZero(m.issued[0]) || len(c.entries) != 0 {
		t.Fatal("expired token kept")
	}
	// A cached token past its expiry (e.g. after a long suspend) and a
	// failing refresh: nothing is served.
	m2 := &fakeMinter{key: "k2", life: 10 * time.Minute, now: clk.Now, fail: func(n int32) error {
		if n > 1 {
			return &Error{Kind: ErrUnavailable}
		}
		return nil
	}}
	if _, err := c.Get(context.Background(), m2, nil); err != nil {
		t.Fatal(err)
	}
	clk.Add(11 * time.Minute)
	if v, err := c.Get(context.Background(), m2, nil); !errors.Is(err, ErrUnavailable) || v != nil {
		t.Fatalf("stale token served: %q %v", v, err)
	}
}

func TestCacheWipe(t *testing.T) {
	c, clk := newTestCache()
	a := &fakeMinter{key: "a", life: time.Hour, now: clk.Now}
	b := &fakeMinter{key: "b", life: time.Hour, now: clk.Now}
	for _, m := range []*fakeMinter{a, b} {
		if _, err := c.Get(context.Background(), m, []byte("s")); err != nil {
			t.Fatal(err)
		}
	}
	ra, rb := c.entries["a"].value, c.entries["b"].value

	c.WipeKey("a")
	if !isZero(ra) || c.entries["a"] != nil || isZero(rb) {
		t.Fatal("WipeKey")
	}
	c.Wipe()
	if !isZero(rb) || len(c.entries) != 0 {
		t.Fatal("Wipe did not zero and drop")
	}
	if v, err := c.Get(context.Background(), a, []byte("s")); err != nil || string(v) != "tok-2" {
		t.Fatalf("after wipe: %q %v", v, err)
	}
}

func TestCacheWipeDuringMint(t *testing.T) {
	for _, tc := range []struct {
		name string
		wipe func(*Cache)
	}{
		{"Wipe", func(c *Cache) { c.Wipe() }},
		{"WipeKey", func(c *Cache) { c.WipeKey("k") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, clk := newTestCache()
			m := &fakeMinter{key: "k", life: time.Hour, now: clk.Now, started: make(chan struct{}, 4), gate: make(chan struct{})}
			done := make(chan error, 1)
			go func() {
				_, err := c.Get(context.Background(), m, []byte("s"))
				done <- err
			}()
			<-m.started
			tc.wipe(c)
			m.gate <- struct{}{}
			if err := <-done; !errors.Is(err, ErrWiped) {
				t.Fatalf("in-flight caller: %v", err)
			}
			if len(c.entries) != 0 {
				t.Fatal("mint completing after the wipe repopulated the cache")
			}
			if !isZero(m.issued[0]) {
				t.Fatal("discarded token not wiped")
			}
			// A new caller after the wipe starts a fresh mint.
			close(m.gate)
			if v, err := c.Get(context.Background(), m, []byte("s")); err != nil || string(v) != "tok-2" {
				t.Fatalf("after wipe: %q %v", v, err)
			}
		})
	}
}

func TestCacheSecretCopiedAndContextCancel(t *testing.T) {
	c, clk := newTestCache()
	m := &fakeMinter{key: "k", life: time.Hour, now: clk.Now, started: make(chan struct{}, 1), gate: make(chan struct{})}
	secret := []byte("long-lived-secret")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Get(ctx, m, secret)
		done <- err
	}()
	<-m.started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	Wipe(secret) // the caller wipes its secret right after Get returned
	close(m.gate)
	waitFor(t, func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.entries["k"] != nil })
	if string(m.secrets[0]) != "long-lived-secret" {
		t.Fatalf("minter saw %q", m.secrets[0])
	}
	if v, err := c.Get(context.Background(), m, nil); err != nil || string(v) != "tok-1" || m.calls.Load() != 1 {
		t.Fatalf("result of the abandoned wait not cached: %q %v", v, err)
	}
}

func TestCacheWithProvider(t *testing.T) {
	// End to end: the cache over a real Entra minter against a fake endpoint.
	var hits atomic.Int32
	srv := newTLS(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": minted})
	})
	clk := &testClock{t: t0}
	m, err := NewEntraClientCredentials(EntraConfig{TenantID: tenant, ClientID: clientID, Scope: armScope, Authority: srv.URL, HTTPClient: srv.Client(), Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	c := NewCache(CacheOptions{Now: clk.Now})
	for range 3 {
		v, err := c.Get(context.Background(), m, bundle1(t))
		if err != nil || string(v) != minted {
			t.Fatalf("%q %v", v, err)
		}
		Wipe(v)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits %d", hits.Load())
	}
}

// GetAt refuses to serve or mint once the cache was wiped after the caller
// took its generation (the secret it holds was read before the wipe).
func TestCacheGetAtStaleGeneration(t *testing.T) {
	c, clk := newTestCache()
	m := &fakeMinter{key: "k", life: time.Hour, now: clk.Now}
	gen := c.Generation()
	c.Wipe()
	if _, err := c.GetAt(context.Background(), gen, m, []byte("s")); !errors.Is(err, ErrWiped) {
		t.Fatalf("stale generation: %v", err)
	}
	if m.calls.Load() != 0 || len(c.entries) != 0 {
		t.Fatal("minted with a stale generation")
	}
	r, err := c.GetAt(context.Background(), c.Generation(), m, []byte("s"))
	if err != nil || string(r.Value) != "tok-1" || !r.Minted || !r.Expires.Equal(t0.Add(time.Hour)) {
		t.Fatalf("current generation: %+v %v", r, err)
	}
	gen = c.Generation()
	c.Wipe()
	if _, err := c.GetAt(context.Background(), gen, m, nil); !errors.Is(err, ErrWiped) {
		t.Fatalf("cached token served to a stale generation: %v", err)
	}
}

// Exactly one caller learns that a token was newly minted.
func TestCacheMintedOnce(t *testing.T) {
	c, clk := newTestCache()
	m := &fakeMinter{key: "k", life: time.Hour, now: clk.Now, gate: make(chan struct{})}
	const n = 20
	var wg sync.WaitGroup
	var mintedCount atomic.Int32
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := c.GetAt(context.Background(), c.Generation(), m, []byte("s"))
			if err != nil {
				t.Error(err)
			}
			if r.Minted {
				mintedCount.Add(1)
			}
		}()
	}
	waitFor(t, func() bool { return c.waiters() == n })
	close(m.gate)
	wg.Wait()
	if mintedCount.Load() != 1 {
		t.Fatalf("minted reported %d times", mintedCount.Load())
	}
	if r, _ := c.GetAt(context.Background(), c.Generation(), m, nil); r.Minted {
		t.Fatal("cached token reported as minted")
	}
	clk.Add(time.Hour) // expired: a new mint, reported again
	if r, _ := c.GetAt(context.Background(), c.Generation(), m, []byte("s")); !r.Minted || string(r.Value) != "tok-2" {
		t.Fatalf("re-mint: %+v", r)
	}
}

func TestCacheValues(t *testing.T) {
	c, clk := newTestCache()
	a := &fakeMinter{key: "a", life: time.Hour, now: clk.Now}
	b := &fakeMinter{key: "b", life: 2 * time.Hour, now: clk.Now}
	_, _ = c.Get(context.Background(), a, nil)
	_, _ = c.Get(context.Background(), b, nil)
	if v := c.Values("a", "x"); len(v) != 1 || string(v[0]) != "tok-1" {
		t.Fatalf("values %q", v)
	}
	clk.Add(time.Hour)
	if v := c.Values("a", "b"); len(v) != 1 || string(v[0]) != "tok-1" {
		t.Fatalf("expired token listed: %q", v)
	}
	c.Wipe()
	if v := c.Values("a", "b"); len(v) != 0 {
		t.Fatalf("after wipe: %q", v)
	}
}

// Close ends a mint in flight, waits for its goroutine and refuses later use.
func TestCacheClose(t *testing.T) {
	c, clk := newTestCache()
	m := &fakeMinter{key: "k", life: time.Hour, now: clk.Now, started: make(chan struct{}, 1), gate: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Get(ctx, m, []byte("s"))
		done <- err
	}()
	<-m.started
	cancel() // the caller gives up; the detached mint keeps running
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed: // the mint saw its context end (gate never opened)
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not end the mint in flight")
	}
	if len(c.entries) != 0 {
		t.Fatal("token cached after Close")
	}
	if _, err := c.Get(context.Background(), m, []byte("s")); !errors.Is(err, ErrWiped) {
		t.Fatalf("Get after Close: %v", err)
	}
}
