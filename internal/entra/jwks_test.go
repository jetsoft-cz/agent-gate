package entra

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"
)

// Tokens that fail signature verification – an unknown kid, or a known kid
// with a forged signature – cannot make the gate refetch Microsoft's keys at
// will; valid tokens keep working from the cache.
func TestJWKSRefetchBounded(t *testing.T) {
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)
	ctx := context.Background()
	if _, err := v.VerifyAccessToken(ctx, f.sign(t, f.accessClaims())); err != nil {
		t.Fatal(err)
	}
	base := f.keyFetches()
	forged := mustKey(t)
	for i := 0; i < 50; i++ {
		if _, err := v.VerifyAccessToken(ctx, sign(t, forged, fmt.Sprintf("unknown-%d", i), f.accessClaims())); err == nil {
			t.Fatal("unknown kid accepted")
		}
		if _, err := v.VerifyAccessToken(ctx, sign(t, forged, "k1", f.accessClaims())); err == nil {
			t.Fatal("forged signature accepted")
		}
	}
	if n := f.keyFetches() - base; n > 1 {
		t.Fatalf("%d JWKS refetches caused by bad tokens", n)
	}
	before := f.keyFetches()
	for i := 0; i < 5; i++ {
		if _, err := v.VerifyAccessToken(ctx, f.sign(t, f.accessClaims())); err != nil {
			t.Fatalf("valid token after the flood: %v", err)
		}
	}
	if f.keyFetches() != before {
		t.Fatal("a valid token with a cached key caused a refetch")
	}
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// keyedVerifier returns a verifier whose cache holds k1, with an injected
// clock for the key set.
func keyedVerifier(t *testing.T) (*fakeIssuer, *Verifier, *testClock) {
	t.Helper()
	f := newFakeIssuer(t)
	v := f.verifier(t, nil)
	c := &testClock{t: time.Now()}
	v.keys.now = c.now
	if _, err := v.VerifyAccessToken(context.Background(), f.sign(t, f.accessClaims())); err != nil {
		t.Fatal(err)
	}
	return f, v, c
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// A caller that gives up while keys are being downloaded does not abort the
// download nor use up the refresh interval: the next caller with a token of
// a newly rotated key succeeds.
func TestCancelledCallerDoesNotBurnRefresh(t *testing.T) {
	f, v, c := keyedVerifier(t)
	c.add(keyRefetchInterval)
	k2 := f.addKey("k2")
	tok := sign(t, k2, "k2", f.accessClaims())
	block := make(chan struct{})
	f.set(func(f *fakeIssuer) { f.jwksBlock = block })
	base := f.keyFetches()

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := v.VerifyAccessToken(ctx, tok); first <- err }()
	waitFor(t, "the download to start", func() bool { return f.keyFetches() > base })
	cancel()
	if err := <-first; err == nil {
		t.Fatal("cancelled caller succeeded")
	}
	second := make(chan error, 1)
	go func() { _, err := v.VerifyAccessToken(context.Background(), tok); second <- err }()
	waitFor(t, "the second caller to join", func() bool {
		v.keys.mu.Lock()
		defer v.keys.mu.Unlock()
		return v.keys.inflight != nil && v.keys.inflight.joined >= 1
	})
	close(block)
	if err := <-second; err != nil {
		t.Fatalf("legitimate caller after a cancelled one: %v", err)
	}
	if n := f.keyFetches() - base; n != 1 {
		t.Fatalf("%d downloads", n)
	}
}

// Concurrent verifications that need a refresh share one download.
func TestConcurrentRefreshOneDownload(t *testing.T) {
	const n = 20
	f, v, c := keyedVerifier(t)
	c.add(keyRefetchInterval)
	k2 := f.addKey("k2")
	tok := sign(t, k2, "k2", f.accessClaims())
	block := make(chan struct{})
	f.set(func(f *fakeIssuer) { f.jwksBlock = block })
	base := f.keyFetches()
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() { _, err := v.VerifyAccessToken(context.Background(), tok); errs <- err }()
	}
	waitFor(t, "all callers to wait for one download", func() bool {
		v.keys.mu.Lock()
		defer v.keys.mu.Unlock()
		return v.keys.inflight != nil && v.keys.inflight.joined == n-1
	})
	close(block)
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("caller: %v", err)
		}
	}
	if d := f.keyFetches() - base; d != 1 {
		t.Fatalf("%d downloads for %d concurrent callers", d, n)
	}
}

// A key the issuer removed stops being trusted once the cache is older than
// keyMaxAge.
func TestRemovedKeyExpires(t *testing.T) {
	f, v, c := keyedVerifier(t)
	tok := f.sign(t, f.accessClaims()) // k1
	f.removeKey("k1")
	f.addKey("k2")
	c.add(keyMaxAge - time.Minute)
	if _, err := v.VerifyAccessToken(context.Background(), tok); err != nil {
		t.Fatalf("within the max age: %v", err)
	}
	c.add(2 * time.Minute)
	if _, err := v.VerifyAccessToken(context.Background(), tok); err == nil {
		t.Fatal("removed key still trusted after the max age")
	}
}

// When the refresh of an old cache fails, the cached keys keep working until
// keyMaxGrace, then verification fails closed; failed attempts are throttled.
func TestRefreshFailureGrace(t *testing.T) {
	f, v, c := keyedVerifier(t)
	tok := f.sign(t, f.accessClaims())
	f.set(func(f *fakeIssuer) { f.jwksFail = true })
	base := f.keyFetches()
	c.add(keyMaxAge + time.Minute)
	for i := 0; i < 5; i++ {
		if _, err := v.VerifyAccessToken(context.Background(), tok); err != nil {
			t.Fatalf("within the grace: %v", err)
		}
	}
	if n := f.keyFetches() - base; n != 1 {
		t.Fatalf("%d download attempts within the interval", n)
	}
	c.add(keyMaxGrace - keyMaxAge - 2*time.Minute)
	if _, err := v.VerifyAccessToken(context.Background(), tok); err != nil {
		t.Fatalf("near the end of the grace: %v", err)
	}
	c.add(2 * time.Minute)
	if _, err := v.VerifyAccessToken(context.Background(), tok); err == nil {
		t.Fatal("cached keys trusted beyond the grace")
	}
	f.set(func(f *fakeIssuer) { f.jwksFail = false })
	c.add(keyRefetchInterval)
	if _, err := v.VerifyAccessToken(context.Background(), tok); err != nil {
		t.Fatalf("after the issuer is back: %v", err)
	}
}

type panicTransport struct{}

func (panicTransport) RoundTrip(*http.Request) (*http.Response, error) { panic("transport exploded") }

// A panic inside the detached download goroutine is a failed attempt: every
// waiter gets an error, nobody is stuck, the process survives, and the next
// attempt (after the interval) runs normally.
func TestJWKSDownloadPanicRecovered(t *testing.T) {
	c := &testClock{t: time.Now()}
	k := newKeySet("https://keys.invalid/jwks", &http.Client{Transport: panicTransport{}})
	k.now = c.now
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := k.refresh(context.Background())
			errs <- err
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("waiters stuck after a panicking download")
	}
	close(errs)
	for err := range errs {
		if err == nil {
			t.Fatal("a panicking download returned keys")
		}
	}
	k.mu.Lock()
	inflight, attempt := k.inflight, k.lastAttempt
	k.mu.Unlock()
	if inflight != nil || attempt.IsZero() {
		t.Fatal("the panicking attempt was not completed")
	}
	c.add(keyRefetchInterval)
	if _, err := k.refresh(context.Background()); err == nil || errors.Is(err, errKeyRefetchThrottled) {
		t.Fatalf("next attempt: %v", err)
	}
}
