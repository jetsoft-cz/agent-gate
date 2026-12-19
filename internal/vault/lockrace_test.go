package vault

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// blockingSource lets a test hold a Passbolt login in flight.
type blockingSource struct {
	started chan struct{}
	release chan struct{}
	data    map[string][]byte
}

func (b *blockingSource) Fetch(context.Context, string) (map[string][]byte, error) {
	b.started <- struct{}{}
	<-b.release
	out := map[string][]byte{}
	for k, v := range b.data {
		out[k] = append([]byte(nil), v...)
	}
	return out, nil
}

func newBlocking() (*Vault, *blockingSource) {
	src := &blockingSource{started: make(chan struct{}), release: make(chan struct{}),
		data: map[string][]byte{"token:ha": []byte("TOKEN")}}
	v := New(src, 12*time.Hour)
	return v, src
}

// An activation whose Passbolt login began before LockAll (or before the
// person's own Lock) must not reload secrets or record an activation when it
// completes afterwards.
func TestLockDuringActivationWins(t *testing.T) {
	for _, tc := range []struct {
		name string
		lock func(v *Vault)
	}{
		{"LockAll", func(v *Vault) { v.LockAll() }},
		{"Lock(same person)", func(v *Vault) { v.Lock(alice) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, src := newBlocking()
			errc := make(chan error, 1)
			go func() {
				_, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRW, testNeed())
				errc <- err
			}()
			<-src.started // the login is in flight
			tc.lock(v)
			close(src.release)
			err := <-errc
			if !errors.Is(err, ErrLockedWhileActivating) {
				t.Fatalf("activation finishing after %s: %v", tc.name, err)
			}
			if v.Loaded() {
				t.Fatal("secrets reloaded after lock")
			}
			if ok, _, _ := v.Status(alice); ok {
				t.Fatal("activation recorded after lock")
			}
		})
	}
}

// An activation submitted before LockAll but still waiting for another
// person's login when LockAll runs is discarded as well.
func TestLockAllDiscardsQueuedActivation(t *testing.T) {
	v, src := newBlocking()
	errs := make(chan error, 2)
	go func() {
		_, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRW, testNeed())
		errs <- err
	}()
	<-src.started // alice's login is in flight
	go func() {
		_, err := v.Activate(context.Background(), bob, otp, time.Hour, LevelRW, testNeed())
		errs <- err
	}()
	waitQueued(t) // bob waits for alice's login
	v.LockAll()
	close(src.release)
	<-src.started // bob's login runs after alice's
	for range 2 {
		if err := <-errs; !errors.Is(err, ErrLockedWhileActivating) {
			t.Fatalf("activation finishing after LockAll: %v", err)
		}
	}
	if v.Loaded() {
		t.Fatal("secrets loaded after LockAll")
	}
	if ok, _, _ := v.Status(bob); ok {
		t.Fatal("queued activation recorded after LockAll")
	}
}

// waitQueued waits until a goroutine is parked in Activate on a mutex (the
// queue of Passbolt logins).
func waitQueued(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		for _, g := range strings.Split(string(buf), "\n\n") {
			header, _, _ := strings.Cut(g, "\n")
			if strings.Contains(header, "[sync.Mutex.Lock") && strings.Contains(g, "(*Vault).Activate") {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("no activation waiting for the login queue")
}

// Another person's Lock does not discard an activation in flight.
func TestOtherPersonsLockDoesNotDiscard(t *testing.T) {
	v, src := newBlocking()
	errc := make(chan error, 1)
	go func() {
		_, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRW, testNeed())
		errc <- err
	}()
	<-src.started
	v.Lock(bob)
	close(src.release)
	if err := <-errc; err != nil {
		t.Fatalf("bob's lock discarded alice's activation: %v", err)
	}
	if ok, _, _ := v.Status(alice); !ok {
		t.Fatal("alice not active")
	}
}
