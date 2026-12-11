package gate

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// member returns a distinct person with rw on api.
func member(i int) access.Principal {
	return access.Principal{OID: fmt.Sprintf("oid-member-%d", i), Name: fmt.Sprintf("M%d", i), Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
}

func otpEnv(t *testing.T) (*env, *memAudit) {
	t.Helper()
	e := newEnv(t, "http://127.0.0.1:1")
	e.g.now = e.clock.now
	mem := &memAudit{}
	e.g.Audit = mem
	return e, mem
}

func (m *memAudit) count(match func(audit.Event) bool) int {
	n := 0
	for _, ev := range m.all() {
		if match(ev) {
			n++
		}
	}
	return n
}

func lockouts(m *memAudit, code string) int {
	return m.count(func(ev audit.Event) bool { return ev.Type == audit.TypeDenied && ev.Code == code })
}

func wrong(g *Gate, p access.Principal) error {
	_, err := g.Activate(context.Background(), p, "000000", 0)
	return err
}

// Malformed OTPs are refused before anything is counted or Passbolt is
// asked, so two members typing junk cannot block a third.
func TestMalformedOTPCountsNowhere(t *testing.T) {
	e, _ := otpEnv(t)
	for i := 0; i < 200; i++ {
		for _, junk := range []string{"abc", "12", "", "123456789", "12 456", "１２３４５６"} {
			_, err := e.g.Activate(context.Background(), member(i%2), junk, 0)
			if code(err) != CodeBadRequest || errors.Is(err, vault.ErrOTP) {
				t.Fatalf("junk OTP %q: %v", junk, err)
			}
		}
	}
	if e.src.logins != 0 {
		t.Fatalf("%d malformed OTPs reached Passbolt", e.src.logins)
	}
	activate(t, e.g, member(2))
	activate(t, e.g, member(0))
}

// Passbolt being unavailable is not a wrong OTP: it counts nowhere and is
// reported as such.
func TestUnavailableCountsNowhere(t *testing.T) {
	e, mem := otpEnv(t)
	e.src.fail = fmt.Errorf("%w: connection refused", vault.ErrUnavailable)
	for i := 0; i < 3*otpGlobalMax; i++ {
		err := wrong(e.g, member(i%2))
		if code(err) != CodeUnavailable || errors.Is(err, vault.ErrOTP) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	e.src.fail = nil
	activate(t, e.g, member(0))
	activate(t, e.g, member(1))
	if n := lockouts(mem, "otp_lockout") + lockouts(mem, "otp_lockout_global"); n != 0 {
		t.Fatalf("%d lockouts from transport errors", n)
	}
}

// Five rejected OTPs within the window lock that person (even with the right
// OTP, without asking Passbolt) for otpBlock; others are unaffected; the
// lockout is audited once; the window slides.
func TestOTPLimitPerPerson(t *testing.T) {
	e, mem := otpEnv(t)
	g := e.g

	// sliding window: four failures, then four more after the first expired
	for i := 0; i < otpPersonMax-1; i++ {
		if err := wrong(g, alice); code(err) != CodeOTPRejected || !errors.Is(err, vault.ErrOTP) {
			t.Fatalf("wrong OTP %d: %v", i, err)
		}
	}
	e.clock.add(otpWindow + time.Second)
	for i := 0; i < otpPersonMax-1; i++ {
		if err := wrong(g, alice); code(err) != CodeOTPRejected {
			t.Fatalf("wrong OTP after the window slid: %v", err)
		}
	}
	e.clock.add(otpWindow + time.Second)

	for i := 0; i < otpPersonMax; i++ {
		if err := wrong(g, alice); code(err) != CodeOTPRejected {
			t.Fatalf("wrong OTP %d: %v", i, err)
		}
	}
	before := e.src.logins
	for i := 0; i < 5; i++ {
		if _, err := g.Activate(context.Background(), alice, goodOTP, 0); code(err) != CodeRateLimited {
			t.Fatalf("right OTP while locked: %v", err)
		}
	}
	if e.src.logins != before {
		t.Fatal("a locked-out attempt reached Passbolt")
	}
	if n := lockouts(mem, "otp_lockout"); n != 1 {
		t.Fatalf("%d otp_lockout records, want 1", n)
	}
	if mem.denial(alice, "activate", "otp_lockout") == nil {
		t.Fatal("lockout not recorded with the person")
	}
	activate(t, g, bob)

	e.clock.add(otpBlock - time.Second)
	if _, err := g.Activate(context.Background(), alice, goodOTP, 0); code(err) != CodeRateLimited {
		t.Fatalf("before the block ends: %v", err)
	}
	e.clock.add(2 * time.Second)
	activate(t, g, alice)
}

// Thirty rejected OTPs of six persons lock activation for everybody; the
// global lockout is audited once.
func TestOTPLimitGlobal(t *testing.T) {
	e, mem := otpEnv(t)
	g := e.g
	for p := 0; p < otpGlobalMax/otpPersonMax; p++ {
		for i := 0; i < otpPersonMax; i++ {
			if err := wrong(g, member(p)); code(err) != CodeOTPRejected {
				t.Fatalf("member %d attempt %d: %v", p, i, err)
			}
		}
	}
	before := e.src.logins
	for _, p := range []access.Principal{alice, bob, member(99)} {
		if _, err := g.Activate(context.Background(), p, goodOTP, 0); code(err) != CodeRateLimited {
			t.Fatalf("%s during the global lockout: %v", p.Name, err)
		}
	}
	if e.src.logins != before {
		t.Fatal("a locked-out attempt reached Passbolt")
	}
	if n := lockouts(mem, "otp_lockout_global"); n != 1 {
		t.Fatalf("%d otp_lockout_global records, want 1", n)
	}
	e.clock.add(otpBlock)
	activate(t, g, alice)
}

// Fewer than six persons cannot trigger the global lockout.
func TestOTPFiveMembersCannotLockEverybody(t *testing.T) {
	e, _ := otpEnv(t)
	for round := 0; round < 4; round++ {
		for p := 0; p < otpGlobalMax/otpPersonMax-1; p++ {
			for i := 0; i < otpPersonMax+3; i++ {
				wrong(e.g, member(p))
			}
		}
		activate(t, e.g, alice)
		e.clock.add(otpBlock)
	}
}

// Parallel attempts cannot exceed either limit.
func TestOTPLimitsParallel(t *testing.T) {
	e, _ := otpEnv(t)
	e.src.delay = time.Millisecond
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); wrong(e.g, alice) }()
	}
	wg.Wait()
	if n := e.src.logins; n != otpPersonMax {
		t.Fatalf("%d wrong OTPs of one person reached Passbolt, want %d", n, otpPersonMax)
	}

	e.clock.add(otpBlock + otpWindow)
	e.src.logins = 0
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); wrong(e.g, member(i%20)) }(i)
	}
	wg.Wait()
	if n := e.src.logins; n != otpGlobalMax {
		t.Fatalf("%d wrong OTPs reached Passbolt, want %d", n, otpGlobalMax)
	}
}

// A panic in the source refunds the slot: nothing stays reserved or "in
// flight".
func TestOTPGuardPanicDoesNotLeak(t *testing.T) {
	e, _ := otpEnv(t)
	e.src.panics = true
	for i := 0; i < 2*otpGlobalMax; i++ {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("no panic")
				}
			}()
			e.g.Activate(context.Background(), alice, goodOTP, 0)
		}()
	}
	e.g.guard.mu.Lock()
	pending, persons := e.g.guard.global.pending, len(e.g.guard.persons)
	e.g.guard.mu.Unlock()
	if pending != 0 || persons != 0 {
		t.Fatalf("leaked: %d pending, %d persons tracked", pending, persons)
	}
	e.src.panics = false
	activate(t, e.g, alice)
}

// A successful activation counts nowhere and resets nothing it should not.
func TestOTPSuccessDoesNotCount(t *testing.T) {
	e, _ := otpEnv(t)
	for i := 0; i < 3*otpGlobalMax; i++ {
		activate(t, e.g, alice)
	}
	for i := 0; i < otpPersonMax-1; i++ {
		wrong(e.g, alice)
	}
	activate(t, e.g, alice)
	if err := wrong(e.g, alice); code(err) != CodeOTPRejected {
		t.Fatalf("5th wrong OTP: %v", err)
	}
	if _, err := e.g.Activate(context.Background(), alice, goodOTP, 0); code(err) != CodeRateLimited {
		t.Fatalf("after 5 wrong OTPs: %v", err)
	}
}
