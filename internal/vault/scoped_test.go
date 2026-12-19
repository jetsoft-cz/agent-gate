package vault

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// Scoped activations (0007): need sets, the union in memory, per-person
// enforcement, wiping when the last user of a name ends.

func needOf(pairs ...any) Need {
	n := Need{}
	for i := 0; i+2 < len(pairs); i += 3 {
		n.Add(pairs[i].(string), pairs[i+1].(string), pairs[i+2].(time.Duration))
	}
	return n
}

func scopedVault() (*Vault, *clock) {
	src := &fakeSource{good: otp, data: map[string][]byte{
		"ssh:ro-a": []byte("RO-A"), "ssh:rw-a": []byte("RW-A"),
		"token:ro-b": []byte("RO-B"), "token:rw-b": []byte("RW-B"),
	}}
	c := &clock{t: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)}
	v := New(src, 12*time.Hour)
	v.now = c.now
	return v, c
}

func loaded(v *Vault) []string { return v.LoadedNames() }

// Only what the need set names is loaded; the rest is wiped and never stored.
func TestScopedLoadsOnlyNeed(t *testing.T) {
	v, _ := scopedVault()
	n, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRO, needOf("ssh:ro-a", "a", time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("Activate = %d, %v", n, err)
	}
	if got := loaded(v); !slices.Equal(got, []string{"ssh:ro-a"}) {
		t.Fatalf("loaded %v", got)
	}
	if lv := v.Level(alice); lv != LevelRO {
		t.Fatalf("level %v", lv)
	}
	if v.Level(bob) != LevelNone {
		t.Fatal("bob has a level")
	}
	if len(v.Values()) != 1 {
		t.Fatal("masking values beyond the need set")
	}
}

// A credential loaded for one person is not served to another whose need
// set lacks it, nor to the same person for another target.
func TestScopedPerPerson(t *testing.T) {
	v, _ := scopedVault()
	if _, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRW,
		needOf("ssh:ro-a", "a", time.Hour, "ssh:rw-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Activate(context.Background(), bob, otp, time.Hour, LevelRO, needOf("ssh:ro-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	if b, err := v.Get(alice, "a", time.Hour, KindSSH, "rw-a"); err != nil || string(b) != "RW-A" {
		t.Fatalf("alice rw-a: %q %v", b, err)
	}
	// loaded (by alice), but not in bob's need set
	if _, err := v.Get(bob, "a", time.Hour, KindSSH, "rw-a"); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("bob got alice's write key: %v", err)
	}
	// alice's own credential, but for a target that does not use it
	if _, err := v.Get(alice, "other", time.Hour, KindSSH, "ro-a"); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("alice got ro-a for another target: %v", err)
	}
	if !v.Serves(bob, "a", KindSSH, "ro-a") || v.Serves(bob, "a", KindSSH, "rw-a") || v.Serves(alice, "x", KindSSH, "ro-a") {
		t.Fatal("Serves disagrees with Get")
	}
}

// In the need set but not held by the sources: not found – and not served
// from a colleague's load of the same name either.
func TestScopedMissingNotBorrowed(t *testing.T) {
	v, _ := scopedVault()
	if _, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRO, needOf("token:ro-b", "b", time.Hour)); err != nil {
		t.Fatal(err)
	}
	// bob's grant came without the record (as if it was missing at his unlock)
	if _, err := v.ActivateWith(context.Background(), bob, time.Hour, func(context.Context) (*Grant, error) {
		return &Grant{Level: LevelRO, Need: needOf("token:ro-b", "b", time.Hour), Records: map[string]Resource{}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(bob, "b", time.Hour, KindToken, "ro-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bob borrowed alice's load: %v", err)
	}
}

// The union stays while anybody needs a name; a name is wiped as soon as
// its last user ends – lock, expiry or a narrower re-activation.
func TestScopedUnionAndWipe(t *testing.T) {
	v, c := scopedVault()
	var wiped []string
	v.OnWipe(func(names []string) { wiped = append(wiped, names...) })
	ctx := context.Background()
	if _, err := v.Activate(ctx, alice, otp, 2*time.Hour, LevelRW, needOf("ssh:ro-a", "a", 12*time.Hour, "ssh:rw-a", "a", 12*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Activate(ctx, bob, otp, time.Hour, LevelRO, needOf("ssh:ro-a", "a", 12*time.Hour, "token:ro-b", "b", 12*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := loaded(v); !slices.Equal(got, []string{"ssh:ro-a", "ssh:rw-a", "token:ro-b"}) {
		t.Fatalf("union %v", got)
	}
	// alice re-activates read-only: her write key goes at once
	wiped = nil
	if _, err := v.Activate(ctx, alice, otp, 2*time.Hour, LevelRO, needOf("ssh:ro-a", "a", 12*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := loaded(v); !slices.Equal(got, []string{"ssh:ro-a", "token:ro-b"}) {
		t.Fatalf("after alice's read-only unlock: %v", got)
	}
	if !slices.Contains(wiped, "ssh:rw-a") {
		t.Fatalf("OnWipe not told: %v", wiped)
	}
	// bob locks: his own name goes, the shared one stays for alice
	v.Lock(bob)
	if got := loaded(v); !slices.Equal(got, []string{"ssh:ro-a"}) {
		t.Fatalf("after bob's lock: %v", got)
	}
	// alice expires: nothing left
	c.add(2 * time.Hour)
	if v.Loaded() || len(loaded(v)) != 0 {
		t.Fatal("loaded after the last expiry")
	}
}

// Per-credential lifetime: a name needed only by a short target is wiped
// when that target's time is over, while the activation goes on.
func TestScopedPerCredentialLifetime(t *testing.T) {
	v, c := scopedVault()
	if _, err := v.Activate(context.Background(), alice, otp, 4*time.Hour, LevelRO,
		needOf("ssh:ro-a", "short", 10*time.Minute, "token:ro-b", "long", 4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.add(10 * time.Minute)
	if got := loaded(v); !slices.Equal(got, []string{"token:ro-b"}) {
		t.Fatalf("after the short target's time: %v", got)
	}
	if _, err := v.Get(alice, "short", 10*time.Minute, KindSSH, "ro-a"); !errors.Is(err, ErrLocked) {
		t.Fatalf("short target after its time: %v", err)
	}
	if ok, _, _ := v.Status(alice); !ok {
		t.Fatal("the activation ended with the short target")
	}
	// a name used by a short and a long target lives as long as the long one
	v2, c2 := scopedVault()
	if _, err := v2.Activate(context.Background(), alice, otp, 4*time.Hour, LevelRO,
		needOf("ssh:ro-a", "short", 10*time.Minute, "ssh:ro-a", "long", 4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	c2.add(time.Hour)
	if b, err := v2.Get(alice, "long", 4*time.Hour, KindSSH, "ro-a"); err != nil || string(b) != "RO-A" {
		t.Fatalf("long target: %q %v", b, err)
	}
	if _, err := v2.Get(alice, "short", 10*time.Minute, KindSSH, "ro-a"); !errors.Is(err, ErrLocked) {
		t.Fatalf("short target past its time: %v", err)
	}
}

// The timer wipes a name at its end even when nobody calls the vault.
func TestScopedTimerWipesName(t *testing.T) {
	src := &fakeSource{good: otp, data: map[string][]byte{"ssh:a": []byte("A"), "ssh:b": []byte("B")}}
	v := New(src, time.Hour)
	wiped := make(chan []string, 4)
	v.OnWipe(func(names []string) { wiped <- names })
	if _, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRO,
		needOf("ssh:a", "a", 50*time.Millisecond, "ssh:b", "b", time.Hour)); err != nil {
		t.Fatal(err)
	}
	select {
	case names := <-wiped:
		if !slices.Equal(names, []string{"ssh:a"}) {
			t.Fatalf("wiped %v", names)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the short credential was not wiped by the timer")
	}
	v.LockAll()
}

// Downgrade narrows to the read-only need set without a gesture; it never
// widens.
func TestScopedDowngrade(t *testing.T) {
	v, _ := scopedVault()
	if err := v.Downgrade(alice, Need{}); !errors.Is(err, ErrLocked) {
		t.Fatalf("downgrade without an activation: %v", err)
	}
	if _, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRW,
		needOf("ssh:ro-a", "a", time.Hour, "ssh:rw-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	// the read-only set names something alice never had: it is not added
	if err := v.Downgrade(alice, needOf("ssh:ro-a", "a", time.Hour, "token:ro-b", "b", time.Hour)); err != nil {
		t.Fatal(err)
	}
	if v.Level(alice) != LevelRO {
		t.Fatal("level not lowered")
	}
	if got := loaded(v); !slices.Equal(got, []string{"ssh:ro-a"}) {
		t.Fatalf("after downgrade: %v", got)
	}
	if _, err := v.Get(alice, "b", time.Hour, KindToken, "ro-b"); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("downgrade widened: %v", err)
	}
	if _, err := v.Get(alice, "a", time.Hour, KindSSH, "rw-a"); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("write key after downgrade: %v", err)
	}
}

// A grant without a level is refused and leaves nothing behind.
func TestScopedNeedsLevel(t *testing.T) {
	v, _ := scopedVault()
	val := []byte("SECRET")
	_, err := v.ActivateWith(context.Background(), alice, time.Hour, func(context.Context) (*Grant, error) {
		return &Grant{Need: needOf("ssh:a", "a", time.Hour), Records: map[string]Resource{"ssh:a": {Value: val}}}, nil
	})
	if err == nil || v.Loaded() {
		t.Fatalf("activation without a level: %v", err)
	}
	if string(val) != "\x00\x00\x00\x00\x00\x00" {
		t.Fatal("the refused record was not wiped")
	}
}

// A lock during a scoped activation still wins, and the fetched records are
// wiped.
func TestScopedLockWins(t *testing.T) {
	v, _ := scopedVault()
	val := []byte("SECRET")
	_, err := v.ActivateWith(context.Background(), alice, time.Hour, func(context.Context) (*Grant, error) {
		v.Lock(alice) // while the store is being opened
		return &Grant{Level: LevelRO, Need: needOf("ssh:a", "a", time.Hour), Records: map[string]Resource{"ssh:a": {Value: val}}}, nil
	})
	if !errors.Is(err, ErrLockedWhileActivating) || v.Loaded() {
		t.Fatalf("lock during activation: %v", err)
	}
	if string(val) != "\x00\x00\x00\x00\x00\x00" {
		t.Fatal("the discarded record was not wiped")
	}
}

// A read + write activation in flight when the person goes back to
// read-only is discarded: it must not bring the write keys back (0007 §3.1).
func TestScopedDowngradeWinsOverActivationInFlight(t *testing.T) {
	v, _ := scopedVault()
	ctx := context.Background()
	rw := needOf("ssh:ro-a", "a", time.Hour, "ssh:rw-a", "a", time.Hour)
	if _, err := v.Activate(ctx, alice, otp, time.Hour, LevelRW, rw); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	val := []byte("RW-A-AGAIN")
	errc := make(chan error, 1)
	go func() {
		_, err := v.ActivateWith(ctx, alice, time.Hour, func(context.Context) (*Grant, error) {
			close(started)
			<-release // the store is being opened, Passbolt fetched
			return &Grant{Level: LevelRW, Need: rw, Records: map[string]Resource{
				"ssh:ro-a": {Value: []byte("RO-A")}, "ssh:rw-a": {Value: val}}}, nil
		})
		errc <- err
	}()
	<-started
	if err := v.Downgrade(alice, needOf("ssh:ro-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-errc; !errors.Is(err, ErrLockedWhileActivating) {
		t.Fatalf("activation finishing after the downgrade: %v", err)
	}
	if v.Level(alice) != LevelRO {
		t.Fatalf("level %v after the downgrade", v.Level(alice))
	}
	if got := loaded(v); !slices.Equal(got, []string{"ssh:ro-a"}) {
		t.Fatalf("loaded after the downgrade: %v", got)
	}
	if _, err := v.Get(alice, "a", time.Hour, KindSSH, "rw-a"); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("write key after the downgrade: %v", err)
	}
	if string(val) != "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" {
		t.Fatal("the discarded write key was not wiped")
	}
}

// OnShrink runs whenever a person's reach shrinks, also where the names stay
// loaded for somebody else: expiry, Lock, LockAll, Downgrade, Drop, a
// replacement, and the end of one (credential, target) pair.
func TestScopedOnShrink(t *testing.T) {
	v, c := scopedVault()
	type ev struct {
		oid       string
		writeEnds bool
	}
	var got []ev
	v.OnShrink(func(oid string, writeEnds bool) { got = append(got, ev{oid, writeEnds}) })
	take := func() []ev { out := got; got = nil; return out }
	ctx := context.Background()
	rw := needOf("ssh:ro-a", "a", time.Hour, "ssh:rw-a", "a", time.Hour, "token:ro-b", "short", 10*time.Minute)
	if _, err := v.Activate(ctx, alice, otp, 2*time.Hour, LevelRW, rw); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Activate(ctx, bob, otp, 2*time.Hour, LevelRO, needOf("ssh:ro-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	if e := take(); len(e) != 0 {
		t.Fatalf("first activations: %v", e)
	}
	// alice's short pair ends; her activation goes on
	c.add(10 * time.Minute)
	v.Level(alice)
	if e := take(); !slices.Equal(e, []ev{{alice, false}}) {
		t.Fatalf("pair end: %v", e)
	}
	// replaced by the same level: shrink, but the write reach stays
	if _, err := v.Activate(ctx, alice, otp, 2*time.Hour, LevelRW, rw); err != nil {
		t.Fatal(err)
	}
	if e := take(); !slices.Equal(e, []ev{{alice, false}}) {
		t.Fatalf("replacement: %v", e)
	}
	// replaced at read-only: the write reach ends
	if _, err := v.Activate(ctx, alice, otp, 2*time.Hour, LevelRO, needOf("ssh:ro-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	if e := take(); !slices.Equal(e, []ev{{alice, true}}) {
		t.Fatalf("read-only unlock: %v", e)
	}
	if err := v.Downgrade(bob, needOf("ssh:ro-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	// bob is read-only with this very need set: nothing shrank, so nobody
	// can make the gate wipe for everybody by repeating it
	if e := take(); len(e) != 0 {
		t.Fatalf("downgrade that narrows nothing: %v", e)
	}
	if _, err := v.Activate(ctx, alice, otp, 2*time.Hour, LevelRW, rw); err != nil {
		t.Fatal(err)
	}
	take()
	if err := v.Downgrade(alice, needOf("ssh:ro-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	if e := take(); !slices.Equal(e, []ev{{alice, true}}) {
		t.Fatalf("downgrade: %v", e)
	}
	if err := v.Downgrade(alice, needOf("ssh:ro-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	if e := take(); len(e) != 0 {
		t.Fatalf("second downgrade: %v", e)
	}
	v.Drop(func(oid, name, target string) bool { return oid == bob })
	if e := take(); !slices.Equal(e, []ev{{bob, false}}) {
		t.Fatalf("drop: %v", e)
	}
	if got := loaded(v); !slices.Equal(got, []string{"ssh:ro-a"}) {
		t.Fatalf("after drop: %v", got) // alice still needs it
	}
	v.Lock(bob)
	if e := take(); !slices.Equal(e, []ev{{bob, true}}) {
		t.Fatalf("lock: %v", e)
	}
	v.Lock(bob) // nothing left to end
	if e := take(); len(e) != 0 {
		t.Fatalf("second lock: %v", e)
	}
	c.add(2 * time.Hour) // alice's activation expires
	v.Loaded()
	if e := take(); !slices.Equal(e, []ev{{alice, true}}) {
		t.Fatalf("expiry: %v", e)
	}
	if _, err := v.Activate(ctx, bob, otp, time.Hour, LevelRO, needOf("ssh:ro-a", "a", time.Hour)); err != nil {
		t.Fatal(err)
	}
	v.LockAll()
	if e := take(); !slices.Equal(e, []ev{{bob, true}}) {
		t.Fatalf("lock all: %v", e)
	}
}
