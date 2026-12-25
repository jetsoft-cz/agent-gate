package vault

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSource counts logins; good is the only accepted OTP.
type fakeSource struct {
	mu     sync.Mutex
	data   map[string][]byte
	good   string
	logins int
}

func (f *fakeSource) Fetch(_ context.Context, otp string) (map[string][]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logins++
	if otp != f.good {
		return nil, ErrOTP
	}
	out := map[string][]byte{}
	for k, v := range f.data {
		out[k] = append([]byte(nil), v...)
	}
	return out, nil
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

const (
	alice = "00000000-0000-0000-0000-00000000000a"
	bob   = "00000000-0000-0000-0000-00000000000b"
	otp   = "123456"
)

func newTestVault() (*Vault, *fakeSource, *clock) {
	src := &fakeSource{good: otp, data: map[string][]byte{
		"ssh:ha": []byte("KEY"), "token:ha": []byte("TOKEN"),
		"wg:x": []byte("ignored"), "noprefix": []byte("x"), "token:": []byte("x"), "totp:gate": []byte("JBSWY3DP"),
	}}
	c := &clock{t: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
	v := New(src, 12*time.Hour)
	v.now = c.now
	return v, src, c
}

// testNeed is the need set of the tests that are not about need sets: every
// credential of the test sources, for the target "t" with the longest TTL.
func testNeed() Need {
	n := Need{}
	for _, name := range []string{"ssh:ha", "token:ha", "key:azure-reader", "token:gone"} {
		n.Add(name, "t", 12*time.Hour)
	}
	return n
}

func activate(t *testing.T, v *Vault, oid string, ttl time.Duration) {
	t.Helper()
	if _, err := v.Activate(context.Background(), oid, otp, ttl, LevelRW, testNeed()); err != nil {
		t.Fatalf("Activate(%s): %v", oid, err)
	}
}

func TestLockedByDefault(t *testing.T) {
	v, _, _ := newTestVault()
	if _, err := v.Get(alice, "t", time.Hour, KindToken, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked, got %v", err)
	}
	if v.Loaded() || len(v.Values()) != 0 {
		t.Fatal("nothing may be loaded before an activation")
	}
}

func TestActivateGet(t *testing.T) {
	v, _, _ := newTestVault()
	n, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRW, testNeed())
	if err != nil || n != 2 {
		t.Fatalf("Activate = %d, %v; want 2 secrets", n, err)
	}
	got, err := v.Get(alice, "t", time.Hour, KindToken, "ha")
	if err != nil || string(got) != "TOKEN" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	Wipe(got) // wiping the copy must not touch the vault
	if again, _ := v.Get(alice, "t", time.Hour, KindToken, "ha"); string(again) != "TOKEN" {
		t.Fatal("Get must return a copy")
	}
	if _, err := v.Get(alice, "t", time.Hour, KindSSH, "nope"); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("not in the need set: want ErrNotLoaded, got %v", err)
	}
	if _, err := v.Get(alice, "t", time.Hour, KindToken, "x"); !errors.Is(err, ErrNotLoaded) {
		t.Fatal("wg:/unprefixed resources must be ignored")
	}
	// a non-positive target TTL never grants anything (deny by default)
	if _, err := v.Get(alice, "t", 0, KindToken, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("targetTTL 0: %v", err)
	}
	if _, err := v.Get("", "t", time.Hour, KindToken, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("empty oid: %v", err)
	}
}

// Person A activated, person B not: B is denied on every path.
func TestPerPersonIsolation(t *testing.T) {
	v, _, _ := newTestVault()
	activate(t, v, alice, time.Hour)
	if _, err := v.Get(bob, "t", time.Hour, KindToken, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("bob Get: %v", err)
	}
	if _, err := v.Get(bob, "t", time.Hour, KindSSH, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("bob Get ssh: %v", err)
	}
	if _, live := v.Until(bob, time.Hour); live {
		t.Fatal("bob Until live")
	}
	if ok, _, _ := v.Status(bob); ok {
		t.Fatal("bob Status active")
	}
	if ok, _, _ := v.Status(alice); !ok {
		t.Fatal("alice Status")
	}
}

func TestPerTargetExpiryEarlierThanActivation(t *testing.T) {
	v, _, c := newTestVault()
	activate(t, v, alice, 8*time.Hour)
	start := c.now()
	if until, live := v.Until(alice, time.Hour); !live || !until.Equal(start.Add(time.Hour)) {
		t.Fatalf("short target: %v %v", until, live)
	}
	c.add(time.Hour) // the 1h target closes, the 8h targets stay open
	if _, err := v.Get(alice, "t", time.Hour, KindSSH, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("1h target after 1h: %v", err)
	}
	if _, err := v.Get(alice, "t", 8*time.Hour, KindSSH, "ha"); err != nil {
		t.Fatalf("8h target after 1h: %v", err)
	}
	// a target TTL longer than the activation is capped by the activation
	if until, _ := v.Until(alice, 12*time.Hour); !until.Equal(start.Add(8 * time.Hour)) {
		t.Fatalf("cap: %v", until)
	}
	c.add(7 * time.Hour)
	if _, err := v.Get(alice, "t", 12*time.Hour, KindSSH, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("after activation end: %v", err)
	}
}

func TestWipeAfterLastActivationEnds(t *testing.T) {
	v, _, c := newTestVault()
	activate(t, v, alice, time.Hour)
	c.add(30 * time.Minute)
	activate(t, v, bob, time.Hour)
	v.mu.Lock()
	stored := v.secrets["token:ha"]
	v.mu.Unlock()

	c.add(31 * time.Minute) // alice ended, bob still live
	if _, err := v.Get(alice, "t", time.Hour, KindToken, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("alice after end: %v", err)
	}
	if _, err := v.Get(bob, "t", time.Hour, KindToken, "ha"); err != nil {
		t.Fatalf("bob still live: %v", err)
	}
	if !v.Loaded() {
		t.Fatal("secrets wiped while bob is live")
	}
	c.add(30 * time.Minute) // bob ended too
	if v.Loaded() {
		t.Fatal("secrets still loaded after the last activation ended")
	}
	for _, b := range stored {
		if b != 0 {
			t.Fatal("secret not overwritten")
		}
	}
}

func TestExpiryTimerWipes(t *testing.T) {
	src := &fakeSource{good: otp, data: map[string][]byte{"token:ha": []byte("TOKEN")}}
	v := New(src, time.Hour) // real clock
	if _, err := v.Activate(context.Background(), alice, otp, 30*time.Millisecond, LevelRW, testNeed()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	v.mu.Lock()
	loaded, n := v.secrets != nil, len(v.activations)
	v.mu.Unlock()
	if loaded || n != 0 {
		t.Fatal("timer did not wipe the secrets")
	}
}

func TestReactivationRefreshes(t *testing.T) {
	v, src, c := newTestVault()
	activate(t, v, alice, time.Hour)
	c.add(50 * time.Minute)
	src.mu.Lock()
	src.data["token:ha"] = []byte("ROTATED")
	src.mu.Unlock()
	activate(t, v, alice, time.Hour) // new start, fresh secrets
	if src.logins != 2 {
		t.Fatalf("every activation must log in, got %d logins", src.logins)
	}
	c.add(50 * time.Minute) // 100 min after the first activation
	got, err := v.Get(alice, "t", time.Hour, KindToken, "ha")
	if err != nil || string(got) != "ROTATED" {
		t.Fatalf("after refresh: %q %v", got, err)
	}
}

func TestReactivationTimerReplaced(t *testing.T) {
	src := &fakeSource{good: otp, data: map[string][]byte{"token:ha": []byte("TOKEN")}}
	v := New(src, time.Hour)
	v.Activate(context.Background(), alice, otp, 20*time.Millisecond, LevelRW, testNeed())
	v.Activate(context.Background(), alice, otp, time.Hour, LevelRW, testNeed())
	time.Sleep(60 * time.Millisecond)
	if _, err := v.Get(alice, "t", time.Hour, KindToken, "ha"); err != nil {
		t.Fatalf("old timer must not end the new activation: %v", err)
	}
}

func TestLockOnePerson(t *testing.T) {
	v, _, _ := newTestVault()
	activate(t, v, alice, time.Hour)
	activate(t, v, bob, time.Hour)
	v.Lock(alice)
	if _, err := v.Get(alice, "t", time.Hour, KindToken, "ha"); !errors.Is(err, ErrLocked) {
		t.Fatalf("alice after Lock: %v", err)
	}
	if _, err := v.Get(bob, "t", time.Hour, KindToken, "ha"); err != nil {
		t.Fatalf("alice's Lock closed bob: %v", err)
	}
	v.Lock(bob)
	if v.Loaded() {
		t.Fatal("secrets must be wiped after the last person locks")
	}
}

func TestLockAll(t *testing.T) {
	v, _, _ := newTestVault()
	activate(t, v, alice, time.Hour)
	activate(t, v, bob, time.Hour)
	v.mu.Lock()
	stored := v.secrets["token:ha"]
	v.mu.Unlock()
	v.LockAll()
	if v.Loaded() {
		t.Fatal("LockAll left secrets")
	}
	for _, p := range []string{alice, bob} {
		if _, err := v.Get(p, "t", time.Hour, KindToken, "ha"); !errors.Is(err, ErrLocked) {
			t.Fatalf("%s after LockAll: %v", p, err)
		}
	}
	for _, b := range stored {
		if b != 0 {
			t.Fatal("secret not wiped on LockAll")
		}
	}
}

func TestWrongOTPLeavesStateUntouched(t *testing.T) {
	v, src, c := newTestVault()
	activate(t, v, alice, time.Hour)
	_, aliceStart, aliceUntil := v.Status(alice)
	c.add(10 * time.Minute)
	if _, err := v.Activate(context.Background(), alice, "000000", 2*time.Hour, LevelRW, testNeed()); !errors.Is(err, ErrOTP) {
		t.Fatalf("wrong OTP: %v", err)
	}
	if _, err := v.Activate(context.Background(), bob, "000000", time.Hour, LevelRW, testNeed()); !errors.Is(err, ErrOTP) {
		t.Fatalf("wrong OTP bob: %v", err)
	}
	if src.logins != 3 {
		t.Fatalf("the OTP must always be checked by Passbolt: %d logins", src.logins)
	}
	ok, s, u := v.Status(alice)
	if !ok || !s.Equal(aliceStart) || !u.Equal(aliceUntil) {
		t.Fatal("a failed activation changed alice's activation")
	}
	if got, err := v.Get(alice, "t", time.Hour, KindToken, "ha"); err != nil || string(got) != "TOKEN" {
		t.Fatalf("secrets changed by a failed activation: %q %v", got, err)
	}
	if ok, _, _ := v.Status(bob); ok {
		t.Fatal("failed activation activated bob")
	}
}

func TestActivateArguments(t *testing.T) {
	v, src, _ := newTestVault()
	for _, ttl := range []time.Duration{0, -time.Minute, 13 * time.Hour} {
		if _, err := v.Activate(context.Background(), alice, otp, ttl, LevelRW, testNeed()); err == nil {
			t.Errorf("ttl %s accepted", ttl)
		}
	}
	if _, err := v.Activate(context.Background(), "", otp, time.Hour, LevelRW, testNeed()); err == nil {
		t.Error("empty oid accepted")
	}
	if src.logins != 0 {
		t.Error("invalid arguments must fail before logging in")
	}
}

func TestValues(t *testing.T) {
	v, _, c := newTestVault()
	if len(v.Values()) != 0 {
		t.Fatal("nothing loaded")
	}
	activate(t, v, alice, time.Hour)
	if got := v.Values(); len(got) != 2 {
		t.Fatalf("Values = %d, want 2", len(got))
	}
	c.add(time.Hour)
	if len(v.Values()) != 0 {
		t.Fatal("values after expiry")
	}
}

func TestParseAccountKey(t *testing.T) {
	if k, err := ParseAccountKey([]byte(`{"private_key":"-----BEGIN PGP PRIVATE KEY BLOCK-----\n…","passphrase":"pw"}`)); err != nil || k.Passphrase != "pw" {
		t.Fatalf("good: %v", err)
	}
	for _, b := range []string{`{"private_key":"x","passphrase":"pw"}`, `{"private_key":"-----BEGIN PGP PRIVATE KEY BLOCK-----"}`, `nope`, ``} {
		if _, err := ParseAccountKey([]byte(b)); !errors.Is(err, ErrAccountKey) || strings.Contains(err.Error(), "pw") {
			t.Errorf("%q: %v", b, err)
		}
	}
	if ValidName(PassboltRecord) || KindPassbolt.known() {
		t.Fatal("the account key record is a credential name")
	}
}

func TestOTPFormat(t *testing.T) {
	p := &Passbolt{URL: "https://passbolt.invalid", FolderID: "f"}
	for _, o := range []string{"", "12345", "123456789", "12a456", " 123456"} {
		_, _, err := p.FetchResources(context.Background(), &AccountKey{}, o, nil)
		if !errors.Is(err, ErrOTPFormat) || errors.Is(err, ErrOTP) || errors.Is(err, ErrUnavailable) {
			t.Errorf("otp %q: want only ErrOTPFormat before any network call, got %v", o, err)
		}
	}
}

// "key:<name>" (PEM material for minted credentials) is a known kind; other
// kinds stay ignored.
func TestKeyKind(t *testing.T) {
	src := &fakeSource{good: otp, data: map[string][]byte{
		"key:azure-reader": []byte("-----BEGIN PRIVATE KEY-----"), "token:ha": []byte("TOKEN"),
		"pem:x": []byte("ignored"), "cert:y": []byte("ignored"), "key:": []byte("no name"),
	}}
	v := New(src, time.Hour)
	n, err := v.Activate(context.Background(), alice, otp, time.Hour, LevelRW, testNeed())
	if err != nil || n != 2 {
		t.Fatalf("Activate = %d, %v; want 2 secrets", n, err)
	}
	if b, err := v.Get(alice, "t", time.Hour, KindKey, "azure-reader"); err != nil || string(b) != "-----BEGIN PRIVATE KEY-----" {
		t.Fatalf("key: %q %v", b, err)
	}
	if _, err := v.Get(alice, "t", time.Hour, KindToken, "azure-reader"); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("a key is not a token: %v", err)
	}
	if _, err := v.Get(alice, "t", time.Hour, KindKey, "x"); !errors.Is(err, ErrNotLoaded) {
		t.Fatalf("unknown kind loaded: %v", err)
	}
}

// OnWipe runs whenever loaded secrets are wiped or replaced: on the reload of
// a further activation, on Lock of the last person, on expiry and on LockAll –
// and not while somebody is still active.
func TestOnWipe(t *testing.T) {
	v, _, c := newTestVault()
	var wipes int
	v.OnWipe(func([]string) { wipes++ })
	activate(t, v, alice, time.Hour)
	if wipes != 0 {
		t.Fatalf("first load wiped %d times", wipes)
	}
	activate(t, v, bob, 2*time.Hour) // reload
	if wipes != 1 {
		t.Fatalf("reload: %d", wipes)
	}
	v.Lock(alice) // bob still active
	if wipes != 1 {
		t.Fatalf("lock of one of two: %d", wipes)
	}
	c.add(2 * time.Hour) // bob expires
	if v.Loaded() || wipes != 2 {
		t.Fatalf("expiry: loaded %v, wipes %d", v.Loaded(), wipes)
	}
	activate(t, v, alice, time.Hour)
	v.Lock(alice)
	if wipes != 3 {
		t.Fatalf("lock of the last: %d", wipes)
	}
	activate(t, v, alice, time.Hour)
	v.LockAll()
	if wipes != 4 {
		t.Fatalf("LockAll: %d", wipes)
	}
	v.LockAll() // nothing loaded: nothing to wipe
	if wipes != 4 {
		t.Fatalf("idle LockAll: %d", wipes)
	}
}

// The read-only marker is found case-insensitively, with or without blanks
// after the colon, anywhere in the description.
func TestMetaOf(t *testing.T) {
	for desc, want := range map[string]bool{
		"agent-gate:read-only":                          true,
		"Viewer.\nAgent-Gate: Read-Only":                true,
		"token\r\n  agent-gate:   read-only \r\nrotate": true,
		"token; agent-gate:read-only; rotate":           false,
		"not agent-gate:read-only":                      false,
		"agent-gate:read-only? no":                      false,
		"read-only":                                     false,
		"agent-gate:readonly":                           false,
		"":                                              false,
	} {
		if got := MetaOf(Resource{Description: desc}).ReadOnly; got != want {
			t.Errorf("%q: %v", desc, got)
		}
	}
	if m := MetaOf(Resource{URI: " ssh://h ", Username: " u "}); m.URI != "ssh://h" || m.Username != "u" {
		t.Errorf("%+v", m)
	}
}

// Every agent-gate:address line reaches the binding, a mistyped one too.
func TestMetaOfAddress(t *testing.T) {
	for desc, want := range map[string][]string{
		"": nil,
		"note\r\n  Agent-Gate: address 192.168.1.20:8123 \r\n": {"192.168.1.20:8123"},
		"agent-gate:address=h:1\nagent-gate:address: i:2":      {"h:1", "i:2"},
		"agent-gate:address":                        {""},
		"agent-gate:address 192.168.1.20 port 8123": {"192.168.1.20 port 8123"},
		"not agent-gate:address h:1":                nil,
	} {
		if got := MetaOf(Resource{Description: desc}).Binding().Addresses; !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", desc, got, want)
		}
	}
}
