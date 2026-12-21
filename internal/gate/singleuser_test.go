package gate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

var owner = access.Owner()

// newSingleUserEnv is a single-user gate (0008) with an empty state
// directory: no passkey, no secret store – virgin.
func newSingleUserEnv(t *testing.T) (*pkEnv, *local.Store) {
	t.Helper()
	e := newPasskeyEnvOptional(t)
	store := local.Open(e.dir)
	e.g.SetLocalVault(store)
	e.g.SetSingleUser(true)
	return e, store
}

// setupPasskey takes the setup path with code ("" on a virgin gate) and
// registers a.
func setupPasskey(t *testing.T, g *Gate, a *passkeytest.Authenticator, label, code string) (passkey.Credential, error) {
	t.Helper()
	grant, err := g.OpenSetup(context.Background(), code, "192.0.2.7")
	if err != nil {
		return passkey.Credential{}, err
	}
	opts, pending, err := g.BeginSetupRegistration(context.Background(), grant)
	if err != nil {
		return passkey.Credential{}, err
	}
	return g.FinishSetupRegistration(context.Background(), grant, pending, a.Register(t, opts, passkeytest.Tweak{}), label, "192.0.2.7")
}

func TestSetupOnlyWhileVirgin(t *testing.T) {
	e, _ := newSingleUserEnv(t)
	ctx := context.Background()
	if st := e.g.SetupState(); !st.Open || !st.Virgin || st.Problem != "" {
		t.Fatalf("virgin gate: %+v", st)
	}
	// an Entra gate never has a setup path
	e.g.SetSingleUser(false)
	if st := e.g.SetupState(); st.Open {
		t.Fatalf("Entra gate: %+v", st)
	}
	if _, err := e.g.OpenSetup(ctx, "", ""); err == nil {
		t.Fatal("setup on an Entra gate")
	}
	if _, _, err := e.g.BeginSetupRegistration(ctx, SetupGrant{virgin: true}); err == nil {
		t.Fatal("setup registration on an Entra gate")
	}
	e.g.SetSingleUser(true)
	// the zero grant opens nothing
	if _, _, err := e.g.BeginSetupRegistration(ctx, SetupGrant{}); err == nil {
		t.Fatal("setup without a grant")
	}

	// two setups in flight: only the first wins
	a1, a2 := passkeytest.New(t, true), passkeytest.New(t, true)
	g1, err := e.g.OpenSetup(ctx, "", "192.0.2.1")
	if err != nil || g1.ByPermit() {
		t.Fatal(err)
	}
	g2, _ := e.g.OpenSetup(ctx, "", "192.0.2.2")
	o1, p1, err := e.g.BeginSetupRegistration(ctx, g1)
	if err != nil {
		t.Fatal(err)
	}
	o2, p2, err := e.g.BeginSetupRegistration(ctx, g2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.FinishSetupRegistration(ctx, g1, p1, a1.Register(t, o1, passkeytest.Tweak{}), "first", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.FinishSetupRegistration(ctx, g2, p2, a2.Register(t, o2, passkeytest.Tweak{}), "second", "192.0.2.2"); err == nil ||
		!strings.Contains(err.Error(), "already set up") {
		t.Fatalf("second setup: %v", err)
	}
	if cs, _ := e.g.Passkeys(owner); len(cs) != 1 || cs[0].Label != "first" {
		t.Fatalf("owner's passkeys: %+v", cs)
	}
	if st := e.g.SetupState(); st.Open || st.Virgin {
		t.Fatalf("after setup: %+v", st)
	}
	if _, err := setupPasskey(t, e.g, a2, "late", ""); err == nil {
		t.Fatal("setup after setup")
	}
	var reg audit.Event
	for _, ev := range e.rec.all() {
		if ev.Type == audit.TypePasskeyRegistered {
			reg = ev
		}
	}
	if reg.Principal != access.OwnerOID || reg.Source != "192.0.2.1" || !strings.Contains(reg.Message, "first passkey of this gate") {
		t.Errorf("setup record: %+v", reg)
	}

	// a secret store alone (no passkey) is "set up"
	e2, store2 := newSingleUserEnv(t)
	cred, prf, salt := make([]byte, 16), make([]byte, local.KeySize), make([]byte, local.KeySize)
	for _, b := range [][]byte{cred, prf, salt} {
		rand.Read(b)
	}
	if _, err := store2.Create("someone", cred, prf, salt, time.Now()); err != nil {
		t.Fatal(err)
	}
	if st := e2.g.SetupState(); st.Open || st.Virgin {
		t.Fatalf("a gate with a secret store is not virgin: %+v", st)
	}
}

// Any doubt about the state keeps the setup closed, and is logged once –
// the detail never leaves the operator's log (SetupState.Problem).
func TestSetupFailsClosed(t *testing.T) {
	for name, breakIt := range map[string]func(dir string) error{
		"passkeys.json unreadable": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, passkey.FileName), []byte("{not json"), 0o600)
		},
		"secrets.json unreadable": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, local.FileName), []byte("{not json"), 0o600)
		},
		"secrets.json a directory": func(dir string) error { return os.Mkdir(filepath.Join(dir, local.FileName), 0o700) },
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := newSingleUserEnv(t)
			var logged []string
			e.g.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
			if err := breakIt(e.dir); err != nil {
				t.Fatal(err)
			}
			e.g.SetPasskeyStateDir(e.dir) // reopen
			st := e.g.SetupState()
			if st.Open || st.Virgin || st.Problem == "" {
				t.Fatalf("%+v", st)
			}
			e.g.SetupState()
			if len(logged) != 1 || !strings.Contains(logged[0], "setup stays closed") {
				t.Errorf("logged %q", logged)
			}
			if _, err := e.g.OpenSetup(context.Background(), "", ""); err == nil {
				t.Fatal("setup opened")
			}
		})
	}
	// a gate without its store (tests only) is never virgin
	e := newPasskeyEnvOptional(t)
	e.g.SetSingleUser(true)
	if st := e.g.SetupState(); st.Open {
		t.Fatalf("no store: %+v", st)
	}
}

// writePermit writes a permit into e's state directory and returns its code.
func writePermit(t *testing.T, e *pkEnv, ttl time.Duration) string {
	t.Helper()
	_, code, err := WritePermit(e.dir, e.clock.now(), ttl, nil)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestPermit(t *testing.T) {
	e, _ := newSingleUserEnv(t)
	ctx := context.Background()
	if _, err := setupPasskey(t, e.g, passkeytest.New(t, true), "lost", ""); err != nil {
		t.Fatal(err)
	}
	permit := filepath.Join(e.dir, PermitFileName)

	// valid: open, but only with the code
	code := writePermit(t, e, PermitTTL)
	if len(code) != 14 || strings.Count(code, "-") != 2 {
		t.Fatalf("code %q", code)
	}
	if b, _ := os.ReadFile(permit); strings.Contains(string(b), strings.ReplaceAll(code, "-", "")) {
		t.Fatal("the code is in the file")
	}
	if st := e.g.SetupState(); !st.Open || st.Virgin || !st.Permit {
		t.Fatalf("with a permit: %+v", st)
	}
	for _, wrong := range []string{"", "AAAA-AAAA-AAAA"} {
		if _, err := e.g.OpenSetup(ctx, wrong, "192.0.2.9"); err == nil || !strings.Contains(err.Error(), "wrong code") {
			t.Fatalf("code %q: %v", wrong, err)
		}
	}
	// the code is read back leniently: lower case, no dashes, O for 0, I/L for 1
	lenient := strings.ToLower(strings.ReplaceAll(code, "-", ""))
	lenient = strings.NewReplacer("0", "o", "1", "l").Replace(lenient)
	grant, err := e.g.OpenSetup(ctx, lenient, "192.0.2.9")
	if err != nil || !grant.ByPermit() {
		t.Fatalf("right code: %v", err)
	}
	b := passkeytest.New(t, true)
	opts, pending, err := e.g.BeginSetupRegistration(ctx, grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.FinishSetupRegistration(ctx, grant, pending, b.Register(t, opts, passkeytest.Tweak{}), "new", "192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(permit); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("permit not consumed: %v", err)
	}
	if st := e.g.SetupState(); st.Open {
		t.Fatalf("after use: %+v", st)
	}
	if _, _, err := e.g.BeginSetupRegistration(ctx, grant); err == nil {
		t.Fatal("a used grant opened the path again")
	}

	// a grant holds for its own permit only
	code1 := writePermit(t, e, PermitTTL)
	g1, err := e.g.OpenSetup(ctx, code1, "")
	if err != nil {
		t.Fatal(err)
	}
	writePermit(t, e, PermitTTL) // replaced
	if _, _, err := e.g.BeginSetupRegistration(ctx, g1); err == nil {
		t.Fatal("the grant of a replaced permit holds")
	}

	// expired: closed, and the file is removed
	code2 := writePermit(t, e, time.Minute)
	g2, err := e.g.OpenSetup(ctx, code2, "")
	if err != nil {
		t.Fatal(err)
	}
	opts, pending, err = e.g.BeginSetupRegistration(ctx, g2)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.add(time.Minute + time.Second)
	if _, err := e.g.FinishSetupRegistration(ctx, g2, pending, passkeytest.New(t, true).Register(t, opts, passkeytest.Tweak{}), "late", ""); err == nil {
		t.Fatal("finished after the permit expired")
	}
	if st := e.g.SetupState(); st.Open || st.Problem != "" {
		t.Fatalf("expired: %+v", st)
	}
	if _, err := os.Stat(permit); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired permit kept: %v", err)
	}

	// implausible or malformed permits are no permits
	future := e.clock.now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	soon := e.clock.now().Add(time.Minute).UTC().Format(time.RFC3339)
	hash := strings.Repeat("ab", 32)
	for name, body := range map[string]string{
		"too far ahead": `{"version":1,"expires":"` + future + `","salt":"00112233445566778899aabbccddeeff","code_hash":"` + hash + `"}`,
		"malformed":     `{"version":1`,
		"no expiry":     `{"version":1,"salt":"00112233445566778899aabbccddeeff","code_hash":"` + hash + `"}`,
		"no code hash":  `{"version":1,"expires":"` + soon + `","salt":"00112233445566778899aabbccddeeff"}`,
		"other version": `{"version":2,"expires":"` + soon + `","salt":"00112233445566778899aabbccddeeff","code_hash":"` + hash + `"}`,
	} {
		if err := os.WriteFile(permit, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if st := e.g.SetupState(); st.Open || st.Problem == "" {
			t.Errorf("%s: %+v", name, st)
		}
	}
	os.Remove(permit)
	// the command's bounds
	for _, ttl := range []time.Duration{0, -time.Minute, MaxPermitTTL + time.Second} {
		if _, _, err := WritePermit(e.dir, e.clock.now(), ttl, nil); err == nil {
			t.Errorf("ttl %s accepted", ttl)
		}
	}
	if _, _, err := WritePermit(filepath.Join(e.dir, "missing"), e.clock.now(), time.Minute, nil); err == nil {
		t.Error("permit into a missing directory")
	}
	// prepare runs on the open file before it is in place; its failure leaves nothing
	if _, _, err := WritePermit(e.dir, e.clock.now(), time.Minute, func(f *os.File) error {
		if _, err := os.Stat(permit); !errors.Is(err, os.ErrNotExist) {
			t.Error("the permit is in place before prepare")
		}
		return errors.New("no")
	}); err == nil {
		t.Fatal("prepare's failure ignored")
	}
	if left, _ := filepath.Glob(filepath.Join(e.dir, ".permit-*")); len(left) != 0 || fileExists(permit) {
		t.Fatalf("left behind: %v", left)
	}
}

func fileExists(p string) bool { _, err := os.Lstat(p); return err == nil }

// MaxPermitAttempts wrong codes void the permit: removed, and never honoured
// again in this process even if it could not be removed.
func TestPermitVoid(t *testing.T) {
	e, _ := newSingleUserEnv(t)
	ctx := context.Background()
	if _, err := setupPasskey(t, e.g, passkeytest.New(t, true), "lost", ""); err != nil {
		t.Fatal(err)
	}
	permit := filepath.Join(e.dir, PermitFileName)
	var logged []string
	e.g.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	code := writePermit(t, e, PermitTTL)
	for i := 0; i < MaxPermitAttempts; i++ {
		if _, err := e.g.OpenSetup(ctx, "WRONG", "192.0.2.66"); err == nil {
			t.Fatal("wrong code accepted")
		}
	}
	if fileExists(permit) {
		t.Fatal("void permit not removed")
	}
	if _, err := e.g.OpenSetup(ctx, code, ""); err == nil {
		t.Fatal("the right code after the permit was void")
	}
	voided := false
	for _, ev := range e.rec.all() {
		voided = voided || (ev.Code == "permit_void" && ev.Source == "192.0.2.66")
	}
	if !voided {
		t.Error("voiding not audited")
	}
	if strings.Contains(strings.Join(logged, "\n"), code) {
		t.Fatal("the code was logged")
	}

	// a permit that cannot be removed is still void after use
	removePermitFile = func(string) error { return errors.New("read-only file system") }
	t.Cleanup(func() { removePermitFile = os.Remove })
	code = writePermit(t, e, PermitTTL)
	if _, err := setupPasskey(t, e.g, passkeytest.New(t, true), "second", code); err != nil {
		t.Fatal(err)
	}
	if !fileExists(permit) {
		t.Fatal("test setup: the permit was removed")
	}
	if st := e.g.SetupState(); st.Open {
		t.Fatalf("a used permit that could not be removed is honoured: %+v", st)
	}
	if _, err := setupPasskey(t, e.g, passkeytest.New(t, true), "third", code); err == nil {
		t.Fatal("a used permit registered a second passkey")
	}
	if !strings.Contains(strings.Join(logged, "\n"), "cannot be removed") {
		t.Errorf("not logged: %q", logged)
	}
}

// A permit that is not a plain file of the gate's own is not honoured.
func TestPermitFileChecks(t *testing.T) {
	e, _ := newSingleUserEnv(t)
	if _, err := setupPasskey(t, e.g, passkeytest.New(t, true), "lost", ""); err != nil {
		t.Fatal(err)
	}
	permit := filepath.Join(e.dir, PermitFileName)
	writePermit(t, e, PermitTTL)
	real := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.Rename(permit, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, permit); err != nil {
		t.Logf("symlinks not available here (%v): symlink case not run", err)
	} else {
		if st := e.g.SetupState(); st.Open || !strings.Contains(st.Problem, "not a regular file") {
			t.Fatalf("symlink: %+v", st)
		}
		os.Remove(permit)
	}
	if err := os.Mkdir(permit, 0o700); err != nil {
		t.Fatal(err)
	}
	if st := e.g.SetupState(); st.Open || st.Problem == "" {
		t.Fatalf("directory: %+v", st)
	}
	os.Remove(permit)
	if runtime.GOOS != "windows" {
		writePermit(t, e, PermitTTL)
		if err := os.Chmod(permit, 0o644); err != nil {
			t.Fatal(err)
		}
		if st := e.g.SetupState(); st.Open || !strings.Contains(st.Problem, "readable or writable by others") {
			t.Fatalf("mode 0644: %+v", st)
		}
	}
}

// Concurrent wrong and right codes: the counter is exact, one grant wins.
func TestPermitConcurrentCodes(t *testing.T) {
	e, _ := newSingleUserEnv(t)
	if _, err := setupPasskey(t, e.g, passkeytest.New(t, true), "lost", ""); err != nil {
		t.Fatal(err)
	}
	code := writePermit(t, e, PermitTTL)
	var wg sync.WaitGroup
	for i := 0; i < MaxPermitAttempts-1; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); e.g.OpenSetup(context.Background(), "WRONG", "") }()
	}
	wg.Wait()
	if _, err := e.g.OpenSetup(context.Background(), code, ""); err != nil {
		t.Fatalf("right code after %d wrong ones: %v", MaxPermitAttempts-1, err)
	}
}

func TestOwnerLogin(t *testing.T) {
	e, _ := newSingleUserEnv(t)
	a := passkeytest.New(t, true)
	ctx := context.Background()
	if _, _, err := e.g.BeginOwnerLogin(PurposeSignIn); err == nil || !strings.Contains(err.Error(), "no passkey") {
		t.Fatalf("sign-in on a virgin gate: %v", err)
	}
	if _, err := setupPasskey(t, e.g, a, "Laptop", ""); err != nil {
		t.Fatal(err)
	}
	assert := func(p LoginPurpose) ([]byte, []byte) {
		t.Helper()
		opts, pending, err := e.g.BeginOwnerLogin(p)
		if err != nil {
			t.Fatal(err)
		}
		return pending, a.Assert(t, opts, []byte(access.OwnerOID), passkeytest.Tweak{})
	}

	pending, resp := assert(PurposeSignIn)
	use, err := e.g.FinishOwnerLogin(ctx, PurposeSignIn, pending, resp)
	if err != nil || use.Label != "Laptop" {
		t.Fatalf("sign-in: %+v %v", use, err)
	}
	// replay: one use per ceremony
	if _, err := e.g.FinishOwnerLogin(ctx, PurposeSignIn, pending, resp); err == nil || !strings.Contains(err.Error(), "passkey check failed") {
		t.Fatalf("replayed: %v", err)
	}
	// a sign-in never finishes as a step-up, nor the reverse
	pending, resp = assert(PurposeSignIn)
	if _, err := e.g.FinishOwnerLogin(ctx, PurposeStepUp, pending, resp); err == nil {
		t.Fatal("sign-in finished as a step-up")
	}
	pending, resp = assert(PurposeStepUp)
	if _, err := e.g.FinishOwnerLogin(ctx, PurposeSignIn, pending, resp); err == nil {
		t.Fatal("step-up finished as a sign-in")
	}
	// … nor as any gesture or approval: the gate's holder gesture refuses it
	pending, resp = assert(PurposeSignIn)
	if _, _, err := e.g.verifyHolder(ctx, owner, actionBinding("passkey-remove", access.OwnerOID, "x"), "", "", &PasskeyProof{Pending: pending, Response: resp}); err == nil {
		t.Fatal("a sign-in verified as a gesture")
	}
	// and a gesture's ceremony is refused as a sign-in
	gp, err := e.g.passkeyService()
	if err != nil {
		t.Fatal(err)
	}
	ao, ap, err := gp.BeginApproval(access.OwnerOID, loginBinding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.g.FinishOwnerLogin(ctx, PurposeSignIn, ap, a.Assert(t, ao, []byte(access.OwnerOID), passkeytest.Tweak{})); err == nil {
		t.Fatal("an approval's ceremony signed in")
	}
	// an Entra gate has no owner sign-in
	e.g.SetSingleUser(false)
	if _, _, err := e.g.BeginOwnerLogin(PurposeSignIn); err == nil {
		t.Fatal("owner sign-in on an Entra gate")
	}
}

// removeWithGesture removes the owner's passkey id with an assertion of a.
func removeWithGesture(t *testing.T, e *pkEnv, id string, a *passkeytest.Authenticator) error {
	t.Helper()
	opts, pending, err := e.g.BeginRemovePasskey(context.Background(), owner, id)
	if err != nil {
		return err
	}
	return e.g.RemovePasskey(context.Background(), owner, id, &PasskeyProof{Pending: pending, Response: a.Assert(t, opts, []byte(access.OwnerOID), passkeytest.Tweak{})})
}

// The owner keeps a passkey, and every removal takes a passkey gesture.
func TestOwnerKeepsAPasskey(t *testing.T) {
	e, _ := newSingleUserEnv(t)
	ctx := context.Background()
	a1 := passkeytest.New(t, true)
	c1, err := setupPasskey(t, e.g, a1, "one", "")
	if err != nil {
		t.Fatal(err)
	}
	if !e.g.PasskeyRemovalNeedsGesture(owner, c1.IDString()) {
		t.Fatal("removal without a gesture offered")
	}
	if err := removeWithGesture(t, e, c1.IDString(), a1); err == nil || !strings.Contains(err.Error(), "last passkey") {
		t.Fatalf("last passkey removed: %v", err)
	}
	if _, err := e.g.RemovePersonPasskeys(ctx, owner, access.OwnerOID, true, nil); err == nil || !strings.Contains(err.Error(), "every passkey of the owner") {
		t.Fatalf("all of the owner's passkeys removed: %v", err)
	}
	if st := e.g.SetupState(); st.Open {
		t.Fatal("setup reopened")
	}
	a2 := passkeytest.New(t, true)
	c2 := e.register(t, owner, a2, "two")
	// a session alone removes nothing
	if err := e.g.RemovePasskey(ctx, owner, c1.IDString(), nil); err == nil {
		t.Fatal("removed without a gesture")
	}
	// a gesture for another passkey does not remove this one
	opts, pending, err := e.g.BeginRemovePasskey(ctx, owner, c2.IDString())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.g.RemovePasskey(ctx, owner, c1.IDString(), &PasskeyProof{Pending: pending, Response: a1.Assert(t, opts, []byte(access.OwnerOID), passkeytest.Tweak{})}); err == nil {
		t.Fatal("a gesture bound to another passkey removed this one")
	}
	if err := removeWithGesture(t, e, c1.IDString(), a2); err != nil {
		t.Fatalf("one of two: %v", err)
	}
	if err := removeWithGesture(t, e, c2.IDString(), a2); err == nil {
		t.Fatal("the remaining one removed")
	}
	// an Entra gate keeps its rules: the last passkey goes, without a gesture
	e.g.SetSingleUser(false)
	if e.g.PasskeyRemovalNeedsGesture(owner, c2.IDString()) {
		t.Fatal("Entra gate asks for a gesture for a passkey without the store")
	}
	if err := e.g.RemovePasskey(ctx, owner, c2.IDString(), nil); err != nil {
		t.Fatalf("Entra gate: %v", err)
	}
}
