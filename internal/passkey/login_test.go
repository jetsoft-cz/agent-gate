package passkey

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

var (
	signIn = Binding{RequestID: "login", ContentHash: "sign-in"}
	stepUp = Binding{RequestID: "login", ContentHash: "step-up"}
)

// A sign-in ceremony (0008) is its own kind: its pending state and its
// assertion verify only as a sign-in of the same purpose, never as an
// approval or a vault ceremony – nor the other way round.
func TestLoginCeremony(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, true)
	e.mustRegister(a, oidA, "Laptop")
	at := t0.Add(20 * time.Second)
	salt := bytes.Repeat([]byte{3}, 32)

	opts, pending, err := e.svc.BeginLogin(oidA, signIn)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := e.svc.CeremonyID(pending); err != nil || id == "" {
		t.Fatalf("CeremonyID of a sign-in: %q %v", id, err)
	}
	resp := a.Assert(t, opts, []byte(oidA), tweak{})
	use, err := e.svc.FinishLogin(oidA, signIn, pending, resp, at)
	if err != nil || use.Label != "Laptop" {
		t.Fatalf("FinishLogin = %+v, %v", use, err)
	}

	// the pending state of a sign-in is refused by every other kind
	opts, pending, _ = e.svc.BeginLogin(oidA, signIn)
	resp = a.Assert(t, opts, []byte(oidA), tweak{})
	if _, err := e.svc.FinishApproval(oidA, signIn, pending, resp, at); !errors.Is(err, ErrVerification) {
		t.Errorf("sign-in finished as an approval: %v", err)
	}
	if _, err := e.svc.FinishVault(oidA, signIn, pending, resp, at); !errors.Is(err, ErrVerification) {
		t.Errorf("sign-in finished as a vault ceremony: %v", err)
	}
	// … and by a sign-in of another purpose (the step-up)
	if _, err := e.svc.FinishLogin(oidA, stepUp, pending, resp, at); !errors.Is(err, ErrBindingMismatch) {
		t.Errorf("sign-in finished as a step-up: %v", err)
	}

	// approval and vault states are refused as a sign-in
	opts, pending = e.begin(oidA, signIn)
	resp = a.Assert(t, opts, []byte(oidA), tweak{})
	if _, err := e.svc.FinishLogin(oidA, signIn, pending, resp, at); !errors.Is(err, ErrVerification) {
		t.Errorf("approval finished as a sign-in: %v", err)
	}
	opts, pending, err = e.svc.BeginVault(oidA, signIn, salt, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp = a.Assert(t, opts, []byte(oidA), tweak{})
	if _, err := e.svc.FinishLogin(oidA, signIn, pending, resp, at); !errors.Is(err, ErrVerification) {
		t.Errorf("vault ceremony finished as a sign-in: %v", err)
	}

	// An assertion made for a sign-in, presented with the pending state of an
	// approval of the same binding: the challenge it signed is a sign-in's.
	lopts, _, _ := e.svc.BeginLogin(oidA, signIn)
	_, apending := e.begin(oidA, signIn)
	if _, err := e.svc.FinishApproval(oidA, signIn, apending, a.Assert(t, lopts, []byte(oidA), tweak{}), at); err == nil {
		t.Error("a sign-in assertion approved")
	}
	// and the reverse: an approval's assertion with a sign-in's state
	aopts, _ := e.begin(oidA, signIn)
	_, lpending, _ := e.svc.BeginLogin(oidA, signIn)
	if _, err := e.svc.FinishLogin(oidA, signIn, lpending, a.Assert(t, aopts, []byte(oidA), tweak{}), at); err == nil {
		t.Error("an approval's assertion signed in")
	}

	// nobody to sign in: no credentials
	if _, _, err := e.svc.BeginLogin(oidB, signIn); !errors.Is(err, ErrNoCredentials) {
		t.Errorf("BeginLogin without passkeys: %v", err)
	}
}

func TestLoginChallengeLabel(t *testing.T) {
	n := bytes.Repeat([]byte{7}, 32)
	login := ceremonyChallenge(kindLogin, n, oidA, signIn)
	for name, c := range map[string][]byte{
		"approve": ceremonyChallenge(kindApprove, n, oidA, signIn),
		"vault":   ceremonyChallenge(kindVault, n, oidA, signIn),
		"step-up": ceremonyChallenge(kindLogin, n, oidA, stepUp),
	} {
		if bytes.Equal(c, login) {
			t.Errorf("a sign-in's challenge equals a %s's", name)
		}
	}
}
