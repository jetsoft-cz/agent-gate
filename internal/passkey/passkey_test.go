package passkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	oidA = "11111111-aaaa-4aaa-8aaa-111111111111"
	oidB = "22222222-bbbb-4bbb-8bbb-222222222222"
)

var (
	t0    = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	reqA  = Binding{RequestID: "a1b2c3d4e5f6a1b2c3d4e5f6", ContentHash: strings.Repeat("ab", 32)}
	reqA2 = Binding{RequestID: reqA.RequestID, ContentHash: strings.Repeat("cd", 32)}
	reqB  = Binding{RequestID: "ffffffffffffffffffffffff", ContentHash: reqA.ContentHash}
)

type env struct {
	t   *testing.T
	dir string
	svc *Service
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Config{RPID: testRPID, RPOrigin: testOrigin, RPName: "agent-gate"}, st)
	if err != nil {
		t.Fatal(err)
	}
	svc.now = func() time.Time { return t0 }
	return &env{t: t, dir: dir, svc: svc}
}

func (e *env) file() string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, FileName))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *env) register(a *softAuth, oid, label string, tw tweak) (Credential, error) {
	e.t.Helper()
	opts, pending, err := e.svc.BeginRegistration(oid, "Alice Example")
	if err != nil {
		e.t.Fatalf("BeginRegistration: %v", err)
	}
	return e.svc.FinishRegistration(oid, pending, a.Register(e.t, opts, tw), label, t0.Add(10*time.Second))
}

func (e *env) mustRegister(a *softAuth, oid, label string) Credential {
	e.t.Helper()
	c, err := e.register(a, oid, label, tweak{})
	if err != nil {
		e.t.Fatalf("register: %v", err)
	}
	return c
}

func (e *env) begin(oid string, b Binding) (opts, pending []byte) {
	e.t.Helper()
	opts, pending, err := e.svc.BeginApproval(oid, b)
	if err != nil {
		e.t.Fatalf("BeginApproval: %v", err)
	}
	return opts, pending
}

func (e *env) approve(a *softAuth, oid string, b Binding, tw tweak) (CredentialUse, error) {
	e.t.Helper()
	opts, pending := e.begin(oid, b)
	return e.svc.FinishApproval(oid, b, pending, a.Assert(e.t, opts, []byte(oid), tw), t0.Add(20*time.Second))
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func TestRegisterAndApprove(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, true)

	opts, pending, err := e.svc.BeginRegistration(oidA, "Alice\x00 Example")
	if err != nil {
		t.Fatal(err)
	}
	// The options ask for what the design requires.
	var o struct {
		PublicKey struct {
			RP   map[string]string `json:"rp"`
			User struct {
				ID          string `json:"id"`
				DisplayName string `json:"displayName"`
			} `json:"user"`
			Params []struct {
				Alg int `json:"alg"`
			} `json:"pubKeyCredParams"`
			Timeout int `json:"timeout"`
			Sel     struct {
				ResidentKey      string `json:"residentKey"`
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
			Attestation string `json:"attestation"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &o); err != nil {
		t.Fatal(err)
	}
	pk := o.PublicKey
	if pk.RP["id"] != testRPID || pk.User.ID != b64([]byte(oidA)) || pk.User.DisplayName != "Alice Example" ||
		pk.Timeout != 120000 || pk.Sel.ResidentKey != "preferred" || pk.Sel.UserVerification != "required" ||
		(pk.Attestation != "none" && pk.Attestation != "") {
		t.Fatalf("registration options: %s", opts)
	}
	var algs []int
	for _, p := range pk.Params {
		algs = append(algs, p.Alg)
	}
	if len(algs) != 3 || algs[0] != -7 || !strings.Contains(string(opts), `"alg":-8`) || !strings.Contains(string(opts), `"alg":-257`) {
		t.Fatalf("algorithms %v", algs)
	}
	if len(pending) > MaxPendingSize {
		t.Fatal("pending too large")
	}

	c, err := e.svc.FinishRegistration(oidA, pending, a.Register(t, opts, tweak{}), "Laptop <b>\x07", t0.Add(5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if c.Label != "Laptop <b>" || c.SignCount != 1 || !c.CreatedAt.Equal(t0.Add(5*time.Second)) || !c.LastUsedAt.IsZero() ||
		!bytes.Equal(c.ID, a.CredID) || !bytes.Equal(c.AAGUID, a.AAGUID) || strings.Join(c.Transports, ",") != "internal,hybrid" {
		t.Fatalf("credential %+v", c)
	}
	f := e.file()
	for _, want := range []string{`"version": 1`, `"` + oidA + `"`, `"id": "` + b64(a.CredID) + `"`, `"sign_count": 1`,
		`"label": "Laptop \u003cb\u003e"`, `"created_at": "2026-12-05T10:00:05Z"`, `"transports": [`} {
		if !strings.Contains(f, want) {
			t.Fatalf("file lacks %s:\n%s", want, f)
		}
	}
	if strings.Contains(f, "last_used_at") {
		t.Fatalf("last_used_at before use:\n%s", f)
	}
	if has, err := e.svc.Store().Has(oidA); err != nil || !has {
		t.Fatalf("Has = %v, %v", has, err)
	}

	// Approval, with the options checked.
	opts, pending = e.begin(oidA, reqA)
	var ao struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			Timeout          int    `json:"timeout"`
			RPID             string `json:"rpId"`
			UserVerification string `json:"userVerification"`
			Allow            []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &ao); err != nil {
		t.Fatal(err)
	}
	if ao.PublicKey.Timeout != 120000 || ao.PublicKey.RPID != testRPID || ao.PublicKey.UserVerification != "required" ||
		len(ao.PublicKey.Allow) != 1 || ao.PublicKey.Allow[0].ID != b64(a.CredID) {
		t.Fatalf("approval options: %s", opts)
	}
	id, err := e.svc.CeremonyID(pending)
	if err != nil || len(id) != 32 {
		t.Fatalf("CeremonyID = %q, %v", id, err)
	}
	use, err := e.svc.FinishApproval(oidA, reqA, pending, a.Assert(t, opts, []byte(oidA), tweak{}), t0.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if use.CredentialID != b64(a.CredID) || use.Label != "Laptop <b>" || use.SignCount != 2 || use.CeremonyID != id {
		t.Fatalf("use %+v", use)
	}
	cs, _ := e.svc.Store().List(oidA)
	if cs[0].SignCount != 2 || !cs[0].LastUsedAt.Equal(t0.Add(30*time.Second)) {
		t.Fatalf("after approval %+v", cs[0])
	}
	f = e.file()
	if !strings.Contains(f, `"sign_count": 2`) || !strings.Contains(f, `"last_used_at": "2026-12-05T10:00:30Z"`) {
		t.Fatalf("file after approval:\n%s", f)
	}

	// Reload round trip.
	st2, err := OpenStore(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	cs2, _ := st2.List(oidA)
	if len(cs2) != 1 || cs2[0].SignCount != 2 || cs2[0].Label != "Laptop <b>" || !cs2[0].LastUsedAt.Equal(cs[0].LastUsedAt) ||
		!bytes.Equal(cs2[0].PublicKey, cs[0].PublicKey) || string(encodeFile(st2.cur)) != f {
		t.Fatalf("reloaded %+v", cs2)
	}
}

func TestApproveNonCountingAndUserHandleOptional(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, false)
	a.Backup = true
	c := e.mustRegister(a, oidA, "")
	if c.Label != DefaultLabel || !c.BackupEligible || !c.BackupState || c.SignCount != 0 {
		t.Fatalf("credential %+v", c)
	}
	for i := 0; i < 3; i++ { // 0/0 is accepted every time
		opts, pending := e.begin(oidA, reqA)
		if _, err := e.svc.FinishApproval(oidA, reqA, pending, a.Assert(t, opts, nil, tweak{}), t0.Add(time.Minute)); err != nil {
			t.Fatalf("approval %d: %v", i, err)
		}
	}
}

func TestApprovalRefused(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, true)
	e.mustRegister(a, oidA, "A")
	b := newSoftAuth(t, true)
	e.mustRegister(b, oidB, "B")
	later := t0.Add(20 * time.Second)

	t.Run("no credentials", func(t *testing.T) {
		_, _, err := e.svc.BeginApproval("33333333-cccc", reqA)
		wantErr(t, err, ErrNoCredentials)
	})
	t.Run("invalid binding", func(t *testing.T) {
		_, _, err := e.svc.BeginApproval(oidA, Binding{RequestID: "x"})
		wantErr(t, err, ErrInvalid)
		_, _, err = e.svc.BeginApproval(oidA, Binding{RequestID: "x y", ContentHash: "z"})
		wantErr(t, err, ErrInvalid)
	})
	t.Run("assertion for A presented for B", func(t *testing.T) {
		optsA, pendA := e.begin(oidA, reqA)
		resp := a.Assert(t, optsA, []byte(oidA), tweak{})
		for _, other := range []Binding{reqB, reqA2} {
			// with A's pending state
			_, err := e.svc.FinishApproval(oidA, other, pendA, resp, later)
			wantErr(t, err, ErrBindingMismatch)
			// with a pending state really issued for the other request
			_, pendB := e.begin(oidA, other)
			_, err = e.svc.FinishApproval(oidA, other, pendB, resp, later)
			wantErr(t, err, ErrVerification)
		}
	})
	t.Run("wrong person", func(t *testing.T) {
		optsA, pendA := e.begin(oidA, reqA)
		resp := a.Assert(t, optsA, []byte(oidA), tweak{})
		// B presents A's ceremony
		_, err := e.svc.FinishApproval(oidB, reqA, pendA, resp, later)
		wantErr(t, err, ErrBindingMismatch)
		// B starts their own ceremony and presents A's credential
		optsB, pendB := e.begin(oidB, reqA)
		_, err = e.svc.FinishApproval(oidB, reqA, pendB, a.Assert(t, optsB, []byte(oidA), tweak{}), later)
		wantErr(t, err, ErrVerification)
		_, err = e.svc.FinishApproval(oidB, reqA, pendB, a.Assert(t, optsB, nil, tweak{}), later)
		wantErr(t, err, ErrVerification)
	})
	t.Run("expired", func(t *testing.T) {
		opts, pend := e.begin(oidA, reqA)
		resp := a.Assert(t, opts, []byte(oidA), tweak{})
		_, err := e.svc.FinishApproval(oidA, reqA, pend, resp, t0.Add(Timeout))
		wantErr(t, err, ErrExpired)
		_, err = e.svc.FinishApproval(oidA, reqA, pend, resp, t0.Add(-time.Hour)) // clock far behind
		wantErr(t, err, ErrExpired)
	})
	t.Run("tampered pending", func(t *testing.T) {
		opts, pend := e.begin(oidA, reqA)
		resp := a.Assert(t, opts, []byte(oidA), tweak{})
		for _, i := range []int{0, len(pend) / 2, len(pend) - 1} {
			bad := bytes.Clone(pend)
			bad[i] ^= 1
			_, err := e.svc.FinishApproval(oidA, reqA, bad, resp, later)
			wantErr(t, err, ErrVerification)
		}
		// a binding edited in the payload breaks the MAC
		bad := bytes.Replace(pend, []byte(reqA.RequestID), []byte(reqB.RequestID), 1)
		_, err := e.svc.FinishApproval(oidA, reqB, bad, resp, later)
		wantErr(t, err, ErrVerification)
		// another process's (Service's) pending state
		e2 := newEnv(t)
		_, err = e2.svc.FinishApproval(oidA, reqA, pend, resp, later)
		wantErr(t, err, ErrVerification)
		// truncated, empty, oversized
		for _, p := range [][]byte{nil, pend[:10], append(bytes.Clone(pend), make([]byte, MaxPendingSize)...)} {
			_, err = e.svc.FinishApproval(oidA, reqA, p, resp, later)
			wantErr(t, err, ErrVerification)
		}
	})
	t.Run("registration pending used for approval", func(t *testing.T) {
		opts, pend, err := e.svc.BeginRegistration(oidA, "x")
		if err != nil {
			t.Fatal(err)
		}
		_ = opts
		_, err = e.svc.FinishApproval(oidA, reqA, pend, []byte(`{}`), later)
		wantErr(t, err, ErrVerification)
	})
	cases := map[string]tweak{
		"wrong origin":            {Origin: "https://evil.example.com"},
		"origin with other port":  {Origin: "https://gate.example.com:8443"},
		"wrong RP ID":             {RPID: "example.com"},
		"user present only":       {Flags: flagUP},
		"user verified only":      {Flags: flagUV},
		"signature over other":    {SignOther: true},
		"other challenge":         {Challenge: b64(make([]byte, 32))},
		"registration type (get)": {ResponseType: "webauthn.create"},
	}
	for name, tw := range cases {
		t.Run(name, func(t *testing.T) {
			before := e.file()
			_, err := e.approve(a, oidA, reqA, tw)
			wantErr(t, err, ErrVerification)
			if e.file() != before {
				t.Fatal("file changed")
			}
		})
	}
	t.Run("garbage response", func(t *testing.T) {
		_, pend := e.begin(oidA, reqA)
		for _, r := range []string{``, `{}`, `[]`, `{"id":"AA","rawId":"AA","type":"public-key","response":{}}`, strings.Repeat(" ", MaxResponseSize+1)} {
			_, err := e.svc.FinishApproval(oidA, reqA, pend, []byte(r), later)
			wantErr(t, err, ErrVerification)
		}
	})
	t.Run("replay with a fresh ceremony", func(t *testing.T) {
		opts, pend := e.begin(oidA, reqA)
		resp := a.Assert(t, opts, []byte(oidA), tweak{})
		if _, err := e.svc.FinishApproval(oidA, reqA, pend, resp, later); err != nil {
			t.Fatal(err)
		}
		_, pend2 := e.begin(oidA, reqA)
		_, err := e.svc.FinishApproval(oidA, reqA, pend2, resp, later)
		wantErr(t, err, ErrVerification)
	})
	t.Run("counter not increasing", func(t *testing.T) {
		cs, _ := e.svc.Store().List(oidA)
		before := e.file()
		for _, n := range []uint32{cs[0].SignCount, cs[0].SignCount - 1, 0} {
			n := n
			_, err := e.approve(a, oidA, reqA, tweak{Counter: &n})
			wantErr(t, err, ErrCloneSuspected)
			if e.file() != before {
				t.Fatal("file changed after a clone warning")
			}
			now, _ := e.svc.Store().List(oidA)
			if now[0].SignCount != cs[0].SignCount || !now[0].LastUsedAt.Equal(cs[0].LastUsedAt) {
				t.Fatal("state changed after a clone warning")
			}
		}
		// and a higher counter works again
		if _, err := e.approve(a, oidA, reqA, tweak{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("credential removed between begin and finish", func(t *testing.T) {
		a2 := newSoftAuth(t, false)
		e.mustRegister(a2, oidA, "second")
		opts, pend := e.begin(oidA, reqA)
		resp := a2.Assert(t, opts, []byte(oidA), tweak{})
		if _, err := e.svc.Store().Remove(oidA, a2.CredID); err != nil {
			t.Fatal(err)
		}
		_, err := e.svc.FinishApproval(oidA, reqA, pend, resp, later)
		wantErr(t, err, ErrVerification)
		// all removed
		opts, pend = e.begin(oidA, reqA)
		resp = a.Assert(t, opts, []byte(oidA), tweak{})
		if _, err := e.svc.Store().RemoveAll(oidA); err != nil {
			t.Fatal(err)
		}
		_, err = e.svc.FinishApproval(oidA, reqA, pend, resp, later)
		wantErr(t, err, ErrNoCredentials)
	})
}

func TestRegistrationRefused(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, true)
	e.mustRegister(a, oidA, "A")
	later := t0.Add(10 * time.Second)

	t.Run("duplicate, same person", func(t *testing.T) {
		_, err := e.register(a, oidA, "again", tweak{})
		wantErr(t, err, ErrDuplicateCredential)
	})
	t.Run("duplicate, other person", func(t *testing.T) {
		_, err := e.register(a, oidB, "stolen", tweak{})
		wantErr(t, err, ErrDuplicateCredential)
		if has, _ := e.svc.Store().Has(oidB); has {
			t.Fatal("B got a credential")
		}
	})
	cases := map[string]tweak{
		"user present only": {Flags: flagUP},
		"wrong origin":      {Origin: "https://evil.example.com"},
		"wrong RP ID":       {RPID: "evil.example.com"},
		"other challenge":   {Challenge: b64(make([]byte, 32))},
		"assertion type":    {ResponseType: "webauthn.get"},
	}
	for name, tw := range cases {
		t.Run(name, func(t *testing.T) {
			before := e.file()
			_, err := e.register(newSoftAuth(t, false), oidA, "x", tw)
			wantErr(t, err, ErrVerification)
			if e.file() != before {
				t.Fatal("file changed")
			}
		})
	}
	t.Run("expired, tampered, wrong person, wrong kind", func(t *testing.T) {
		n := newSoftAuth(t, false)
		opts, pend, err := e.svc.BeginRegistration(oidA, "x")
		if err != nil {
			t.Fatal(err)
		}
		resp := n.Register(t, opts, tweak{})
		_, err = e.svc.FinishRegistration(oidA, pend, resp, "x", t0.Add(Timeout+time.Second))
		wantErr(t, err, ErrExpired)
		bad := bytes.Clone(pend)
		bad[len(bad)/2] ^= 1
		_, err = e.svc.FinishRegistration(oidA, bad, resp, "x", later)
		wantErr(t, err, ErrVerification)
		_, err = e.svc.FinishRegistration(oidB, pend, resp, "x", later)
		wantErr(t, err, ErrBindingMismatch)
		_, apend := e.begin(oidA, reqA)
		_, err = e.svc.FinishRegistration(oidA, apend, resp, "x", later)
		wantErr(t, err, ErrVerification)
		// the untouched pending still works (one-time use is the caller's job)
		if _, err := e.svc.FinishRegistration(oidA, pend, resp, "x", later); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("limit", func(t *testing.T) {
		cs, _ := e.svc.Store().List(oidA)
		for i := len(cs); i < MaxPerPerson-1; i++ {
			e.mustRegister(newSoftAuth(t, false), oidA, "k")
		}
		// two ceremonies begun at 9, the second finish hits the limit
		o1, p1, err := e.svc.BeginRegistration(oidA, "x")
		if err != nil {
			t.Fatal(err)
		}
		o2, p2, err := e.svc.BeginRegistration(oidA, "x")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.FinishRegistration(oidA, p1, newSoftAuth(t, false).Register(t, o1, tweak{}), "10th", later); err != nil {
			t.Fatal(err)
		}
		_, err = e.svc.FinishRegistration(oidA, p2, newSoftAuth(t, false).Register(t, o2, tweak{}), "11th", later)
		wantErr(t, err, ErrLimit)
		_, _, err = e.svc.BeginRegistration(oidA, "x")
		wantErr(t, err, ErrLimit)
		cs, _ = e.svc.Store().List(oidA)
		if len(cs) != MaxPerPerson {
			t.Fatalf("%d credentials", len(cs))
		}
		// excludeCredentials lists them all
		opts, _, err := e.svc.BeginRegistration(oidB, "x")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(opts), "excludeCredentials") {
			t.Fatalf("B's options exclude A's credentials: %s", opts)
		}
	})
}

func TestExcludeCredentials(t *testing.T) {
	e := newEnv(t)
	a := newSoftAuth(t, false)
	e.mustRegister(a, oidA, "A")
	opts, _, err := e.svc.BeginRegistration(oidA, "x")
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			Exclude []struct {
				ID string `json:"id"`
			} `json:"excludeCredentials"`
		} `json:"publicKey"`
	}
	json.Unmarshal(opts, &o)
	if len(o.PublicKey.Exclude) != 1 || o.PublicKey.Exclude[0].ID != b64(a.CredID) {
		t.Fatalf("exclude: %s", opts)
	}
}

func TestInvalidArguments(t *testing.T) {
	e := newEnv(t)
	for _, oid := range []string{"", strings.Repeat("x", MaxOIDLen+1), "a b", "a\x00b", "\xff"} {
		_, _, err := e.svc.BeginRegistration(oid, "x")
		wantErr(t, err, ErrInvalid)
		_, err = e.svc.Store().List(oid)
		wantErr(t, err, ErrInvalid)
	}
}

func TestConfigValidate(t *testing.T) {
	good := Config{RPID: "gate.example.com", RPOrigin: "https://gate.example.com", RPName: "agent-gate"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	withPort := Config{RPID: "gate.example.com", RPOrigin: "https://gate.example.com:8443", RPName: "agent-gate"}
	if err := withPort.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Config{
		{RPID: "gate.example.com", RPOrigin: "http://gate.example.com", RPName: "x"},
		{RPID: "example.com", RPOrigin: "https://gate.example.com", RPName: "x"},
		{RPID: "gate.example.com:8443", RPOrigin: "https://gate.example.com:8443", RPName: "x"},
		{RPID: "gate.example.com", RPOrigin: "https://gate.example.com/", RPName: "x"},
		{RPID: "gate.example.com", RPOrigin: "https://gate.example.com/admin", RPName: "x"},
		{RPID: "gate.example.com", RPOrigin: "https://gate.example.com:443", RPName: "x"},
		{RPID: "gate.example.com", RPOrigin: "https://u@gate.example.com", RPName: "x"},
		{RPID: "gate.example.com", RPOrigin: "https://gate.example.com?x", RPName: "x"},
		{RPID: "192.168.1.11", RPOrigin: "https://192.168.1.11", RPName: "x"},
		{RPID: "Gate.example.com", RPOrigin: "https://Gate.example.com", RPName: "x"},
		{RPID: "gate.example.com", RPOrigin: "https://gate.example.com", RPName: ""},
		{RPID: "gate.example.com", RPOrigin: "https://gate.example.com", RPName: "a\nb"},
		{RPID: "", RPOrigin: "", RPName: "x"},
	}
	for _, c := range bad {
		if err := c.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if _, err := New(bad[0], &Store{}); err == nil {
		t.Fatal("New accepted a bad config")
	}
}

func TestChallengeBinding(t *testing.T) {
	n := bytes.Repeat([]byte{7}, 32)
	base := approvalChallenge(n, oidA, reqA)
	if len(base) != 32 {
		t.Fatal(len(base))
	}
	for name, c := range map[string][]byte{
		"nonce":  approvalChallenge(bytes.Repeat([]byte{8}, 32), oidA, reqA),
		"oid":    approvalChallenge(n, oidB, reqA),
		"id":     approvalChallenge(n, oidA, reqB),
		"hash":   approvalChallenge(n, oidA, reqA2),
		"shift":  approvalChallenge(n, oidA, Binding{RequestID: reqA.RequestID + "a", ContentHash: reqA.ContentHash[1:]}),
		"shift2": approvalChallenge(n, oidA+reqA.RequestID[:1], Binding{RequestID: reqA.RequestID[1:], ContentHash: reqA.ContentHash}),
	} {
		if bytes.Equal(c, base) {
			t.Errorf("%s does not change the challenge", name)
		}
	}
}
