package gate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
	"github.com/jetsoft-cz/agent-gate/internal/runner"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

const nasPass = "NAS-Passw0rd with blanks"

// passServer is an ssh server that takes only the password want and counts
// the passwords it received.
type passServer struct {
	*sshtest.Server
	mu   sync.Mutex
	want string
	got  int
}

func newPassServer(t *testing.T, want string) *passServer {
	p := &passServer{want: want}
	p.Server = sshtest.StartWithConfig(t, &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.got++
		if string(pw) != p.want {
			return nil, errors.New("wrong")
		}
		return nil, nil
	}})
	return p
}

func (p *passServer) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.got
}

func (p *passServer) accept(pw string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.want = pw
}

// newPassEnv is newEnv whose target box logs in with the password nasPass.
func newPassEnv(t *testing.T, srv *passServer) (*env, *memAudit) {
	t.Helper()
	e := newEnv(t, "http://127.0.0.1:1")
	mem := &memAudit{}
	e.g.Audit = mem
	e.src.data["ssh-password:nas"] = []byte(nasPass)
	tg := e.g.conf().Targets["box"]
	tg.Host, tg.Port = srv.HostPort()
	tg.HostKey = srv.HostKeyLine()
	tg.RO = &config.Access{Mode: config.ModeSSHAllowlist, User: "root", Credential: "nas", Auth: config.AuthPassword, Allowlist: "read"}
	tg.RW = &config.Access{User: "root", Credential: "nas", Auth: config.AuthPassword}
	e.g.conf().Targets["box"] = tg
	e.g.access.SetTargets(e.g.conf().AccessTargets())
	if _, err := e.g.access.Set("agent-gate-scope-ops", "box", access.RW); err != nil {
		t.Fatal(err)
	}
	return e, mem
}

// Reads and approved writes log in with the password; it is masked in their
// output and in the audit, and a request quoting it cannot be approved.
func TestSSHPassword(t *testing.T) {
	srv := newPassServer(t, nasPass)
	e, mem := newPassEnv(t, srv)
	g, ctx := e.g, context.Background()
	activate(t, g, alice)

	res, err := g.ROExec(ctx, alice, "box", "cat '"+"/x/"+nasPass+"'") // the server prints the command
	if err != nil || strings.Contains(res.Stdout, nasPass) || !strings.Contains(res.Stdout, Masked) {
		t.Fatalf("%+v %v", res, err)
	}

	r, err := g.RWRequest(ctx, alice, "box", []approval.Step{{Exec: "touch /x"}}, "r")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approveT(t, g, ctx, alice, r.ID, r.Hash); err != nil {
		t.Fatal(err)
	}
	st, err := g.RWStatus(ctx, alice, r.ID, 5*time.Second)
	if err != nil || len(st.Results) != 1 || !st.Results[0].OK {
		t.Fatalf("%+v %v", st, err)
	}

	own, err := g.RWRequest(ctx, alice, "box", []approval.Step{{Exec: "echo '" + nasPass + "'"}}, "r")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approveT(t, g, ctx, alice, own.ID, own.Hash); err != errSecretInRequest {
		t.Fatalf("a request with the password: %v", err)
	}
	for _, ev := range mem.all() {
		if strings.Contains(ev.Output+ev.Message, nasPass) {
			t.Errorf("the password is in the audit: %+v", ev)
		}
	}
}

// A password the target did not accept is sent once, also by parallel calls,
// until somebody unlocks again.
func TestSSHPasswordRefusedOnce(t *testing.T) {
	srv := newPassServer(t, "another one")
	e, mem := newPassEnv(t, srv)
	g, ctx := e.g, context.Background()
	activate(t, g, alice)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if _, err := g.ROExec(ctx, alice, "box", "cat /x"); code(err) != CodeTarget || strings.Contains(err.Error(), nasPass) {
				t.Errorf("got %v", err)
			}
		})
	}
	wg.Wait()
	if _, err := g.ROExec(ctx, alice, "box", "cat /x"); err == nil || !strings.Contains(err.Error(), "unlocks again") {
		t.Errorf("got %v", err)
	}
	if srv.count() != 1 {
		t.Fatalf("%d passwords sent", srv.count())
	}
	for _, ev := range mem.all() {
		if strings.Contains(fmt.Sprintf("%+v", ev), nasPass) {
			t.Errorf("the password is in the audit: %+v", ev)
		}
	}
	srv.accept(nasPass) // corrected on the device
	activate(t, g, alice)
	if _, err := g.ROExec(ctx, alice, "box", "cat /x"); err != nil || srv.count() != 2 {
		t.Fatalf("after an unlock: %d %v", srv.count(), err)
	}
}

// Neither a key where the password is configured nor a password too short
// for the own-secret check reaches the target.
func TestSSHPasswordRecord(t *testing.T) {
	srv := newPassServer(t, "short")
	e, mem := newPassEnv(t, srv)
	ctx := context.Background()
	e.src.data["ssh-password:nas"] = []byte("short")
	activate(t, e.g, alice)
	if _, err := e.g.ROExec(ctx, alice, "box", "cat /x"); code(err) != CodeTarget {
		t.Errorf("short: %v", err)
	}
	delete(e.src.data, "ssh-password:nas")
	e.src.data["ssh:nas"] = []byte("a private key")
	activate(t, e.g, alice)
	if _, err := e.g.ROExec(ctx, alice, "box", "cat /x"); code(err) != CodeTarget {
		t.Errorf("key only: %v", err)
	}
	if srv.count() != 0 {
		t.Fatal("something was sent as the password")
	}
	var codes []string
	for _, ev := range mem.all() {
		if ev.Type == audit.TypeError && strings.HasPrefix(ev.Code, "credential_") {
			codes = append(codes, ev.Code)
		}
	}
	if strings.Join(codes, " ") != "credential_too_short credential_missing" {
		t.Errorf("audited: %v", codes)
	}
}

// ro with a password and rw with a key may use the same credential name for
// different accounts: each record is bound to its own access.
func TestSSHPasswordAndKeyOfOneName(t *testing.T) {
	l := &lease{target: config.Target{Kind: "ssh", Host: "h",
		RO: &config.Access{User: "reader", Credential: "nas", Auth: config.AuthPassword}, RW: &config.Access{User: "root", Credential: "nas"}}}
	for _, c := range []struct {
		kind vault.Kind
		user string
		ok   bool
	}{{vault.KindSSHPassword, "reader", true}, {vault.KindSSH, "root", true}, {vault.KindSSHPassword, "root", false}, {vault.KindToken, "root", false}} {
		if err := checkBound(l.target, c.kind, "nas", vault.Meta{URI: "ssh://h", Username: c.user}); (err == nil) != c.ok {
			t.Errorf("%s as %s: %v", c.kind, c.user, err)
		}
	}
}

// put_file works the same with a password.
func TestSSHPasswordPutFile(t *testing.T) {
	e := newPutEnv(t)
	srv := sshtest.StartWithConfig(t, &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if string(pw) != nasPass {
			return nil, errors.New("wrong")
		}
		return nil, nil
	}})
	srv.Handle(e.fs.handle)
	tg := e.g.conf().Targets["ha"]
	tg.Host, tg.Port = srv.HostPort()
	tg.HostKey = srv.HostKeyLine()
	rw := *tg.RW
	rw.Auth = config.AuthPassword
	tg.RW = &rw
	e.g.conf().Targets["ha"] = tg
	delete(e.src.data, "ssh:ha-rw")
	e.src.data["ssh-password:ha-rw"] = []byte(nasPass)
	activate(t, e.g, deployer)
	r, err := e.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/new.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if done := e.approveAndWait(t, deployer, r); len(done.Results) != 1 || !done.Results[0].OK {
		t.Fatalf("%+v", done)
	}
}

// A record and a target made in the UI, reached through a runner.
func TestSSHPasswordRunner(t *testing.T) {
	e := newRunnerEnv(t)
	r := e.startRunner(t, "", e.identity(t), []string{"nas.internal:22"}, nil)
	e.approve(t, r, "site-a")
	waitState(t, r, runner.StateConnected)
	srv := newPassServer(t, nasPass)
	r.route("nas.internal:22", srv.Addr)
	c := e.putSecret(t, SecretForm{Op: SecretPut, Name: "ssh-password:nas", Username: "root", URI: "ssh://nas.internal", Secret: []byte(nasPass + "\r\n")})
	e.noSecret(t, nasPass, c)
	e.must(t, "target box", e.item(t, config.KindTarget, "box", fmt.Sprintf("kind = \"ssh\"\nhost = \"nas.internal\"\nvia = \"site-a\"\nhost_key = %q\nro = { mode = \"ssh-allowlist\", user = \"root\", credential = \"nas\", auth = \"password\", allowlist = \"read\" }\n", srv.HostKeyLine())))
	e.unlockRoot(t)
	if _, err := e.g.ROExec(context.Background(), root, "box", "cat /x"); err != nil || srv.count() != 1 {
		t.Fatalf("%d %v", srv.count(), err)
	}
	if strings.Contains(r.log.String(), nasPass) {
		t.Fatal("the password is in the runner's log")
	}
}

func TestCheckTypedSSHPassword(t *testing.T) {
	v, public, err := checkTyped(vault.KindSSHPassword, "nas", []byte("  pass word \r\n"))
	if err != nil || string(v) != "  pass word " || public != "" {
		t.Errorf("%q %q %v", v, public, err)
	}
	for in, want := range map[string]string{"": "empty", "\n": "empty", "seven77": "at least 8", "two\nlines of it": "one line"} {
		if _, _, err := checkTyped(vault.KindSSHPassword, "nas", []byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", in, err)
		}
	}
}
