package sshexec

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
)

const goodPass = "correct horse: battery "

// logins records the passwords a test server received.
type logins struct {
	mu  sync.Mutex
	got []string
}

func (l *logins) check(pw string) (*ssh.Permissions, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, pw)
	if pw != goodPass {
		return nil, errors.New("wrong")
	}
	return nil, nil
}

func (l *logins) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.got...)
}

func (l *logins) password(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
	return l.check(string(pw))
}

// ask is a keyboard-interactive login that asks prompts one round each; the
// first answer is the password.
func (l *logins) ask(echo bool, prompts ...string) func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	return func(_ ssh.ConnMetadata, c ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		c("", "welcome", nil, nil) // PAM sends messages without a question
		var first string
		for i, p := range prompts {
			a, err := c("", "", []string{p}, []bool{echo})
			if err != nil {
				return nil, err
			}
			if i == 0 {
				first = a[0]
			}
		}
		return l.check(first)
	}
}

func passSpec(s *sshtest.Server, pw string) Spec {
	host, port := s.HostPort()
	return Spec{Host: host, Port: port, User: "newton", Password: []byte(pw), HostKey: s.HostKeyLine(), Timeout: 5 * time.Second, Idempotent: true}
}

func TestPasswordLogin(t *testing.T) {
	for _, c := range []struct {
		what    string
		cfg     func(l *logins) *ssh.ServerConfig
		pw      string
		sent    int // passwords the target received
		wantErr error
		wantSub string
		refused bool
	}{
		{"password", func(l *logins) *ssh.ServerConfig { return &ssh.ServerConfig{PasswordCallback: l.password} }, goodPass, 1, nil, "", false},
		{"keyboard-interactive", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{KeyboardInteractiveCallback: l.ask(false, "Password for newton@nas: ")}
		}, goodPass, 1, nil, "", false},
		{"wrong password, one method", func(l *logins) *ssh.ServerConfig { return &ssh.ServerConfig{PasswordCallback: l.password} }, "wrong-pass", 1, ErrPassword, "", true},
		{"wrong password, both methods offered", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{PasswordCallback: l.password, KeyboardInteractiveCallback: l.ask(false, "Password: ")}
		}, "wrong-pass", 1, ErrPassword, "", true},
		{"wrong password, keyboard-interactive", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{KeyboardInteractiveCallback: l.ask(false, "Password: ")}
		}, "wrong-pass", 1, ErrPassword, "", true},
		{"asked twice", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{KeyboardInteractiveCallback: l.ask(false, "Password: ", "Password: ")}
		}, "wrong-pass", 0, ErrPassword, "", true},
		{"one-time code after the password", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{KeyboardInteractiveCallback: l.ask(false, "Password: ", "Verification code: ")}
		}, goodPass, 0, errPrompt, "Verification code", true},
		{"one-time password", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{KeyboardInteractiveCallback: l.ask(false, "One-time password: ")}
		}, goodPass, 0, errPrompt, "One-time password", false},
		{"password change", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{KeyboardInteractiveCallback: l.ask(false, "New password: ")}
		}, goodPass, 0, errPrompt, "New password", false},
		{"echoed prompt", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{KeyboardInteractiveCallback: l.ask(true, "Password: ")}
		}, goodPass, 0, errPrompt, "", false},
		{"keys only", func(l *logins) *ssh.ServerConfig {
			return &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, errors.New("no") }}
		}, goodPass, 0, nil, "offers no password login", false},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := &logins{}
			s := sshtest.StartWithConfig(t, c.cfg(l))
			sp := passSpec(s, c.pw)
			var began int
			var refused []bool
			sp.Login = func(context.Context) (func(bool), error) {
				began++
				return func(r bool) { refused = append(refused, r) }, nil
			}
			res, err := Run(context.Background(), sp, "echo-cmd")
			ok := c.wantErr == nil && c.wantSub == ""
			switch {
			case ok && (err != nil || res.Stdout != "echo-cmd"):
				t.Fatalf("%+v %v", res, err)
			case !ok && (err == nil || len(s.Received()) > 0):
				t.Fatalf("logged in: %+v", res)
			case c.wantErr != nil && !errors.Is(err, c.wantErr), !ok && !strings.Contains(err.Error(), c.wantSub):
				t.Fatalf("want %v %q, got %v", c.wantErr, c.wantSub, err)
			case err != nil && strings.Contains(err.Error(), c.pw):
				t.Fatalf("the password is in the error: %v", err)
			}
			if got := l.all(); len(got) != c.sent {
				t.Errorf("the target received %d passwords, want %d", len(got), c.sent)
			}
			if began != 1 || len(refused) != 1 || refused[0] != c.refused {
				t.Errorf("logins %d, refused %v, want one with %v", began, refused, c.refused)
			}
		})
	}
}

// The password is not sent to a server with another host key.
func TestPasswordHostKeyMismatch(t *testing.T) {
	l := &logins{}
	cfg := func() *ssh.ServerConfig { return &ssh.ServerConfig{PasswordCallback: l.password} }
	s, other := sshtest.StartWithConfig(t, cfg()), sshtest.StartWithConfig(t, cfg())
	sp := passSpec(s, goodPass)
	sp.HostKey = other.HostKeyLine()
	if _, err := Run(context.Background(), sp, "echo-cmd"); !errors.Is(err, ErrHostKey) {
		t.Fatalf("want ErrHostKey, got %v", err)
	}
	if got := l.all(); len(got) != 0 {
		t.Fatal("the password was sent to an unverified host")
	}
}

// A connection that breaks after the password was sent is not opened again
// (without a password it would be: TestRun… in outcome_test.go).
func TestPasswordNotResentAfterBrokenConnection(t *testing.T) {
	l := &logins{}
	var mu sync.Mutex
	var conns []net.Conn
	s := sshtest.StartWithConfig(t, &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		l.check(string(pw))
		mu.Lock()
		defer mu.Unlock()
		conns[len(conns)-1].Close()
		return nil, nil
	}})
	sp := passSpec(s, goodPass)
	sp.Dial = dialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		nc, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil {
			mu.Lock()
			conns = append(conns, nc)
			mu.Unlock()
		}
		return nc, err
	})
	if _, err := Run(context.Background(), sp, "echo-cmd"); !errors.Is(err, ErrPassword) {
		t.Fatalf("got %v", err)
	}
	if got := l.all(); len(got) != 1 || len(conns) != 1 {
		t.Fatalf("%d passwords over %d connections", len(got), len(conns))
	}
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

// A key and a password together, or an empty password, are refused.
func TestPasswordSpec(t *testing.T) {
	s := sshtest.StartWithConfig(t, &ssh.ServerConfig{NoClientAuth: true})
	for _, sp := range []Spec{passSpec(s, ""), func() Spec { x := passSpec(s, goodPass); x.Key = []byte("k"); return x }()} {
		if _, err := Run(context.Background(), sp, "echo-cmd"); err == nil || !strings.Contains(err.Error(), "no key") {
			t.Errorf("got %v", err)
		}
	}
}
