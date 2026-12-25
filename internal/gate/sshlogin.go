package gate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshexec"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// How the gate logs in to an ssh target: with the private key
// "ssh:<credential>", or – where the access says auth = "password" – with
// the password "ssh-password:<credential>".
//
// Devices that take passwords tend to lock the account or ban the address
// after a few failed logins (Synology DSM does both), and an agent may repeat
// a failing call. So a password that was not accepted is not sent again to
// the same target and account until somebody unlocks again or the password
// (or the target) changes.

// sshSecret is the credential of access a of the lease's ssh target (wipe it
// after use).
func (l *lease) sshSecret(ctx context.Context, a *config.Access) ([]byte, error) {
	kind, name := credentialName(l.target, a)
	b, err := l.secret(ctx, kind, name)
	if err == nil && kind == vault.KindSSHPassword && len(b) < minSecretMatch {
		// too short to be found in a request (ownSecretIn)
		vault.Wipe(b)
		l.g.record(ctx, l.p, audit.Event{Type: audit.TypeError, Target: l.name, Code: "credential_too_short",
			Message: fmt.Sprintf("resource %q of the secret store is not used: an ssh password must have at least %d characters", string(kind)+":"+name, minSecretMatch)})
		return nil, errNoCredential()
	}
	return b, err
}

// sshSpec is how to reach the lease's ssh target as access a with its secret
// (sshSecret); the caller adds the limits of the call.
func (l *lease) sshSpec(ctx context.Context, a *config.Access, secret []byte) sshexec.Spec {
	t := l.target
	s := sshexec.Spec{Host: t.Host, Port: t.Port, HostKey: t.HostKey, User: a.User, Dial: l.dialer(ctx)}
	if a.Auth != config.AuthPassword {
		s.Key = secret
		return s
	}
	s.Password = secret
	host, port, _ := t.Dest()
	key := sshLoginKey{via: t.ViaRunner(), addr: net.JoinHostPort(host, strconv.Itoa(port)), user: a.User, password: sha256.Sum256(secret)}
	s.Login = func(ctx context.Context) (func(bool), error) { return l.g.sshLogins.begin(ctx, key) }
	return s
}

// sshLoginKey is one account of one target with one password.
type sshLoginKey struct {
	via, addr, user string
	password        [sha256.Size]byte
}

// sshLogins remembers the password logins that were not accepted. Logins with
// the same key run one at a time, so that parallel calls do not all send a
// wrong password.
type sshLogins struct {
	mu sync.Mutex
	m  map[sshLoginKey]*sshLogin
}

type sshLogin struct {
	turn    chan struct{} // capacity 1: held during a login
	refused bool          // guarded by sshLogins.mu
}

var errPasswordRefused = errors.New("the target did not accept the gate's password for this account, so the gate does not send it again (repeated failures could lock the account or ban the gate's address): your human checks the password, then unlocks again")

func (s *sshLogins) begin(ctx context.Context, k sshLoginKey) (func(refused bool), error) {
	s.mu.Lock()
	if s.m == nil {
		s.m = map[sshLoginKey]*sshLogin{}
	}
	l := s.m[k]
	if l == nil {
		l = &sshLogin{turn: make(chan struct{}, 1)}
		s.m[k] = l
	}
	s.mu.Unlock()
	select {
	case l.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	s.mu.Lock()
	refused := l.refused
	s.mu.Unlock()
	if refused {
		<-l.turn
		return nil, errPasswordRefused
	}
	return func(refused bool) {
		if refused {
			s.mu.Lock()
			l.refused = true
			s.mu.Unlock()
		}
		<-l.turn
	}, nil
}

// reset allows every password one more try (somebody unlocked).
func (s *sshLogins) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.m {
		l.refused = false
	}
}
