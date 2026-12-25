// Package sshexec runs a single command on a target over SSH.
//
// The credential – a private key, or a password where the policy says so –
// exists only in memory; the target's host key must be pinned and is verified
// before anything is authenticated.
// No ssh-agent, no known_hosts, no PTY, no forwarding.
package sshexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jetsoft-cz/agent-gate/internal/exec"
	"github.com/jetsoft-cz/agent-gate/internal/pemtext"
)

type Spec struct {
	Host    string
	Port    int    // 0 = 22
	HostKey string // pinned public key, authorized_keys format
	User    string
	Key     []byte // OpenSSH / PEM private key, no passphrase
	// Password, if not nil, is used instead of Key (never both): with the
	// method "password" or, where the target does not offer it,
	// "keyboard-interactive" with one password prompt. It is sent only after
	// the host key was verified, and once per connection; a connection whose
	// login failed after that is not opened again.
	Password []byte
	// Login, if set, is called before each connection of a password login;
	// an error stops it before the target is contacted. done is called when
	// the login is over: refused = the password was sent, but the login did
	// not succeed (it was wrong, or the connection broke before the answer).
	Login     func(ctx context.Context) (done func(refused bool), err error)
	Timeout   time.Duration
	MaxOutput int // per stream; 0 = 256 KiB
	// Stdin is sent to the command's standard input (then closed); nil sends
	// nothing. The gate uses it for content it constructed itself (put_file).
	Stdin []byte
	// Dial opens the TCP connection (nil: the gate dials itself). The host
	// key is verified on whatever connection it returns.
	Dial exec.Dialer
	// Idempotent: the command only reads (the gate's policy guarantees it),
	// so it may run again when its connection broke while it ran. A write
	// leaves it false: its unknown outcome is reported, never repeated.
	Idempotent bool
}

type Result struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  int    `json:"exit_code"` // -1 if the target did not report one
	Truncated bool   `json:"truncated"`
	// Attempts is how many connections it took (more than 1 when a
	// connection broke before the command was sent); not shown to agents.
	Attempts int `json:"-"`
}

// ErrHostKey means the target presented a different host key than pinned.
var ErrHostKey = errors.New("host key mismatch")

// hostKeyAlgorithms are the host key algorithms that verify with a key of
// type keyType: an RSA key signs with SHA-2 (ssh-rsa/SHA-1 is not offered).
func hostKeyAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{keyType}
}

// ParsePrivateKey parses an OpenSSH / PEM private key. A vault's password field
// is often single-line, so a pasted key arrives with its line breaks lost or
// turned into spaces ("ssh: no key found"); such a key is rebuilt (pemtext)
// and parsed again.
func ParsePrivateKey(key []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(key)
	if err == nil {
		return signer, nil
	}
	fixed, ok := pemtext.Rewrap(key)
	if !ok {
		return nil, err
	}
	signer, err2 := ssh.ParsePrivateKey(fixed)
	clear(fixed)
	if err2 != nil {
		return nil, err // the original error explains more than one about the rebuilt key
	}
	return signer, nil
}

// Run executes command exactly as given (the caller has already built it from
// policy) and returns its output and exit code. A non-zero exit code is not an
// error.
//
// Every error wraps exec.ErrNotStarted (the command was not sent: nothing
// ran) or exec.ErrOutcomeUnknown (the connection was lost or the time ran
// out after the command was sent: it may have run). A connection that breaks
// before the command is sent – a dropped tunnel, a restarted runner – is
// opened again, up to len(exec.RetryDelays)+1 times within the timeout. The
// command itself is sent again only when s.Idempotent (a read).
func Run(ctx context.Context, s Spec, command string) (*Result, error) {
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.HostKey))
	if err != nil {
		return nil, notStarted(fmt.Errorf("pinned host key: %w", err))
	}
	var signer ssh.Signer
	switch {
	case s.Password == nil:
		if signer, err = ParsePrivateKey(s.Key); err != nil {
			return nil, notStarted(fmt.Errorf("private key: %w", err))
		}
	case len(s.Password) == 0 || s.Key != nil:
		return nil, notStarted(errors.New("a password login needs a password and no key"))
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	max := s.MaxOutput
	if max <= 0 {
		max = exec.DefaultMaxOutput
	}
	port := s.Port
	if port == 0 {
		port = 22
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(s.Host, strconv.Itoa(port))

	for attempts := 1; ; attempts++ {
		c, retry, err := connect(ctx, s, addr, pinned, signer, timeout)
		if err == nil {
			res, rerr := c.run(ctx, command, s.Stdin, max)
			c.close()
			if res != nil {
				res.Attempts = attempts
			}
			// Only a read (Idempotent) whose connection broke while it ran
			// may run again; a write's unknown outcome is final.
			if rerr == nil || !s.Idempotent || !errors.Is(rerr, exec.ErrOutcomeUnknown) || ctx.Err() != nil {
				return res, rerr
			}
			retry, err = true, rerr
		}
		if !retry || attempts > len(exec.RetryDelays) || !exec.Pause(ctx, exec.RetryDelays[attempts-1]) {
			if attempts > 1 {
				err = fmt.Errorf("%w (%d attempts)", err, attempts)
			}
			if errors.Is(err, exec.ErrOutcomeUnknown) {
				return nil, err
			}
			return nil, notStarted(err)
		}
	}
}

// conn is an SSH connection with one session open, nothing sent on it yet.
type conn struct {
	nc     net.Conn
	stop   func() bool
	client *ssh.Client
	sess   *ssh.Session
}

func (c *conn) close() {
	if c.sess != nil {
		c.sess.Close()
	}
	c.client.Close()
	c.stop()
}

// connect dials, verifies the host key, authenticates and opens a session.
// retry reports a transient failure: the connection broke on the way (never
// once a password was sent and not accepted). signer is nil for a password.
func connect(ctx context.Context, s Spec, addr string, pinned ssh.PublicKey, signer ssh.Signer, timeout time.Duration) (_ *conn, retry bool, _ error) {
	var pw *passwordLogin
	loggedIn := false
	if signer == nil {
		pw = &passwordLogin{user: s.User, password: s.Password}
		if s.Login != nil {
			done, err := s.Login(ctx)
			if err != nil {
				return nil, false, err
			}
			defer func() { done(pw.sent && !loggedIn) }()
		}
	}
	nc, err := exec.DialerOr(s.Dial).DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, fmt.Errorf("connect %s: %w", addr, ctx.Err())
		}
		return nil, exec.IsTransient(err), fmt.Errorf("connect %s: %w", addr, err)
	}
	// Closing the connection aborts the handshake or the running command.
	stop := context.AfterFunc(ctx, func() { nc.Close() })

	hostKeyErr := false
	cfg := &ssh.ClientConfig{
		User: s.User,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if err := ssh.FixedHostKey(pinned)("", nil, key); err != nil {
				hostKeyErr = true
				return ErrHostKey
			}
			return nil
		},
		// Negotiate the pinned key's algorithm: a target offers several host
		// keys and x/crypto would otherwise pick rsa or ecdsa over a pinned ed25519.
		HostKeyAlgorithms: hostKeyAlgorithms(pinned.Type()),
		Timeout:           timeout,
	}
	if pw != nil {
		cfg.AuthCallback = pw.next
	} else {
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	}
	cc, chans, reqs, err := ssh.NewClientConn(nc, addr, cfg)
	if err != nil {
		nc.Close()
		stop()
		switch {
		case hostKeyErr:
			return nil, false, fmt.Errorf("%s: %w", addr, ErrHostKey)
		case ctx.Err() != nil:
			return nil, false, fmt.Errorf("%s: %w", addr, ctx.Err())
		case pw != nil && pw.sent && !errors.Is(err, ErrPassword):
			return nil, false, fmt.Errorf("ssh %s: %w: %w", addr, ErrPassword, err)
		case pw != nil && pw.sent:
			return nil, false, fmt.Errorf("ssh %s: %w", addr, err)
		}
		return nil, exec.IsTransient(err), fmt.Errorf("ssh %s: %w", addr, err)
	}
	loggedIn = true
	c := &conn{nc: nc, stop: stop, client: ssh.NewClient(cc, chans, reqs)}
	c.sess, err = c.client.NewSession()
	if err != nil {
		c.close()
		if ctx.Err() != nil {
			return nil, false, fmt.Errorf("ssh session: %w", ctx.Err())
		}
		return nil, exec.IsTransient(err), fmt.Errorf("ssh session: %w", err)
	}
	return c, false, nil
}

// run sends the command on the session and collects its result.
func (c *conn) run(ctx context.Context, command string, stdin []byte, max int) (*Result, error) {
	stdout := &exec.LimitedBuffer{Max: max}
	stderr := &exec.LimitedBuffer{Max: max}
	c.sess.Stdout, c.sess.Stderr = stdout, stderr
	if stdin != nil {
		c.sess.Stdin = bytes.NewReader(stdin)
	}
	res := &Result{ExitCode: 0}
	collect := func() {
		res.Stdout, res.Stderr = stdout.String(), stderr.String()
		res.Truncated = stdout.Truncated || stderr.Truncated
	}

	if err := c.sess.Start(command); err != nil {
		// x/crypto: the target answered the exec request with "no" – it
		// refused to start the command. Anything else is a transport error
		// after the request was (possibly) sent.
		if strings.HasPrefix(err.Error(), "ssh: command ") && strings.HasSuffix(err.Error(), " failed") && ctx.Err() == nil {
			return nil, notStarted(errors.New("ssh: the target refused to start the command"))
		}
		return nil, c.lost(ctx, err)
	}
	err := c.sess.Wait()
	collect()

	var exitErr *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
	case ctx.Err() != nil:
		return res, c.lost(ctx, err)
	case errors.As(err, &missing):
		// x/crypto reports a connection lost while the command ran exactly
		// like a target that closed the channel without an exit status
		// (allowed, some devices do it). Only a live connection tells them
		// apart.
		if !c.alive(ctx) {
			return res, c.lost(ctx, errors.New("connection lost"))
		}
		res.ExitCode = -1
	default:
		return res, c.lost(ctx, err)
	}
	return res, nil
}

// lost is the error of a command whose result did not arrive.
func (c *conn) lost(ctx context.Context, err error) error {
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("%w: the time limit ran out after the command was sent; it may have run (completely or in part): %w", exec.ErrOutcomeUnknown, ctx.Err())
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return fmt.Errorf("%w: the connection was lost after the command was sent; it may have run (completely or in part): %w", exec.ErrOutcomeUnknown, err)
}

// aliveTimeout bounds the keepalive that checks the connection.
const aliveTimeout = 5 * time.Second

// alive reports whether the connection still answers a keepalive (every SSH
// server must answer a global request that wants a reply, if only with "no").
func (c *conn) alive(ctx context.Context) bool {
	done := make(chan error, 1)
	go func() {
		_, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil)
		done <- err
	}()
	t := time.NewTimer(aliveTimeout)
	defer t.Stop()
	select {
	case err := <-done:
		return err == nil
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func notStarted(err error) error {
	return fmt.Errorf("%w: %w", exec.ErrNotStarted, err)
}
