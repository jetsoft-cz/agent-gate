// Package sshexec runs a single command on a target over SSH.
//
// The private key exists only in memory; the target's host key must be pinned.
// No ssh-agent, no known_hosts, no PTY, no forwarding.
package sshexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jetsoft-cz/agent-gate/internal/exec"
)

type Spec struct {
	Host      string
	Port      int    // 0 = 22
	HostKey   string // pinned public key, authorized_keys format
	User      string
	Key       []byte // OpenSSH / PEM private key, no passphrase
	Timeout   time.Duration
	MaxOutput int // per stream; 0 = 256 KiB
	// Stdin is sent to the command's standard input (then closed); nil sends
	// nothing. The gate uses it for content it constructed itself (put_file).
	Stdin []byte
	// Dial opens the TCP connection (nil: the gate dials itself). The host
	// key is verified on whatever connection it returns.
	Dial exec.Dialer
}

type Result struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  int    `json:"exit_code"` // -1 if the target did not report one
	Truncated bool   `json:"truncated"`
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

var pemBlock = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END ([A-Z0-9 ]+)-----`)

// ParsePrivateKey parses an OpenSSH / PEM private key. A vault's password field
// is often single-line, so a pasted key arrives with its line breaks lost or
// turned into spaces ("ssh: no key found"); such a key is rebuilt – header,
// base64 body re-wrapped at 70 characters, footer – and parsed again.
func ParsePrivateKey(key []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(key)
	if err == nil {
		return signer, nil
	}
	m := pemBlock.FindSubmatch(key)
	if m == nil || !bytes.Equal(m[1], m[3]) {
		return nil, err
	}
	body := bytes.Join(bytes.Fields(m[2]), nil)
	if len(body) == 0 {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "-----BEGIN %s-----\n", m[1])
	for len(body) > 70 {
		b.Write(body[:70])
		b.WriteByte('\n')
		body = body[70:]
	}
	b.Write(body)
	fmt.Fprintf(&b, "\n-----END %s-----\n", m[1])
	signer, err2 := ssh.ParsePrivateKey(b.Bytes())
	clear(b.Bytes())
	if err2 != nil {
		return nil, err // the original error explains more than one about the rebuilt key
	}
	return signer, nil
}

// Run executes command exactly as given (the caller has already built it from
// policy) and returns its output and exit code. A non-zero exit code is not an
// error.
func Run(ctx context.Context, s Spec, command string) (*Result, error) {
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s.HostKey))
	if err != nil {
		return nil, fmt.Errorf("pinned host key: %w", err)
	}
	signer, err := ParsePrivateKey(s.Key)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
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
	conn, err := exec.DialerOr(s.Dial).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", addr, err)
	}
	// Closing the connection aborts the handshake or the running command.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	hostKeyErr := false
	cfg := &ssh.ClientConfig{
		User: s.User,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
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
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		if hostKeyErr {
			return nil, fmt.Errorf("%s: %w", addr, ErrHostKey)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s: %w", addr, ctx.Err())
		}
		return nil, fmt.Errorf("ssh %s: %w", addr, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("ssh session: %w", err)
	}
	defer sess.Close()

	stdout := &exec.LimitedBuffer{Max: max}
	stderr := &exec.LimitedBuffer{Max: max}
	sess.Stdout, sess.Stderr = stdout, stderr
	if s.Stdin != nil {
		sess.Stdin = bytes.NewReader(s.Stdin)
	}

	res := &Result{ExitCode: 0}
	err = sess.Run(command)
	res.Stdout, res.Stderr = stdout.String(), stderr.String()
	res.Truncated = stdout.Truncated || stderr.Truncated

	var exitErr *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
	case ctx.Err() != nil:
		return res, fmt.Errorf("command aborted: %w", ctx.Err())
	case errors.As(err, &missing):
		res.ExitCode = -1
	default:
		return res, fmt.Errorf("ssh run: %w", err)
	}
	return res, nil
}
