// Package sshtest is a minimal in-process SSH server for tests. It handles
// "exec" requests:
//
//	"echo-cmd"  → prints the received command
//	"exit N"    → exits with N (stderr "failed")
//	"big N"     → prints N bytes
//	"sleep"     → never answers
//	"no-status" → prints "partial" and closes the channel without an exit status
//	anything else → prints "ran: <command>"
//
// StartWith replaces the built-in commands by a Handler (and passes it
// standard input).
package sshtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type Server struct {
	Addr    string
	HostKey ssh.PublicKey

	mu       sync.Mutex
	received []string
	stdins   [][]byte
	handler  Handler // nil: the built-in commands
}

// HostKeyLine is the host key in authorized_keys format (as pinned in a config).
func (s *Server) HostKeyLine() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.HostKey)))
}

// HostPort splits Addr.
func (s *Server) HostPort() (string, int) {
	h, p, _ := net.SplitHostPort(s.Addr)
	n, _ := strconv.Atoi(p)
	return h, n
}

// Received returns the commands received so far.
func (s *Server) Received() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.received...)
}

// ClientKey returns a fresh client key (OpenSSH PEM) and its public key.
func ClientKey(t testing.TB) ([]byte, ssh.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	return pem.EncodeToMemory(block), sshPub
}

// Start runs a server that accepts only clientPub; it stops with the test.
func Start(t testing.TB, clientPub ssh.PublicKey) *Server {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	return StartWithHostKeys(t, clientPub, hostSigner)
}

// StartWithHostKeys runs a server like Start that offers all the given host
// keys (like a real sshd with ed25519, ecdsa and rsa keys); HostKey is the first.
func StartWithHostKeys(t testing.TB, clientPub ssh.PublicKey, hostKeys ...ssh.Signer) *Server {
	t.Helper()
	return StartWithConfig(t, &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(clientPub.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
	}, hostKeys...)
}

// StartWithConfig runs a server like StartWithHostKeys with the
// authentication of cfg; without host keys it makes one.
func StartWithConfig(t testing.TB, cfg *ssh.ServerConfig, hostKeys ...ssh.Signer) *Server {
	t.Helper()
	if len(hostKeys) == 0 {
		_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
		k, _ := ssh.NewSignerFromKey(hostPriv)
		hostKeys = append(hostKeys, k)
	}
	hostSigner := hostKeys[0]
	for _, k := range hostKeys {
		cfg.AddHostKey(k)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &Server{Addr: ln.Addr().String(), HostKey: hostSigner.PublicKey()}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(nc, cfg)
		}
	}()
	return s
}

func (s *Server) handle(nc net.Conn, cfg *ssh.ServerConfig) {
	defer nc.Close()
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range creqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				n := binary.BigEndian.Uint32(req.Payload[:4])
				cmd := string(req.Payload[4 : 4+n])
				s.mu.Lock()
				h := s.handler
				s.mu.Unlock()
				req.Reply(true, nil)
				code := 0
				if h != nil {
					in, _ := io.ReadAll(ch)
					s.mu.Lock()
					s.received = append(s.received, cmd)
					s.stdins = append(s.stdins, in)
					s.mu.Unlock()
					out, errOut, c := h(cmd, in)
					ch.Write([]byte(out))
					ch.Stderr().Write([]byte(errOut))
					status := make([]byte, 4)
					binary.BigEndian.PutUint32(status, uint32(c))
					ch.SendRequest("exit-status", false, status)
					return
				}
				s.mu.Lock()
				s.received = append(s.received, cmd)
				s.stdins = append(s.stdins, nil)
				s.mu.Unlock()
				switch {
				case cmd == "echo-cmd":
					ch.Write([]byte(cmd))
				case strings.HasPrefix(cmd, "exit "):
					code, _ = strconv.Atoi(strings.TrimPrefix(cmd, "exit "))
					ch.Stderr().Write([]byte("failed"))
				case strings.HasPrefix(cmd, "big "):
					size, _ := strconv.Atoi(strings.TrimPrefix(cmd, "big "))
					ch.Write([]byte(strings.Repeat("x", size)))
				case cmd == "sleep":
					time.Sleep(5 * time.Second)
					return
				case cmd == "no-status":
					ch.Write([]byte("partial"))
					return
				default:
					ch.Write([]byte("ran: " + cmd))
				}
				status := make([]byte, 4)
				binary.BigEndian.PutUint32(status, uint32(code))
				ch.SendRequest("exit-status", false, status)
				return
			}
		}()
	}
}
