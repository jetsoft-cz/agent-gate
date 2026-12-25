package sshtest

import (
	"testing"

	"golang.org/x/crypto/ssh"
)

// Handler answers one exec request: the command as received and everything
// the client sent on standard input (read to EOF before the handler runs).
type Handler func(cmd string, stdin []byte) (stdout, stderr string, code int)

// StartWith runs a server like Start whose exec requests are answered by h
// (instead of the built-in commands). Received records every command and
// Stdins its standard input.
func StartWith(t testing.TB, clientPub ssh.PublicKey, h Handler) *Server {
	t.Helper()
	s := Start(t, clientPub)
	s.Handle(h)
	return s
}

// Stdins returns the standard input of every command received so far (in
// the order of Received; nil where the built-in commands answered).
func (s *Server) Stdins() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.stdins))
	for i, b := range s.stdins {
		out[i] = append([]byte(nil), b...)
	}
	return out
}

// Handle makes h answer the exec requests of s, as in StartWith.
func (s *Server) Handle(h Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handler = h
}
