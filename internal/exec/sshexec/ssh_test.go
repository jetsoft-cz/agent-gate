package sshexec

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
)

var clientKey = sshtest.ClientKey

func startServer(t *testing.T, pub ssh.PublicKey) *sshtest.Server { return sshtest.Start(t, pub) }

func spec(t *testing.T, s *sshtest.Server, key []byte) Spec {
	host, port := s.HostPort()
	return Spec{Host: host, Port: port, User: "test", Key: key, HostKey: s.HostKeyLine(), Timeout: 2 * time.Second}
}

func TestRunVerbatim(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	cmd := `. /etc/profile.d/x.sh 2>/dev/null; 'cat' 'it'\''s'`
	res, err := Run(context.Background(), spec(t, s, key), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if res.Stdout != "ran: "+cmd || res.ExitCode != 0 {
		t.Fatalf("got %+v", res)
	}
	if s.Received()[0] != cmd {
		t.Fatalf("server received %q", s.Received()[0])
	}
}

func TestExitCode(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	res, err := Run(context.Background(), spec(t, s, key), "exit 3")
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || res.Stderr != "failed" {
		t.Fatalf("got %+v", res)
	}
}

func TestTruncation(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	sp := spec(t, s, key)
	sp.MaxOutput = 100
	res, err := Run(context.Background(), sp, "big 1000")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Stdout) != 100 || !res.Truncated {
		t.Fatalf("len %d truncated %v", len(res.Stdout), res.Truncated)
	}
}

func TestHostKeyMismatch(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	other := startServer(t, pub) // different host key
	sp := spec(t, s, key)
	sp.HostKey = other.HostKeyLine()
	if _, err := Run(context.Background(), sp, "echo-cmd"); !errors.Is(err, ErrHostKey) {
		t.Fatalf("want ErrHostKey, got %v", err)
	}
	if len(s.Received()) != 0 {
		t.Fatal("command must not be sent to an unverified host")
	}
}

func TestWrongClientKey(t *testing.T) {
	_, pub := clientKey(t)
	s := startServer(t, pub)
	otherKey, _ := clientKey(t)
	if _, err := Run(context.Background(), spec(t, s, otherKey), "echo-cmd"); err == nil {
		t.Fatal("want auth error")
	}
}

func TestTimeout(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	sp := spec(t, s, key)
	sp.Timeout = 200 * time.Millisecond
	start := time.Now()
	if _, err := Run(context.Background(), sp, "sleep"); err == nil {
		t.Fatal("want timeout error")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("timeout not enforced")
	}
}

func TestBadInputs(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	sp := spec(t, s, key)
	sp.HostKey = "garbage"
	if _, err := Run(context.Background(), sp, "x"); err == nil {
		t.Error("bad host key must fail")
	}
	sp = spec(t, s, []byte("not a key"))
	if _, err := Run(context.Background(), sp, "x"); err == nil {
		t.Error("bad private key must fail")
	}
}

// Stdin reaches the command byte for byte (binary-safe, also large), and a
// command without Stdin gets an empty standard input.
func TestStdin(t *testing.T) {
	key, pub := clientKey(t)
	s := sshtest.StartWith(t, pub, func(cmd string, in []byte) (string, string, int) {
		return cmd + ":" + string(rune('0'+len(in)%10)), "", len(in) % 7
	})
	in := make([]byte, 300<<10)
	for i := range in {
		in[i] = byte(i * 31)
	}
	sp := spec(t, s, key)
	sp.Stdin = in
	res, err := Run(context.Background(), sp, "write")
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != len(in)%7 || string(s.Stdins()[0]) != string(in) {
		t.Fatalf("exit %d, server got %d bytes", res.ExitCode, len(s.Stdins()[0]))
	}
	sp.Stdin = nil
	if _, err := Run(context.Background(), sp, "plain"); err != nil || len(s.Stdins()[1]) != 0 || s.Received()[1] != "plain" {
		t.Fatalf("%v %q", err, s.Stdins())
	}
}

// A key pasted into a single-line vault field loses its line breaks (or they
// become spaces); Run must still use it.
func TestRunSingleLineKey(t *testing.T) {
	key, pub := clientKey(t)
	s := startServer(t, pub)
	for name, mangled := range map[string][]byte{
		"spaces":    bytes.ReplaceAll(key, []byte("\n"), []byte(" ")),
		"no-breaks": bytes.ReplaceAll(key, []byte("\n"), nil),
		"crlf":      bytes.ReplaceAll(key, []byte("\n"), []byte("\r\n")),
	} {
		if _, err := ssh.ParsePrivateKey(mangled); err == nil && name != "crlf" {
			t.Fatalf("%s: precondition – x/crypto/ssh parses the mangled key itself", name)
		}
		res, err := Run(context.Background(), spec(t, s, mangled), "true")
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("%s: %v %+v", name, err, res)
		}
	}
}

func TestParsePrivateKeyGarbage(t *testing.T) {
	for _, k := range []string{"", "not-a-real-key", "-----BEGIN OPENSSH PRIVATE KEY----- AAAA -----END OPENSSH PRIVATE KEY-----",
		"-----BEGIN OPENSSH PRIVATE KEY----- AAAA -----END RSA PRIVATE KEY-----"} {
		if _, err := ParsePrivateKey([]byte(k)); err == nil {
			t.Fatalf("%q parsed", k)
		}
	}
}

// A real sshd offers several host keys (ed25519, ecdsa, rsa). The client must
// negotiate the algorithm of the pinned key – x/crypto prefers rsa and ecdsa
// over ed25519, so without that a pinned ed25519 key looked like a mismatch.
func TestPinnedKeyAmongSeveral(t *testing.T) {
	key, pub := clientKey(t)
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	var signers []ssh.Signer
	for _, k := range []any{edPriv, ecPriv, rsaPriv} {
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, s)
	}
	for i, name := range []string{"ed25519", "ecdsa", "rsa"} {
		// the pinned key first (HostKey), the others offered too
		order := append([]ssh.Signer{signers[i]}, append(append([]ssh.Signer{}, signers[:i]...), signers[i+1:]...)...)
		s := sshtest.StartWithHostKeys(t, pub, order...)
		res, err := Run(context.Background(), spec(t, s, key), "true")
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("pinned %s: %v %+v", name, err, res)
		}
	}
}
