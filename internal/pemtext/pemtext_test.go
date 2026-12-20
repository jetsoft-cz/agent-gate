package pemtext

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"
)

func randomBlock(t *testing.T, typ string, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
}

// decodeAll returns the blocks encoding/pem finds in data.
func decodeAll(data []byte) []*pem.Block {
	var out []*pem.Block
	for {
		b, rest := pem.Decode(data)
		if b == nil {
			return out
		}
		out = append(out, b)
		data = rest
	}
}

func TestRewrapRestoresBlocks(t *testing.T) {
	key := randomBlock(t, "RSA PRIVATE KEY", 1190)
	cert := randomBlock(t, "CERTIFICATE", 777)
	orig := append(append([]byte{}, key...), cert...)
	want := decodeAll(orig)
	for name, mangled := range map[string][]byte{
		"no-breaks": bytes.ReplaceAll(orig, []byte("\n"), nil),
		"spaces":    bytes.ReplaceAll(orig, []byte("\n"), []byte(" ")),
		"crlf-lost": bytes.ReplaceAll(bytes.ReplaceAll(orig, []byte("\n"), []byte("\r\n")), []byte("\r\n"), []byte("\r")),
		"tabs":      bytes.ReplaceAll(orig, []byte("\n"), []byte("\t \t")),
		"padded":    append(append([]byte("  text before "), bytes.ReplaceAll(orig, []byte("\n"), nil)...), " after"...),
		"proper":    orig,
	} {
		if name != "proper" && len(decodeAll(mangled)) != 0 {
			t.Fatalf("%s: precondition – encoding/pem reads the mangled text itself", name)
		}
		before := bytes.Clone(mangled)
		out, ok := Rewrap(mangled)
		if !ok {
			t.Fatalf("%s: not rebuilt", name)
		}
		if !bytes.Equal(mangled, before) {
			t.Fatalf("%s: the input was modified", name)
		}
		got := decodeAll(out)
		if len(got) != len(want) {
			t.Fatalf("%s: %d blocks, want %d", name, len(got), len(want))
		}
		for i := range got {
			if got[i].Type != want[i].Type || !bytes.Equal(got[i].Bytes, want[i].Bytes) {
				t.Fatalf("%s: block %d differs", name, i)
			}
		}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if len(line) > lineWidth && !strings.HasPrefix(line, "-----") {
				t.Fatalf("%s: line of %d characters", name, len(line))
			}
		}
		if cap(out) != 2*len(mangled)+64 {
			t.Fatalf("%s: the buffer grew (cap %d)", name, cap(out))
		}
	}
}

func TestRewrapRefuses(t *testing.T) {
	for _, s := range []string{
		"",
		"not a pem at all",
		"-----BEGIN CERTIFICATE----- AAAA -----END PRIVATE KEY-----",
		"-----BEGIN CERTIFICATE----- AAAA -----END CERTIFICATE----- -----BEGIN CERTIFICATE----- BBBB -----END RSA PRIVATE KEY-----",
		"-----BEGIN CERTIFICATE-----  \r\n -----END CERTIFICATE-----",
		"-----BEGIN CERTIFICATE----- AAAA",
	} {
		if out, ok := Rewrap([]byte(s)); ok || out != nil {
			t.Fatalf("%q rebuilt: %q", s, out)
		}
	}
}

// A body of exactly lineWidth characters gets no empty line.
func TestRewrapExactWidth(t *testing.T) {
	body := strings.Repeat("A", lineWidth)
	out, ok := Rewrap([]byte("-----BEGIN X----- " + body + " -----END X-----"))
	if !ok || string(out) != "-----BEGIN X-----\n"+body+"\n-----END X-----\n" {
		t.Fatalf("%v %q", ok, out)
	}
}
