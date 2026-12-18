package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

const adminOID = "00000000-0000-0000-0000-0000000000ad"

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// recover works offline on a copy of secrets.json, with nothing but the
// recovery key, which never comes from the command line.
func TestRecover(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets-copy.json")
	store := local.OpenFile(path)
	rec, err := store.Create(adminOID, randomBytes(16), randomBytes(local.KeySize), randomBytes(local.KeySize), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key := local.FormatRecoveryKey(rec)
	const oid = "00000000-0000-0000-0000-0000000000a1"
	cred, prf := randomBytes(16), randomBytes(local.KeySize)
	asked := 0
	keyIs := func(s string) func() ([]byte, error) {
		return func() ([]byte, error) { asked++; return []byte(s + "\n"), nil }
	}
	run := func(read func() ([]byte, error), args ...string) (string, error) {
		var out bytes.Buffer
		err := runRecover(args, read, &out)
		return out.String(), err
	}

	for _, bad := range [][]string{nil, {path}, {path, oid, key}, {"--key", key}} {
		if _, err := run(keyIs(key), bad...); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%v: %v", bad, err)
		}
	}
	// Nobody waiting: refused before the key is asked for.
	if _, err := run(keyIs(key), path, oid); err == nil || !strings.Contains(err.Error(), "no enrolled passkey waiting") || asked != 0 {
		t.Fatalf("nothing to grant: %v (asked %d)", err, asked)
	}
	if _, err := store.Enroll(oid, cred, prf, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Not this store's recovery key, or not a recovery key at all.
	other := local.FormatRecoveryKey(randomBytes(local.KeySize))
	if _, err := run(keyIs(other), path, oid); !errors.Is(err, local.ErrWrongKey) {
		t.Fatalf("another recovery key: %v", err)
	}
	if _, err := run(keyIs("hunter2"), path, oid); !errors.Is(err, local.ErrInvalid) {
		t.Fatalf("not a recovery key: %v", err)
	}
	out, err := run(keyIs(key), path, oid)
	if err != nil || !strings.Contains(out, "granted to 1 passkey") || strings.Contains(out, key) {
		t.Fatalf("recover: %q %v", out, err)
	}
	if _, err := store.Unlock(context.Background(), oid, cred, prf); err != nil {
		t.Fatalf("unlock after the recovery: %v", err)
	}
	if line, err := readLine(strings.NewReader(key + "\nrest")); err != nil || strings.TrimSpace(string(line)) != key {
		t.Fatalf("readLine: %q %v", line, err)
	}
}
