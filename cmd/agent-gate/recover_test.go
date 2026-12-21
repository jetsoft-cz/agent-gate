package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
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
		err := runRecover(args, recoverIO{readKey: read}, &out)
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
	if _, err := run(keyIs(other), "--all", path, oid); !errors.Is(err, local.ErrWrongKey) {
		t.Fatalf("another recovery key: %v", err)
	}
	if _, err := run(keyIs("hunter2"), "--all", path, oid); !errors.Is(err, local.ErrInvalid) {
		t.Fatalf("not a recovery key: %v", err)
	}
	// not at a terminal, without a choice: nothing is granted, the key is
	// not asked for
	asked = 0
	if _, err := run(keyIs(key), path, oid); err == nil || !strings.Contains(err.Error(), "--credential") || asked != 0 {
		t.Fatalf("no choice: %v (asked %d)", err, asked)
	}
	out, err := run(keyIs(key), "--credential", base64.RawURLEncoding.EncodeToString(cred)[:8], path, oid)
	if err != nil || !strings.Contains(out, "to 1 passkey(s)") || strings.Contains(out, key) {
		t.Fatalf("recover: %q %v", out, err)
	}
	if _, err := store.Unlock(context.Background(), oid, cred, prf); err != nil {
		t.Fatalf("unlock after the recovery: %v", err)
	}
	if line, err := readLine(strings.NewReader(key + "\nrest")); err != nil || strings.TrimSpace(string(line)) != key {
		t.Fatalf("readLine: %q %v", line, err)
	}
}

// recover grants only what the operator chose: listed with id, label and
// time; a terminal answer by number; --credential prefixes; --all only when
// asked; never everything by default.
func TestRecoverChoice(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.json")
	store := local.OpenFile(path)
	rec, err := store.Create(adminOID, randomBytes(16), randomBytes(local.KeySize), randomBytes(local.KeySize), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key := local.FormatRecoveryKey(rec)
	const oid = "00000000-0000-0000-0000-000000000000"
	creds := [][]byte{randomBytes(16), randomBytes(16), randomBytes(16)}
	prfs := [][]byte{randomBytes(local.KeySize), randomBytes(local.KeySize), randomBytes(local.KeySize)}
	for i := range creds {
		if _, err := store.Enroll(oid, creds[i], prfs[i], time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	id := func(i int) string { return base64.RawURLEncoding.EncodeToString(creds[i]) }
	granted := func(i int) bool {
		_, err := store.Unlock(context.Background(), oid, creds[i], prfs[i])
		return err == nil
	}
	keyed := func() ([]byte, error) { return []byte(key + "\n"), nil }
	run := func(choose func(string) (string, error), args ...string) (string, error) {
		var out bytes.Buffer
		err := runRecover(args, recoverIO{readKey: keyed, choose: choose}, &out)
		return out.String(), err
	}
	answer := func(a string) func(string) (string, error) {
		return func(string) (string, error) { return a, nil }
	}

	// the list names every waiting passkey
	out, err := run(answer(""), path, oid)
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("empty answer: %v", err)
	}
	for i := range creds {
		if !strings.Contains(out, id(i)[:16]) {
			t.Errorf("passkey %d not listed: %s", i, out)
		}
	}
	for _, bad := range []string{"0", "4", "x", "1 9"} {
		if _, err := run(answer(bad), path, oid); err == nil {
			t.Errorf("answer %q accepted", bad)
		}
	}
	if granted(0) || granted(1) || granted(2) {
		t.Fatal("granted without a valid choice")
	}
	// the second only, by number at the terminal
	if out, err := run(answer("2"), path, oid); err != nil || !strings.Contains(out, "to 1 passkey(s)") || !strings.Contains(out, id(1)[:16]) {
		t.Fatalf("by number: %q %v", out, err)
	}
	if granted(0) || !granted(1) || granted(2) {
		t.Fatal("not exactly the chosen passkey")
	}
	// --credential: too short, unknown, ambiguous-free exact
	for _, c := range []string{"abc", "zzzzzzzzzz"} {
		if _, err := run(nil, "--credential", c, path, oid); err == nil {
			t.Errorf("--credential %q accepted", c)
		}
	}
	if _, err := run(nil, "--credential", id(2)[:10], "--all", path, oid); err == nil {
		t.Error("--credential with --all accepted")
	}
	if out, err := run(nil, "--credential", id(2)[:10], path, oid); err != nil || !strings.Contains(out, "to 1 passkey(s)") {
		t.Fatalf("--credential: %q %v", out, err)
	}
	if granted(0) || !granted(2) {
		t.Fatal("--credential granted the wrong passkey")
	}
	// --all: the rest
	if out, err := run(nil, "--all", path, oid); err != nil || !strings.Contains(out, "to 1 passkey(s)") || !granted(0) {
		t.Fatalf("--all: %q %v", out, err)
	}
}
