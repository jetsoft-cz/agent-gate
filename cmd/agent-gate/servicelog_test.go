package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotatingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "logs", "a.log")
	r, err := newRotatingFile(p, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("x", 40) + "\n"
	for range 10 {
		if _, err := r.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	r.Close()
	for _, f := range []string{p, p + ".1", p + ".2"} {
		st, err := os.Stat(f)
		if err != nil || st.Size() > 100 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}
	if _, err := os.Stat(p + ".3"); err == nil {
		t.Error("only 2 old files are kept")
	}
}

func TestCaptureStdio(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	r, _ := newRotatingFile(p, 1<<20, 1)
	restore, err := captureStdio(r)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString("to stdout\n")
	os.Stderr.WriteString("to stderr\n")
	restore()
	r.Close()
	b, _ := os.ReadFile(p)
	if string(b) != "to stdout\nto stderr\n" {
		t.Fatalf("%q", b)
	}
}
