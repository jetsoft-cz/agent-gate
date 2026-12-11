package passkey

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestScriptSanity is a structural check of the browser helper; no JS engine
// is required. If node is installed, it also runs `node --check`.
func TestScriptSanity(t *testing.T) {
	if len(Script) < 500 || len(Script) > 8000 {
		t.Fatalf("Script is %d bytes", len(Script))
	}
	for _, bad := range []string{"eval(", "new Function", "innerHTML", "document.write", "setTimeout(\"", "http://", "https://", "import(", "onclick", "onload"} {
		if strings.Contains(Script, bad) {
			t.Errorf("Script contains %q", bad)
		}
	}
	for _, want := range []string{"navigator.credentials.create", "navigator.credentials.get", "agentGatePasskey",
		"clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle", "rawId", "\"use strict\""} {
		if !strings.Contains(Script, want) {
			t.Errorf("Script lacks %q", want)
		}
	}
	// Balanced brackets outside strings, comments and regex literals (the
	// helper's regex literals and strings contain no brackets, so a plain
	// scan over code with comments removed is enough).
	var code strings.Builder
	for _, line := range strings.Split(Script, "\n") {
		if i := strings.Index(line, "//"); i >= 0 && !strings.Contains(line[:i], "\"") && !strings.Contains(line[:i], "/") {
			line = line[:i]
		}
		code.WriteString(line + "\n")
	}
	var stack []rune
	pairs := map[rune]rune{')': '(', ']': '[', '}': '{'}
	for i, r := range code.String() {
		switch r {
		case '(', '[', '{':
			stack = append(stack, r)
		case ')', ']', '}':
			if len(stack) == 0 || stack[len(stack)-1] != pairs[r] {
				t.Fatalf("unbalanced %q at byte %d", r, i)
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) != 0 {
		t.Fatalf("unclosed %q", string(stack))
	}
	if !strings.HasPrefix(ScriptIntegrity, "sha256-") || len(ScriptIntegrity) != 7+44 {
		t.Fatalf("ScriptIntegrity %q", ScriptIntegrity)
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Log("node not installed: JavaScript syntax not checked by an engine")
		return
	}
	f := filepath.Join(t.TempDir(), "passkey.js")
	if err := os.WriteFile(f, []byte(Script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, "--check", f).CombinedOutput(); err != nil {
		t.Fatalf("node --check: %v\n%s", err, out)
	}
}
