package main

import (
	"os/exec"
	"strings"
	"testing"
)

// Test-support packages (fake tenant, fake gate environment, software
// passkey authenticator, fake token providers, in-process sshd) must never
// be linked into the gate binary.
func TestNoTestSupportInBinary(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not found")
	}
	for _, goos := range []string{"linux", "windows"} {
		cmd := exec.Command(gobin, "list", "-deps", ".")
		cmd.Env = append(cmd.Environ(), "GOOS="+goos)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list (%s): %v", goos, err)
		}
		deps := string(out)
		if !strings.Contains(deps, "github.com/jetsoft-cz/agent-gate/internal/passkey\n") {
			t.Fatalf("%s: internal/passkey not linked? %s", goos, deps)
		}
		for _, bad := range []string{"/passkeytest", "/entratest", "/gatetest", "/minttest", "/sshtest", "/passbolttest", "\ntesting\n"} {
			if strings.Contains("\n"+deps, bad) {
				t.Errorf("%s: the binary links %q", goos, strings.TrimSpace(bad))
			}
		}
	}
}
