package passkey

// The software authenticator lives in passkeytest (shared with the gate and
// UI tests); these aliases keep this package's tests short.

import (
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/passkey/passkeytest"
)

const (
	testRPID   = "gate.example.com"
	testOrigin = "https://gate.example.com"

	flagUP = passkeytest.FlagUP
	flagUV = passkeytest.FlagUV
)

type (
	softAuth = passkeytest.Authenticator
	tweak    = passkeytest.Tweak
)

func newSoftAuth(t testing.TB, counting bool) *softAuth { return passkeytest.New(t, counting) }

func b64(b []byte) string { return passkeytest.B64(b) }
