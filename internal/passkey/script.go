package passkey

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
)

// Script is the browser helper (JavaScript, no dependencies, no inline
// handlers, no eval). Serve it as a static file with Content-Type
// "text/javascript; charset=utf-8"; it defines window.agentGatePasskey with
// two async functions taking the options JSON from Begin* and returning the
// response JSON for Finish*:
//
//	register(optionsJSON) -> responseJSON  // navigator.credentials.create
//	approve(optionsJSON)  -> responseJSON  // navigator.credentials.get
//	unlock(optionsJSON)   -> {response, prf}  // the same with the PRF extension: the response JSON and, apart from it, the PRF output (a key – local secret store)
//
// The options JSON can be embedded in the page as a data attribute or a
// <script type="application/json"> element (not executable, CSP-safe), and
// the response posted in a hidden form field. The response is not secret: it
// is verified against the pending state kept server-side.
//
//go:embed passkey.js
var Script string

// ScriptIntegrity is the Subresource Integrity value of Script
// ("sha256-..."), for <script src=... integrity=...> or a CSP hash list.
var ScriptIntegrity = func() string {
	sum := sha256.Sum256([]byte(Script))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()
