// Package passkey provides an optional proof of presence for approving write
// requests: a WebAuthn assertion (passkey or security key) with user
// verification, bound to the exact request being approved.
//
// Threat it closes: an AI agent that can drive the approver's browser, on a
// machine where the approver is signed in to the gate UI, can press Approve,
// but it cannot produce a user-verified authenticator gesture (fingerprint,
// face, device PIN). With the passkey required, Approve without such an
// assertion – or with an assertion obtained for another request – is refused.
//
// The package is the mechanism only: a store of registered credentials
// (passkeys.json in the state directory), the registration ceremony and the
// approval ceremony, and a small browser helper (Script). Wiring into the UI,
// the gate and the configuration is the caller's job. WebAuthn verification
// (CBOR, COSE, attestation, signatures, client data) is done by
// github.com/go-webauthn/webauthn; this package adds the policy around it.
//
// # No secrets are stored
//
// passkeys.json holds public keys, credential ids, sign counters and labels.
// Nothing in it lets anybody sign an assertion; it is integrity-relevant (an
// attacker who can write it could add their own key) but not confidential.
// It is written with mode 0600 anyway.
//
// # Ceremony state and what the caller MUST do
//
// Both ceremonies have two steps (Begin*, Finish*). Begin returns the options
// for the browser and an opaque pending blob; the caller keeps the blob in the
// user's SERVER-SIDE session (never in a cookie, a hidden form field or
// anything else that reaches the browser) and passes it to Finish. The blob is
// authenticated with a key that lives only in this process's memory (it is
// tamper-evident and does not survive a restart), it expires after Timeout,
// and it names the person and – for an approval – the request id and content
// hash it was issued for. The package keeps no table of pending ceremonies.
//
// The caller MUST:
//
//   - Delete the pending blob from the session when Finish returns, on
//     success AND on failure: a ceremony is used at most once. Finish cannot
//     detect a second call with the same blob by itself (it is stateless); the
//     blob's CeremonyID lets a caller keep a small used-set if it wants a
//     second line of defence.
//   - Pass to FinishApproval the oid of the person signed in NOW and the id and
//     hash of the request being approved, taken from the stored request (the
//     gate does this in Gate.ApproveWithPasskey) – never from the pending
//     blob. A mismatch with the blob is refused.
//   - Only after FinishApproval succeeds, approve the request with that same
//     id and hash (approval.Queue.Approve checks the hash again).
//   - Require a fresh sign-in (recent Entra authentication) before
//     BeginRegistration: whoever can register a passkey for a person can
//     approve as that person, so registration must not be reachable by an
//     agent driving an existing session. Registration and removal are
//     audit events; FinishRegistration, Remove and RemoveAll return what
//     changed for that record.
//   - Never send error text to the browser: errors wrap library detail for the
//     log; show only a generic message chosen by errors.Is.
//
// A single-user gate (0008) has no identity provider: BeginLogin/FinishLogin
// are a third assertion kind ("login", its own challenge label) with which
// its owner signs in and steps up; they never finish as an approval or a
// vault ceremony, nor those as a sign-in. There the fresh sign-in before
// BeginRegistration is a fresh login assertion of the step-up purpose.
package passkey
