package ui

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// The gate's own secret store in the UI: UNLOCK is a passkey ceremony, the
// only way to unlock (0006 §5.5). Every ceremony here has the shape of an
// approval with a passkey (passkeys.go): a begin route (session, CSRF,
// Origin) asks the gate for the WebAuthn options and a pending blob, the
// blob stays ONLY in this server-side session (one vault ceremony per
// session, a new begin replaces the old), the browser runs the ceremony, and
// the finish route takes the blob out of the session whatever happens next.
// The gate decides and verifies everything; the UI only carries the
// material.
//
// What is different from an approval: next to the authenticator's response
// the form carries the passkey's PRF output (field "prf"), which is key
// material. The UI passes it to the gate and nowhere else – never into a
// flash message, a log or an error page.
//
// Where the gate also loads credentials from Passbolt, UNLOCK has a second
// step in the browser: after the passkey gesture the form asks for an OTP of
// the gate's Passbolt account (field "otp"), and only then sends response,
// PRF output and OTP in one request. With "unlock without Passbolt" ticked
// (field "store_only") that step is left out. The server keeps nothing between the
// two steps but the ceremony's pending blob.
//
// The level of an UNLOCK (field "level": "ro" | "rw", missing = read-only)
// is chosen at the begin route and binds the ceremony (0007 §3.1): the
// finish must post the same level, otherwise nothing is unlocked – a level
// swapped in the form after the person pressed READ ONLY is never raised.
//
//	UNLOCK        POST /activate/begin                → POST /activate/passkey     (+ field otp with Passbolt)
//	enrol         POST /passkeys/vault/enroll/begin   → POST /passkeys/vault/enroll    (the first administrator creates the store with it:
//	                                                                                 the response shows the recovery key once)
//	              POST /passkeys/vault/recovery         (field stored=yes: the recovery key was stored offline)
//	grant         POST /passkeys/vault/grant/begin    → POST /passkeys/vault/grant     (field oid)
//	remove person POST /passkeys/vault/remove/begin   → POST /passkeys/vault/remove    (administrators; a gesture with a
//	                                                                                 passkey that holds the store – passkeys.go)

// vaultCeremony is a vault ceremony in flight: what it was begun for and the
// pending blob.
type vaultCeremony struct {
	purpose string // "unlock" | "enroll" | "grant"
	subject string // grant: the oid the store is granted to; unlock: the level ("ro" | "rw")
	pending []byte
}

func (s *Server) vaultRoutes() []route {
	return []route{
		{"POST " + path("/activate/begin"), s.withSession(s.activateBegin)},
		{"POST " + path("/activate/passkey"), s.withSession(s.activatePasskey)},
		{"POST " + path("/passkeys/vault/enroll/begin"), s.withSession(s.vaultEnrollBegin)},
		{"POST " + path("/passkeys/vault/enroll"), s.withSession(s.vaultEnroll)},
		{"POST " + path("/passkeys/vault/recovery"), s.withSession(s.vaultRecoveryConfirm)},
		{"POST " + path("/passkeys/vault/grant/begin"), s.withSession(s.vaultGrantBegin)},
		{"POST " + path("/passkeys/vault/grant"), s.withSession(s.vaultGrant)},
		{"POST " + path("/passkeys/vault/remove/begin"), s.withSession(s.vaultRemoveBegin)},
		{"POST " + path("/passkeys/vault/remove"), s.withSession(s.vaultRemove)},
	}
}

// beginVault keeps the ceremony in the session and answers with the options.
func (s *Server) beginVault(w http.ResponseWriter, ss *session, purpose, subject string, options, pending []byte, err error) {
	if err != nil {
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.mu.Lock()
	ss.vault = &vaultCeremony{purpose: purpose, subject: subject, pending: pending} // replaces any earlier one
	s.mu.Unlock()
	jsonOptions(w, options)
}

// takeVault removes the session's vault ceremony and returns the proof for
// the gate, if the ceremony was begun for this purpose and subject.
func (s *Server) takeVault(r *http.Request, ss *session, purpose, subject string) *gate.VaultProof {
	s.mu.Lock()
	c := ss.vault
	ss.vault = nil // one finish attempt per ceremony
	s.mu.Unlock()
	if c == nil || c.purpose != purpose || c.subject != subject {
		return nil
	}
	return &gate.VaultProof{Pending: c.pending, Response: []byte(r.PostFormValue("response")), PRF: r.PostFormValue("prf")}
}

// ── UNLOCK ──────────────────────────────────────────────────────────────────

func (s *Server) activateBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	// the level is chosen here, before the gesture, and the ceremony is bound
	// to it (0007 §3.1): the finish cannot raise it
	level, err := formLevel(r)
	if err != nil {
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	storeOnly := formStoreOnly(r)
	options, pending, err := s.gate.BeginVaultUnlock(r.Context(), ss.p, level, storeOnly)
	s.beginVault(w, ss, "unlock", unlockSubject(level, storeOnly), options, pending, err)
}

// unlockSubject is what an unlock ceremony was begun for, as the session
// keeps it: the level, and whether Passbolt is left out.
func unlockSubject(level gate.Level, storeOnly bool) string {
	if storeOnly {
		return levelField(level) + " without Passbolt"
	}
	return levelField(level)
}

func (s *Server) activatePasskey(w http.ResponseWriter, r *http.Request, ss *session) {
	ttl, opening, level, err := activationForm(r)
	storeOnly := formStoreOnly(r)
	proof, begun := s.takeUnlock(r, ss)
	switch {
	case err != nil:
		s.setFlash(ss, toneDanger, "not unlocked: "+err.Error())
	case proof == nil:
		s.setFlash(ss, toneDanger, "no unlock in progress – use UNLOCK again")
	case begun != unlockSubject(level, storeOnly):
		// the level (or leaving out Passbolt) posted with the finish is not
		// what the passkey was used for: refused (never raised), the
		// ceremony is spent
		s.setFlash(ss, toneDanger, "not unlocked: the level differs from the one the unlock was started with, or the choice of Passbolt does – use UNLOCK again")
	default:
		otp := strings.TrimSpace(r.PostFormValue("otp"))
		s.runActivation(r.Context(), ss, opening, level, storeOnly, func(ctx context.Context) (int, error) {
			return s.gate.ActivateWithPasskey(ctx, ss.p, proof, otp, ttl, opening, level, storeOnly)
		})
	}
	s.back(w, r)
}

// takeUnlock removes the session's vault ceremony and returns the proof for
// the gate and what the unlock was begun for (unlockSubject), if the
// ceremony is an unlock.
func (s *Server) takeUnlock(r *http.Request, ss *session) (*gate.VaultProof, string) {
	s.mu.Lock()
	c := ss.vault
	ss.vault = nil // one finish attempt per ceremony
	s.mu.Unlock()
	if c == nil || c.purpose != "unlock" {
		return nil, ""
	}
	return &gate.VaultProof{Pending: c.pending, Response: []byte(r.PostFormValue("response")), PRF: r.PostFormValue("prf")}, c.subject
}

// ── enrolling and granting (the passkeys page) ──────────────────────────────

func (s *Server) vaultEnrollBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	options, pending, err := s.gate.BeginVaultEnroll(r.Context(), ss.p)
	s.beginVault(w, ss, "enroll", "", options, pending, err)
}

func (s *Server) vaultEnroll(w http.ResponseWriter, r *http.Request, ss *session) {
	if proof := s.takeVault(r, ss, "enroll", ""); proof == nil {
		s.setFlash(ss, toneDanger, "no enrolment in progress – start again")
	} else if res, err := s.gate.FinishVaultEnroll(r.Context(), ss.p, proof); err != nil {
		s.setFlash(ss, toneDanger, "passkey not enrolled: "+errMsg(err))
	} else if res.Created {
		s.showRecoveryKey(w, ss, res)
		return
	} else if res.Already {
		s.setFlash(ss, toneSuccess, "this passkey is already enrolled for unlocking")
	} else {
		s.setFlash(ss, toneSuccess, "passkey enrolled for unlocking – it opens the secret store once it is granted")
	}
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}

// showRecoveryKey answers the enrolment that created the secret store with
// the recovery key – the only time it is ever shown. It is rendered straight
// into the response of that POST (no redirect, no copy in the session, on
// disk or in a log; every UI response is Cache-Control: no-store). A reload
// would repeat the POST, whose ceremony is already gone from the session:
// it shows an error, never the key again. The session remembers only that
// a confirmation is due, for the confirmation step.
func (s *Server) showRecoveryKey(w http.ResponseWriter, ss *session, res gate.VaultEnrolled) {
	s.mu.Lock()
	ss.recoveryShown = true
	s.mu.Unlock()
	d := struct {
		header
		Key, StoreKey, Recovery string
	}{header: s.header(ss, "Recovery key", "passkeys"), Key: res.RecoveryKey, StoreKey: res.StoreKey, Recovery: res.Recovery}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	recoveryTmpl.Execute(w, d)
}

// vaultRecoveryConfirm is the confirmation that the recovery key was stored
// offline: audited, and the end of the show-once step. Without a key shown in
// this session there is nothing to confirm.
func (s *Server) vaultRecoveryConfirm(w http.ResponseWriter, r *http.Request, ss *session) {
	s.mu.Lock()
	shown := ss.recoveryShown
	if shown && r.PostFormValue("stored") == "yes" {
		ss.recoveryShown = false
	}
	s.mu.Unlock()
	switch {
	case !shown:
		s.setFlash(ss, toneDanger, "no recovery key was shown in this session – there is nothing to confirm")
	case r.PostFormValue("stored") != "yes":
		s.setFlash(ss, toneDanger, "the recovery key cannot be shown again – if you did not store it, say so to the other administrators: a lost passkey can then not be recovered")
	default:
		s.gate.RecoveryKeyStored(r.Context(), ss.p)
		s.setFlash(ss, toneSuccess, "secret store created – you hold it with this passkey: you can UNLOCK now and grant the store to other people here")
	}
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}

func (s *Server) vaultGrantBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	oid := r.PostFormValue("oid")
	options, pending, err := s.gate.BeginVaultGrant(r.Context(), ss.p, oid)
	s.beginVault(w, ss, "grant", oid, options, pending, err)
}

func (s *Server) vaultGrant(w http.ResponseWriter, r *http.Request, ss *session) {
	oid := r.PostFormValue("oid")
	if proof := s.takeVault(r, ss, "grant", oid); proof == nil {
		s.setFlash(ss, toneDanger, "no grant in progress – start again")
	} else if n, err := s.gate.FinishVaultGrant(r.Context(), ss.p, oid, proof); err != nil {
		s.setFlash(ss, toneDanger, "not granted: "+errMsg(err))
	} else {
		s.setFlash(ss, toneSuccess, "secret store granted to "+strconv.Itoa(n)+" passkey(s)")
	}
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}

func (s *Server) vaultRemoveBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	oid, rec := r.PostFormValue("oid"), recoveryField(r)
	options, pending, err := s.gate.BeginRemoveVaultPerson(r.Context(), ss.p, oid, rec)
	s.beginGesture(w, ss, gestureKey("vault-remove", oid, strconv.FormatBool(rec)), options, pending, err)
}

func (s *Server) vaultRemove(w http.ResponseWriter, r *http.Request, ss *session) {
	oid, rec := r.PostFormValue("oid"), recoveryField(r)
	n, err := s.gate.RemoveVaultPerson(r.Context(), ss.p, oid, rec, s.gestureProof(r, ss, gestureKey("vault-remove", oid, strconv.FormatBool(rec))))
	var ge *gate.Error
	switch {
	case errors.As(err, &ge) && ge.Code == gate.CodeForbidden:
		errorPage(w, http.StatusForbidden, "administrators only")
		return
	case err != nil:
		s.setFlash(ss, toneDanger, "not removed: "+errMsg(err))
	default:
		s.setFlash(ss, toneSuccess, strconv.Itoa(n)+" passkey(s) removed from the secret store; that person's access is locked")
	}
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}
