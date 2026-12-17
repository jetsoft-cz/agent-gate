package ui

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/oauth2"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
)

// Passkeys in the UI.
//
// Approval (where the configuration requires a passkey; the gate decides and
// verifies, the UI only carries the ceremony): "Approve with passkey" →
// POST /rw/{id}/approve/begin (session, CSRF, Origin) → the gate checks the
// request as for an approval and returns the WebAuthn options and a pending
// blob; the blob is kept ONLY in this server-side session (one approval
// ceremony per session, a new begin replaces the old) and only the options
// go to the browser → navigator.credentials.get → POST /rw/{id}/approve
// with the response JSON (CSRF, the content hash as for a plain approval).
// That POST takes the blob out of the session whatever happens next, and the
// gate refuses a second use of a ceremony on its own as well.
//
// Registration needs a fresh interactive Entra sign-in (step-up): "Add a
// passkey" → POST /passkeys/step-up → Entra with prompt=login, max_age=0
// and the usual state/nonce/PKCE, the sealed login cookie marked as a
// step-up of this session and carrying its start time → callback: the ID
// token's auth_time must be present, at most stepUpMaxAge old and not
// before the step-up began, and its oid must be the session's →
// a one-time "may register" marker valid for stepUpMaxAge, consumed by
// POST /passkeys/register/begin. Removing a passkey needs no step-up.

// stepUpMaxAge is how recent the step-up sign-in must be, and how long the
// "may register" marker it sets lasts.
const stepUpMaxAge = 5 * time.Minute

// stepUpSkew tolerates an IdP clock slightly ahead of ours.
const stepUpSkew = time.Minute

// stepUpStartSkew is how much earlier than the start of the step-up its
// sign-in may be reported (auth_time has one-second resolution and the
// clocks differ slightly). A sign-in made before the step-up began – one
// Entra reused because the browser dropped prompt=login – is refused.
const stepUpStartSkew = 5 * time.Second

// ── JSON answers of the begin routes ────────────────────────────────────────

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func jsonOptions(w http.ResponseWriter, options []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(options)
}

// ── approval ────────────────────────────────────────────────────────────────

func (s *Server) rwApproveBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		jsonError(w, http.StatusNotFound, "no such request")
		return
	}
	options, pending, err := s.gate.BeginPasskeyApproval(r.Context(), ss.p, id)
	if err != nil {
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.mu.Lock()
	ss.approval = &ceremony{requestID: id, pending: pending} // replaces any earlier one
	s.mu.Unlock()
	jsonOptions(w, options)
}

// takeApproval removes and returns the session's approval ceremony.
func (s *Server) takeApproval(ss *session) *ceremony {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := ss.approval
	ss.approval = nil
	return c
}

// ── registration ────────────────────────────────────────────────────────────

func (s *Server) passkeyStepUp(w http.ResponseWriter, r *http.Request, ss *session) {
	ip, _ := ratelimit.RemoteAddr(r)
	if s.loginRate.Add(ratelimit.SourceKey(ip)) > loginPerSource {
		_, left := s.loginRate.Count(ratelimit.SourceKey(ip))
		w.Header().Set("Retry-After", strconv.Itoa(int(left.Seconds())+1))
		errorPage(w, http.StatusTooManyRequests, "too many sign-ins started – wait a minute")
		return
	}
	token := randomToken()
	now := s.now()
	s.mu.Lock()
	ss.stepUp, ss.stepUpExpires = token, now.Add(loginTTL)
	s.mu.Unlock()
	pl := pendingLogin{State: randomToken(), Nonce: randomToken(), Verifier: oauth2.GenerateVerifier(),
		Expires: now.Add(loginTTL).Unix(), StepUp: token, StepUpStarted: now.Unix()}
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: s.sealLogin(pl), Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(loginTTL.Seconds())})
	http.Redirect(w, r, s.auth.AuthCodeURL(pl.State, pl.Nonce, pl.Verifier, entra.FreshLogin()), http.StatusSeeOther)
}

// finishStepUp completes a step-up sign-in: it never creates a session; it
// marks the session that started it as allowed to register one passkey
// within stepUpMaxAge, if the sign-in was fresh and by the same person.
// started is when the step-up began, from the sealed login cookie.
func (s *Server) finishStepUp(w http.ResponseWriter, token string, started time.Time, ep entra.Principal) {
	p := gate.Principal(ep)
	now := s.now()
	s.mu.Lock()
	var ss *session
	for _, v := range s.sessions {
		if v.stepUp != "" && subtle.ConstantTimeCompare([]byte(v.stepUp), []byte(token)) == 1 {
			ss = v
			break
		}
	}
	valid := false
	if ss != nil {
		valid = now.Before(ss.expires) && now.Before(ss.stepUpExpires)
		ss.stepUp, ss.stepUpExpires = "", time.Time{} // one use
	}
	s.mu.Unlock()

	refuse := func(code, msg string) {
		e := audit.Event{Type: audit.TypeLogin, Principal: p.OID, PrincipalName: p.Name, Code: code}
		if !ep.AuthTime.IsZero() {
			e.Message = "auth_time " + ep.AuthTime.UTC().Format(time.RFC3339)
		}
		s.events.Record(e)
		renderMessage(w, http.StatusForbidden, messageData{Title: "Passkey not added", Icon: "key", Tone: toneDanger,
			Message: msg, Back: "/passkeys", BackLabel: "Back to passkeys"})
	}
	switch {
	case ss == nil || !valid:
		refuse("step_up_no_session", "This sign-in does not belong to a current agent-gate session (or took too long). Sign in to agent-gate and use “Add a passkey” again.")
		return
	case ss.p.OID != p.OID:
		refuse("step_up_other_person", "You signed in as a different account than the one signed in to agent-gate. Adding a passkey was refused.")
		return
	case !access.MaySignIn(p):
		refuse("step_up_not_allowed", "Your account is not allowed to use agent-gate.")
		return
	case ep.AuthTime.IsZero():
		refuse("step_up_no_auth_time", "Microsoft Entra did not report when you signed in (the ID token has no auth_time claim), so the gate cannot tell that this was a fresh sign-in. Adding a passkey is refused. The administrator must add the optional claim auth_time to the ID token of the gate's app registration.")
		return
	case now.Sub(ep.AuthTime) > stepUpMaxAge || ep.AuthTime.After(now.Add(stepUpSkew)) ||
		ep.AuthTime.Before(started.Add(-stepUpStartSkew)):
		refuse("step_up_stale", "This was not a fresh sign-in (Microsoft reports an earlier authentication). Adding a passkey needs a new interactive sign-in – use “Add a passkey” again and sign in with your password or another method when asked.")
		return
	}
	s.mu.Lock()
	ss.mayRegister = now.Add(stepUpMaxAge)
	s.mu.Unlock()
	s.events.Record(audit.Event{Type: audit.TypeLogin, Principal: p.OID, PrincipalName: p.Name, Code: "step_up",
		Message: "fresh sign-in for registering a passkey, auth_time " + ep.AuthTime.UTC().Format(time.RFC3339)})
	// the session cookie is Strict: continue with a same-site navigation
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(`<!doctype html><meta http-equiv="refresh" content="0;url=` + path("/passkeys") + `"><a href="` + path("/passkeys") + `">continue</a>`))
}

// mayRegister reports whether the session holds an unexpired marker.
func (s *Server) mayRegister(ss *session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now().Before(ss.mayRegister)
}

func (s *Server) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	now := s.now()
	s.mu.Lock()
	ok := now.Before(ss.mayRegister)
	ss.mayRegister = time.Time{} // consumed: one registration per step-up
	s.mu.Unlock()
	if !ok {
		jsonError(w, http.StatusForbidden, "adding a passkey needs a fresh sign-in – use “Add a passkey” again")
		return
	}
	options, pending, err := s.gate.BeginPasskeyRegistration(r.Context(), ss.p)
	if err != nil {
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.mu.Lock()
	ss.registration = pending
	s.mu.Unlock()
	jsonOptions(w, options)
}

func (s *Server) passkeyRegister(w http.ResponseWriter, r *http.Request, ss *session) {
	s.mu.Lock()
	pending := ss.registration
	ss.registration = nil // one finish attempt per ceremony
	s.mu.Unlock()
	if pending == nil {
		s.setFlash(ss, toneDanger, "no passkey registration in progress – use “Add a passkey” again")
	} else if c, err := s.gate.FinishPasskeyRegistration(r.Context(), ss.p, pending, []byte(r.PostFormValue("response")), r.PostFormValue("label")); err != nil {
		s.setFlash(ss, toneDanger, "passkey not added: "+errMsg(err))
	} else {
		s.setFlash(ss, toneSuccess, "passkey “"+c.Label+"” added")
	}
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}

func (s *Server) passkeyRemove(w http.ResponseWriter, r *http.Request, ss *session) {
	if err := s.gate.RemovePasskey(r.Context(), ss.p, r.PostFormValue("id")); err != nil {
		s.setFlash(ss, toneDanger, "not removed: "+errMsg(err))
	} else {
		s.setFlash(ss, toneSuccess, "passkey removed")
	}
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}

// ── pages ───────────────────────────────────────────────────────────────────

type credView struct {
	ID, Label, Created, LastUsed string
	Synced                       string // badge: synced, syncable or device
	Vault                        string // the gate's own secret store: gate.VaultPasskey… or "" (not enrolled)
}

func credViews(cs []passkey.Credential) []credView {
	var out []credView
	for _, c := range cs {
		v := credView{ID: c.IDString(), Label: c.Label, Created: ts(c.CreatedAt), LastUsed: "never"}
		if !c.LastUsedAt.IsZero() {
			v.LastUsed = ts(c.LastUsedAt)
		}
		switch {
		case c.BackupEligible && c.BackupState:
			v.Synced = "synced"
		case c.BackupEligible:
			v.Synced = "syncable"
		default:
			v.Synced = "device"
		}
		out = append(out, v)
	}
	return out
}

// passkeysPage shows the person's own passkeys and, for administrators, below
// them the passkeys of all people with "Remove all" per person (lost device).
// The people's list comes from the gate's administrator-only call: for
// anybody else the section is not there at all.
func (s *Server) passkeysPage(w http.ResponseWriter, r *http.Request, ss *session) {
	d := struct {
		header
		Unavailable string
		Creds       []credView
		MayRegister bool
		Max         int
		// administrators only
		People            []holderView
		PeopleShown       bool
		PeopleUnavailable string
		// the gate's own secret store (vault.go)
		OID              string
		Vault            gate.VaultAccess
		VaultShown       bool // administrators: who can unlock
		VaultPeople      []gate.VaultPerson
		VaultUnavailable string
	}{header: s.header(ss, "My passkeys", "passkeys"), Max: passkey.MaxPerPerson, MayRegister: s.mayRegister(ss),
		OID: ss.p.OID, Vault: s.gate.VaultAccess(ss.p)}
	if err := s.gate.PasskeysAvailable(); err != nil {
		d.Unavailable = errMsg(err)
	} else if cs, err := s.gate.Passkeys(ss.p); err != nil {
		d.Unavailable = errMsg(err)
	} else {
		d.Creds = credViews(cs)
		for i := range d.Creds {
			d.Creds[i].Vault = d.Vault.Passkeys[d.Creds[i].ID]
		}
	}
	if d.Admin && d.Vault.Local && !d.Vault.NoStore {
		vp, err := s.gate.VaultPeople(ss.p)
		var ge *gate.Error
		if !(errors.As(err, &ge) && ge.Code == gate.CodeForbidden) {
			d.VaultShown, d.VaultPeople = true, vp
			if err != nil {
				d.VaultUnavailable = errMsg(err)
			}
		}
	}
	if d.Admin {
		hs, err := s.gate.PasskeyHolders(ss.p)
		var ge *gate.Error
		if !(errors.As(err, &ge) && ge.Code == gate.CodeForbidden) {
			d.PeopleShown = true
			if err != nil {
				d.PeopleUnavailable = errMsg(err)
			}
			for _, h := range hs {
				d.People = append(d.People, holderView{OID: h.OID, Name: h.Name, Count: h.Count})
			}
		}
	}
	passkeysTmpl.Execute(w, d)
}

type holderView struct {
	OID, Name string
	Count     int
}

func (s *Server) passkeyPeopleRemove(w http.ResponseWriter, r *http.Request, ss *session) {
	n, err := s.gate.RemovePersonPasskeys(r.Context(), ss.p, r.PostFormValue("oid"))
	var ge *gate.Error
	switch {
	case errors.As(err, &ge) && ge.Code == gate.CodeForbidden:
		errorPage(w, http.StatusForbidden, "administrators only")
		return
	case err != nil:
		s.setFlash(ss, toneDanger, "not removed: "+errMsg(err))
	default:
		s.setFlash(ss, toneSuccess, strconv.Itoa(n)+" passkeys removed")
	}
	http.Redirect(w, r, path("/passkeys"), http.StatusSeeOther)
}
