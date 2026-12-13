package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
)

// UNLOCK loads the keys with every target closed; each target has its own
// Unlock / Lock; UNLOCK ALL opens everything.
func TestUnlockChooseTargets(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	if r := b.action(t, "/activate", url.Values{"otp": {gatetest.OTP}, "open": {"none"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("activate: %d", r.StatusCode)
	}
	_, page := b.get(t, "/")
	if !strings.Contains(page, "every target is closed") || !strings.Contains(page, `class="extend targets-open" open`) ||
		!strings.Contains(page, `name="open" value="1"`) || strings.Contains(page, `name="open" value="0"`) {
		t.Fatal("closed targets not offered for unlocking")
	}
	st, _ := e.Gate.Status(principalOf(alice))
	if !st.Active || len(st.Targets) == 0 {
		t.Fatal("not active")
	}
	name := st.Targets[0].Name
	if st.Targets[0].Active || !st.Targets[0].Closed {
		t.Fatalf("target not closed: %+v", st.Targets[0])
	}
	b.action(t, "/target-access", url.Values{"target": {name}, "open": {"1"}})
	if st, _ := e.Gate.Status(principalOf(alice)); !st.Targets[0].Active {
		t.Fatal("Unlock did not open the target")
	}
	if _, page := b.get(t, "/"); !strings.Contains(page, "target "+name+" is open") || !strings.Contains(page, `name="open" value="0"`) {
		t.Error("open target lacks Lock")
	}
	b.action(t, "/target-access", url.Values{"target": {name}, "open": {"0"}})
	if st, _ := e.Gate.Status(principalOf(alice)); st.Targets[0].Active || !st.Targets[0].Closed {
		t.Fatal("Lock did not close the target")
	}
	// the toggle needs the form token
	if r := b.post(t, "/target-access", url.Values{"target": {name}, "open": {"1"}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("without csrf: %d", r.StatusCode)
	}
	b.action(t, "/activate", url.Values{"otp": {gatetest.OTP}, "open": {"all"}})
	if st, _ := e.Gate.Status(principalOf(alice)); !st.Targets[0].Active {
		t.Error("UNLOCK ALL left a target closed")
	}
}

// The progress of the dialog: nothing running for a signed-in person,
// refused without a session.
func TestActivateProgress(t *testing.T) {
	e := setup(t)
	b := e.signedIn(t, alice)
	resp, body := b.get(t, "/activate/progress")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"running":false`) || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("progress: %d %s", resp.StatusCode, body)
	}
	r, err := e.srv.Client().Get(e.srv.URL + path("/activate/progress"))
	if err == nil {
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Errorf("without session: %d", r.StatusCode)
		}
	}
}
