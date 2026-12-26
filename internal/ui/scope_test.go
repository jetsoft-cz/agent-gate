package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// The level of the activation (0007): shown on the dashboard; read-only
// offers the unlock for writing, read + write the way back; a request page
// at read-only says so and offers the unlock instead of Approve; an
// approval that loads a key from Passbolt asks for the OTP.
func TestScopedUnlockUI(t *testing.T) {
	f := newFixtureUI()
	member := f.client(t, &fixMember)

	f.gate.set(fixtureState{Forward: "up", ReadOnly: true})
	_, page := member.get(t, path("/"))
	for _, want := range []string{"read-only</span>", `data-level="rw"`, "UNLOCK – READ + WRITE</button>", `name="level" value="ro"`, "Activate again (read-only)"} {
		if !strings.Contains(page, want) {
			t.Errorf("read-only dashboard lacks %q", want)
		}
	}
	if strings.Contains(page, "Back to read-only") {
		t.Error("read-only dashboard offers Back to read-only")
	}
	_, page = member.get(t, path("/rw/"+idPasskey))
	if !strings.Contains(page, "unlocked read-only") || !strings.Contains(page, "Unlock for writing</a>") || strings.Contains(page, "Approve with passkey") {
		t.Errorf("request page at read-only: %s", page)
	}

	f.gate.set(fixtureState{Forward: "up", ApprovalOTP: true})
	_, page = member.get(t, path("/"))
	for _, want := range []string{"read &#43; write</span>", `action="` + path("/read-only") + `"`, "Back to read-only</button>", `name="level" value="rw"`} {
		if !strings.Contains(page, want) {
			t.Errorf("read + write dashboard lacks %q", want)
		}
	}
	if strings.Contains(page, `data-level="rw"`) {
		t.Error("read + write dashboard offers the unlock for writing")
	}
	_, page = member.get(t, path("/rw/"+idPasskey))
	if !strings.Contains(page, "Approve with passkey") || !strings.Contains(page, `name="otp"`) || !strings.Contains(page, "loaded from Passbolt for this request only") {
		t.Errorf("request page with a Passbolt write key: %s", page)
	}
	f.gate.set(fixtureState{Forward: "up"})
	if _, page = member.get(t, path("/rw/"+idPasskey)); strings.Contains(page, `name="otp"`) {
		t.Error("OTP asked where no key comes from Passbolt")
	}
	r, _ := member.post(t, path("/read-only"), url.Values{"csrf": {sessionCSRF(f, member)}})
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("back to read-only: %d", r.StatusCode)
	}
	_, page = member.get(t, path("/"))
	if !strings.Contains(page, "read-only now") {
		t.Error("back to read-only not confirmed")
	}
}

// The unlock form: the level comes from the button; without one the unlock
// is read-only (the narrower); an unknown one is refused.
func TestActivationFormLevel(t *testing.T) {
	for _, c := range []struct {
		form  url.Values
		level string
		ok    bool
		none  bool
	}{
		{url.Values{"level": {"rw"}}, "read + write", true, false},
		{url.Values{"level": {"ro"}, "closed": {"1"}}, "read-only", true, true},
		{url.Values{}, "read-only", true, false},
		{url.Values{"level": {"admin"}}, "", false, false},
	} {
		r, _ := http.NewRequest("POST", "/", strings.NewReader(c.form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_, opening, level, err := activationForm(r)
		if (err == nil) != c.ok || (c.ok && level.String() != c.level) || (c.ok && c.none != (opening == gate.OpenNone)) {
			t.Errorf("%v: %v %v %v", c.form, opening, level, err)
		}
	}
}

// A target without a usable key is shown as not opened, with the reason and
// without an Unlock button; one with only its write key unusable stays open
// and says so. The live page notices the change.
func TestTargetNotOpenedUI(t *testing.T) {
	f := newFixtureUI()
	member := f.client(t, &fixMember)
	f.gate.set(fixtureState{Forward: "up"})
	before, _ := f.gate.Status(fixMember)
	_, page := member.get(t, path("/"))
	if strings.Contains(page, "ot opened") {
		t.Error("not opened with every key usable")
	}
	f.gate.set(fixtureState{Forward: "up", NoKey: true})
	after, _ := f.gate.Status(fixMember)
	if accessFingerprint(before) == accessFingerprint(after) {
		t.Error("the live page would not notice")
	}
	_, page = member.get(t, path("/"))
	for _, want := range []string{"not opened</span>", "Not opened: its key &#34;token:api&#34;", "Writes will not work: its key &#34;ssh:box-rw&#34;", "Targets (1 of 4 open)", `targets-open" open`} {
		if !strings.Contains(page, want) {
			t.Errorf("dashboard lacks %q", want)
		}
	}
	if strings.Contains(page, `Unlock<span class="vh"> api`) || strings.Contains(page, `Lock<span class="vh"> api`) {
		t.Error("a target without a key can be switched")
	}
	if got := f.ui.notOpened(fixMember); got != "; 1 of 4 targets not opened: no usable key, see Targets" {
		t.Errorf("flash %q", got)
	}
}
