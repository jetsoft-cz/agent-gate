package ui

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel"
	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
)

// The Runners settings on the fixture gate.

const fixIdentity = "ed25519:PreviewPreviewPreviewPreviewPreviewPreview0="

func (f *fakeGate) Runners(p access.Principal) (*gate.RunnersView, error) {
	if err := adminOnlyErr(p); err != nil {
		return nil, err
	}
	st := f.state()
	v := &gate.RunnersView{GateURL: "https://gate.example.net", CanChange: !st.Locked}
	switch st.Vault {
	case "first":
		v.NoStore = true
		return v, nil
	case "problem":
		v.Identity = fixIdentity
		v.IdentityProblem = "the gate's identity record was not made by this store (its MAC does not verify): it was replaced outside the gate (preview)"
		return v, nil
	}
	v.Identity, v.IdentityReady = fixIdentity, !st.Locked
	if st.Empty {
		return v, nil
	}
	v.Pending = []tunnel.Pending{{ID: "3f9c2a71b04e8d15", Key: fixIdentity, Source: "198.51.100.23",
		Info:      proto.Info{Machine: "nas-gw", Version: "v0.9.0", Connections: 2, Destinations: []string{"192.168.10.5:22", "nas.lan:443"}},
		FirstSeen: f.now.Add(-20 * time.Minute), LastSeen: f.now.Add(-time.Minute), Attempts: 18}}
	state := "connected"
	if st.Locked {
		state = "waitingForGate"
	}
	v.Runners = []gate.RunnerView{
		{Name: "site-a", ID: "a1b2c3d4e5f60718", Description: "Site A, rack 2", State: state, Connections: 2, Configured: 2, Proven: 2, Streams: 1,
			LastSeen: f.now.Add(-10 * time.Second), Since: f.now.Add(-26 * time.Hour),
			Reported: &proto.Info{Machine: "site-a-gw", Version: "v0.9.0", Connections: 2, Destinations: []string{"10.0.0.12:22", "ha.site-a.lan:8123"}},
			UsedBy:   []string{"box", "ha"}},
		{Name: "lab", ID: "0918f7e6d5c4b3a2", State: "offline", LastSeen: f.now.Add(-3 * time.Hour),
			Reported: &proto.Info{Version: "v0.8.2", Connections: 1}},
		{Name: "old-site", ID: "ffeeddccbbaa9988", State: "disabled", Disabled: true},
	}
	return v, nil
}

func (f *fakeGate) PrepareRunnerApproval(ctx context.Context, p access.Principal, src netip.Addr, id, name, description string) (*gate.PolicyChange, error) {
	return f.prepared(p)
}

func (f *fakeGate) PrepareRunnerState(ctx context.Context, p access.Principal, src netip.Addr, name string, disabled bool) (*gate.PolicyChange, error) {
	return f.prepared(p)
}

func (f *fakeGate) PrepareRunnerRemoval(ctx context.Context, p access.Principal, src netip.Addr, name string) (*gate.PolicyChange, error) {
	return f.prepared(p)
}

func (f *fakeGate) DismissRunner(ctx context.Context, p access.Principal, id string) error {
	return adminOnlyErr(p)
}

func TestRunnersPage(t *testing.T) {
	f := newFixtureUI()
	admin := f.client(t, &fixAdmin)
	r, b := admin.get(t, path("/settings/runners"))
	if r.StatusCode != http.StatusOK {
		t.Fatalf("status %d", r.StatusCode)
	}
	for _, want := range []string{fixIdentity, "3f9c2a71b04e8d15", "site-a", "nas.lan:443", "gate_key", "Approve", "Disable", "Enable", "offline"} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	member := f.client(t, &fixMember)
	if r, _ := member.get(t, path("/settings/runners")); r.StatusCode != http.StatusForbidden {
		t.Fatalf("a member gets %d", r.StatusCode)
	}
	resp, _ := admin.post(t, path("/settings/runners/approve"), url.Values{"csrf": {sessionCSRF(f, admin)}, "id": {"3f9c2a71b04e8d15"}, "name": {"nas"}})
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "/settings/change/") {
		t.Fatalf("approve: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}
