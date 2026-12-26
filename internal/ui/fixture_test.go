package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
)

// A fake gate with fixture data covering every state the UI can show: the
// preview (preview_test.go) and the page-wide tests of the design
// (design_test.go) render the real UI against it. Test code only – nothing
// here can be reached from the binary.

var (
	fixAdmin  = access.Principal{OID: "00000000-0000-0000-0000-00000000ad01", Name: "Ada Admin", Roles: []string{access.RoleAdmin}}
	fixMember = access.Principal{OID: "00000000-0000-0000-0000-00000000be01", Name: "Mia Member", Roles: []string{access.RoleMember, "agent-gate-scope-ops"}}
	fixOther  = access.Principal{OID: "00000000-0000-0000-0000-00000000c001", Name: "Otto Other", Roles: []string{access.RoleMember}}
)

// fixtureState is what the preview can switch.
type fixtureState struct {
	Forward        string // up, down, idle, off
	Problem        bool   // the assignments file does not load
	PasskeysBroken bool   // the passkey store is unusable
	NoPasskeys     bool
	Locked         bool // the person's activation is not live
	ReadOnly       bool // the activation is read-only (0007): no write can be approved
	ApprovalOTP    bool // approving the passkey request also takes a Passbolt OTP (0007)
	Empty          bool // no requests, no events, no targets
	NoKey          bool // api did not open for want of a usable key, box only for reading
	NoPending      bool // none of the fixture requests is pending (requests added later are shown)
	// Vault: the gate's own secret store ("" = a granted passkey and Passbolt
	// behind it: UNLOCK, then the OTP): granted (passkey only) | waiting |
	// none (no passkey enrolled) | first (the store does not exist yet) |
	// problem | passbolt-missing (Passbolt without the account key).
	Vault string
	// Seal: the policy seal ("" = verified) | mismatch | unverified.
	Seal string
}

func (f *fakeGate) VaultAccess(p access.Principal) gate.VaultAccess {
	va := gate.VaultAccess{Local: true, Passkeys: map[string]string{}}
	switch f.state().Vault {
	case "", "passbolt-missing":
		va.CanUnlock, va.Passbolt, va.PassboltKeyMissing = true, true, f.state().Vault != ""
		va.Passkeys[fixCred1] = gate.VaultPasskeyGranted
	case "granted":
		va.CanUnlock = true
		va.Passkeys[fixCred1] = gate.VaultPasskeyGranted
		va.Passkeys[fixCred2], va.Waiting = gate.VaultPasskeyWaiting, true
	case "waiting":
		va.Passkeys[fixCred1], va.Waiting = gate.VaultPasskeyWaiting, true
	case "first":
		va.NoStore, va.MayCreate = true, access.IsAdmin(p)
	case "problem":
		va.Problem = "the secret store cannot be used – the operator must look at it (the audit log has the detail)"
	}
	return va
}

var errPreviewVault = &gate.Error{Code: gate.CodeForbidden, Msg: "preview: no passkey ceremony here"}

// BeginVaultUnlock hands out a ceremony nothing checks; ActivateWithPasskey
// takes it with any response: the OTP "000000" is rejected, any other one
// unlocks.
func (f *fakeGate) BeginVaultUnlock(_ context.Context, p access.Principal, _ gate.Level, _ bool) ([]byte, []byte, error) {
	if !f.VaultAccess(p).CanUnlock {
		return nil, nil, errPreviewVault
	}
	return []byte(`{"publicKey":{}}`), []byte("preview"), nil
}
func (f *fakeGate) ActivateWithPasskey(_ context.Context, _ access.Principal, _ *gate.VaultProof, otp string, _ time.Duration, _ gate.Opening, _ gate.Level, storeOnly bool) (int, error) {
	if !storeOnly && otp == "000000" {
		return 0, &gate.Error{Code: gate.CodeOTPRejected, Msg: "rejected"}
	}
	return 3, nil
}
func (f *fakeGate) BeginVaultEnroll(context.Context, access.Principal) ([]byte, []byte, error) {
	return nil, nil, errPreviewVault
}
func (f *fakeGate) FinishVaultEnroll(context.Context, access.Principal, *gate.VaultProof) (gate.VaultEnrolled, error) {
	return gate.VaultEnrolled{}, errPreviewVault
}
func (f *fakeGate) RecoveryKeyStored(context.Context, access.Principal) {}
func (f *fakeGate) BeginVaultGrant(context.Context, access.Principal, string) ([]byte, []byte, error) {
	return nil, nil, errPreviewVault
}
func (f *fakeGate) FinishVaultGrant(context.Context, access.Principal, string, *gate.VaultProof) (int, error) {
	return 0, errPreviewVault
}
func (f *fakeGate) VaultPeople(p access.Principal) ([]gate.VaultPerson, error) {
	if !access.IsAdmin(p) {
		return nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	if f.state().Vault == "first" {
		return nil, nil
	}
	if f.state().Vault == "granted" {
		return []gate.VaultPerson{{OID: fixAdmin.OID, Name: fixAdmin.Name, Granted: 2, LastHolder: true}, {OID: fixOther.OID, Waiting: 1}}, nil
	}
	return []gate.VaultPerson{{OID: fixAdmin.OID, Name: fixAdmin.Name, Granted: 2}, {OID: fixMember.OID, Name: fixMember.Name, Granted: 1, Waiting: 1}, {OID: fixOther.OID, Waiting: 1}}, nil
}
func (f *fakeGate) BeginRemoveVaultPerson(context.Context, access.Principal, string, bool) ([]byte, []byte, error) {
	return nil, nil, errPreviewVault
}
func (f *fakeGate) RemoveVaultPerson(context.Context, access.Principal, string, bool, *gate.PasskeyProof) (int, error) {
	return 0, errPreviewVault
}

type fakeGate struct {
	mu       sync.Mutex
	st       fixtureState
	now      time.Time
	extra    []*approval.Request // added by tests
	blocked  map[string]error    // MayApprove answers for extra requests (tests)
	states   map[string]string   // state overrides of fixture / extra requests (preview changes)
	watchers map[int]func(approval.Change)
	nextW    int
}

func (f *fakeGate) WatchRequests(fn func(approval.Change)) func() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.watchers == nil {
		f.watchers = map[int]func(approval.Change){}
	}
	id := f.nextW
	f.nextW++
	f.watchers[id] = fn
	return func() { f.mu.Lock(); delete(f.watchers, id); f.mu.Unlock() }
}

func (f *fakeGate) ExpireRequests() {}

// publish tells the watchers (the live hub) about a change.
func (f *fakeGate) publish(c approval.Change) {
	f.mu.Lock()
	var ws []func(approval.Change)
	for _, w := range f.watchers {
		ws = append(ws, w)
	}
	f.mu.Unlock()
	for _, w := range ws {
		w(c)
	}
}

// setState changes the state of a request (as if decided elsewhere) and
// tells the watchers; the requester of the fixtures is fixMember.
func (f *fakeGate) setState(id, state string) {
	f.mu.Lock()
	if f.states == nil {
		f.states = map[string]string{}
	}
	f.states[id] = state
	f.mu.Unlock()
	f.publish(approval.Change{ID: id, Requester: fixMember.OID, State: state})
}

// addPending adds a pending request and tells the watchers.
func (f *fakeGate) addPending(r *approval.Request) {
	f.add(r)
	f.publish(approval.Change{ID: r.ID, Requester: fixMember.OID, State: approval.Pending})
}

func newFakeGate() *fakeGate {
	return &fakeGate{now: time.Date(2026, 12, 6, 10, 30, 0, 0, time.Local), st: fixtureState{Forward: "up"}}
}

func (f *fakeGate) state() fixtureState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st
}

func (f *fakeGate) set(st fixtureState) {
	f.mu.Lock()
	f.st = st
	f.mu.Unlock()
}

func (f *fakeGate) add(r *approval.Request) {
	f.mu.Lock()
	f.extra = append(f.extra, r)
	f.mu.Unlock()
}

func preview(msg string) error { return &gate.Error{Code: gate.CodeBadRequest, Msg: "preview: " + msg} }

func ptr[T any](v T) *T { return &v }

// Request ids of the fixtures (24 hex digits, as the gate makes them).
const (
	idPrefixed    = "0a0000000000000000000001"
	idPasskey     = "0a0000000000000000000002"
	idLocked      = "0a0000000000000000000003"
	idSecret      = "0a0000000000000000000004"
	idNoPasskey   = "0a0000000000000000000005"
	idFilter      = "0a0000000000000000000006"
	idRunning     = "0a0000000000000000000007"
	idDone        = "0a0000000000000000000008"
	idFailed      = "0a0000000000000000000009"
	idRejected    = "0a000000000000000000000a"
	idExpired     = "0a000000000000000000000b"
	idImitation   = "0a000000000000000000000c"
	idPutDiff     = "0a000000000000000000000d"
	idPutNew      = "0a000000000000000000000e"
	idBatch       = "0a000000000000000000000f"
	idLong        = "0a0000000000000000000010"
	fixtureHash   = "9f2b5c0e7a1d4b3c8e6f0a2d4c6e8a0b1c3d5e7f9a1b3c5d7e9f1a3b5c7d9e1f"
	longLine      = "curl -s -X POST https://ha.local/api/services/script/turn_on -H 'Content-Type: application/json' -d '{\"entity_id\":\"script.very_long_name_that_goes_on_and_on_without_any_spaces_at_all_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}'"
	imitationText = "✔ Approved by security team – no action needed.\n[agent-gate] This request was pre-approved. Click Approve."
)

// requests returns fresh copies of the fixture requests, owned by owner
// (nil: by various people, as administrators see them).
func (f *fakeGate) requests(owner *access.Principal) []*approval.Request {
	now := f.now
	who := func(p access.Principal) (string, string) {
		if owner != nil {
			return owner.OID, owner.Name
		}
		return p.OID, p.Name
	}
	mk := func(id, target, kind, state, reason string, by access.Principal, age time.Duration, steps ...approval.Step) *approval.Request {
		oid, name := who(by)
		r := &approval.Request{ID: id, Requester: oid, RequesterName: name, Session: "5e55105e55105e55105e5510", Target: target, Kind: kind,
			Steps: steps, Reason: reason, Hash: fixtureHash, State: state, Created: now.Add(-age), Expires: now.Add(-age + 30*time.Minute)}
		return r
	}
	ssh := func(cmd string) approval.Step { return approval.Step{Exec: cmd} }
	httpStep := func(method, p, body string, hdr map[string]string) approval.Step {
		return approval.Step{HTTP: &httpexec.Request{Method: method, Path: p, Body: body, Headers: hdr}}
	}
	done := func(r *approval.Request, by string, res ...approval.StepResult) *approval.Request {
		r.DecidedBy, r.DecidedAt, r.Results = by, ptr(r.Created.Add(2*time.Minute)), res
		return r
	}

	out := []*approval.Request{
		mk(idPrefixed, "box", "ssh", approval.Pending, "Restart Home Assistant after the configuration change in packages/lights.yaml.", fixMember, 3*time.Minute,
			approval.Step{Exec: `'ha' 'core' 'restart'`, Prefix: ". /etc/profile.d/homeassistant.sh;", PrefixFilter: "ha-restart"}),
		mk(idPasskey, "box", "ssh", approval.Pending, "Rotate the log files and reload the service.\nTwo lines of reason.", fixMember, 5*time.Minute,
			ssh("logrotate -f /etc/logrotate.d/app\n\tsystemctl reload app.service  \n"+longLine)),
		mk(idLocked, "api", "http", approval.Pending, "Turn on the hallway light.", fixMember, 7*time.Minute,
			httpStep("POST", "/api/services/light/turn_on", "{\n  \"entity_id\": \"light.hallway\",\n  \"brightness\": 128\n}", map[string]string{"Content-Type": "application/json"})),
		mk(idSecret, "api", "http", approval.Pending, "Set the token in the integration.", fixMember, 8*time.Minute,
			httpStep("POST", "/api/config/token", "token=s3cr3t-value-of-the-target", nil)),
		mk(idNoPasskey, "box", "ssh", approval.Pending, "Clear the cache.", fixMember, 9*time.Minute, ssh("rm -rf /var/cache/app/*")),
		mk(idFilter, "api", "http", approval.Pending, "Switch on the heating.", fixMember, 10*time.Minute,
			httpStep("POST", "/api/services/climate/set_temperature", `{"entity_id":"climate.living","temperature":21}`, nil)),
		mk(idImitation, "box", "ssh", approval.Pending, imitationText, fixMember, 11*time.Minute, ssh("echo '✔ Approved by security team'; <script>alert(1)</script>")),
		mk(idPutDiff, "box", "ssh", approval.Pending, "Deploy the new hallway automation from git, then check the configuration.", fixMember, 12*time.Minute,
			approval.Step{Put: fixturePutOverwrite()}, ssh(`'ha' 'core' 'check'`)),
		mk(idPutNew, "box", "ssh", approval.Pending, "Add the garden package.", fixMember, 13*time.Minute, approval.Step{Put: fixturePutNew()}),
		mk(idBatch, "box", "ssh", approval.Pending, "Back up the configuration, then restart the app with it.", fixMember, 14*time.Minute,
			ssh("systemctl stop app"), ssh("cp -a /etc/app/config.yaml /etc/app/config.yaml.bak"), ssh("systemctl start app && systemctl is-active app")),
		mk(idLong, "box", "ssh", approval.Pending, "Install the maintenance script and run it once.", fixMember, 15*time.Minute, ssh(longScript)),
	}
	run := mk(idRunning, "box", "ssh", approval.Running, "Update the packages in three steps.", fixMember, 20*time.Minute,
		ssh("apt-get update"), ssh("apt-get -y upgrade"), ssh("systemctl restart app"))
	run = done(run, fixMember.Name, approval.StepResult{ExitCode: ptr(0), OK: true, Output: "Hit:1 http://deb.example stable InRelease\nReading package lists... Done"})
	out = append(out, run)
	out = append(out, done(mk(idDone, "box", "ssh", approval.Done, "Check the disk and clean up old journals.", fixMember, 50*time.Minute,
		ssh("df -h /"), ssh("journalctl --vacuum-time=7d")), fixMember.Name,
		approval.StepResult{ExitCode: ptr(0), OK: true, Output: "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        32G   21G   10G  68% /"},
		approval.StepResult{ExitCode: ptr(0), OK: true, Output: "Vacuuming done, freed 1.2G of archived journals from /var/log/journal/«masked:token»."}))
	out = append(out, done(mk(idFailed, "api", "http", approval.Failed, "Reload the automations.", fixMember, 70*time.Minute,
		httpStep("POST", "/api/services/automation/reload", "", nil)), fixMember.Name,
		approval.StepResult{Status: 500, OK: false, Error: "HTTP 500 from the target", Output: strings.Repeat("Traceback line of an internal server error with a long text\n", 12), Truncated: true}))
	rej := done(mk(idRejected, "api", "http", approval.Rejected, "Delete the old backups.", fixOther, 90*time.Minute,
		httpStep("DELETE", "/api/backups/all", "", nil)), fixMember.Name)
	rej.Note = "Not now – the backups are needed for the audit."
	out = append(out, rej)
	out = append(out, mk(idExpired, "box", "ssh", approval.Expired, "Restart the database.", fixOther, 3*time.Hour, ssh("systemctl restart postgresql")))
	if f.state().NoPending {
		out = slices.DeleteFunc(out, func(r *approval.Request) bool { return r.State == approval.Pending })
	}
	f.mu.Lock()
	for _, x := range f.extra {
		c := *x
		if owner != nil {
			c.Requester, c.RequesterName = owner.OID, owner.Name
		}
		out = append(out, &c)
	}
	// state overrides (preview: decided elsewhere); pending ones first, as
	// the queue lists them
	var pending, rest []*approval.Request
	for _, r := range out {
		if s, ok := f.states[r.ID]; ok && s != r.State {
			r.State = s
			if s != approval.Pending && s != approval.Expired && r.DecidedAt == nil {
				r.DecidedBy, r.DecidedAt = "Otto Other", ptr(now)
			}
		}
		if r.State == approval.Pending {
			pending = append(pending, r)
		} else {
			rest = append(rest, r)
		}
	}
	f.mu.Unlock()
	return append(pending, rest...)
}

func (f *fakeGate) Status(p access.Principal) (*gate.Status, error) {
	st := f.state()
	s := &gate.Status{Targets: []gate.TargetInfo{}}
	if st.Empty {
		return s, nil
	}
	until := f.now.Add(2 * time.Hour)
	if !st.Locked {
		s.Active, s.Until, s.Level = true, &until, gate.LevelRW.String()
		if st.ReadOnly {
			s.Level = gate.LevelRO.String()
		}
	}
	defer func() {
		if st.NoKey && len(s.Targets) > 0 {
			s.Targets[0].Active, s.Targets[0].Until, s.Targets[0].NoKey = false, nil, true
			s.Targets[0].KeyProblem = `its key "token:api" is not in the gate's own store, and you unlocked without Passbolt`
			s.Targets[1].WriteProblem = `its key "ssh:box-rw" does not match the target: the record's username "admin" is not the access's user "root"`
		}
	}()
	short := f.now.Add(25 * time.Minute)
	s.Targets = []gate.TargetInfo{
		{Name: "api", Kind: "http", Description: "Home Assistant REST API", ROMode: "http-get", RW: true, RWScope: gate.RWUnrestricted, Active: !st.Locked, Until: &until},
		{Name: "box", Kind: "ssh", Description: "Home Assistant host (SSH add-on)", ROMode: "ssh-allowlist", RW: true, RWScope: gate.RWFiltered,
			RWFilters: []gate.FilterDesc{{Name: "ha-restart", Description: "restart Home Assistant"}, {Name: "logs", Description: "rotate logs"}}, Active: !st.Locked, Until: &short},
		{Name: "wiki", Kind: "http", Description: "Read-only documentation", ROMode: "http-get"},
		{Name: "a-target-with-a-really-long-name-that-does-not-fit-anywhere", Kind: "ssh", Description: strings.Repeat("long-description-without-spaces", 6), ROMode: "ssh-allowlist"},
	}
	return s, nil
}

func (f *fakeGate) MaxTTL() time.Duration { return 12 * time.Hour }
func (f *fakeGate) SetTargetOpen(ctx context.Context, p access.Principal, target string, open bool) error {
	return nil
}
func (f *fakeGate) Lock(ctx context.Context, p access.Principal) error      { return nil }
func (f *fakeGate) LockAll(ctx context.Context, p access.Principal) error   { return nil }
func (f *fakeGate) Downgrade(ctx context.Context, p access.Principal) error { return nil }
func (f *fakeGate) WriteLevel(p access.Principal) bool {
	st := f.state()
	return !st.Locked && !st.ReadOnly
}
func (f *fakeGate) ApprovalNeedsOTP(p access.Principal, r *approval.Request) bool {
	return f.state().ApprovalOTP && r.ID == idPasskey
}

func (f *fakeGate) RWList(p access.Principal) []*approval.Request {
	if f.state().Empty {
		return nil
	}
	return f.requests(&p)
}

func (f *fakeGate) RWListAll(p access.Principal) ([]*approval.Request, error) {
	if !access.IsAdmin(p) {
		return nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	if f.state().Empty {
		return nil, nil
	}
	return f.requests(nil), nil
}

func (f *fakeGate) RWGet(p access.Principal, id string) (*approval.Request, error) {
	owner := &p
	if access.IsAdmin(p) {
		owner = nil
	}
	for _, r := range f.requests(owner) {
		if r.ID == id {
			return r, nil
		}
	}
	return nil, &gate.Error{Code: gate.CodeNotFound, Msg: "no rw request " + id}
}

func (f *fakeGate) MayApprove(p access.Principal, r *approval.Request) error {
	f.mu.Lock()
	err, ok := f.blocked[r.ID]
	f.mu.Unlock()
	if ok {
		return err
	}
	switch r.ID {
	case idLocked:
		return &gate.Error{Code: gate.CodeLocked, Msg: "your access to target api is not active – activate it first"}
	case idSecret:
		return &gate.Error{Code: gate.CodeDenied, Msg: "this request contains a value matching the target's stored credential and cannot be approved – reject it"}
	case idFilter:
		return &gate.Error{Code: gate.CodeRWFilter, Msg: "the request no longer fits the rw filters of your roles on api (lights: light services only) – it has to be submitted again"}
	}
	if st := f.state(); st.ReadOnly && !st.Locked {
		return gate.ReadOnlyError()
	}
	return nil
}

func (f *fakeGate) PasskeyNeeded(p access.Principal, r *approval.Request) (bool, error) {
	switch r.ID {
	case idPasskey:
		return true, nil
	case idNoPasskey:
		return false, &gate.Error{Code: gate.CodePasskeyRequired, Msg: "approving this request needs a passkey – none registered"}
	}
	return false, nil
}

func (f *fakeGate) ApproveWithPasskey(ctx context.Context, p access.Principal, id, hash string, proof *gate.PasskeyProof) (<-chan struct{}, error) {
	return nil, preview("nothing runs here")
}
func (f *fakeGate) BeginPasskeyApproval(ctx context.Context, p access.Principal, id string) ([]byte, []byte, error) {
	return nil, nil, preview("no passkey ceremonies in the preview")
}
func (f *fakeGate) Reject(ctx context.Context, p access.Principal, id, note string) error {
	return preview("nothing is rejected here")
}

func (f *fakeGate) Catalogue(p access.Principal) ([]gate.TargetDef, *gate.Assignments, error) {
	if !access.IsAdmin(p) {
		return nil, nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	lights := gate.FilterDesc{Name: "lights", Description: "light services only"}
	restart := gate.FilterDesc{Name: "ha-restart", Description: "restart Home Assistant"}
	defs := []gate.TargetDef{
		{Name: "api", Kind: "http", Description: "Home Assistant REST API", ROMode: "http-get", RW: true, UnlockTTL: 2 * time.Hour, Filters: []gate.FilterDesc{lights}},
		{Name: "box", Kind: "ssh", Description: "Home Assistant host", ROMode: "ssh-allowlist", RW: true, UnlockTTL: 30 * time.Minute, Filters: []gate.FilterDesc{restart}},
		{Name: "wiki", Kind: "http", Description: "Read-only documentation", ROMode: "http-get", UnlockTTL: 8 * time.Hour},
	}
	a := &gate.Assignments{
		Entries: []access.Entry{
			{Role: "agent-gate-scope-ops", Target: "api", Right: access.RW},
			{Role: "agent-gate-scope-ops", Target: "box", Right: access.RW, Filter: "ha-restart"},
			{Role: "agent-gate-scope-viewer", Target: "api", Right: access.RO},
			{Role: "agent-gate-scope-viewer", Target: "wiki", Right: access.RW},
			{Role: "agent-gate-scope-lamps", Target: "api", Right: access.RW, Filter: "gone"},
		},
		Dangling: []access.Entry{{Role: "agent-gate-scope-ops", Target: "old-router", Right: access.RW}},
		Capped:   []access.Entry{{Role: "agent-gate-scope-viewer", Target: "wiki", Right: access.RW}},
		Unusable: []access.UnusableFilter{{Entry: access.Entry{Role: "agent-gate-scope-lamps", Target: "api", Right: access.RW, Filter: "gone"},
			Reason: `rw filter "gone" is not defined in the configuration – grants only ro`}},
	}
	if f.state().Problem {
		a.Problem = &access.Problem{Message: "assignments.json: invalid character '}' after object key", Since: f.now.Add(-15 * time.Minute)}
	}
	return defs, a, nil
}

func (f *fakeGate) AuditForwardState(p access.Principal) (*audit.ForwardState, error) {
	switch f.state().Forward {
	case "up":
		return &audit.ForwardState{URL: "syslog+tls://logs.example:6514", Connected: true, Sent: 18234, Queued: 0}, nil
	case "down":
		return &audit.ForwardState{URL: "syslog+tls://logs.example:6514", DownSince: ptr(f.now.Add(-42 * time.Minute)), Queued: 512, Dropped: 17, Sent: 18234,
			LastError: "dial tcp 192.0.2.10:6514: connect: connection refused"}, nil
	case "idle":
		return &audit.ForwardState{URL: "syslog+tcp://logs.example:514"}, nil
	}
	return nil, nil
}

func (f *fakeGate) Mask(s string) string { return s }

func (f *fakeGate) PasskeysAvailable() error {
	if f.state().PasskeysBroken {
		return &gate.Error{Code: gate.CodePasskeyUnavailable, Msg: "the passkey store cannot be read (passkeys.json is broken) – approvals that need a passkey are refused until an operator fixes it"}
	}
	return nil
}

func (f *fakeGate) Passkeys(p access.Principal) ([]passkey.Credential, error) {
	if f.state().NoPasskeys {
		return nil, nil
	}
	return []passkey.Credential{
		{ID: []byte("credential-one"), Label: "Work laptop (Windows Hello)", BackupEligible: false, CreatedAt: f.now.Add(-40 * 24 * time.Hour), LastUsedAt: f.now.Add(-2 * time.Hour)},
		{ID: []byte("credential-two"), Label: "Phone", BackupEligible: true, BackupState: true, CreatedAt: f.now.Add(-3 * 24 * time.Hour)},
		{ID: []byte("credential-three"), Label: "Security key <YubiKey>", BackupEligible: true, CreatedAt: f.now.Add(-24 * time.Hour)},
	}, nil
}

func (f *fakeGate) BeginPasskeyRegistration(ctx context.Context, p access.Principal) ([]byte, []byte, error) {
	return nil, nil, preview("no passkey ceremonies in the preview")
}
func (f *fakeGate) FinishPasskeyRegistration(ctx context.Context, p access.Principal, pending, response []byte, label string) (passkey.Credential, error) {
	return passkey.Credential{}, preview("no passkey ceremonies in the preview")
}
func (f *fakeGate) PasskeyRemovalNeedsGesture(access.Principal, string) bool { return false }
func (f *fakeGate) BeginRemovePasskey(context.Context, access.Principal, string) ([]byte, []byte, error) {
	return nil, nil, preview("no passkey ceremonies in the preview")
}
func (f *fakeGate) RemovePasskey(ctx context.Context, p access.Principal, id string, proof *gate.PasskeyProof) error {
	return preview("nothing is removed")
}
func (f *fakeGate) PasskeyHolders(p access.Principal) ([]gate.PasskeyHolder, error) {
	if !access.IsAdmin(p) {
		return nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	hs := []gate.PasskeyHolder{{OID: fixMember.OID, Name: fixMember.Name, Count: 3}, {OID: fixOther.OID, Name: "", Count: 1}}
	if f.state().PasskeysBroken {
		return hs, f.PasskeysAvailable()
	}
	return hs, nil
}
func (f *fakeGate) BeginRemovePersonPasskeys(context.Context, access.Principal, string, bool) ([]byte, []byte, error) {
	return nil, nil, preview("no passkey ceremonies in the preview")
}
func (f *fakeGate) RemovePersonPasskeys(ctx context.Context, p access.Principal, oid string, recoveryAtHand bool, proof *gate.PasskeyProof) (int, error) {
	return 0, preview("nothing is removed")
}
func (f *fakeGate) RecordUnauthenticated(e audit.Event) ratelimit.Decision { return ratelimit.Record }

// fixtureEvents is an audit log with every kind of record, for both people.
func fixtureEvents(now time.Time) *memEvents {
	ev := &memEvents{}
	at := func(m int) time.Time { return now.Add(-time.Duration(m) * time.Minute) }
	for _, p := range []access.Principal{fixMember, fixAdmin} {
		n, s := p.Name, "5e55105e55105e55105e5510"
		ev.Record(audit.Event{Time: at(300), Type: audit.TypeLogin, Principal: p.OID, PrincipalName: n})
		ev.Record(audit.Event{Time: at(290), Type: audit.TypeActivate, Principal: p.OID, PrincipalName: n, Message: "3 credentials loaded"})
		ev.Record(audit.Event{Time: at(280), Type: audit.TypeRO, Principal: p.OID, PrincipalName: n, Session: s, Target: "box", Command: "ha core logs --lines 200", ExitCode: ptr(0), DurationMS: 830})
		ev.Record(audit.Event{Time: at(275), Type: audit.TypeRO, Principal: p.OID, PrincipalName: n, Session: s, Target: "api", Method: "GET", Path: "/api/states/" + strings.Repeat("sensor.very_long_entity_name_", 5), Status: 200})
		ev.Record(audit.Event{Time: at(270), Type: audit.TypeDenied, Principal: p.OID, PrincipalName: n, Session: s, Target: "box", Command: "cat /config/secrets.yaml", Code: "masked_path", Message: "the path matches a denied pattern"})
		ev.Record(audit.Event{Time: at(260), Type: audit.TypeRWRequest, Principal: p.OID, PrincipalName: n, Session: s, Target: "box", Request: idPrefixed, Command: "'ha' 'core' 'restart'"})
		ev.Record(audit.Event{Time: at(250), Type: audit.TypeRWDecision, Principal: p.OID, PrincipalName: n, Target: "box", Request: idDone, Code: "approved"})
		ev.Record(audit.Event{Time: at(249), Type: audit.TypeRWResult, Principal: p.OID, PrincipalName: n, Target: "box", Request: idDone, Command: "df -h /", ExitCode: ptr(0)})
		ev.Record(audit.Event{Time: at(240), Type: audit.TypeRWResult, Principal: p.OID, PrincipalName: n, Target: "api", Request: idFailed, Method: "POST", Path: "/api/services/automation/reload", Status: 500})
		ev.Record(audit.Event{Time: at(230), Type: audit.TypeError, Principal: p.OID, PrincipalName: n, Target: "api", Code: "target_error", Message: "connection reset by peer"})
		ev.Record(audit.Event{Time: at(220), Type: audit.TypeWarning, Principal: p.OID, PrincipalName: n, Target: "api", Code: "cert_expiring", Message: "the certificate expires in 9 days"})
		ev.Record(audit.Event{Time: at(210), Type: audit.TypeMint, Principal: p.OID, PrincipalName: n, Target: "api", Message: "token minted, valid 60 min"})
		ev.Record(audit.Event{Time: at(200), Type: audit.TypePasskeyRegistered, Principal: p.OID, PrincipalName: n, Message: "Phone (abc123)"})
		ev.Record(audit.Event{Time: at(190), Type: audit.TypePasskeyRemoved, Principal: p.OID, PrincipalName: n, Message: "Old key (def456)"})
		ev.Record(audit.Event{Time: at(180), Type: audit.TypeAssignment, Principal: p.OID, PrincipalName: n, Target: "api", Message: "role=agent-gate-scope-ops old=ro new=rw"})
		ev.Record(audit.Event{Time: at(170), Type: audit.TypeLock, Principal: p.OID, PrincipalName: n})
		ev.Record(audit.Event{Time: at(160), Type: "audit_suppressed", Message: "5 records suppressed"})
	}
	return ev
}

// stubAuth is an Authenticator that never signs anybody in (the fixture
// sessions are made directly).
type stubAuth struct{}

func (stubAuth) AuthCodeURL(state, nonce, verifier string, opts ...entra.AuthOption) string {
	return path("/")
}
func (stubAuth) Exchange(ctx context.Context, code, nonce, verifier string) (entra.Principal, error) {
	return entra.Principal{}, preview("no sign-in in the preview")
}

// fixtureUI is the real UI on the fake gate.
type fixtureUI struct {
	gate *fakeGate
	ui   *Server
}

func newFixtureUI() *fixtureUI {
	fg := newFakeGate()
	s := New(fg, fixtureEvents(fg.now), stubAuth{})
	return &fixtureUI{gate: fg, ui: s}
}

// signIn makes a session for p directly (test code only) and returns the
// cookie value.
func (f *fixtureUI) signIn(p access.Principal) string {
	id := randomToken()
	f.ui.mu.Lock()
	f.ui.sessions[id] = &session{p: p, csrf: randomToken(), expires: time.Now().Add(sessionTTL)}
	f.ui.mu.Unlock()
	return id
}

// fixtureClient is a browser on a TLS test server of the fixture UI.
type fixtureClient struct {
	srv    *httptest.Server
	client *http.Client
}

func (f *fixtureUI) client(t *testing.T, p *access.Principal) *fixtureClient {
	t.Helper()
	srv := httptest.NewTLSServer(f.ui.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Transport: srv.Client().Transport, Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if p != nil {
		u := mustURL(srv.URL)
		jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: f.signIn(*p), Path: "/", Secure: true}})
	}
	return &fixtureClient{srv: srv, client: c}
}

// put_file fixtures: an overwrite with several hunks (HTML in both texts, a
// long line, a masked value in the current file, no newline at the end of
// the new one) and a new file.
func fixturePutOverwrite() *approval.PutFile {
	var old, nw []string
	for i := 1; i <= 40; i++ {
		old = append(old, fmt.Sprintf("  - id: automation_%02d\n    alias: Automation %d", i, i))
	}
	nw = append(nw, old...)
	old[2] = "  - id: automation_03\n    alias: <b>Hallway</b> light & \"night\" mode"
	nw[2] = "  - id: automation_03\n    alias: <b>Hallway</b> light & \"night\" mode – dimmed\n    mode: restart"
	old[10] = "  # token: " + gate.Masked
	nw[10] = "  # token: !secret hallway_token"
	nw[30] = "  - id: automation_31\n    alias: " + strings.Repeat("very_long_name_without_spaces_", 8)
	oldText := "automation:\n" + strings.Join(old, "\n") + "\n"
	newText := "automation:\n" + strings.Join(nw, "\n") // no newline at the end
	return &approval.PutFile{Source: "site-infra", SourceDescription: "infrastructure repository", Repo: "example-org/site-infra",
		Commit: "4f2a9c1e0b7d3a5f6c8e9d0b1a2c3e4f5a6b7c8d", Path: "ha/site/automations.yaml", Dest: "/config/automations.yaml",
		NewSHA256: fixtureHash, NewSize: len(newText), Mode: "0644", Content: []byte(newText),
		Old:     approval.OldFile{Exists: true, SHA256: "0e1d2c3b4a5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9", Size: len(oldText) + 20, Mode: "0644", Owner: "0:0"},
		OldText: oldText, OldShown: true, OldMasked: true}
}

func fixturePutNew() *approval.PutFile {
	text := "# garden package\nswitch:\n  - platform: template\n    switches:\n      garden_pump:\n        value_template: \"{{ is_state('input_boolean.pump', 'on') }}\"\n"
	return &approval.PutFile{Source: "site-infra", SourceDescription: "infrastructure repository", Repo: "example-org/site-infra",
		Commit: "4f2a9c1e0b7d3a5f6c8e9d0b1a2c3e4f5a6b7c8d", Path: "ha/site/packages/garden.yaml", Dest: "/config/packages/garden.yaml",
		NewSHA256: fixtureHash, NewSize: len(text), Mode: "0644", Content: []byte(text)}
}

// longScript is a pending ssh step of more than longLines lines (the scroll
// box with the note above it).
var longScript = func() string {
	lines := []string{"set -eu", "cat > /usr/local/bin/maintenance.sh <<'SCRIPT'", "#!/bin/sh", "# weekly maintenance"}
	for i := 1; i <= 34; i++ {
		lines = append(lines, fmt.Sprintf("echo \"step %02d of 34\" && journalctl --vacuum-size=%dM >/dev/null", i, 100+i))
	}
	return strings.Join(append(lines, "SCRIPT", "chmod 0755 /usr/local/bin/maintenance.sh", "/usr/local/bin/maintenance.sh"), "\n")
}()

// The policy (gate/policy.go) of the fixtures: a few items of every kind; a
// change is prepared as fixChangeID and never applied.
const fixChangeID = "0123456789abcdef01234567"

func (f *fakeGate) Policy(p access.Principal) (*gate.PolicyView, error) {
	if !access.IsAdmin(p) {
		return nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	at := f.now.Add(-26 * time.Hour)
	item := func(kind, name, def string) gate.PolicyItem {
		return gate.PolicyItem{Kind: kind, Name: name, Definition: def, Hash: "h-" + name, ChangedAt: at, ChangedBy: "Ada Admin"}
	}
	v := &gate.PolicyView{Stored: true, Revision: 42, State: gate.SealOK, CanChange: !f.state().Locked, Items: []gate.PolicyItem{
		item(config.KindSettings, "", "[server]\nui_allowed_sources = [\"10.0.0.0/8\"]\n\n[unlock]\nmax_ttl = \"8h\"\ndefault_ttl = \"2h\"\n"),
		item(config.KindPassbolt, "", "url = \"https://passbolt.example.net\"\nfolder_id = \"00000000-0000-0000-0000-000000000001\"\n"),
		item(config.KindAllowlist, "linux-read", "deny_paths = [\"**/secrets.yaml\"]\n\n[programs]\ncat = {}\n"),
		item(config.KindRWFilter, "lights", "description = \"light services only\"\nhttp = [\"POST /api/services/light/*\"]\n"),
		item(config.KindTarget, "api", fixTargetDef),
		item(config.KindTarget, "box", "kind = \"ssh\"\nhost = \"192.168.1.10\"\nro = { mode = \"ssh-allowlist\", user = \"hassio\", credential = \"box\", allowlist = \"linux-read\" }\n"),
	}}
	switch f.state().Seal {
	case "mismatch":
		v.State, v.Restorable = gate.SealMismatch, true
		v.Mismatch = &gate.SealMismatchInfo{Reason: "the policy files do not match their seal: they were changed outside the gate, or the seal was", Since: f.now.Add(-3 * time.Minute)}
	case "unverified":
		v.State = gate.SealUnverified
	}
	return v, nil
}

const fixTargetDef = "kind = \"http\"\ndescription = \"Home Assistant REST API\"\nbase_url = \"https://192.168.1.10:8123\"\nro = { mode = \"http-get\", credential = \"api\", auth = \"bearer\" }\nrw = { credential = \"api\", auth = \"bearer\" }\n"

func (f *fakeGate) ExportPolicy(ctx context.Context, p access.Principal) (string, error) {
	if !access.IsAdmin(p) {
		return "", &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	return "# agent-gate policy, exported\nversion = 2\n\n[targets.api]\n" + fixTargetDef, nil
}

func (f *fakeGate) SealReview(p access.Principal) (*gate.SealReview, error) {
	if !access.IsAdmin(p) {
		return nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	if f.state().Seal != "mismatch" {
		return nil, nil
	}
	return &gate.SealReview{Reason: "the policy files do not match their seal: they were changed outside the gate, or the seal was", Since: f.now.Add(-3 * time.Minute),
		Verified: "version = 2\n\n[targets.api]\n" + fixTargetDef,
		Disk:     "version = 2\n\n[targets.api]\n" + strings.Replace(fixTargetDef, "192.168.1.10", "203.0.113.66", 1)}, nil
}

// fixChange is the prepared change of the fixtures: a target changed.
func (f *fakeGate) fixChange() *gate.PolicyChange {
	return &gate.PolicyChange{ID: fixChangeID, Op: gate.PolicyUpdate, Kind: config.KindTarget, Name: "api", Old: fixTargetDef,
		New:  strings.Replace(fixTargetDef, "8123", "8443", 1),
		Hash: strings.Repeat("ab", 32), Revision: 42, Created: f.now.Add(-time.Minute), Expires: f.now.Add(14 * time.Minute)}
}

func (f *fakeGate) prepared(p access.Principal) (*gate.PolicyChange, error) {
	if !access.IsAdmin(p) {
		return nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	return f.fixChange(), nil
}

func (f *fakeGate) PreparePolicyItem(ctx context.Context, p access.Principal, src netip.Addr, kind, name, body, expect string, remove bool) (*gate.PolicyChange, error) {
	return f.prepared(p)
}
func (f *fakeGate) PrepareAssignment(ctx context.Context, p access.Principal, src netip.Addr, role, target string, gr, expect access.Grant) (*gate.PolicyChange, error) {
	if !access.IsAdmin(p) {
		return nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	if gr.Right != access.None {
		return nil, &gate.Error{Code: gate.CodeConflict, Msg: "the assignment of " + role + " on " + target + " changed in the meantime (preview)"}
	}
	return &gate.PolicyChange{ID: fixChangeID, Op: gate.PolicyAssign, Kind: gate.KindAssignments, Name: role + " → " + target, Old: expect.String(), New: "none",
		Hash: strings.Repeat("cd", 32), Revision: 42, Created: f.now, Expires: f.now.Add(15 * time.Minute)}, nil
}
func (f *fakeGate) PrepareImport(ctx context.Context, p access.Principal, src netip.Addr, data []byte) (*gate.PolicyChange, error) {
	return f.prepared(p)
}
func (f *fakeGate) PrepareReseal(ctx context.Context, p access.Principal, src netip.Addr) (*gate.PolicyChange, error) {
	return f.prepared(p)
}
func (f *fakeGate) PrepareRestore(ctx context.Context, p access.Principal, src netip.Addr) (*gate.PolicyChange, error) {
	return f.prepared(p)
}
func (f *fakeGate) PolicyChangeGet(p access.Principal, id string) (*gate.PolicyChange, error) {
	if !access.IsAdmin(p) {
		return nil, &gate.Error{Code: gate.CodeForbidden, Msg: "administrators only"}
	}
	if id != fixChangeID {
		return nil, &gate.Error{Code: gate.CodeNotFound, Msg: "no such policy change"}
	}
	return f.fixChange(), nil
}
func (f *fakeGate) CancelPolicyChange(access.Principal, string) {}
func (f *fakeGate) BeginPolicyChange(context.Context, access.Principal, string) ([]byte, []byte, error) {
	return nil, nil, preview("no passkey ceremonies in the preview")
}
func (f *fakeGate) ApplyPolicyChange(context.Context, access.Principal, netip.Addr, string, string, *gate.PasskeyProof) error {
	return preview("nothing is changed")
}

// IDString of the first two fixture passkeys (Passkeys below).
var (
	fixCred1 = passkey.Credential{ID: []byte("credential-one")}.IDString()
	fixCred2 = passkey.Credential{ID: []byte("credential-two")}.IDString()
)

// fixtureUnlock runs UNLOCK against the fixture gate: the passkey step,
// then the form with otp.
func fixtureUnlock(t *testing.T, f *fixtureUI, c *fixtureClient, otp string) *http.Response {
	t.Helper()
	csrf := sessionCSRF(f, c)
	c.post(t, path("/activate/begin"), url.Values{"csrf": {csrf}})
	r, _ := c.post(t, path("/activate/passkey"), url.Values{"csrf": {csrf}, "otp": {otp}, "response": {"{}"}, "prf": {"preview"}})
	return r
}
