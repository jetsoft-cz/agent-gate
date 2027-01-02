package gate

// Policy in the state directory, changed in the UI (0006 §6, I4′).
//
// > I4′ Policy – what a target is, how its read is guaranteed, where a
// > credential may go, who gets what – changes only by an administrator's
// > passkey gesture bound to that exact change. A UI session alone, an MCP
// > token, or write access to the stored files cannot change it.
//
// The policy is the items of config.Items (settings, the Passbolt
// connection, allowlists, rw filters, targets, sources – each the TOML body
// of one table, validated together by config.WithItems) in policy.json, and
// the role → target assignments in assignments.json. The bootstrap (URL,
// Entra, listen, directories) is not policy and comes from the environment.
//
// What a change needs, checked by the gate on apply (the UI only renders):
//
//   - the administrator role (agent-gate-admin) – a denied record otherwise;
//   - a live activation of that administrator: the store key S was opened by
//     their passkey, and the gate holds the policy seal key derived from it
//     (seal.go) only while somebody is activated;
//   - a user-verified passkey assertion bound to "policy:<change id>" and the
//     hash of the complete proposed policy – the mechanism of write
//     approvals; a browser-driving agent can prepare a change, not confirm it;
//   - the policy revision it was prepared against (conflict otherwise), a
//     valid policy as a whole, no removal of something still referenced, no
//     ui_allowed_sources that would exclude the administrator's own address.
//
// A change writes the new policy and its seal (seal.go: journal, files,
// seal), then puts it into effect at once – no restart, no activation is
// lost: pending writes on every target whose definition (or what it relies
// on: its allowlist, sources, rw filters) changed are rejected and the
// target's revision goes up, so an approved write never runs a step against
// another definition (rw.go). One audit record of type "policy" names the
// administrator, the item and old → new.
//
// The seal is verified at every unlock, inside the activation, before the
// activation takes effect (verifyPolicy). On a mismatch the gate does not act
// on the policy for agents: every target call answers "unavailable" with a
// neutral message, one error/policy_seal record is written, and the UI shows
// a banner. An activated administrator then reviews the policy found on disk
// (against the last verified one, if the gate still has it) and either
// re-seals it, restores the last verified policy, or imports one – each a
// change like any other, with the passkey gesture, audited.
//
// While nobody is activated the seal cannot be verified. Nothing is served
// to agents then (no activation), but a few settings act before any unlock:
// the source restrictions of the UI and MCP and audit forwarding (SourceLimits,
// OnPolicy). They are honoured unverified until the next unlock; a failed
// verification reverts them to the safe default: the UI open to any source
// (an administrator must be able to reach it to repair; Entra and the passkey
// still guard it), MCP refused by the gate, no forwarding.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

const (
	policyDocVersion = 1
	// policyChangeTTL is how long a prepared change waits for its passkey.
	policyChangeTTL = 15 * time.Minute
	// maxPolicyChanges bounds prepared changes per person (the oldest goes).
	maxPolicyChanges = 10
	// maxPolicyAuditText bounds the message of a "policy" record.
	maxPolicyAuditText = 2*config.MaxTargetText + 256
)

// Operations of a policy change.
const (
	PolicyCreate  = "create"
	PolicyUpdate  = "update"
	PolicyDelete  = "delete"
	PolicyAssign  = "assign"
	PolicyImport  = "import"
	PolicyReseal  = "reseal"
	PolicyRestore = "restore"
)

// KindAssignments names assignment changes (beside the config.Kind* items).
const KindAssignments = "assignments"

// SealState is the state of the policy's seal.
type SealState string

const (
	// SealUnverified: loaded at start, not verified yet (nobody has unlocked).
	SealUnverified SealState = "unverified"
	// SealOK: verified at the last unlock, or written by the gate since.
	SealOK SealState = "ok"
	// SealMismatch: the files do not match their seal.
	SealMismatch SealState = "mismatch"
	// SealNone: this gate keeps no policy in its state directory (a gate
	// built from a complete configuration – tests).
	SealNone SealState = "none"
)

type policyEntry struct {
	Definition   string    `json:"definition"`
	ChangedAt    time.Time `json:"changed_at"`
	ChangedBy    string    `json:"changed_by,omitempty"`
	ChangedByOID string    `json:"changed_by_oid,omitempty"`
}

// policyDoc is policy.json.
type policyDoc struct {
	Version int                               `json:"version"`
	Items   map[string]map[string]policyEntry `json:"items"`
}

func newPolicyDoc() *policyDoc {
	return &policyDoc{Version: policyDocVersion, Items: map[string]map[string]policyEntry{}}
}

func (d *policyDoc) items() config.Items {
	it := config.Items{}
	for k, m := range d.Items {
		for n, e := range m {
			it.Set(k, n, e.Definition)
		}
	}
	return it
}

func (d *policyDoc) clone() *policyDoc {
	n := newPolicyDoc()
	for k, m := range d.Items {
		n.Items[k] = map[string]policyEntry{}
		for name, e := range m {
			n.Items[k][name] = e
		}
	}
	return n
}

func (d *policyDoc) encode() []byte {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		panic(err) // strings and times only
	}
	return append(b, '\n')
}

func parsePolicyDoc(b []byte) (*policyDoc, error) {
	d := newPolicyDoc()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(d); err != nil {
		return nil, fmt.Errorf("%s does not parse: %v", PolicyFileName, err)
	}
	if d.Version != policyDocVersion {
		return nil, fmt.Errorf("%s: version %d is not supported (want %d)", PolicyFileName, d.Version, policyDocVersion)
	}
	if d.Items == nil {
		d.Items = map[string]map[string]policyEntry{}
	}
	for k, m := range d.Items {
		if !config.ValidKind(k) {
			return nil, fmt.Errorf("%s: unknown kind %q", PolicyFileName, k)
		}
		for n := range m {
			if !config.ValidItemName(k, n) {
				return nil, fmt.Errorf("%s: invalid name %q of %s", PolicyFileName, n, k)
			}
		}
	}
	return d, nil
}

// parseFiles reads the policy and the assignments from their file bytes.
func parseFiles(files policyFiles) (*policyDoc, *access.Assignments, error) {
	doc := newPolicyDoc()
	if b, ok := files[PolicyFileName]; ok {
		d, err := parsePolicyDoc(b)
		if err != nil {
			return nil, nil, err
		}
		doc = d
	}
	a := &access.Assignments{}
	if b, ok := files[access.FileName]; ok {
		x, err := access.Parse(b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %v", access.FileName, err)
		}
		a = x
	}
	return doc, a, nil
}

func encodeFiles(doc *policyDoc, a *access.Assignments) policyFiles {
	return policyFiles{PolicyFileName: doc.encode(), access.FileName: a.Encode()}
}

// policyState is the gate's policy.
type policyState struct {
	mu   sync.Mutex // serializes changes, verification and the fields below
	dir  string     // "" until LoadPolicy: no stored policy (SealNone)
	boot *config.Config
	doc  *policyDoc
	// files are the bytes of doc and the assignments as last read or written.
	files    policyFiles
	rev      uint64
	state    SealState
	verified bool // doc is a verified (or written) state – restorable
	mismatch *SealMismatchInfo
	reported bool   // the current mismatch was audited
	problem  string // the policy in effect does not validate: an empty one is served
	pending  map[string]*PolicyChange

	keyMu sync.Mutex // the seal key only (taken under the vault's lock)
	key   []byte
}

// SealMismatchInfo describes a failed verification.
type SealMismatchInfo struct {
	Reason string
	Since  time.Time
	disk   policyFiles
}

// OnPolicy, if set, is called (not under any of the gate's locks that a
// caller could hold) after the policy in effect changed: at load, after a
// change, after a verification. Serve uses it for what the gate does not
// own – audit forwarding. cfg is the configuration in effect; sealOK says
// whether it may be trusted: false while it is unverified or the seal does
// not match (then forwarding stays off if the seal does not match).
type PolicyHook func(cfg *config.Config, state SealState)

// SetPolicyHook sets the hook (call before LoadPolicy).
func (g *Gate) SetPolicyHook(f PolicyHook) { g.policyHook = f }

// LoadPolicy makes the gate keep its policy in dir (the state directory):
// policy.json and assignments.json are read – unverified, since nobody is
// activated at start – and put into effect; the gate's base configuration
// provides the bootstrap only (its policy, if any, is not used). The
// decider's store must be a memory store (access.NewMemory). A policy that
// does not parse or validate is reported (PolicyView) and an empty policy is
// served; an unreadable directory is an error.
func (g *Gate) LoadPolicy(dir string) error {
	if !g.access.Store().Memory() {
		return errors.New("gate: LoadPolicy needs a memory assignments store (access.NewMemory)")
	}
	boot, err := g.base.Bootstrap()
	if err != nil {
		return err
	}
	files, err := readPolicyFiles(dir)
	if err != nil {
		return err
	}
	s := &g.pol
	s.mu.Lock()
	s.dir, s.boot, s.files, s.state = dir, boot, files, SealUnverified
	if seal, err := readSeal(dir); err == nil && seal != nil {
		s.rev = seal.Revision
	}
	doc, a, perr := parseFiles(files)
	if perr != nil {
		doc, a = newPolicyDoc(), &access.Assignments{}
	}
	s.doc = doc
	cfg := g.applyLocked(a)
	if perr != nil {
		s.problem = perr.Error()
	}
	s.mu.Unlock()
	g.firePolicy(cfg, SealUnverified)
	return nil
}

// applyLocked builds the configuration in effect from the bootstrap and
// s.doc, and swaps it in with the assignments a. Hold s.mu.
func (g *Gate) applyLocked(a *access.Assignments) *config.Config {
	s := &g.pol
	cfg, err := s.boot.WithItems(s.doc.items())
	s.problem = ""
	if err != nil {
		s.problem = clipText(err.Error(), maxAuditText)
		cfg = s.boot
	}
	g.installConfig(cfg)
	g.access.Store().Replace(a)
	// rights may have gone with the change (a person's rw on a target):
	// tokens minted under the old policy go, whoever still may is served a
	// new one
	g.mint.Wipe()
	return cfg
}

// installConfig puts cfg into effect: the decider's catalogues, the minters
// and the Passbolt source follow it.
func (g *Gate) installConfig(cfg *config.Config) {
	g.cfg.Store(cfg)
	g.access.SetTargets(cfg.AccessTargets())
	g.access.SetFilters(cfg.AccessFilters())
	g.hub.SetRunners(cfg.Runners)
	m, _ := buildMinters(cfg, g.mintHC) // a failing access has no minter (target_error)
	g.mintMu.Lock()
	g.minters = m
	g.mintMu.Unlock()
	if g.lv != nil && g.pol.dir != "" {
		var pb *vault.Passbolt
		if cfg.PassboltEnabled() {
			pb = &vault.Passbolt{URL: cfg.Passbolt.URL, FolderID: cfg.Passbolt.FolderID, HTTPClient: g.passboltHC}
		}
		g.lv.setPassbolt(pb)
	}
}

func (g *Gate) firePolicy(cfg *config.Config, st SealState) {
	if g.policyHook != nil {
		g.policyHook(cfg, st)
	}
}

// sealState returns the state of the seal.
func (g *Gate) sealState() SealState {
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		return SealNone
	}
	return s.state
}

// errPolicyUnusable is the answer to every agent call while the policy's
// seal does not match: neutral, without detail (the audit log and the UI
// have it).
func errPolicyUnusable() *Error {
	return errf(CodeUnavailable, "agent-gate cannot serve requests at the moment; tell the user – an administrator has to look at the gate (retrying will not help until then)")
}

// policyRefusal is the refusal of agent use while the seal does not match.
func (g *Gate) policyRefusal() error {
	if g.sealState() == SealMismatch {
		return errPolicyUnusable()
	}
	return nil
}

// SourceLimits returns the source restrictions in effect for MCP and the UI
// (the router asks on every request). They are honoured unverified while
// nobody has unlocked since the start. While the seal does not match, the
// verified ones stay if this process verified the policy before; if it
// never did, the UI is open to any source (an administrator must reach it
// to repair; Entra and the passkey still guard it – the policy_seal audit
// record says so) and MCP is refused by the gate anyway.
func (g *Gate) SourceLimits() (mcp, ui []netip.Prefix) {
	cfg := g.conf()
	s := &g.pol
	s.mu.Lock()
	open := s.dir != "" && s.state == SealMismatch && !s.verified
	s.mu.Unlock()
	if open {
		return cfg.MCPAllowedSources(), nil
	}
	return cfg.MCPAllowedSources(), cfg.UIAllowedSources()
}

// ── the seal key ────────────────────────────────────────────────────────────

func (s *policyState) setKey(k []byte) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	vault.Wipe(s.key)
	s.key = k
}

// dropKey wipes the seal key (the last activation ended). Called under the
// vault's lock: it takes only keyMu.
func (s *policyState) dropKey() {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	vault.Wipe(s.key)
	s.key = nil
}

// withKey runs f with a copy of the seal key (nil if the store is not open).
func (s *policyState) withKey(f func(key []byte) error) error {
	s.keyMu.Lock()
	k := bytes.Clone(s.key)
	s.keyMu.Unlock()
	defer vault.Wipe(k)
	return f(k)
}

// ── verification ────────────────────────────────────────────────────────────

// verifyPolicy verifies the stored policy with key (the seal key of the
// store just opened) – at an unlock, before the activation takes effect. A
// journal that verifies is completed first (seal.go). On success the
// verified policy is put into effect (it is what was loaded, unless the
// files changed since); on a mismatch the gate refuses agents until an
// administrator repairs it. It reports whether the policy may be used.
func (g *Gate) verifyPolicy(ctx context.Context, key []byte) bool {
	s := &g.pol
	// defMu before pol.mu, the order of every other path (an agent's call
	// holds defMu and asks the seal's state under pol.mu; applyPolicyChange
	// takes both in this order). The other order deadlocks the gate.
	g.defMu.Lock()
	defer g.defMu.Unlock()
	s.mu.Lock()
	if s.dir == "" {
		s.mu.Unlock()
		return true
	}
	var notes []string
	j, jfiles, jerr := readJournal(s.dir)
	switch {
	case jerr != nil:
		notes = append(notes, "a journal of an interrupted change does not parse and was not used: "+jerr.Error())
	case j != nil && s.verified && j.Revision < s.rev:
		// a valid journal of an older revision is a replay: never written
		notes = append(notes, fmt.Sprintf("a journal of an older revision (%d) than the one in effect (%d) was not used", j.Revision, s.rev))
	case j != nil && verifySeal(key, &sealDoc{Version: sealVersion, Revision: j.Revision, MAC: j.MAC}, jfiles):
		if err := completeJournal(s.dir, j.Revision, j.MAC, jfiles); err != nil {
			notes = append(notes, "completing an interrupted change failed: "+err.Error())
		}
	case j != nil:
		notes = append(notes, "a journal of an interrupted change does not match its seal and was not used")
	}
	files, ferr := readPolicyFiles(s.dir)
	seal, serr := readSeal(s.dir)
	reason := ""
	switch {
	case ferr != nil:
		reason = "the policy files cannot be read: " + ferr.Error()
	case serr != nil:
		reason = serr.Error()
	case seal == nil:
		reason = "the policy has no seal (" + SealFileName + " is missing)"
	case !verifySeal(key, seal, files):
		reason = "the policy files do not match their seal: they were changed outside the gate, or the seal was"
	case s.verified && seal.Revision < s.rev:
		reason = fmt.Sprintf("the policy on disk is an older sealed revision (%d) than the one in effect (%d): it was rolled back outside the gate", seal.Revision, s.rev)
	}
	if reason != "" {
		if len(notes) > 0 {
			reason += "; " + strings.Join(notes, "; ")
		}
		first := s.state != SealMismatch
		s.state = SealMismatch
		if first || s.mismatch == nil {
			s.mismatch = &SealMismatchInfo{Reason: reason, Since: g.now(), disk: files.clone()}
		} else {
			s.mismatch.Reason, s.mismatch.disk = reason, files.clone()
		}
		report := !s.reported
		s.reported = true
		// The configuration in effect is a verified one if this process
		// ever verified (or wrote) the policy: then its source restrictions
		// and its audit forwarding stay. Only an unverified one – what the
		// files said at start – is let go (UI open to every source,
		// forwarding off), so that changing the files cannot keep an
		// administrator out or steer the forwarding.
		verified := s.verified
		cfg := g.conf()
		s.mu.Unlock()
		if report && g.Audit != nil {
			effect := "the source restrictions and audit forwarding of the policy verified earlier stay in effect"
			if !verified {
				effect = "the UI source restriction (read unverified at start) is lifted and audit forwarding is stopped"
			}
			g.Audit.Record(clipEvent(audit.Event{Type: audit.TypeError, Code: "policy_seal", Message: "the stored policy does not verify: " + reason +
				" – agents are refused until an administrator re-seals, restores or imports the policy; " + effect}))
		}
		if !verified {
			g.firePolicy(cfg, SealMismatch)
		}
		return false
	}
	changed := !files.equal(s.files) || !s.verified
	if changed {
		doc, a, perr := parseFiles(files)
		if perr != nil {
			doc, a = newPolicyDoc(), &access.Assignments{}
		}
		old := g.conf()
		s.doc, s.files = doc, files
		g.applyLocked(a)
		if perr != nil {
			s.problem = perr.Error()
		}
		g.definitionsChangedLocked(ctx, access.Principal{}, old, g.conf())
	}
	s.rev, s.state, s.verified, s.mismatch, s.reported = seal.Revision, SealOK, true, nil, false
	if len(notes) > 0 && g.Audit != nil {
		g.Audit.Record(clipEvent(audit.Event{Type: audit.TypeWarning, Code: "policy_journal", Message: strings.Join(notes, "; ")}))
	}
	cfg := g.conf()
	s.mu.Unlock()
	g.firePolicy(cfg, SealOK)
	return true
}

// sealNewStore seals the empty policy with the key of a store just created
// (0006: before the store exists the policy is empty and unsealed). Files
// found in the directory are left as they are and not sealed: they were
// written by somebody else, and the first unlock reports them as a
// mismatch.
func (g *Gate) sealNewStore(key []byte) error {
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		return nil
	}
	mac := hex.EncodeToString(sealMAC(key, 0, policyFiles{}))
	b, _ := json.MarshalIndent(sealDoc{Version: sealVersion, Revision: 0, MAC: mac}, "", "  ")
	return writeFileAtomic(s.dir+"/"+SealFileName, append(b, '\n'))
}

// ── definitions and the writes that depend on them ──────────────────────────

// targetPrints returns, per target of cfg, a hash of its definition and of
// everything a write on it relies on: its ro allowlist, the sources of its
// put section, and – for a target with rw – every rw filter with its
// allowlist (an assignment may name any of them).
func targetPrints(cfg *config.Config) map[string]string {
	out := map[string]string{}
	for name, t := range cfg.Targets {
		h := sha256.New()
		enc := json.NewEncoder(h)
		enc.Encode(t)
		if t.RO != nil && t.RO.Allowlist != "" {
			enc.Encode(cfg.Allowlists[t.RO.Allowlist])
		}
		if t.Put != nil {
			for _, src := range t.Put.Sources {
				enc.Encode(cfg.Sources[src])
			}
		}
		if t.RW != nil {
			for _, f := range sortedKeys(cfg.RWFilters) {
				fc := cfg.RWFilters[f]
				enc.Encode(f)
				enc.Encode(fc)
				if fc.SSHAllowlist != "" {
					enc.Encode(cfg.Allowlists[fc.SSHAllowlist])
				}
			}
		}
		out[name] = hex.EncodeToString(h.Sum(nil))
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// definitionsChangedLocked rejects the pending writes on every target whose
// definition differs between old and next and bumps its revision. Hold defMu
// for writing.
func (g *Gate) definitionsChangedLocked(ctx context.Context, p access.Principal, old, next *config.Config) []string {
	a, b := targetPrints(old), targetPrints(next)
	var changed []string
	for name := range a {
		if a[name] != b[name] {
			changed = append(changed, name)
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	for _, name := range changed {
		g.rejectPendingOn(ctx, p, name)
		g.bumpRevisionLocked(name)
	}
	g.dropStalePairs(changed, next)
	return changed
}

// revisionsLocked returns the revisions of the named targets' definitions
// (0: never changed while running). Hold defMu.
func (g *Gate) revisionsLocked(names []string) map[string]uint64 {
	revs := make(map[string]uint64, len(names))
	for _, n := range names {
		revs[n] = g.targetRev[n]
	}
	return revs
}

// sameRevisionsLocked reports an error if a definition of revs has changed
// since. Hold defMu.
func (g *Gate) sameRevisionsLocked(revs map[string]uint64) error {
	for n, rev := range revs {
		if g.targetRev[n] != rev {
			return errf(CodeConflict, "the definition of target %q was changed after approval – submit the write again", n)
		}
	}
	return nil
}

// bumpRevisionLocked notes a change of target's definition. Hold defMu for
// writing.
func (g *Gate) bumpRevisionLocked(target string) {
	if g.targetRev == nil {
		g.targetRev = map[string]uint64{}
	}
	g.revSeq++
	g.targetRev[target] = g.revSeq
}

// rejectPendingOn rejects the pending write requests on target: they were
// submitted for its previous definition.
func (g *Gate) rejectPendingOn(ctx context.Context, p access.Principal, target string) {
	for _, r := range g.Queue.ListAll() {
		if r.State != approval.Pending || !slices.Contains(r.Targets(), target) {
			continue
		}
		if _, err := g.Queue.Reject(r.ID, approval.Person{OID: p.OID, Name: p.Name}, true, "the target's definition was changed – submit the write again"); err == nil {
			g.record(ctx, p, audit.Event{Type: audit.TypeRWDecision, Code: "rejected", Target: target, Request: r.ID, Hash: r.Hash, Requester: r.Requester,
				Message: "rejected automatically: the target's definition was changed"})
		}
	}
}

// ── views ───────────────────────────────────────────────────────────────────

// PolicyItem is one stored item, for the settings pages.
type PolicyItem struct {
	Kind, Name string
	Definition string // the TOML body as stored
	Hash       string // of Definition: the editor's expect
	ChangedAt  time.Time
	ChangedBy  string
}

// PolicyView is the administrators' view of the policy.
type PolicyView struct {
	Stored   bool // the gate keeps its policy in the state directory
	Revision uint64
	State    SealState
	Mismatch *SealMismatchInfo
	// Problem: the stored policy does not validate; an empty policy is
	// served until it is fixed.
	Problem string
	// CanChange: the viewer is activated and the store is open – a change
	// can be confirmed with the passkey now.
	CanChange bool
	// Restorable: a mismatch can be repaired by restoring the last verified
	// policy (the gate has it in memory).
	Restorable bool
	Items      []PolicyItem
}

// Item returns the stored item (nil if there is none).
func (v *PolicyView) Item(kind, name string) *PolicyItem {
	for i := range v.Items {
		if v.Items[i].Kind == kind && v.Items[i].Name == name {
			return &v.Items[i]
		}
	}
	return nil
}

func (g *Gate) adminOnly(ctx context.Context, p access.Principal, op, target string) error {
	if !access.IsAdmin(p) {
		g.denied(ctx, p, op, target, "", CodeForbidden)
		return errf(CodeForbidden, "administrators only")
	}
	return nil
}

// Policy returns the policy view (administrators only).
func (g *Gate) Policy(p access.Principal) (*PolicyView, error) {
	if err := g.adminOnly(context.Background(), p, "policy", ""); err != nil {
		return nil, err
	}
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	v := &PolicyView{Stored: s.dir != "", State: SealNone}
	if s.dir == "" {
		return v, nil
	}
	v.Revision, v.State, v.Problem = s.rev, s.state, s.problem
	if s.mismatch != nil {
		m := *s.mismatch
		v.Mismatch = &m
	}
	v.Restorable = s.state == SealMismatch && s.verified
	v.CanChange = g.storeOpenFor(p)
	for _, kind := range config.Kinds {
		for _, name := range sortedKeys(s.doc.Items[kind]) {
			e := s.doc.Items[kind][name]
			v.Items = append(v.Items, PolicyItem{Kind: kind, Name: name, Definition: e.Definition, Hash: defHash(e.Definition),
				ChangedAt: e.ChangedAt, ChangedBy: e.ChangedBy})
		}
	}
	return v, nil
}

// storeOpenFor reports whether p is activated and the seal key is held.
func (g *Gate) storeOpenFor(p access.Principal) bool {
	if active, _, _ := g.vault.Status(p.OID); !active {
		return false
	}
	s := &g.pol
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return s.key != nil
}

// ExportPolicy returns the policy in effect as TOML (administrators only):
// what an import reads back. It holds no secret by construction.
func (g *Gate) ExportPolicy(ctx context.Context, p access.Principal) (string, error) {
	if err := g.adminOnly(ctx, p, "policy_export", ""); err != nil {
		return "", err
	}
	return config.ExportTOML(g.conf(), g.access.Store().Assignments().Map())
}

// SealReview is what an administrator reviews after a mismatch.
type SealReview struct {
	Reason string
	Since  time.Time
	// Disk is the policy found on disk as TOML (empty with DiskError).
	Disk      string
	DiskError string
	// Verified is the last verified policy as TOML ("" if the gate has none
	// since its start).
	Verified string
}

// SealReview returns the review of a mismatch (administrators only; nil
// when the seal matches).
func (g *Gate) SealReview(p access.Principal) (*SealReview, error) {
	if err := g.adminOnly(context.Background(), p, "policy_seal_review", ""); err != nil {
		return nil, err
	}
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != SealMismatch || s.mismatch == nil {
		return nil, nil
	}
	r := &SealReview{Reason: s.mismatch.Reason, Since: s.mismatch.Since}
	if cfg, a, err := g.filesConfigLocked(s.mismatch.disk); err != nil {
		r.DiskError = err.Error()
	} else if txt, err := config.ExportTOML(cfg, a.Map()); err == nil {
		r.Disk = txt
	}
	if s.verified {
		r.Verified, _ = config.ExportTOML(g.conf(), g.access.Store().Assignments().Map())
	}
	return r, nil
}

// filesConfigLocked is the configuration files would put into effect.
func (g *Gate) filesConfigLocked(files policyFiles) (*config.Config, *access.Assignments, error) {
	doc, a, err := parseFiles(files)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := g.pol.boot.WithItems(doc.items())
	if err != nil {
		return nil, nil, err
	}
	return cfg, a, nil
}

// ── changes ─────────────────────────────────────────────────────────────────

// PolicyChange is a prepared change of the policy, waiting for the
// administrator's passkey.
type PolicyChange struct {
	ID   string
	Op   string // PolicyCreate … PolicyRestore
	Kind string // a config.Kind*, KindAssignments, or "" (import, reseal, restore)
	Name string // the item's name, "<role> → <target>" for an assignment
	// Old and New are what the review shows (TOML; for an assignment the
	// grant; for import, reseal and restore the whole policy as exported).
	Old, New string
	// Notes are said on the review page (ignored parts of an import, rights
	// a new target gets at once, …); Summary lists an import's effect.
	Notes   []string
	Summary []string
	Hash    string // what the passkey confirms
	// Revision is the policy revision the change was prepared against.
	Revision uint64
	Created  time.Time
	Expires  time.Time

	oid     string
	doc     *policyDoc          // the proposed items (with their change marks)
	assign  *access.Assignments // the proposed assignments
	disk    policyFiles         // reseal: the files adopted
	changed []string            // item labels changed (audit)
}

func defHash(def string) string {
	if def == "" {
		return ""
	}
	h := sha256.Sum256([]byte(def))
	return hex.EncodeToString(h[:])
}

// changeHash binds a change: the operation, what it names, the revision it
// builds on and the complete proposed policy (every item body, the
// assignments; for a re-seal the exact files adopted).
func changeHash(c *PolicyChange) string {
	h := sha256.New()
	field := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	field("agent-gate policy change v1")
	field(c.Op)
	field(c.Kind)
	field(c.Name)
	field(fmt.Sprint(c.Revision))
	if c.disk != nil {
		field(contentHash(c.disk))
	} else {
		it := c.doc.items()
		for _, kind := range config.Kinds {
			for _, name := range it.Names(kind) {
				field(kind)
				field(name)
				field(it[kind][name])
			}
		}
		field(string(c.assign.Encode()))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func errNotStored() *Error {
	return errf(CodeUnavailable, "this gate keeps no policy in its state directory")
}

func errNeedActivation() *Error {
	return errf(CodeLocked, "changing the policy needs your own activation – unlock with your passkey first (the secret store must be open to seal the change)")
}

// prepareCommon checks what every prepared change needs; hold s.mu.
func (g *Gate) prepareCommonLocked(p access.Principal, op string) error {
	s := &g.pol
	if s.dir == "" {
		return errNotStored()
	}
	if active, _, _ := g.vault.Status(p.OID); !active {
		return errNeedActivation()
	}
	if s.state == SealMismatch && op != PolicyImport && op != PolicyReseal && op != PolicyRestore {
		return errf(CodeConflict, "the stored policy does not match its seal – re-seal it, restore the last verified policy or import one first (Settings → Policy seal)")
	}
	return nil
}

// checkNextLocked validates a proposed policy against the bootstrap and the
// rails: the whole policy must be valid, every assignment must name a known
// rw filter only where it applies, and the UI's source restriction must
// admit src (the administrator's own address). It returns the
// configuration it would put into effect.
func (g *Gate) checkNextLocked(doc *policyDoc, src netip.Addr) (*config.Config, error) {
	cfg, err := g.pol.boot.WithItems(doc.items())
	if err != nil {
		return nil, errf(CodeBadRequest, "the policy would not be valid: %s", clipText(err.Error(), maxAuditText))
	}
	if ui := cfg.UIAllowedSources(); len(ui) > 0 {
		ok := false
		for _, pfx := range ui {
			if src.IsValid() && pfx.Contains(src.Unmap()) {
				ok = true
				break
			}
		}
		if !ok {
			shown := "unknown"
			if src.IsValid() {
				shown = src.String()
			}
			return nil, errf(CodeBadRequest, "server.ui_allowed_sources would not admit your own address (%s): you would lock yourself out – nothing was changed", shown)
		}
	}
	return cfg, nil
}

// references lists what refers to the item kind/name in cfg and the
// assignments a (empty: it may be removed).
func references(cfg *config.Config, a *access.Assignments, kind, name string) []string {
	var out []string
	switch kind {
	case config.KindAllowlist:
		for _, t := range sortedKeys(cfg.Targets) {
			if ro := cfg.Targets[t].RO; ro != nil && ro.Allowlist == name {
				out = append(out, "target "+t+" (ro.allowlist)")
			}
		}
		for _, f := range sortedKeys(cfg.RWFilters) {
			if cfg.RWFilters[f].SSHAllowlist == name {
				out = append(out, "rw filter "+f+" (ssh_allowlist)")
			}
		}
	case config.KindRWFilter:
		for _, e := range a.Entries() {
			if e.Filter == name {
				out = append(out, "assignment "+e.Role+" → "+e.Target)
			}
		}
	case config.KindSource:
		for _, t := range sortedKeys(cfg.Targets) {
			if pt := cfg.Targets[t].Put; pt != nil && slices.Contains(pt.Sources, name) {
				out = append(out, "target "+t+" (put.sources)")
			}
		}
	case config.KindRunner:
		out = append(out, runnerUsers(cfg, name)...)
	case config.KindTarget:
		for _, src := range sortedKeys(cfg.Sources) {
			if cfg.Sources[src].Target == name {
				out = append(out, "source "+src+" (target)")
			}
		}
		for _, e := range a.Entries() {
			if e.Target == name {
				out = append(out, "assignment "+e.Role+" → "+e.Target)
			}
		}
	}
	return out
}

// keepLocked stores c as p's prepared change.
func (g *Gate) keepLocked(p access.Principal, c *PolicyChange) *PolicyChange {
	s := &g.pol
	c.oid = p.OID
	c.Revision = s.rev
	c.Hash = changeHash(c)
	c.ID = randomHex(12)
	c.Created = g.now()
	c.Expires = c.Created.Add(policyChangeTTL)
	g.prunePendingLocked()
	if s.pending == nil {
		s.pending = map[string]*PolicyChange{}
	}
	var mine []*PolicyChange
	for _, x := range s.pending {
		if x.oid == p.OID {
			mine = append(mine, x)
		}
	}
	if len(mine) >= maxPolicyChanges {
		slices.SortFunc(mine, func(a, b *PolicyChange) int { return a.Created.Compare(b.Created) })
		delete(s.pending, mine[0].ID)
	}
	s.pending[c.ID] = c
	cp := *c
	return &cp
}

func (g *Gate) prunePendingLocked() {
	now := g.now()
	for id, c := range g.pol.pending {
		if !now.Before(c.Expires) {
			delete(g.pol.pending, id)
		}
	}
}

// PreparePolicyItem checks a new body (or the removal) of one item and keeps
// it as a change waiting for the administrator's passkey
// (ApplyPolicyChange). expect is the hash of the body the editor showed (""
// when it showed none – a new item). src is the administrator's address.
// Nothing changes yet.
func (g *Gate) PreparePolicyItem(ctx context.Context, p access.Principal, src netip.Addr, kind, name, body, expect string, remove bool) (*PolicyChange, error) {
	c, err := g.preparePolicyItem(p, src, kind, name, body, expect, remove)
	if err != nil {
		g.policyDenied(ctx, p, "policy_prepare", kind, name, err)
	}
	return c, err
}

func (g *Gate) policyDenied(ctx context.Context, p access.Principal, op, kind, name string, err error) {
	var ge *Error
	if errors.As(err, &ge) && (ge.Code == CodeForbidden || ge.Code == CodeLocked || ge.Code == CodePasskeyFailed || ge.Code == CodePasskeyRequired) {
		g.record(ctx, p, audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: op + " " + config.ItemLabel(kind, name)})
	}
}

func (g *Gate) preparePolicyItem(p access.Principal, src netip.Addr, kind, name, body, expect string, remove bool) (*PolicyChange, error) {
	if !access.IsAdmin(p) {
		return nil, errf(CodeForbidden, "administrators only")
	}
	if !config.ValidKind(kind) {
		return nil, errf(CodeBadRequest, "unknown kind of policy item")
	}
	if !config.ValidItemName(kind, name) {
		return nil, errf(CodeBadRequest, "invalid name: lower-case letters, digits and '-', starting with a letter or digit, at most 63 characters")
	}
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	op := PolicyUpdate
	if remove {
		op = PolicyDelete
	}
	if err := g.prepareCommonLocked(p, op); err != nil {
		return nil, err
	}
	label := config.ItemLabel(kind, name)
	cur, exists := s.doc.Items[kind][name]
	if defHash(cur.Definition) != expect {
		return nil, errf(CodeConflict, "%s was changed in the meantime (by another administrator) – nothing was changed", label)
	}
	next := s.doc.clone()
	c := &PolicyChange{Kind: kind, Name: name, Old: cur.Definition, assign: g.access.Store().Assignments()}
	switch {
	case remove:
		if !exists {
			return nil, errf(CodeBadRequest, "there is no %s to remove", label)
		}
		if kind == config.KindSettings {
			return nil, errf(CodeBadRequest, "the general settings cannot be removed – save an empty definition for the defaults")
		}
		if refs := references(g.conf(), c.assign, kind, name); len(refs) > 0 {
			return nil, errf(CodeBadRequest, "%s is still used by: %s – change or remove those first", label, strings.Join(refs, ", "))
		}
		delete(next.Items[kind], name)
		if len(next.Items[kind]) == 0 {
			delete(next.Items, kind)
		}
		c.Op = PolicyDelete
	default:
		body = config.NormalizeBody(body)
		if _, err := config.ParseItem(kind, body); err != nil {
			return nil, errf(CodeBadRequest, "the definition is not valid: %s", clipText(err.Error(), maxAuditText))
		}
		if exists && body == cur.Definition {
			return nil, errf(CodeBadRequest, "the definition is unchanged")
		}
		if next.Items[kind] == nil {
			next.Items[kind] = map[string]policyEntry{}
		}
		next.Items[kind][name] = policyEntry{Definition: body}
		c.New, c.Op = body, PolicyCreate
		if exists {
			c.Op = PolicyUpdate
		}
		if kind == config.KindTarget && c.Op == PolicyCreate {
			for _, e := range c.assign.Entries() {
				if e.Target == name {
					c.Notes = append(c.Notes, fmt.Sprintf("rights stored on this name are given at once: %s → %s", e.Role, e.Grant()))
				}
			}
		}
	}
	nextCfg, err := g.checkNextLocked(next, src)
	if err != nil {
		return nil, err
	}
	c.Notes = append(c.Notes, readRuleNotes(g.conf(), nextCfg)...)
	c.doc, c.changed = next, []string{label}
	return g.keepLocked(p, c), nil
}

// PrepareAssignment prepares the change of role's grant on target to gr
// (access.None removes it), provided the current value is expect.
func (g *Gate) PrepareAssignment(ctx context.Context, p access.Principal, src netip.Addr, role, target string, gr, expect access.Grant) (*PolicyChange, error) {
	c, err := g.prepareAssignment(p, src, role, target, gr, expect)
	if err != nil {
		g.policyDenied(ctx, p, "policy_prepare", KindAssignments, "", err)
	}
	return c, err
}

func (g *Gate) prepareAssignment(p access.Principal, src netip.Addr, role, target string, gr, expect access.Grant) (*PolicyChange, error) {
	if !access.IsAdmin(p) {
		return nil, errf(CodeForbidden, "administrators only")
	}
	r := gr.Right
	if r != access.None && r != access.RO && r != access.RW {
		return nil, errf(CodeBadRequest, "the right must be none, ro or rw")
	}
	if expect.Right != access.None && expect.Right != access.RO && expect.Right != access.RW {
		return nil, errf(CodeBadRequest, "the expected right must be none, ro or rw")
	}
	if expect.Filter != "" && (expect.Right != access.RW || access.ValidateFilterName(expect.Filter) != nil) {
		return nil, errf(CodeBadRequest, "the expected value is invalid (an rw filter goes only with rw)")
	}
	if access.ValidateRole(role) != nil {
		return nil, roleError(role)
	}
	if access.ValidateTarget(target) != nil {
		return nil, errf(CodeBadRequest, "invalid target name (lower-case letters, digits and '-')")
	}
	if gr.Filter != "" {
		switch {
		case r != access.RW:
			return nil, errf(CodeBadRequest, "an rw filter narrows rw – it cannot be set with %s", r)
		case access.ValidateFilterName(gr.Filter) != nil:
			return nil, errf(CodeBadRequest, "invalid rw filter name (lower-case letters, digits and '-')")
		}
	}
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := g.prepareCommonLocked(p, PolicyAssign); err != nil {
		return nil, err
	}
	if r != access.None {
		if err := access.ValidateGrant(g.access.Targets(), g.access.Filters(), role, target, gr); err != nil {
			return nil, errf(CodeBadRequest, "%s", clipText(strings.TrimPrefix(err.Error(), access.ErrInvalid.Error()+": "), maxAuditText))
		}
	}
	cur := g.access.Store().Assignments()
	old := cur.GetGrant(role, target)
	if old != expect {
		return nil, errf(CodeConflict, "%s on %s was changed in the meantime (by another administrator): it is %s now, the page showed %s – nothing was changed", role, target, old, expect)
	}
	if old == gr {
		return nil, errf(CodeBadRequest, "the assignment is unchanged")
	}
	c := &PolicyChange{Op: PolicyAssign, Kind: KindAssignments, Name: role + " → " + target, Old: old.String(), New: gr.String(),
		doc: s.doc.clone(), assign: cur.WithGrant(role, target, gr)}
	if _, err := g.checkNextLocked(c.doc, src); err != nil {
		return nil, err
	}
	c.changed = []string{"assignment " + c.Name}
	return g.keepLocked(p, c), nil
}

// PrepareImport reads a complete agent-gate.toml (or an export) and
// prepares it as one change replacing the whole policy: every item; the
// assignments only if the document has an [assignments] section (an
// agent-gate.toml has none – the gate's assignments are kept). Bootstrap
// settings in it are ignored, with a note.
func (g *Gate) PrepareImport(ctx context.Context, p access.Principal, src netip.Addr, data []byte) (*PolicyChange, error) {
	c, err := g.prepareImport(p, src, data)
	if err != nil {
		g.policyDenied(ctx, p, "policy_import_prepare", "", "", err)
	}
	return c, err
}

func (g *Gate) prepareImport(p access.Principal, src netip.Addr, data []byte) (*PolicyChange, error) {
	if !access.IsAdmin(p) {
		return nil, errf(CodeForbidden, "administrators only")
	}
	imp, notes, err := config.ParseImport(data)
	if err != nil {
		return nil, errf(CodeBadRequest, "the document is not a valid policy: %s", clipText(err.Error(), maxAuditText))
	}
	items, err := config.ItemsOf(imp)
	if err != nil {
		return nil, errf(CodeBadRequest, "the document cannot be imported: %s", clipText(err.Error(), maxAuditText))
	}
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := g.prepareCommonLocked(p, PolicyImport); err != nil {
		return nil, err
	}
	cur := s.doc.items()
	next := newPolicyDoc()
	var summary []string
	for _, kind := range config.Kinds {
		for _, name := range items.Names(kind) {
			body := items[kind][name]
			if next.Items[kind] == nil {
				next.Items[kind] = map[string]policyEntry{}
			}
			old, ok := cur.Get(kind, name)
			switch {
			case !ok:
				summary = append(summary, "create "+config.ItemLabel(kind, name))
				next.Items[kind][name] = policyEntry{Definition: body}
			case old != body:
				summary = append(summary, "replace "+config.ItemLabel(kind, name))
				next.Items[kind][name] = policyEntry{Definition: body}
			default:
				next.Items[kind][name] = s.doc.Items[kind][name] // unchanged, with its marks
			}
		}
		for _, name := range cur.Names(kind) {
			if _, ok := items.Get(kind, name); !ok {
				summary = append(summary, "remove "+config.ItemLabel(kind, name))
			}
		}
	}
	assign := g.access.Store().Assignments()
	if imp.HasAssignments() {
		a, err := access.FromMap(imp.Assignments)
		if err != nil {
			return nil, errf(CodeBadRequest, "assignments: %s", clipText(err.Error(), maxAuditText))
		}
		if !bytes.Equal(a.Encode(), assign.Encode()) {
			summary = append(summary, fmt.Sprintf("replace the assignments (%d now, %d after)", len(assign.Entries()), len(a.Entries())))
		}
		assign = a
	} else {
		notes = append(notes, "the document has no [assignments]: the gate's assignments are kept")
	}
	nextCfg, err := g.checkNextLocked(next, src)
	if err != nil {
		return nil, err
	}
	if len(summary) == 0 {
		summary = []string{"nothing changes"}
	}
	notes = append(notes, readRuleNotes(g.conf(), nextCfg)...)
	c := &PolicyChange{Op: PolicyImport, Notes: notes, Summary: summary, doc: next, assign: assign, changed: summary}
	c.Old, _ = config.ExportTOML(g.conf(), g.access.Store().Assignments().Map())
	c.New, _ = config.ExportTOML(nextCfg, assign.Map())
	return g.keepLocked(p, c), nil
}

// PrepareReseal prepares adopting the policy found on disk after a mismatch
// as it is: re-sealing it is a change of policy and needs the passkey.
func (g *Gate) PrepareReseal(ctx context.Context, p access.Principal, src netip.Addr) (*PolicyChange, error) {
	c, err := g.prepareReseal(p, src)
	if err != nil {
		g.policyDenied(ctx, p, "policy_reseal_prepare", "", "", err)
	}
	return c, err
}

func (g *Gate) prepareReseal(p access.Principal, src netip.Addr) (*PolicyChange, error) {
	if !access.IsAdmin(p) {
		return nil, errf(CodeForbidden, "administrators only")
	}
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := g.prepareCommonLocked(p, PolicyReseal); err != nil {
		return nil, err
	}
	if s.state != SealMismatch {
		return nil, errf(CodeBadRequest, "the policy's seal matches – there is nothing to re-seal")
	}
	disk, err := readPolicyFiles(s.dir)
	if err != nil {
		return nil, errf(CodeUnavailable, "the policy files cannot be read: %v", err)
	}
	doc, a, err := parseFiles(disk)
	if err != nil {
		return nil, errf(CodeBadRequest, "the policy on disk cannot be adopted (%s) – restore the last verified policy or import one instead", clipText(err.Error(), maxAuditText))
	}
	cfg, err := g.checkNextLocked(doc, src)
	if err != nil {
		return nil, err
	}
	c := &PolicyChange{Op: PolicyReseal, doc: doc, assign: a, disk: disk, changed: []string{"the policy found on disk, adopted as it is"},
		Notes: []string{"re-sealing adopts the policy found on disk exactly as it is, including whatever was changed outside the gate; it is audited as such"}}
	c.Notes = append(c.Notes, readRuleNotes(g.conf(), cfg)...)
	if s.verified {
		c.Old, _ = config.ExportTOML(g.conf(), g.access.Store().Assignments().Map())
	}
	c.New, _ = config.ExportTOML(cfg, a.Map())
	return g.keepLocked(p, c), nil
}

// PrepareRestore prepares writing the last verified policy (the one in
// effect in memory) back to disk after a mismatch.
func (g *Gate) PrepareRestore(ctx context.Context, p access.Principal, src netip.Addr) (*PolicyChange, error) {
	c, err := g.prepareRestore(p, src)
	if err != nil {
		g.policyDenied(ctx, p, "policy_restore_prepare", "", "", err)
	}
	return c, err
}

func (g *Gate) prepareRestore(p access.Principal, src netip.Addr) (*PolicyChange, error) {
	if !access.IsAdmin(p) {
		return nil, errf(CodeForbidden, "administrators only")
	}
	s := &g.pol
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := g.prepareCommonLocked(p, PolicyRestore); err != nil {
		return nil, err
	}
	if s.state != SealMismatch || !s.verified {
		return nil, errf(CodeBadRequest, "there is no last verified policy to restore (the gate has verified none since it started) – import one instead")
	}
	cfg, err := g.checkNextLocked(s.doc, src)
	if err != nil {
		return nil, err
	}
	c := &PolicyChange{Op: PolicyRestore, doc: s.doc.clone(), assign: g.access.Store().Assignments(),
		changed: []string{"the last verified policy, written back"}}
	if cfg2, a, err := g.filesConfigLocked(s.mismatch.disk); err == nil {
		c.Old, _ = config.ExportTOML(cfg2, a.Map())
	}
	c.New, _ = config.ExportTOML(cfg, c.assign.Map())
	return g.keepLocked(p, c), nil
}

// ownChangeLocked returns p's prepared change id (not_found for anybody
// else's, an expired or unknown one).
func (g *Gate) ownChangeLocked(p access.Principal, id string) (*PolicyChange, error) {
	g.prunePendingLocked()
	c, ok := g.pol.pending[id]
	if !ok || c.oid != p.OID {
		return nil, errf(CodeNotFound, "no such policy change (it may have expired – prepare it again)")
	}
	return c, nil
}

// PolicyChangeGet returns p's prepared change.
func (g *Gate) PolicyChangeGet(p access.Principal, id string) (*PolicyChange, error) {
	if err := g.adminOnly(context.Background(), p, "policy_change", ""); err != nil {
		return nil, err
	}
	g.pol.mu.Lock()
	defer g.pol.mu.Unlock()
	c, err := g.ownChangeLocked(p, id)
	if err != nil {
		return nil, err
	}
	cp := *c
	return &cp, nil
}

// CancelPolicyChange drops p's prepared change (nothing to undo).
func (g *Gate) CancelPolicyChange(p access.Principal, id string) {
	if !access.IsAdmin(p) {
		return
	}
	g.pol.mu.Lock()
	defer g.pol.mu.Unlock()
	if c, err := g.ownChangeLocked(p, id); err == nil {
		delete(g.pol.pending, c.ID)
	}
}

func policyBinding(c *PolicyChange) passkey.Binding {
	return passkey.Binding{RequestID: "policy:" + c.ID, ContentHash: c.Hash}
}

// BeginPolicyChange starts the passkey ceremony confirming p's prepared
// change.
func (g *Gate) BeginPolicyChange(ctx context.Context, p access.Principal, id string) (options, pending []byte, err error) {
	if err := g.adminOnly(ctx, p, "policy_begin", ""); err != nil {
		return nil, nil, err
	}
	g.pol.mu.Lock()
	c, err := g.ownChangeLocked(p, id)
	var b passkey.Binding
	if err == nil {
		b = policyBinding(c)
	}
	g.pol.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	return g.beginHolder(p, b)
}

// ApplyPolicyChange puts p's prepared change into effect. In order: p is an
// administrator; hash is the change's (what the page showed); p is
// activated and the store is open; the passkey assertion is bound to this
// change; the policy revision is still the one the change was prepared
// against; the proposed policy is valid and passes the rails again (src is
// the administrator's address now). Then the files and the seal are
// written, the policy takes effect and one audit record is written. A
// failure changes nothing (a prepared change is tried once).
func (g *Gate) ApplyPolicyChange(ctx context.Context, p access.Principal, src netip.Addr, id, hash string, proof *PasskeyProof) error {
	err := g.applyPolicyChange(ctx, p, src, id, hash, proof)
	if err != nil {
		e := audit.Event{Type: audit.TypeDenied, Code: denialCode(err), Message: "policy_apply"}
		if d := passkeyDetail(err); d != "" {
			e.Message += ": " + d
		}
		var ge *Error
		if errors.As(err, &ge) && ge.Code == CodeUnavailable {
			e.Type = audit.TypeError
		}
		g.record(ctx, p, e)
	}
	return err
}

func (g *Gate) applyPolicyChange(ctx context.Context, p access.Principal, src netip.Addr, id, hash string, proof *PasskeyProof) error {
	if !access.IsAdmin(p) {
		return errf(CodeForbidden, "administrators only")
	}
	s := &g.pol
	s.mu.Lock()
	c, err := g.ownChangeLocked(p, id)
	if err == nil && hash != c.Hash {
		err = errf(CodeConflict, "the confirmed content is not the prepared change – nothing was changed")
	}
	if err == nil {
		delete(s.pending, c.ID) // one attempt per prepared change
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if active, _, _ := g.vault.Status(p.OID); !active {
		return errNeedActivation()
	}
	use, _, err := g.verifyHolder(ctx, p, policyBinding(c), "", "", proof)
	if err != nil {
		return err
	}

	// no write is submitted, approved or run while the definitions change
	g.defMu.Lock()
	defer g.defMu.Unlock()
	s.mu.Lock()
	if err := g.prepareCommonLocked(p, c.Op); err != nil {
		s.mu.Unlock()
		return err
	}
	if s.rev != c.Revision {
		s.mu.Unlock()
		return errf(CodeConflict, "the policy was changed in the meantime (by another administrator) – nothing was changed; prepare the change again")
	}
	nextCfg, err := g.checkNextLocked(c.doc, src)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	files := encodeFiles(c.doc, c.assign)
	if c.Op == PolicyReseal {
		disk, err := readPolicyFiles(s.dir)
		if err != nil || contentHash(disk) != contentHash(c.disk) {
			s.mu.Unlock()
			return errf(CodeConflict, "the policy on disk changed since it was reviewed – nothing was sealed; review it again")
		}
		files = disk
	} else {
		// the items this change sets carry who changed them, when
		now := g.now().UTC()
		cur := s.doc.items()
		for kind, m := range c.doc.Items {
			for name, e := range m {
				if old, ok := cur.Get(kind, name); !ok || old != e.Definition || e.ChangedAt.IsZero() {
					if !ok || old != e.Definition {
						e.ChangedAt, e.ChangedBy, e.ChangedByOID = now, p.Name, p.OID
					}
					m[name] = e
				}
			}
		}
		files = encodeFiles(c.doc, c.assign)
	}
	rev := s.rev + 1
	if c.Op == PolicyReseal {
		if seal, err := readSeal(s.dir); err == nil && seal != nil && seal.Revision >= rev {
			rev = seal.Revision + 1
		}
	}
	var werr error
	kerr := s.withKey(func(key []byte) error {
		if key == nil {
			return errNeedActivation()
		}
		werr = writePolicyFiles(s.dir, key, rev, files)
		return nil
	})
	if kerr != nil {
		s.mu.Unlock()
		return kerr
	}
	if werr != nil {
		// The journal (if it was written) holds the sealed new state; the
		// next verification completes it. Until then agents are refused.
		s.state = SealMismatch
		s.mismatch = &SealMismatchInfo{Reason: "a change could not be written completely: " + werr.Error(), Since: g.now(), disk: nil}
		if d, err := readPolicyFiles(s.dir); err == nil {
			s.mismatch.disk = d
		}
		s.reported = true
		s.mu.Unlock()
		// the verified configuration stays in effect (sources, forwarding)
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "policy_write", Message: werr.Error()})
		return &Error{Code: CodeUnavailable, err: werr, Msg: "the policy could not be written – agents are refused until it is repaired (unlock again to complete it, or import)"}
	}
	old := g.conf()
	oldRev := s.rev
	s.doc, s.files, s.rev = c.doc, files, rev
	s.state, s.verified, s.mismatch, s.reported = SealOK, true, nil, false
	g.applyLocked(c.assign)
	_ = nextCfg
	changedTargets := g.definitionsChangedLocked(ctx, p, old, g.conf())
	cfg := g.conf()
	s.mu.Unlock()

	msg := fmt.Sprintf("op=%s %s rev=%d→%d, with passkey %q (credential %s)", c.Op, changeSubject(c), oldRev, rev, use.Label, shortID(use.CredentialID))
	if len(changedTargets) > 0 {
		msg += "; definitions changed: " + strings.Join(changedTargets, ", ")
	}
	if c.Op == PolicyReseal {
		msg = "RE-SEALED the policy found on disk as it is (it did not match its seal) – " + msg
	}
	if c.Old != "" || c.New != "" {
		msg += "\n--- old\n" + clipText(c.Old, config.MaxTargetText) + "\n+++ new\n" + clipText(c.New, config.MaxTargetText)
	}
	e := audit.Event{Type: audit.TypePolicy, Code: c.Op, Message: clipText(msg, maxPolicyAuditText)}
	if c.Kind == config.KindTarget {
		e.Target = c.Name
	}
	g.record(ctx, p, e)
	g.firePolicy(cfg, SealOK)
	return nil
}

func changeSubject(c *PolicyChange) string {
	switch {
	case c.Kind == KindAssignments:
		return "assignment " + c.Name + " " + c.Old + "→" + c.New
	case c.Kind != "":
		return config.ItemLabel(c.Kind, c.Name)
	}
	return strings.Join(c.changed, ", ")
}

// PolicyStatus is the state of the policy for the server log: its revision,
// the seal's state, a problem that keeps it out of effect, the number of
// targets in effect.
func (g *Gate) PolicyStatus() (rev uint64, state SealState, problem string, targets int) {
	s := &g.pol
	s.mu.Lock()
	rev, state, problem = s.rev, s.state, s.problem
	if s.dir == "" {
		state = SealNone
	}
	s.mu.Unlock()
	return rev, state, problem, len(g.conf().Targets)
}

// stored reports whether the gate keeps its policy in the state directory.
func (s *policyState) stored() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dir != ""
}

// operatorText returns an administrator's free text of a target (its
// description, its notes for agents) for a sheet or a list – or "" while the
// stored policy is not verified (before the first unlock, or while its seal
// does not match): text read from files that anybody able to write the
// state directory could have written is not put in front of an agent.
func (g *Gate) operatorText(s string) string {
	switch g.sealState() {
	case SealNone, SealOK:
		return s
	}
	return ""
}
