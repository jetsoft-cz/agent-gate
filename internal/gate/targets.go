package gate

// Targets defined in the UI (administrators only).
//
// The configuration file stays the base; administrators may add targets on
// the settings page. Such a target is the body of a [targets.<name>] table
// (TOML), stored in <state_dir>/targets.json and validated against the file
// (config.WithUITargets). A change takes effect at once – no restart, no
// activation is lost – and the configuration in effect is replaced as a
// whole (Gate.cfg).
//
// What protects a change:
//   - Only administrators (agent-gate-admin) reach it, through the UI: an
//     Entra sign-in, CSRF, same origin – nothing an MCP token reaches.
//   - Every change is confirmed with the administrator's passkey, bound to
//     the exact definition (like a write approval: config passkey binding
//     "target:<change id>" + the change's hash). A browser-driving agent in
//     the administrator's session cannot complete it.
//   - A conflict check (the editor's view of the current definition) keeps
//     two administrators from overwriting each other.
//   - The credentials of a UI target are handed out only where their Passbolt
//     resources allow it (config.CheckBinding, checked on every use in
//     lease.secret). So a target pointed at another host gets no credential.
//   - Pending write requests on a target whose definition changes or that is
//     removed are rejected: they were submitted for the old definition.
//   - Each change is one audit record (type "target") with the
//     administrator, the operation, the hashes and the new definition.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
)

// TargetsFileName is the file of the UI targets in the state directory.
const TargetsFileName = "targets.json"

const (
	targetsFileVersion = 1
	// targetChangeTTL is how long a prepared change waits for its passkey
	// confirmation.
	targetChangeTTL = 15 * time.Minute
	// maxTargetChanges bounds prepared changes per person (the oldest goes).
	maxTargetChanges = 10
)

// Operations of a target change.
const (
	TargetCreate = "create"
	TargetUpdate = "update"
	TargetDelete = "delete"
)

type uiTargetEntry struct {
	Definition   string    `json:"definition"`
	ChangedAt    time.Time `json:"changed_at"`
	ChangedBy    string    `json:"changed_by"`
	ChangedByOID string    `json:"changed_by_oid"`
}

type uiTargetsFile struct {
	Version int                      `json:"version"`
	Targets map[string]uiTargetEntry `json:"targets"`
}

// uiTargetState is the gate's view of targets.json.
type uiTargetState struct {
	mu       sync.Mutex // serializes changes and writes
	path     string     // "" until LoadUITargets
	entries  map[string]uiTargetEntry
	problems map[string]string // UI targets not in effect → why
	pending  map[string]*TargetChange
}

// UITarget is a target defined in the UI, for the settings page.
type UITarget struct {
	Name       string
	Definition string // the TOML body as stored
	Hash       string // of Definition: the editor's expect
	ChangedAt  time.Time
	ChangedBy  string
	// Problem is set when the target is not in effect (it does not validate
	// against the configuration file as it is now).
	Problem string
}

// TargetChange is a prepared change of a UI target, waiting for the
// administrator's passkey.
type TargetChange struct {
	ID     string
	Name   string
	Op     string // create | update | delete
	Old    string // current definition ("" for create)
	New    string // new definition ("" for delete)
	Expect string // hash of Old as the editor saw it ("" = no target)
	Hash   string // what the passkey confirms: of op, name and New
	// Inherits are the stored assignments on the name (create only): rights
	// left from an earlier target of that name, which the new one gets at once.
	Inherits []access.Entry
	// NeedsPasskey: confirming needs the administrator's passkey (set by
	// TargetChangeGet; see targetChangeNeedsPasskey).
	NeedsPasskey bool
	Created      time.Time
	Expires      time.Time
	oid          string
}

// defHash is the hash of a stored definition ("" for none).
func defHash(def string) string {
	if def == "" {
		return ""
	}
	h := sha256.Sum256([]byte(def))
	return hex.EncodeToString(h[:])
}

func changeHash(op, name, def string) string {
	h := sha256.Sum256([]byte("agent-gate target change\x00" + op + "\x00" + name + "\x00" + def))
	return hex.EncodeToString(h[:])
}

// LoadUITargets reads <dir>/targets.json (missing: no UI targets) and puts
// the targets into effect. A UI target that does not validate against the
// configuration file is left out and reported (UITargets, the startup log).
// A file that cannot be read or parsed is an error: the gate does not start
// with a part of its targets silently missing.
//
// With [server] ui_targets off (the default) nothing is read: the file is
// ignored, UITargetsEnabled stays false and every change is refused.
func (g *Gate) LoadUITargets(dir string) ([]config.TargetProblem, error) {
	if !g.base.Server.UITargets {
		return nil, nil
	}
	path := filepath.Join(dir, TargetsFileName)
	entries := map[string]uiTargetEntry{}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("%s: %w", path, err)
	default:
		var f uiTargetsFile
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if f.Version != targetsFileVersion {
			return nil, fmt.Errorf("%s: version %d is not supported (want %d)", path, f.Version, targetsFileVersion)
		}
		for name, e := range f.Targets {
			entries[name] = e
		}
	}
	s := &g.uiTargets
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path, s.entries = path, entries
	return g.applyUITargetsLocked(), nil
}

// applyUITargetsLocked builds the configuration in effect from the file's
// and the stored UI targets and swaps it in (with the decider's catalogue).
func (g *Gate) applyUITargetsLocked() []config.TargetProblem {
	s := &g.uiTargets
	var problems []config.TargetProblem
	parsed := map[string]config.Target{}
	for name, e := range s.entries {
		t, err := config.ParseTargetText(e.Definition)
		if err != nil {
			problems = append(problems, config.TargetProblem{Name: name, Err: err})
			continue
		}
		parsed[name] = t
	}
	merged, more := g.base, []config.TargetProblem(nil)
	if len(parsed) > 0 { // without UI targets the file's configuration is served as it is
		merged, more = g.base.WithUITargets(parsed)
	}
	problems = append(problems, more...)
	slices.SortFunc(problems, func(a, b config.TargetProblem) int { return strings.Compare(a.Name, b.Name) })
	s.problems = map[string]string{}
	for _, p := range problems {
		s.problems[p.Name] = clipText(p.Err.Error(), maxAuditText)
	}
	g.cfg.Store(merged)
	g.access.SetTargets(merged.AccessTargets())
	return problems
}

func (g *Gate) adminOnly(ctx context.Context, p access.Principal, op, target string) error {
	if !access.IsAdmin(p) {
		g.denied(ctx, p, op, target, "", CodeForbidden)
		return errf(CodeForbidden, "administrators only")
	}
	return nil
}

// UITargetsEnabled reports whether targets can be defined in the UI (the
// state directory's targets.json was loaded at start).
func (g *Gate) UITargetsEnabled() bool {
	g.uiTargets.mu.Lock()
	defer g.uiTargets.mu.Unlock()
	return g.uiTargets.path != ""
}

// UITargets lists the targets defined in the UI (administrators only).
func (g *Gate) UITargets(p access.Principal) ([]UITarget, error) {
	if err := g.adminOnly(context.Background(), p, "ui_targets", ""); err != nil {
		return nil, err
	}
	s := &g.uiTargets
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]UITarget, 0, len(s.entries))
	for name, e := range s.entries {
		out = append(out, UITarget{Name: name, Definition: e.Definition, Hash: defHash(e.Definition),
			ChangedAt: e.ChangedAt, ChangedBy: e.ChangedBy, Problem: s.problems[name]})
	}
	slices.SortFunc(out, func(a, b UITarget) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// PrepareTargetChange checks a new definition (or the removal) of the UI
// target name and keeps it as a change waiting for the administrator's
// passkey (ApplyTargetChange). expect is the hash of the definition the
// editor showed ("" when it showed none – a new target). Nothing changes
// yet.
func (g *Gate) PrepareTargetChange(ctx context.Context, p access.Principal, name, definition, expect string, remove bool) (*TargetChange, error) {
	if err := g.adminOnly(ctx, p, "target_prepare", name); err != nil {
		return nil, err
	}
	s := &g.uiTargets
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return nil, errf(CodeUnavailable, "targets cannot be defined in the UI on this gate ([server] ui_targets is off)")
	}
	if access.ValidateTarget(name) != nil || !reTargetName(name) {
		return nil, errf(CodeBadRequest, "invalid target name: lower-case letters, digits and '-', starting with a letter or digit, at most 63 characters")
	}
	if t, ok := g.base.Targets[name]; ok && t.Origin == config.OriginConfig {
		return nil, errf(CodeBadRequest, "target %q is defined in the configuration file and can be changed only there", name)
	}
	cur, exists := s.entries[name]
	if defHash(cur.Definition) != expect {
		return nil, errf(CodeConflict, "target %q was changed in the meantime (by another administrator) – nothing was changed", name)
	}
	c := &TargetChange{Name: name, Old: cur.Definition, Expect: expect, oid: p.OID}
	switch {
	case remove:
		if !exists {
			return nil, errf(CodeBadRequest, "there is no target %q to remove", name)
		}
		c.Op = TargetDelete
	default:
		definition = normalizeDefinition(definition)
		t, err := config.ParseTargetText(definition)
		if err == nil {
			err = g.base.CheckUITarget(name, t)
		}
		if err != nil {
			return nil, errf(CodeBadRequest, "the definition is not valid: %s", clipText(err.Error(), maxAuditText))
		}
		if exists && definition == cur.Definition {
			return nil, errf(CodeBadRequest, "the definition is unchanged")
		}
		c.New, c.Op = definition, TargetCreate
		if exists {
			c.Op = TargetUpdate
		}
		if c.Op == TargetCreate {
			c.Inherits = g.storedRights(name)
		}
	}
	c.Hash = changeHash(c.Op, c.Name, c.New)
	c.ID = randomHex(12)
	c.Created = g.now()
	c.Expires = c.Created.Add(targetChangeTTL)
	g.prunePendingLocked()
	if s.pending == nil {
		s.pending = map[string]*TargetChange{}
	}
	var mine []*TargetChange
	for _, x := range s.pending {
		if x.oid == p.OID {
			mine = append(mine, x)
		}
	}
	if len(mine) >= maxTargetChanges {
		slices.SortFunc(mine, func(a, b *TargetChange) int { return a.Created.Compare(b.Created) })
		delete(s.pending, mine[0].ID)
	}
	s.pending[c.ID] = c
	cp := *c
	return &cp, nil
}

// normalizeDefinition keeps a definition as typed, with line ends unified
// and one final newline.
func normalizeDefinition(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.TrimRight(s, " \t\n") + "\n"
}

func (g *Gate) prunePendingLocked() {
	now := g.now()
	for id, c := range g.uiTargets.pending {
		if !now.Before(c.Expires) {
			delete(g.uiTargets.pending, id)
		}
	}
}

// ownChangeLocked returns p's prepared change id (not_found for anybody
// else's, an expired or unknown one).
func (g *Gate) ownChangeLocked(p access.Principal, id string) (*TargetChange, error) {
	g.prunePendingLocked()
	c, ok := g.uiTargets.pending[id]
	if !ok || c.oid != p.OID {
		return nil, errf(CodeNotFound, "no such target change (it may have expired – prepare it again)")
	}
	return c, nil
}

// TargetChangeGet returns p's prepared change.
func (g *Gate) TargetChangeGet(p access.Principal, id string) (*TargetChange, error) {
	if err := g.adminOnly(context.Background(), p, "target_change", ""); err != nil {
		return nil, err
	}
	g.uiTargets.mu.Lock()
	defer g.uiTargets.mu.Unlock()
	c, err := g.ownChangeLocked(p, id)
	if err != nil {
		return nil, err
	}
	cp := *c
	cp.NeedsPasskey = g.targetChangeNeedsPasskey(&cp)
	return &cp, nil
}

// CancelTargetChange drops p's prepared change (nothing to undo).
func (g *Gate) CancelTargetChange(p access.Principal, id string) {
	if !access.IsAdmin(p) {
		return
	}
	g.uiTargets.mu.Lock()
	defer g.uiTargets.mu.Unlock()
	if c, err := g.ownChangeLocked(p, id); err == nil {
		delete(g.uiTargets.pending, c.ID)
	}
}

func targetBinding(c *TargetChange) passkey.Binding {
	return passkey.Binding{RequestID: "target:" + c.ID, ContentHash: c.Hash}
}

// BeginTargetChange starts the passkey ceremony confirming p's prepared
// change.
func (g *Gate) BeginTargetChange(ctx context.Context, p access.Principal, id string) (options, pending []byte, err error) {
	if err := g.adminOnly(ctx, p, "target_begin", ""); err != nil {
		return nil, nil, err
	}
	g.uiTargets.mu.Lock()
	c, err := g.ownChangeLocked(p, id)
	var b passkey.Binding
	if err == nil {
		b = targetBinding(c)
	}
	g.uiTargets.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	svc, err := g.passkeyService()
	if err != nil {
		return nil, nil, errPasskeyUnavailable(err)
	}
	options, pending, err = svc.BeginApproval(p.OID, b)
	if err != nil {
		return nil, nil, g.passkeyError(err)
	}
	return options, pending, nil
}

// ApplyTargetChange puts p's prepared change into effect, after verifying the
// passkey assertion bound to it where one is needed (targetChangeNeedsPasskey)
// or offered; hash must be the change's (what the page
// showed). The stored definition must still be the one the change was
// prepared against (conflict otherwise), and the new definition is validated
// again.
func (g *Gate) ApplyTargetChange(ctx context.Context, p access.Principal, id, hash string, proof *PasskeyProof) error {
	if err := g.adminOnly(ctx, p, "target_apply", ""); err != nil {
		return err
	}
	s := &g.uiTargets
	s.mu.Lock()
	c, err := g.ownChangeLocked(p, id)
	if err == nil && hash != c.Hash {
		err = errf(CodeConflict, "the confirmed content is not the prepared change – nothing was changed")
	}
	var b passkey.Binding
	if err == nil {
		b = targetBinding(c)
		delete(s.pending, c.ID) // one attempt per prepared change
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	// a passkey is needed where approvals need one; offered without that
	// need, it is still verified
	if g.targetChangeNeedsPasskey(c) || proof != nil {
		if _, err := g.verifyCeremony(ctx, p, b, c.Name, "", proof); err != nil {
			g.denied(ctx, p, "target_apply", c.Name, "", denialCode(err))
			return err
		}
	}

	// no write is submitted, approved or run while the definition changes
	g.defMu.Lock()
	defer g.defMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, exists := s.entries[c.Name]
	if defHash(cur.Definition) != c.Expect {
		return errf(CodeConflict, "target %q was changed in the meantime (by another administrator) – nothing was changed", c.Name)
	}
	next := make(map[string]uiTargetEntry, len(s.entries)+1)
	for k, v := range s.entries {
		next[k] = v
	}
	switch c.Op {
	case TargetDelete:
		if !exists {
			return errf(CodeConflict, "target %q no longer exists – nothing was changed", c.Name)
		}
		delete(next, c.Name)
	default:
		t, err := config.ParseTargetText(c.New)
		if err == nil {
			err = g.base.CheckUITarget(c.Name, t)
		}
		if err != nil {
			return errf(CodeBadRequest, "the definition is not valid: %s", clipText(err.Error(), maxAuditText))
		}
		// the rights the review page listed are those the target gets
		if c.Op == TargetCreate && !slices.Equal(g.storedRights(c.Name), c.Inherits) {
			return errf(CodeConflict, "the rights stored on %q changed since the change was reviewed – nothing was changed; review it again", c.Name)
		}
		next[c.Name] = uiTargetEntry{Definition: c.New, ChangedAt: g.now().UTC(), ChangedBy: p.Name, ChangedByOID: p.OID}
	}
	if err := writeUITargets(s.path, next); err != nil {
		g.record(ctx, p, audit.Event{Type: audit.TypeError, Code: "targets_write", Target: c.Name, Message: err.Error()})
		return &Error{Code: CodeUnavailable, err: err, Msg: TargetsFileName + " could not be written – nothing was changed"}
	}
	// pending writes were submitted for the previous definition; approved
	// ones still running notice the new revision before their next step
	g.rejectPendingOn(ctx, p, c.Name)
	s.entries = next
	g.applyUITargetsLocked()
	g.bumpRevisionLocked(c.Name)
	msg := fmt.Sprintf("op=%s old=%s new=%s", c.Op, shortHash(defHash(c.Old)), shortHash(defHash(c.New)))
	if c.New != "" {
		msg += "\n" + c.New
	}
	g.record(ctx, p, audit.Event{Type: audit.TypeTarget, Code: c.Op, Target: c.Name, Message: clipText(msg, maxTargetAuditText)})
	return nil
}

// storedRights are the stored assignments on target, in the store's order.
func (g *Gate) storedRights(target string) []access.Entry {
	var out []access.Entry
	for _, e := range g.access.Store().Assignments().Entries() {
		if e.Target == target && e.Right != access.None {
			out = append(out, e)
		}
	}
	return out
}

// targetChangeNeedsPasskey reports whether confirming c needs the
// administrator's passkey: when [approval] passkey is "required", or the
// target's current or new definition sets approval_passkey = "required".
// Otherwise the review page and a plain confirmation (Entra sign-in, CSRF,
// same origin) suffice: what a UI target can do with a credential is
// bounded by its Passbolt resource either way (I5).
func (g *Gate) targetChangeNeedsPasskey(c *TargetChange) bool {
	if g.conf().Approval.Passkey == config.PasskeyRequired {
		return true
	}
	for _, def := range []string{c.Old, c.New} {
		if def == "" {
			continue
		}
		if t, err := config.ParseTargetText(def); err == nil && t.ApprovalPasskey == config.PasskeyRequired {
			return true
		}
	}
	return false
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
			g.record(ctx, p, audit.Event{Type: audit.TypeRWDecision, Code: "rejected", Target: target, Request: r.ID,
				Message: "rejected automatically: the target's definition was changed"})
		}
	}
}

func shortHash(h string) string {
	if h == "" {
		return "none"
	}
	return h[:12]
}

func reTargetName(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-' && i > 0:
		default:
			return false
		}
	}
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// writeUITargets writes the file atomically (temporary file, fsync, rename)
// with mode 0600.
func writeUITargets(path string, entries map[string]uiTargetEntry) error {
	b, err := json.MarshalIndent(uiTargetsFile{Version: targetsFileVersion, Targets: entries}, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+TargetsFileName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
