package gate

// put_file (M4): a write step whose content comes from git – or, where the
// target's put section sets inline, from the request itself – approved as a
// diff. The agent names a file in a configured source repository at an exact
// commit and the destination on an ssh target; the gate fetches the content
// itself (the source's http target, its ro access), reads the current file
// on the target (the target's rw access), and the human approves a diff of
// exactly those bytes. After approval the gate writes the stored bytes – it
// never fetches again – and only if the destination is still what was shown.
//
// Authorization, in addition to rw on the destination (checkRW):
//   - submit: ro on the source's target (otherwise the source does not exist
//     for the person: not_found, word for word like an unknown source) and a
//     live activation for it; a live activation for the destination (its
//     current file is read).
//   - approval: rw and activation on the destination (MayApprove, as for
//     every step); ro on the source's target still (no activation: the
//     content is already held, nothing is read from the source).
//   - execution: only the destination (rights, activation, rw filters,
//     own-credential check), like every step; the source is not needed.
// Policy (source paths, the target's put section, rw filters) is checked at
// all three points with the configuration and assignments of the moment.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshexec"
	"github.com/jetsoft-cz/agent-gate/internal/policy"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// Limits of put_file.
const (
	MaxPutFile  = 256 << 10 // bytes of one file from git
	MaxPutTotal = 1 << 20   // bytes fetched for one request
	// MaxPutOld is the largest existing file the gate reads to pin it
	// (and to show it, up to MaxPutFile, when it is text); a larger file
	// cannot be replaced with put_file.
	MaxPutOld = 1 << 20
	// maxPutPath bounds the path and dest texts (bytes).
	maxPutPath = 1024
	// maxPutName bounds the last element of dest (bytes; the temporary file
	// is created next to it).
	maxPutName = 200
)

var reCommit = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// errSourceNotFound answers for a source that does not exist and for one the
// person cannot see (no ro on its target) – the same words.
func errSourceNotFound(name string) *Error {
	if access.ValidateTarget(name) != nil { // not a possible name: not echoed
		return errf(CodeNotFound, "source not found (see the target sheet)")
	}
	return errf(CodeNotFound, "source %q not found (see the target sheet)", name)
}

// sourceFor returns the source of a put_file step if p may see it: it exists
// and p has at least ro on its target. Otherwise not_found.
func (g *Gate) sourceFor(p access.Principal, name string) (*config.Source, error) {
	src := g.conf().Source(name)
	if src == nil {
		return nil, errSourceNotFound(name)
	}
	if _, err := g.authorize(p, src.Target, access.RO); err != nil {
		return nil, errSourceNotFound(name)
	}
	return src, nil
}

// checkPutStep validates step n, a put_file step for target t, and applies
// the put policy (source paths, the target's put section). It touches no
// credential and no network. The returned step carries the validated
// request fields only (submit) – content and state are filled in later.
func (g *Gate) checkPutStep(p access.Principal, n int, targetName string, t config.Target, in approval.PutFile) (*approval.PutFile, error) {
	bad := func(format string, a ...any) error {
		return errf(CodeBadRequest, "step %d: "+format, append([]any{n}, a...)...).see("writing")
	}
	if t.Kind != "ssh" {
		return nil, bad("put_file writes files on ssh targets; target %q is an %s target", targetName, t.Kind)
	}
	if t.Put == nil {
		return nil, errf(CodeForbidden, "step %d: target %q does not accept put_file – deploy the file another way the target sheet allows, or tell the human", n, targetName).seeTarget(targetName)
	}
	if in.Inline {
		if in.Source != "" || in.Commit != "" || in.Path != "" {
			return nil, bad("give either content (inline) or source, commit and path (from git) – not both")
		}
		if !t.Put.AllowsInline() {
			return nil, errf(CodeForbidden, "step %d: target %q does not accept put_file with inline content – use a source listed on the target sheet, or tell the human", n, targetName).seeTarget(targetName)
		}
		if in.Content == nil {
			return nil, bad("content is missing")
		}
		if err := checkPutName("dest", in.Dest); err != nil {
			return nil, bad("%v", err)
		}
		if err := policy.CleanAbs(in.Dest); err != nil {
			return nil, bad("dest %v", err)
		}
		if len(in.Dest)-strings.LastIndexByte(in.Dest, '/')-1 > maxPutName {
			return nil, bad("the file name of dest is longer than %d bytes", maxPutName)
		}
		if len(in.Content) > MaxPutFile {
			return nil, bad("the content is larger than %s; put_file deploys reviewable text files only", Bytes(MaxPutFile))
		}
		out := &approval.PutFile{Inline: true, Dest: in.Dest, Content: append(make([]byte, 0, len(in.Content)), in.Content...)}
		if err := g.putPolicy(p, n, targetName, t, out); err != nil {
			return nil, err
		}
		return out, nil
	}
	if !reCommit.MatchString(in.Commit) {
		return nil, bad("commit must be the full commit SHA – 40 lowercase hex characters (64 in SHA-256 repositories) – never a branch, tag or abbreviation, which can move; commit and push your change, then take the SHA from `git rev-parse HEAD`")
	}
	src, err := g.sourceFor(p, in.Source)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct{ name, v string }{{"path", in.Path}, {"dest", in.Dest}} {
		if err := checkPutName(f.name, f.v); err != nil {
			return nil, bad("%v", err)
		}
	}
	if err := policy.CleanRel(in.Path); err != nil {
		return nil, bad("path %v", err)
	}
	if err := policy.CleanAbs(in.Dest); err != nil {
		return nil, bad("dest %v", err)
	}
	if len(in.Dest)-strings.LastIndexByte(in.Dest, '/')-1 > maxPutName {
		return nil, bad("the file name of dest is longer than %d bytes", maxPutName)
	}
	out := &approval.PutFile{Source: in.Source, Repo: src.Repo, Commit: in.Commit, Path: in.Path, Dest: in.Dest, SourceDescription: src.Description}
	if err := g.putPolicy(p, n, targetName, t, out); err != nil {
		return nil, err
	}
	return out, nil
}

// checkPutName checks the path or dest text of a put_file step: length,
// printable text, and no whitespace that the approval page would collapse.
func checkPutName(name, v string) error {
	if len(v) > maxPutPath {
		return fmt.Errorf("%s is longer than %d bytes", name, maxPutPath)
	}
	if err := checkText(name, v, false); err != nil {
		return err
	}
	// the approval page shows the names as text, where such whitespace
	// collapses: the approver would see a different name
	if strings.TrimSpace(v) != v || strings.Contains(v, "\t") || strings.Contains(v, "  ") {
		return fmt.Errorf("%s %q has leading or trailing whitespace, a tab or two spaces in a row – not allowed in put_file names (single spaces inside are fine)", name, v)
	}
	return nil
}

// putPolicy checks a (validated) put_file step against the configuration as
// it is now: the source still exists with the same repository, the target
// accepts it, path is deployable from the source, dest is inside a root and
// not denied. Rights are checked by the callers; p is the person, for the
// message only (it lists only sources p may use).
func (g *Gate) putPolicy(p access.Principal, n int, targetName string, t config.Target, s *approval.PutFile) error {
	deny := func(format string, a ...any) error {
		return errf(CodeDenied, "step %d: "+format, append([]any{n}, a...)...).seeTarget(targetName)
	}
	if t.Put == nil {
		return errf(CodeForbidden, "step %d: target %q does not accept put_file", n, targetName).seeTarget(targetName)
	}
	if s.Inline {
		if !t.Put.AllowsInline() {
			return errf(CodeForbidden, "step %d: target %q does not accept put_file with inline content", n, targetName).seeTarget(targetName)
		}
	} else {
		src := g.conf().Source(s.Source)
		if src == nil || src.Repo != s.Repo {
			return errSourceNotFound(s.Source)
		}
		if !t.Put.AllowsSource(s.Source) {
			allowed := "none you can read"
			if ps := g.putSheet(p, t, false); ps != nil && len(ps.Sources) > 0 {
				names := make([]string, len(ps.Sources))
				for i, s := range ps.Sources {
					names[i] = s.Name
				}
				allowed = strings.Join(names, ", ")
			}
			return deny("source %q may not be deployed to target %q (allowed: %s)", s.Source, targetName, allowed)
		}
		if !matchAny(src.Paths, s.Path) {
			return deny("path %q is not deployable from source %q (allowed: %s)", s.Path, s.Source, strings.Join(src.Paths, ", "))
		}
	}
	inRoot := false
	for _, r := range t.Put.Roots {
		inRoot = inRoot || policy.Within(r, s.Dest)
	}
	if !inRoot {
		return deny("dest %q is outside the directories put_file may write on target %q (%s)", s.Dest, targetName, strings.Join(t.Put.Roots, ", "))
	}
	for _, d := range t.Put.DenyPaths {
		if policy.MatchGlob(d, s.Dest) {
			return deny("dest %q is never writable with put_file (it matches %q)", s.Dest, d)
		}
	}
	return nil
}

// putApprovable checks the put_file steps of r at approval: the source is
// still visible to p (ro on its target; no activation – the content is
// held), the put policy as configured now, and the content is still held.
func (g *Gate) putApprovable(p access.Principal, r *approval.Request) error {
	t, ok := g.conf().Targets[r.Target]
	if !ok {
		return errNotFound(r.Target)
	}
	for i, s := range r.Steps {
		if s.Put == nil {
			continue
		}
		n := i + 1
		if s.Put.Inline {
			// no source: the content came with the request
		} else if _, err := g.sourceFor(p, s.Put.Source); err != nil {
			return errf(CodeNotFound, "step %d: %s – you can no longer read the source, so the request cannot be approved; reject it", n, errSourceNotFound(s.Put.Source).Msg)
		}
		if err := g.putPolicy(p, n, r.Target, t, s.Put); err != nil {
			return err
		}
		if s.Put.Released() {
			return errf(CodeNotPending, "step %d: the content of this request is no longer held", n)
		}
	}
	return nil
}

// putMatches reports whether rw filter f admits a put_file step to dest.
func (g *Gate) putMatches(f, dest string) bool {
	rf := g.conf().RWFilter(f)
	return rf != nil && matchAny(rf.Put, dest)
}

func matchAny(globs []string, p string) bool {
	for _, g := range globs {
		if policy.MatchGlob(g, p) {
			return true
		}
	}
	return false
}

// ── submit: fetch the content, read the destination ───────────────────────

// preparePuts fills in the put_file steps of a checked request: the content
// from the source at the commit, and the current state of the destination.
// It is the only part of a submission that uses credentials: the source's
// ro access and the destination's rw access, each through admit.
func (g *Gate) preparePuts(ctx context.Context, p access.Principal, targetName string, steps []approval.Step) error {
	total := 0
	for i, s := range steps {
		if s.Put == nil {
			continue
		}
		n := i + 1
		pf := s.Put
		content := pf.Content // inline: the agent's bytes, set by checkPutStep
		if !pf.Inline {
			var err error
			if content, err = g.fetchSource(ctx, p, n, pf); err != nil {
				return err
			}
		}
		total += len(content)
		if total > MaxPutTotal {
			return errf(CodeBadRequest, "step %d: the files of one request are larger than %s together – split the change into several requests", n, Bytes(MaxPutTotal)).see("limits")
		}
		if err := checkPutContent(n, content); err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		pf.Content, pf.NewSHA256, pf.NewSize = content, hex.EncodeToString(sum[:]), len(content)

		l, err := g.admit(p, targetName, access.RW)
		if err != nil {
			return err
		}
		m := g.outMask()
		st, err := g.putReadState(ctx, l, n, pf.Dest)
		if err != nil {
			return err
		}
		switch st.Kind {
		case fileAbsent:
			pf.Old = approval.OldFile{}
			pf.Mode = fmt.Sprintf("%04o", l.target.Put.NewMode())
		case fileRegular:
			if !st.Read {
				return errf(CodeDenied, "step %d: %q on the target is %s – larger than the %s the gate reads to pin and show a file, so put_file cannot replace it; tell the human", n, pf.Dest, Bytes(st.Size), Bytes(MaxPutOld)).seeTarget(targetName)
			}
			osum := sha256.Sum256(st.Content)
			pf.Old = approval.OldFile{Exists: true, SHA256: hex.EncodeToString(osum[:]), Size: st.Size, Mode: st.Mode, Owner: st.Owner}
			pf.Mode = st.Mode
			if pf.Old.SHA256 == pf.NewSHA256 {
				return errf(CodeUnchanged, "step %d: target %q already has this content at %q (sha256 %s) – nothing to deploy; leave the step out", n, targetName, pf.Dest, pf.NewSHA256).see("writing")
			}
			if len(st.Content) <= MaxPutFile && checkText("file", string(st.Content), true) == nil {
				masked := m.mask(string(st.Content))
				pf.OldText, pf.OldShown, pf.OldMasked = masked, true, masked != string(st.Content)
			}
		default:
			return errf(CodeDenied, "step %d: %q on the target is a %s; put_file writes only regular files (and never through a symlink)", n, pf.Dest, st.Kind).seeTarget(targetName)
		}
	}
	return nil
}

// checkPutContent applies the rules of rw text to a file from git: the human
// must be able to review it.
func checkPutContent(n int, b []byte) error {
	bad := func(format string, a ...any) error {
		return errf(CodeBadRequest, "step %d: the file "+format, append([]any{n}, a...)...).see("writing")
	}
	switch {
	case len(b) > MaxPutFile:
		return bad("is larger than %s; put_file deploys reviewable text files only", Bytes(MaxPutFile))
	case !utf8.Valid(b):
		return bad("is not valid UTF-8 – put_file deploys text files only, binary content is not supported")
	case strings.ContainsRune(string(b), '\r'):
		return bad("contains CR characters (Windows line endings) – convert it to LF (for a file from git: in the repository, then commit) and submit again")
	}
	if err := checkText("file content", string(b), true); err != nil {
		return bad("cannot be reviewed: %v", err)
	}
	return nil
}

// fetchSource returns the content of pf at its commit, fetched through the
// ro access of the source's target (admit: rights and activation).
func (g *Gate) fetchSource(ctx context.Context, p access.Principal, n int, pf *approval.PutFile) ([]byte, error) {
	src, err := g.sourceFor(p, pf.Source)
	if err != nil {
		return nil, err
	}
	l, err := g.admit(p, src.Target, access.RO)
	if err != nil {
		var ge *Error
		if errors.As(err, &ge) && ge.Code == CodeNotFound {
			return nil, errSourceNotFound(pf.Source)
		}
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, g.callTimeout())
	defer cancel()
	secret, auth, mintKey, err := l.httpCredential(ctx, l.target.RO, sideRO)
	if err != nil {
		return nil, err
	}
	defer vault.Wipe(secret)
	m := g.outMask(secret)
	do := func(path, accept string, max int) (*httpexec.Response, error) {
		req := httpexec.Request{Method: "GET", Path: path, Headers: map[string]string{"Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}}
		res, err := httpexec.Do(ctx, httpexec.Spec{BaseURL: l.target.BaseURL, Auth: auth, Secret: secret, TLSFingerprint: l.target.TLSFingerprint, TLSServerName: l.target.TLSServerName, TLSLegacyRSA: l.target.TLSLegacyRSA,
			Timeout: g.callTimeout(), MaxBody: max, Dial: l.dialer(ctx), Idempotent: true}, req)
		e := audit.Event{Type: audit.TypeRO, Target: l.name, Method: "GET", Path: path, Message: "put_file: fetch from source " + pf.Source}
		if err != nil {
			e.Type, e.Code, e.Message = audit.TypeError, CodeTarget, m.mask(err.Error())
			g.record(ctx, p, e)
			if ge := targetError(err, m); ge.Code != CodeTarget {
				return nil, ge
			}
			return nil, errf(CodeTarget, "step %d: fetching from source %q failed: %s", n, pf.Source, m.mask(err.Error()))
		}
		e.Status = res.Status
		g.record(ctx, p, e) // never the content
		if g.dropRejected(ctx, l, mintKey, res.Status) {
			return nil, errf(CodeTarget, "step %d: source %q: %s", n, pf.Source, tokenRejectedNote)
		}
		return res, nil
	}
	return githubFetch(n, pf, do)
}

// githubFetch fetches pf through the GitHub REST API: it verifies that the
// commit is a commit of the repository with exactly this SHA, then fetches
// the file's raw bytes at that commit. (The only provider; another one would
// be a function of the same shape.)
func githubFetch(n int, pf *approval.PutFile, do func(path, accept string, max int) (*httpexec.Response, error)) ([]byte, error) {
	repo := escapeSegments(pf.Repo)
	res, err := do("/repos/"+repo+"/commits/"+pf.Commit, "application/vnd.github.sha", 4<<10)
	if err != nil {
		return nil, err
	}
	switch {
	case res.Status == http.StatusNotFound || res.Status == http.StatusUnprocessableEntity:
		return nil, errf(CodeBadRequest, "step %d: commit %s is not a commit of %s in source %q – push it first, and give the full SHA of that commit", n, pf.Commit, pf.Repo, pf.Source).see("writing")
	case res.Status != http.StatusOK:
		return nil, errf(CodeTarget, "step %d: source %q answered HTTP %d when asked for commit %s", n, pf.Source, res.Status, pf.Commit)
	}
	if got := commitSHA(res.Body); got != pf.Commit {
		return nil, errf(CodeDenied, "step %d: source %q resolved %s to a different commit – only a full commit SHA of the repository is accepted", n, pf.Source, pf.Commit).see("writing")
	}
	res, err = do("/repos/"+repo+"/contents/"+escapeSegments(pf.Path)+"?ref="+pf.Commit, "application/vnd.github.raw+json", MaxPutFile+1)
	if err != nil {
		return nil, err
	}
	switch {
	case res.Status == http.StatusNotFound:
		return nil, errf(CodeBadRequest, "step %d: %q does not exist at commit %s of %s – check the path (relative to the repository root) and that the commit contains the file", n, pf.Path, pf.Commit, pf.Repo).see("writing")
	case res.Status != http.StatusOK:
		return nil, errf(CodeTarget, "step %d: source %q answered HTTP %d when asked for %q", n, pf.Source, res.Status, pf.Path)
	case strings.HasPrefix(strings.ToLower(res.Headers["Content-Type"]), "application/json"):
		// raw+json answers JSON for what is not a file (a directory listing)
		return nil, errf(CodeBadRequest, "step %d: %q at commit %s is not a file (a directory?) – put_file deploys one file per step", n, pf.Path, pf.Commit).see("writing")
	case res.Truncated || len(res.Body) > MaxPutFile:
		return nil, errf(CodeBadRequest, "step %d: the file is larger than %s; put_file deploys reviewable text files only", n, Bytes(MaxPutFile)).see("limits")
	}
	return []byte(res.Body), nil
}

// commitSHA reads the SHA from a commit answer: the plain SHA of the
// application/vnd.github.sha media type, or the "sha" of a JSON answer.
func commitSHA(body string) string {
	b := strings.TrimSpace(body)
	if reCommit.MatchString(b) {
		return b
	}
	var c struct {
		SHA string `json:"sha"`
	}
	if json.Unmarshal([]byte(b), &c) == nil {
		return c.SHA
	}
	return ""
}

// escapeSegments escapes every segment of a slash-separated path.
func escapeSegments(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// ── remote commands ─────────────────────────────────────────────────────────

// putSSH runs one gate-constructed command with the rw account of the lease's
// target. The rw ssh_prefix of an rw filter is not applied: it prepares a
// login environment (e.g. for `ha`), and these commands need only POSIX sh
// and file tools.
func (g *Gate) putSSH(ctx context.Context, l *lease, key []byte, cmd string, stdin []byte, idempotent bool) (*sshexec.Result, error) {
	t := l.target
	return sshexec.Run(ctx, sshexec.Spec{
		Host: t.Host, Port: t.Port, HostKey: t.HostKey, User: t.RW.User, Key: key,
		Timeout: g.rwTimeout(), MaxOutput: MaxPutOld + 64<<10, Stdin: stdin, Dial: l.dialer(ctx), Idempotent: idempotent,
	}, cmd)
}

// putState reads dest with an already leased key.
func (g *Gate) putState(ctx context.Context, l *lease, key []byte, dest string) (remoteFile, error) {
	m := g.outMask()
	res, err := g.putSSH(ctx, l, key, putStateCmd(dest), nil, true)
	if err != nil {
		return remoteFile{}, errors.New(stepError(err, m))
	}
	if res.ExitCode != 0 || res.Truncated {
		return remoteFile{}, fmt.Errorf("reading %q on the target failed (exit code %d): %s", dest, res.ExitCode, clipText(m.mask(strings.TrimSpace(res.Stderr)), 512))
	}
	return parseState(res.Stdout)
}

// putReadState reads the destination at submission (audited; never the
// content).
func (g *Gate) putReadState(ctx context.Context, l *lease, n int, dest string) (remoteFile, error) {
	key, err := l.secret(ctx, vault.KindSSH, l.target.RW.Credential)
	if err != nil {
		return remoteFile{}, err
	}
	defer vault.Wipe(key)
	ctx, cancel := context.WithTimeout(ctx, g.rwTimeout())
	defer cancel()
	st, err := g.putState(ctx, l, key, dest)
	e := audit.Event{Type: audit.TypeRO, Target: l.name, Command: putStateCmd(dest), Message: "put_file: read the current file"}
	if err != nil {
		e.Type, e.Code, e.Message = audit.TypeError, CodeTarget, err.Error()
		g.record(ctx, l.p, e)
		return remoteFile{}, errf(CodeTarget, "step %d: %v", n, err)
	}
	e.Message += ": " + st.Kind
	g.record(ctx, l.p, e)
	return st, nil
}

// errTargetChanged is the step error when the destination is not what was
// approved.
func errTargetChanged(dest, what string) string {
	return (&Error{Code: CodeTargetChanged, Msg: fmt.Sprintf("the file %q on the target changed since approval (%s); nothing was written – submit the request again", dest, what)}).Error()
}

// sameAsPinned compares the current state of dest with the approved one and
// says what differs ("" if nothing).
func sameAsPinned(st remoteFile, old approval.OldFile) string {
	switch {
	case st.Kind != fileRegular && st.Kind != fileAbsent:
		return "it is now a " + st.Kind
	case !old.Exists && st.Kind == fileRegular:
		return "it was created"
	case old.Exists && st.Kind == fileAbsent:
		return "it was deleted"
	case !old.Exists:
		return ""
	case !st.Read:
		return "its content changed"
	}
	sum := sha256.Sum256(st.Content)
	switch {
	case hex.EncodeToString(sum[:]) != old.SHA256:
		return "its content changed"
	case st.Mode != old.Mode:
		return "its mode changed"
	case st.Owner != old.Owner:
		return "its owner changed"
	}
	return ""
}

// rwPut executes one approved put_file step: check that the destination is
// still in the approved state, write the stored bytes to a temporary file,
// rename it over the destination, read it back. Nothing is fetched from the
// source. On any failure after the temporary file was created it is removed.
func (g *Gate) rwPut(ctx context.Context, l *lease, pf *approval.PutFile) approval.StepResult {
	m := g.outMask()
	fail := func(format string, a ...any) approval.StepResult {
		return approval.StepResult{Error: clipText(m.mask(fmt.Sprintf(format, a...)), maxAuditText)}
	}
	sum := sha256.Sum256(pf.Content)
	if pf.Content == nil || len(pf.Content) != pf.NewSize || hex.EncodeToString(sum[:]) != pf.NewSHA256 {
		return fail("the stored content does not match the approved hash; nothing was written")
	}
	key, err := l.secret(ctx, vault.KindSSH, l.target.RW.Credential)
	if err != nil {
		return approval.StepResult{Error: err.Error()}
	}
	defer vault.Wipe(key)
	ctx, cancel := context.WithTimeout(ctx, g.rwTimeout())
	defer cancel()

	st, err := g.putState(ctx, l, key, pf.Dest)
	if err != nil {
		return fail("%v; nothing was written", err)
	}
	if what := sameAsPinned(st, pf.Old); what != "" {
		return approval.StepResult{Error: errTargetChanged(pf.Dest, what)}
	}

	tmp := putTmpName(pf.Dest)
	cleanup := func() string {
		// a fresh context: the step's may have ended
		cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer ccancel()
		res, err := g.putSSH(cctx, l, key, putCleanupCmd(tmp), nil, true)
		if err != nil || res.ExitCode != 0 {
			return fmt.Sprintf(" The temporary directory %s could not be removed – remove it on the target.", tmp)
		}
		return ""
	}
	res, err := g.putSSH(ctx, l, key, putWriteCmd(tmp), pf.Content, false)
	if err != nil || res.ExitCode != 0 {
		why := ""
		if err != nil {
			why = stepError(err, m)
		} else {
			why = fmt.Sprintf("exit code %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
		}
		return fail("writing the temporary file next to %q failed (%s); the file on the target is unchanged.%s", pf.Dest, clipText(why, 512), cleanup())
	}
	res, err = g.putSSH(ctx, l, key, putInstallCmd(tmp, pf.Dest, pf.Mode, pf.Old.Owner, pf.Old.Exists), nil, false)
	switch {
	case err != nil && stepOutcome(err) == approval.OutcomeUnknown:
		res := fail("installing the file was started, but its result did not arrive (%s); the file may or may not have been replaced – read %q before submitting again.%s", clipText(stepError(err, m), 512), pf.Dest, cleanup())
		res.Outcome = approval.OutcomeUnknown
		return res
	case err != nil:
		return fail("installing the file could not be started (%s); the file on the target is unchanged.%s", clipText(stepError(err, m), 512), cleanup())
	case res.ExitCode == installTmp:
		return fail("the temporary directory %s was replaced or changed on the target while the file was written – somebody else can write the directory of %q; nothing was installed and the file is unchanged. Check the target.%s", tmp, pf.Dest, cleanup())
	case res.ExitCode == installChanged:
		return approval.StepResult{Error: errTargetChanged(pf.Dest, "it appeared, disappeared or changed type while it was written") + cleanup()}
	case res.ExitCode != 0:
		return fail("installing the file failed (exit code %d: %s); the file on the target is unchanged.%s", res.ExitCode, clipText(strings.TrimSpace(res.Stderr), 512), cleanup())
	}
	ownerNote := ""
	if pf.Old.Owner != "" {
		ownerNote = ", owner " + pf.Old.Owner + " kept"
		if strings.Contains(res.Stdout, chownFailed) {
			ownerNote = ", owner " + pf.Old.Owner + " NOT kept (the account cannot chown; the file belongs to the account now)"
		}
	}
	after, err := g.putState(ctx, l, key, pf.Dest)
	if err != nil {
		return fail("the file was written, but reading it back failed: %v", err)
	}
	asum := sha256.Sum256(after.Content)
	switch {
	case after.Kind != fileRegular || !after.Read || hex.EncodeToString(asum[:]) != pf.NewSHA256:
		return fail("verification failed: after writing, %q on the target does not have the approved content (sha256 %s) – check the target", pf.Dest, pf.NewSHA256)
	case after.Mode != pf.Mode:
		return fail("verification failed: %q has mode %s, %s was applied – check the target", pf.Dest, after.Mode, pf.Mode)
	}
	verb := "replaced"
	if !pf.Old.Exists {
		verb = "created"
	}
	return approval.StepResult{OK: true, Output: fmt.Sprintf("%s %s: %d bytes, sha256 %s, mode %s%s", verb, pf.Dest, pf.NewSize, pf.NewSHA256, pf.Mode, ownerNote)}
}

// putSummary is one put_file step for the audit log (never the content).
func putSummary(pf *approval.PutFile) string {
	old := "absent"
	if pf.Old.Exists {
		old = fmt.Sprintf("%d bytes sha256 %s mode %s", pf.Old.Size, pf.Old.SHA256, pf.Old.Mode)
	}
	s := fmt.Sprintf("put_file %s %s@%s -> %s", pf.Source, pf.Path, pf.Commit, pf.Dest)
	if pf.Inline {
		s = "put_file inline -> " + pf.Dest
	}
	if pf.NewSHA256 != "" {
		s += fmt.Sprintf(" (new %d bytes sha256 %s mode %s; old %s)", pf.NewSize, pf.NewSHA256, pf.Mode, old)
	}
	return s
}
