package gate

// Test doubles of put_file: a fake GitHub REST API (the source) and a fake
// file system behind the in-process sshd that understands exactly the
// commands the gate constructs (and checks that every command it receives is
// byte for byte one of them).

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

// ── fake GitHub ─────────────────────────────────────────────────────────────

type fakeGitHub struct {
	srv   *httptest.Server
	token string

	mu      sync.Mutex
	commits map[string]string            // requested sha → sha answered ("" = 404)
	files   map[string]map[string]string // sha → path → content
	dirs    map[string]bool              // "sha:path" is a directory
	hits    []string
	auths   []string // Authorization headers received
}

func newFakeGitHub(t *testing.T, token string) *fakeGitHub {
	f := &fakeGitHub{token: token, commits: map[string]string{}, files: map[string]map[string]string{}, dirs: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// commit adds a commit with files.
func (f *fakeGitHub) commit(sha string, files map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commits[sha] = sha
	f.files[sha] = files
}

func (f *fakeGitHub) hitCount() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.hits) }

var (
	reGHCommit   = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/commits/([^/]+)$`)
	reGHContents = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/contents/(.+)$`)
)

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits = append(f.hits, r.Method+" "+r.URL.RequestURI())
	auth := r.Header.Get("Authorization")
	f.auths = append(f.auths, auth)
	if (f.token != "" && auth != "Bearer "+f.token) || (f.token == "" && !strings.HasPrefix(auth, "Bearer ghs")) || r.Method != "GET" {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	if m := reGHCommit.FindStringSubmatch(r.URL.Path); m != nil && m[1] == "owner/infra" {
		got, ok := f.commits[m[2]]
		if !ok || got == "" {
			http.Error(w, `{"message":"No commit found for SHA"}`, http.StatusUnprocessableEntity)
			return
		}
		if r.Header.Get("Accept") != "application/vnd.github.sha" {
			http.Error(w, "wrong accept", http.StatusBadRequest)
			return
		}
		w.Write([]byte(got))
		return
	}
	if m := reGHContents.FindStringSubmatch(r.URL.Path); m != nil && m[1] == "owner/infra" {
		ref := r.URL.Query().Get("ref")
		if r.Header.Get("Accept") != "application/vnd.github.raw+json" {
			http.Error(w, "wrong accept", http.StatusBadRequest)
			return
		}
		if f.dirs[ref+":"+m[2]] {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Write([]byte(`[{"type":"file","name":"a.yaml"}]`))
			return
		}
		c, ok := f.files[ref][m[2]]
		if !ok {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.github.raw; charset=utf-8")
		w.Write([]byte(c))
		return
	}
	http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
}

// ── fake file system behind the sshd ────────────────────────────────────────

type ffile struct {
	kind     string // fileRegular, fileDirectory, fileSymlink, fileOther
	content  []byte
	mode     uint32
	uid, gid int
}

// fakeFS answers the gate's put_file commands on an in-memory tree. The ssh
// account has uid/gid 1000:1000; root (the account may chown) is set per
// test.
type fakeFS struct {
	t *testing.T

	mu     sync.Mutex
	files  map[string]*ffile
	root   bool
	counts map[string]int // commands of each kind so far
	// fail injects a failure: "<kind>#<n>" (the n-th command of that kind,
	// from 1) → exit code; the command has no effect, except a failed write,
	// which leaves a partial temporary file (like a full disk).
	fail map[string]int
	// before runs (with the lock held) before the n-th command of a kind
	// is applied – to change the tree between commands.
	before func(kind string, n int, files map[string]*ffile)
	cmds   []string // every command received
	other  []string // commands that were not put_file commands
	// rmFails: rm -f does not remove the temporary file
	rmFails bool
}

func newFakeFS(t *testing.T) *fakeFS {
	return &fakeFS{t: t, files: map[string]*ffile{
		"/config":             {kind: fileDirectory, mode: 0o755},
		"/config/automations": {kind: fileDirectory, mode: 0o755},
	}, counts: map[string]int{}, fail: map[string]int{}}
}

func (f *fakeFS) put(p, content string, mode uint32, uid, gid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[p] = &ffile{kind: fileRegular, content: []byte(content), mode: mode, uid: uid, gid: gid}
}

func (f *fakeFS) get(p string) *ffile {
	f.mu.Lock()
	defer f.mu.Unlock()
	if x := f.files[p]; x != nil {
		c := *x
		c.content = append([]byte(nil), x.content...)
		return &c
	}
	return nil
}

// temps lists temporary files left anywhere.
func (f *fakeFS) temps() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for p := range f.files {
		if strings.Contains(path.Base(p), ".agent-gate-") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func (f *fakeFS) count(kind string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.counts[kind] }

func (f *fakeFS) received() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

// quotedWords returns the single-quoted words of a script as the shell
// would read them (a quote written as '\” joins the parts).
func quotedWords(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		if s[i] != '\'' {
			continue
		}
		var w strings.Builder
		for {
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return out
			}
			w.WriteString(s[i+1 : i+1+j])
			i += 1 + j
			if strings.HasPrefix(s[i+1:], `\''`) {
				w.WriteByte('\'')
				i += 3
				continue
			}
			break
		}
		out = append(out, w.String())
	}
	return out
}

var (
	reChown = regexp.MustCompile(`^chown ([0-9]+:[0-9]+) `)
	reChmod = regexp.MustCompile(`chmod ([0-7]+) `)
)

func lsModeString(m uint32) string {
	b := []byte("-rwxrwxrwx")
	for i := 0; i < 9; i++ {
		if m&(1<<(8-i)) == 0 {
			b[1+i] = '-'
		}
	}
	if m&0o4000 != 0 {
		b[3] = map[bool]byte{true: 's', false: 'S'}[m&0o100 != 0]
	}
	if m&0o2000 != 0 {
		b[6] = map[bool]byte{true: 's', false: 'S'}[m&0o010 != 0]
	}
	if m&0o1000 != 0 {
		b[9] = map[bool]byte{true: 't', false: 'T'}[m&0o001 != 0]
	}
	return string(b)
}

// handle is the sshtest.Handler.
func (f *fakeFS) handle(cmd string, stdin []byte) (string, string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, cmd)
	inner, ok := strings.CutPrefix(cmd, "sh -c '")
	if !ok || !strings.HasSuffix(inner, "'") {
		f.other = append(f.other, cmd)
		return "ran: " + cmd, "", 0
	}
	inner = strings.ReplaceAll(strings.TrimSuffix(inner, "'"), `'\''`, "'")
	words := quotedWords(inner)
	var kind string
	switch {
	case strings.HasPrefix(inner, "if test -L "):
		kind = "state"
		if len(words) == 0 || cmd != putStateCmd(words[0]) {
			f.t.Errorf("not a state command: %q", cmd)
			return "", "bad command", 99
		}
	case strings.HasPrefix(inner, "umask 077 && set -C && cat >"):
		kind = "write"
		if len(words) != 1 || cmd != putWriteCmd(words[0]) {
			f.t.Errorf("not a write command: %q", cmd)
			return "", "bad command", 99
		}
	case strings.HasPrefix(inner, "rm -f "):
		kind = "cleanup"
		if len(words) != 1 || cmd != putCleanupCmd(words[0]) {
			f.t.Errorf("not a cleanup command: %q", cmd)
			return "", "bad command", 99
		}
	case strings.Contains(inner, "mv -f "):
		kind = "install"
	default:
		f.t.Errorf("unknown put command %q", cmd)
		return "", "bad command", 99
	}
	f.counts[kind]++
	n := f.counts[kind]
	if f.before != nil {
		f.before(kind, n, f.files)
	}
	code, inject := f.fail[fmt.Sprintf("%s#%d", kind, n)]
	switch kind {
	case "state":
		if inject {
			return "", "injected failure", code
		}
		return f.state(words[0]), "", 0
	case "write":
		tmp := words[0]
		if x := f.files[tmp]; x != nil {
			return "", "sh: cannot create " + tmp + ": File exists", 2
		}
		if d := f.files[path.Dir(tmp)]; d == nil || d.kind != fileDirectory {
			return "", "sh: cannot create " + tmp + ": Directory nonexistent", 2
		}
		content := append([]byte(nil), stdin...)
		if inject {
			content = content[:len(content)/2]
		}
		f.files[tmp] = &ffile{kind: fileRegular, content: content, mode: 0o600, uid: 1000, gid: 1000}
		if inject {
			return "", "write error: No space left on device", code
		}
		return "", "", 0
	case "cleanup":
		if inject {
			return "", "injected failure", code
		}
		if f.rmFails {
			return "", "rm: cannot remove: Read-only file system", 1
		}
		delete(f.files, words[0])
		return "", "", 0
	}
	// install: [chown T] chmod T, test D…, mv T D
	owner := ""
	if m := reChown.FindStringSubmatch(inner); m != nil {
		owner = m[1]
	}
	mm := reChmod.FindStringSubmatch(inner)
	if mm == nil || len(words) < 2 {
		f.t.Errorf("not an install command: %q", cmd)
		return "", "bad command", 99
	}
	tmp, dest := words[0], words[len(words)-1]
	exists := strings.Contains(inner, "test -f "+policy.Quote(dest)+" || exit")
	if cmd != putInstallCmd(tmp, dest, mm[1], owner, exists) {
		f.t.Errorf("install command differs from the template: %q", cmd)
		return "", "bad command", 99
	}
	if inject {
		return "", "injected failure", code
	}
	out := ""
	t := f.files[tmp]
	if t == nil {
		return "", "chmod: " + tmp + ": No such file or directory", installChmod
	}
	if owner != "" {
		var uid, gid int
		fmt.Sscanf(owner, "%d:%d", &uid, &gid)
		if f.root || (uid == 1000 && gid == 1000) {
			t.uid, t.gid = uid, gid
		} else {
			out += chownFailed + "\n"
		}
	}
	var mode uint32
	fmt.Sscanf(mm[1], "%o", &mode)
	t.mode = mode
	d := f.files[dest]
	switch {
	case d != nil && (d.kind == fileSymlink || d.kind == fileDirectory):
		return out, "", installChanged
	case exists && (d == nil || d.kind != fileRegular):
		return out, "", installChanged
	case !exists && d != nil:
		return out, "", installChanged
	}
	f.files[dest] = t
	delete(f.files, tmp)
	return out, "", 0
}

func (f *fakeFS) state(p string) string {
	x := f.files[p]
	switch {
	case x == nil:
		return stateMarker + fileAbsent + "\n"
	case x.kind != fileRegular:
		return stateMarker + x.kind + "\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%sfile\n%s    1 %d     %d    %d Dec  6 10:00 %s\n%d\n", stateMarker, lsModeString(x.mode), x.uid, x.gid, len(x.content), p, len(x.content))
	if len(x.content) <= MaxPutOld {
		b.Write(x.content)
	}
	return b.String()
}
