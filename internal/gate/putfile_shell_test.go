package gate

// The remote commands of put_file run in a real POSIX shell on a real
// directory: the sshd's handler executes each command with the login shell
// (dash, or the system sh), and the inner `sh -c` is the system sh or – with
// a wrapper first in PATH – dash. Skipped where no shell is available.
// BusyBox ash is not covered here (not installed on the development machine).

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

// toPosix turns a Windows path (C:\x\y) into the MSYS form (/c/x/y) the
// shell understands; other paths are returned unchanged.
func toPosix(p string) string {
	if runtime.GOOS != "windows" || len(p) < 2 || p[1] != ':' {
		return p
	}
	return "/" + strings.ToLower(p[:1]) + filepath.ToSlash(p[2:])
}

type shellVariant struct {
	name  string
	outer string // the login shell running the command
	path  string // PATH for the command (an inner sh wrapper first, or "")
}

func shellVariants(t *testing.T) []shellVariant {
	if runtime.GOOS == "windows" {
		// the put commands check the mode of their temporary directory, which
		// an MSYS shell on NTFS does not keep (0700 reads back as 0755)
		t.Skip("the put commands need a POSIX file system")
	}
	var out []shellVariant
	sh, errSh := exec.LookPath("sh")
	dash, errDash := exec.LookPath("dash")
	if errSh == nil {
		out = append(out, shellVariant{name: "sh", outer: sh})
	}
	if errDash == nil {
		out = append(out, shellVariant{name: "dash-login", outer: dash})
		// dash as the inner sh: a wrapper named sh first in PATH
		dir := t.TempDir()
		// no "#!" line (the path may contain spaces): the shell runs a file
		// without one as a script itself (ENOEXEC)
		wrapper := "exec " + policy.Quote(toPosix(dash)) + " \"$@\"\n"
		if err := os.WriteFile(filepath.Join(dir, "sh"), []byte(wrapper), 0o755); err == nil {
			sep := string(os.PathListSeparator)
			v := shellVariant{name: "dash-inner", outer: dash, path: dir + sep + os.Getenv("PATH")}
			// make sure the inner sh really is dash
			if o, _, _ := v.handler(t)(`sh -c 'echo ${BASH_VERSION:-not-bash}'`, nil); strings.TrimSpace(o) == "not-bash" {
				out = append(out, v)
			} else {
				t.Logf("dash as the inner sh not available: %q", o)
			}
		}
	}
	if len(out) == 0 {
		t.Skip("no POSIX shell available")
	}
	return out
}

func (v shellVariant) handler(t *testing.T) sshtest.Handler {
	return func(cmd string, stdin []byte) (string, string, int) {
		c := exec.Command(v.outer, "-c", cmd)
		c.Stdin = bytes.NewReader(stdin)
		var out, errOut bytes.Buffer
		c.Stdout, c.Stderr = &out, &errOut
		if v.path != "" {
			c.Env = append(os.Environ(), "PATH="+v.path)
		}
		err := c.Run()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Errorf("run %s: %v", v.outer, err)
			code = 127
		}
		return out.String(), errOut.String(), code
	}
}

func TestPutRealShell(t *testing.T) {
	for _, v := range shellVariants(t) {
		t.Run(v.name, func(t *testing.T) { realShellFlow(t, v) })
	}
}

func realShellFlow(t *testing.T, v shellVariant) {
	gh := newFakeGitHub(t, ghToken)
	e := newEnvWith(t, "http://127.0.0.1:1", strings.ReplaceAll(putExtra, "GHBASE", gh.srv.URL))
	key, pub := sshtest.ClientKey(t)
	srv := sshtest.StartWith(t, pub, v.handler(t))
	dir := t.TempDir()
	root := toPosix(dir)
	host, port := srv.HostPort()
	tg := e.g.conf().Targets["ha"]
	tg.Host, tg.Port, tg.HostKey = host, port, srv.HostKeyLine()
	tg.Put = &config.Put{Sources: []string{"infra"}, Roots: []string{root}, DenyPaths: []string{"**/secrets.yaml"}, Mode: "0644"}
	e.g.conf().Targets["ha"] = tg
	e.src.data["token:gh"] = []byte(ghToken)
	e.src.data["ssh:ha-rw"] = key
	e.src.data["ssh:ha"] = []byte(haROCred)
	grant(t, e.g, "agent-gate-scope-deploy", "ha", access.Grant{Right: access.RW})
	grant(t, e.g, "agent-gate-scope-deploy", "gh", access.Grant{Right: access.RO})
	newContent := "- id: a\n  alias: B\n- id: c\n"
	gh.commit(commitA, map[string]string{"ha/site/a.yaml": newContent, "ha/site/nonl.yaml": "x: 1"})
	activate(t, e.g, deployer)
	pe := &putEnv{env: e, gh: gh}

	name := "it's a $HOME `id` ; file.yaml"
	if runtime.GOOS != "windows" {
		name = "it's a $HOME `id` ; \"quoted\" file.yaml"
	}
	dest := root + "/" + name
	local := filepath.Join(dir, name)

	// a new file
	r, err := pe.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/a.yaml", dest))
	if err != nil {
		t.Fatal(err)
	}
	if r.Steps[0].Put.Old.Exists {
		t.Fatal("exists")
	}
	if st := pe.approveAndWait(t, deployer, r); st.State != approval.Done {
		t.Fatalf("create: %+v", st.Results)
	}
	if b, err := os.ReadFile(local); err != nil || string(b) != newContent {
		t.Fatalf("created %q %v", b, err)
	}

	// replace it (the state read parses the real ls and wc output)
	if err := os.WriteFile(local, []byte("old: content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err = pe.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/nonl.yaml", dest))
	if err != nil {
		t.Fatal(err)
	}
	pf := r.Steps[0].Put
	if !pf.Old.Exists || pf.Old.SHA256 != sum("old: content\n") || pf.Old.Size != 13 || len(pf.Old.Mode) != 4 || !strings.Contains(pf.Old.Owner, ":") || pf.OldText != "old: content\n" {
		t.Fatalf("old state %+v", pf.Old)
	}
	if st := pe.approveAndWait(t, deployer, r); st.State != approval.Done {
		t.Fatalf("replace: %+v", st.Results)
	}
	if b, _ := os.ReadFile(local); string(b) != "x: 1" {
		t.Fatalf("replaced %q", b)
	}

	// changed after approval: nothing written
	if err := os.WriteFile(local, []byte("old: content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err = pe.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/a.yaml", dest))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(local, []byte("edited\n"), 0o644)
	if st := pe.approveAndWait(t, deployer, r); st.State != approval.Failed || !strings.HasPrefix(st.Results[0].Error, "target_changed:") {
		t.Fatalf("toctou: %+v", st.Results)
	}
	if b, _ := os.ReadFile(local); string(b) != "edited\n" {
		t.Fatalf("written anyway: %q", b)
	}

	// a directory is refused at submission; the install command refuses one
	// that appears, and cleanup removes the temporary file
	sub := filepath.Join(dir, "sub.yaml")
	os.Mkdir(sub, 0o755)
	if _, err := pe.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/a.yaml", root+"/sub.yaml")); code(err) != CodeDenied {
		t.Fatalf("directory: %v", err)
	}
	run := v.handler(t)
	tmp := putTmpName(root + "/sub.yaml")
	if _, _, c := run(putWriteCmd(tmp), []byte("x")); c != 0 {
		t.Fatalf("write: %d", c)
	}
	if _, _, c := run(putWriteCmd(tmp), []byte("y")); c == 0 {
		t.Fatal("the temporary file was not created exclusively")
	}
	if _, _, c := run(putInstallCmd(tmp, root+"/sub.yaml", "0644", "", false), nil); c != installChanged {
		t.Fatalf("install over a directory: exit %d", c)
	}
	if _, _, c := run(putCleanupCmd(tmp), nil); c != 0 {
		t.Fatalf("cleanup: %d", c)
	}
	entries, _ := os.ReadDir(dir)
	for _, en := range entries {
		if strings.Contains(en.Name(), ".agent-gate-") {
			t.Errorf("temporary file left: %s", en.Name())
		}
	}
	// a symlink (where the system can create one)
	link := filepath.Join(dir, "link.yaml")
	if os.Symlink(local, link) == nil {
		out, _, _ := run(putStateCmd(root+"/link.yaml"), nil)
		if st, err := parseState(out); err != nil || st.Kind != fileSymlink {
			t.Errorf("symlink state %+v %v (%q)", st, err, out)
		}
	}
	// a file larger than the gate reads: size only
	bigPath := filepath.Join(dir, "big.yaml")
	os.WriteFile(bigPath, bytes.Repeat([]byte("a"), MaxPutOld+1), 0o644)
	out, _, c := run(putStateCmd(root+"/big.yaml"), nil)
	if st, err := parseState(out); c != 0 || err != nil || st.Read || st.Size != MaxPutOld+1 {
		t.Errorf("big file state %+v %v", st, err)
	}
	// absent
	out, _, _ = run(putStateCmd(root+"/nothing.yaml"), nil)
	if st, err := parseState(out); err != nil || st.Kind != fileAbsent {
		t.Errorf("absent %+v %v", st, err)
	}

}
