package gate

// The remote side of put_file. An ssh target offers only an exec channel, so
// the gate writes a file with a few commands it constructs itself. Rules:
//
//   - Every command is "sh -c '<script>'": the script runs in the target's
//     POSIX sh whatever the account's login shell is (zsh in some add-ons),
//     and the login shell sees one quoted literal.
//   - Inside the script the only text that did not come from the gate is
//     dest (validated: absolute, normalised, printable, no newline), always
//     single-quoted by policy.Quote; the temporary name is the directory of
//     dest plus a random name made by the gate; mode and owner are digits
//     the gate parsed or configured. Paths always start with "/", so no
//     argument can be taken for an option (no "--" needed).
//   - Only POSIX sh and tools present in GNU coreutils and BusyBox: test
//     (-L, -d, -f, -e), ls -ldn (mode string and numeric owner, parsed by
//     the gate – stat's format options differ between GNU and BusyBox), wc
//     -c, cat, chown, chmod, mv -f, rm -f, umask, set -C (noclobber: the
//     temporary file is created exclusively, O_EXCL in dash, bash and
//     BusyBox ash). Hashing is done by the gate on what cat returns, so no
//     sha256sum is needed on the target.
//   - The content travels on standard input, never in the command.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

// stateMarker starts the first line of the state command's output.
const stateMarker = "agent-gate-state "

// chownFailed is printed by the install command when the owner of the
// replaced file could not be given to the new one (the account may not
// chown); the write goes on.
const chownFailed = "agent-gate-chown-failed"

// Exit codes of the install command.
const (
	installChanged = 3 // the destination is no longer of the pinned type (appeared, disappeared, symlink, directory)
	installChmod   = 4
	installMove    = 5
)

// Kinds of a remote path in the state output.
const (
	fileAbsent    = "absent"
	fileRegular   = "file"
	fileSymlink   = "symlink"
	fileDirectory = "directory"
	fileOther     = "other"
)

func shWrap(script string) string { return "sh -c " + policy.Quote(script) }

// putStateCmd reports what dest is: one line "agent-gate-state <kind>"; for a
// regular file then its "ls -ldn" line, its size in bytes, and – when the
// size is at most MaxPutOld – its content. test -L comes first because the
// other tests follow symlinks.
func putStateCmd(dest string) string {
	d := policy.Quote(dest)
	return shWrap(fmt.Sprintf("if test -L %[1]s; then echo %[2]ssymlink; "+
		"elif test -d %[1]s; then echo %[2]sdirectory; "+
		"elif test -f %[1]s; then echo %[2]sfile && ls -ldn %[1]s && n=$(wc -c <%[1]s) && echo $n && if test $n -le %[3]d; then cat %[1]s; fi; "+
		"elif test -e %[1]s; then echo %[2]sother; "+
		"else echo %[2]sabsent; fi", d, stateMarker, MaxPutOld))
}

// putWriteCmd creates tmp exclusively with mode 0600 (umask 077, before any
// byte is written) and writes standard input into it.
func putWriteCmd(tmp string) string {
	return shWrap("umask 077 && set -C && cat >" + policy.Quote(tmp))
}

// putInstallCmd gives tmp the owner of the replaced file (where the account
// can; a failure is reported, not fatal) and its final mode, checks that
// dest is still of the pinned type, and renames tmp over dest (atomic within
// one directory).
func putInstallCmd(tmp, dest, mode, owner string, exists bool) string {
	t, d := policy.Quote(tmp), policy.Quote(dest)
	var b strings.Builder
	if owner != "" {
		fmt.Fprintf(&b, "chown %s %s 2>/dev/null || echo %s; ", owner, t, chownFailed)
	}
	fmt.Fprintf(&b, "chmod %s %s || exit %d; ", mode, t, installChmod)
	fmt.Fprintf(&b, "if test -L %[1]s || test -d %[1]s; then exit %[2]d; fi; ", d, installChanged)
	if exists {
		fmt.Fprintf(&b, "test -f %s || exit %d; ", d, installChanged)
	} else {
		fmt.Fprintf(&b, "if test -e %s; then exit %d; fi; ", d, installChanged)
	}
	fmt.Fprintf(&b, "mv -f %s %s || exit %d", t, d, installMove)
	return shWrap(b.String())
}

// putCleanupCmd removes the temporary file (after any failure).
func putCleanupCmd(tmp string) string { return shWrap("rm -f " + policy.Quote(tmp)) }

// putTmpName returns an unpredictable temporary name next to dest: a hidden
// file whose name has nothing of the agent's text (and does not end in an
// extension a service might load from the directory).
func putTmpName(dest string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return path.Join(path.Dir(dest), ".agent-gate-"+hex.EncodeToString(b)+".tmp")
}

// remoteFile is a parsed state output.
type remoteFile struct {
	Kind    string // fileAbsent, fileRegular, …
	Mode    string // four octal digits (regular files)
	Owner   string // numeric "uid:gid"
	Size    int
	Content []byte // the whole content, when Read
	Read    bool   // Size ≤ MaxPutOld: Content is complete
}

// parseState parses the output of putStateCmd.
func parseState(out string) (remoteFile, error) {
	first, rest, _ := strings.Cut(out, "\n")
	kind, ok := strings.CutPrefix(first, stateMarker)
	if !ok {
		return remoteFile{}, errors.New("unexpected answer from the target")
	}
	switch kind {
	case fileAbsent, fileSymlink, fileDirectory, fileOther:
		if strings.TrimSpace(rest) != "" {
			return remoteFile{}, errors.New("unexpected answer from the target")
		}
		return remoteFile{Kind: kind}, nil
	case fileRegular:
	default:
		return remoteFile{}, errors.New("unexpected answer from the target")
	}
	lsLine, rest, ok1 := strings.Cut(rest, "\n")
	sizeLine, content, ok2 := strings.Cut(rest, "\n")
	if !ok1 || !ok2 {
		return remoteFile{}, errors.New("incomplete answer from the target")
	}
	f := remoteFile{Kind: fileRegular}
	fields := strings.Fields(lsLine)
	if len(fields) < 4 {
		return remoteFile{}, errors.New("unexpected ls output on the target")
	}
	mode, err := parseLsMode(fields[0])
	if err != nil {
		return remoteFile{}, err
	}
	f.Mode = fmt.Sprintf("%04o", mode)
	if !isDigits(fields[2]) || !isDigits(fields[3]) {
		return remoteFile{}, errors.New("unexpected ls output on the target (owner)")
	}
	f.Owner = fields[2] + ":" + fields[3]
	n, err := strconv.Atoi(strings.TrimSpace(sizeLine))
	if err != nil || n < 0 {
		return remoteFile{}, errors.New("unexpected size from the target")
	}
	f.Size = n
	if n <= MaxPutOld {
		if len(content) != n {
			return remoteFile{}, errors.New("the file changed while it was read, or the answer was cut – try again")
		}
		f.Content, f.Read = []byte(content), true
	} else if content != "" {
		return remoteFile{}, errors.New("unexpected answer from the target")
	}
	return f, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parseLsMode converts the mode string of "ls -l" ("-rw-r--r--", possibly
// followed by an ACL / security-context marker "+", ".", "@") of a regular
// file into permission bits including setuid, setgid and sticky.
func parseLsMode(s string) (uint32, error) {
	if len(s) < 10 || s[0] != '-' {
		return 0, errors.New("not a regular file in ls output")
	}
	var m uint32
	bit := func(c, want byte, v uint32) error {
		switch c {
		case want:
			m |= v
		case '-':
		default:
			return fmt.Errorf("unexpected mode string %q", s[:10])
		}
		return nil
	}
	for i, shift := range []uint{6, 3, 0} {
		p := s[1+3*i : 4+3*i]
		if err := bit(p[0], 'r', 4<<shift); err != nil {
			return 0, err
		}
		if err := bit(p[1], 'w', 2<<shift); err != nil {
			return 0, err
		}
		special := []uint32{0o4000, 0o2000, 0o1000}[i]
		lower, upper := byte('s'), byte('S')
		if i == 2 {
			lower, upper = 't', 'T'
		}
		switch p[2] {
		case 'x':
			m |= 1 << shift
		case lower:
			m |= 1<<shift | special
		case upper:
			m |= special
		case '-':
		default:
			return 0, fmt.Errorf("unexpected mode string %q", s[:10])
		}
	}
	return m, nil
}
