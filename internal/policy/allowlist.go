package policy

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Rule restricts the arguments of one allowlisted program. The zero Rule allows
// any arguments (subject to the allowlist's denied paths).
type Rule struct {
	// NoArgs allows the program only without arguments.
	NoArgs bool
	// FirstArgIn requires the first argument to be one of these (e.g. uci show|get).
	FirstArgIn []string
	// LastArgIn requires the last argument to be one of these (e.g. ip … show).
	LastArgIn []string
	// DenyWords rejects any argument equal to one of these.
	DenyWords []string
	// DenyPrefixes rejects any argument starting with one of these
	// (covers -exec / -execdir, --vacuum-size=1G, …).
	DenyPrefixes []string
	// DenyOptions are long option names (without dashes). Because getopt_long and
	// similar parsers accept unambiguous abbreviations ("--rot" == "--rotate"),
	// an argument is rejected when its option name is a prefix of a denied name.
	DenyOptions []string
	// SingleDashLong treats "-name" like "--name" for DenyOptions (iproute2 style,
	// where "-ba" means "-batch").
	SingleDashLong bool
	// DenyShortFlags rejects single-dash flag groups containing any of these
	// letters, so combined flags like "-Hc" are caught too.
	DenyShortFlags string
	// ArgsPattern, if set, must match the arguments joined by single spaces
	// (anchored). Arguments containing spaces are then rejected so that the
	// joined form is unambiguous.
	ArgsPattern *regexp.Regexp
}

// Allowlist is the set of read-only programs for ssh-allowlist targets.
type Allowlist struct {
	Name     string
	Programs map[string]Rule
	// DenyPaths are globs; "**/" at the start matches any leading directories.
	// This is a best-effort guard (a recursive grep still reads a denied file);
	// value masking of the output is the layer that actually protects secrets.
	DenyPaths []string
}

// DeniedError explains why a command was refused. The text is shown to the agent.
type DeniedError struct {
	Reason string
}

func (e *DeniedError) Error() string { return "denied: " + e.Reason }

func deny(format string, a ...any) error {
	return &DeniedError{Reason: fmt.Sprintf(format, a...)}
}

// Check reports whether argv is allowed. argv must come from Split.
func (a *Allowlist) Check(argv []string) error {
	if len(argv) == 0 {
		return ErrEmpty
	}
	prog, args := argv[0], argv[1:]
	rule, ok := a.Programs[prog]
	if !ok {
		return deny("program %q is not on read-only allowlist %q; use another read-only command or an rw request", prog, a.Name)
	}
	if err := rule.check(prog, args); err != nil {
		return err
	}
	for _, arg := range args {
		if p := a.deniedPath(arg); p != "" {
			return deny("path %q matches denied pattern %q (may contain secrets)", arg, p)
		}
		if why := a.evasivePath(arg); why != "" {
			return deny("argument %q %s; with denied paths, use an absolute path without \"..\" and not through /proc/<pid>/root, cwd, fd, exe, task or map_files", arg, why)
		}
	}
	return nil
}

func (r *Rule) check(prog string, args []string) error {
	if r.NoArgs && len(args) > 0 {
		return deny("%s is allowed only without arguments", prog)
	}
	if len(r.FirstArgIn) > 0 && (len(args) == 0 || !slices.Contains(r.FirstArgIn, args[0])) {
		return deny("%s: first argument must be one of %v", prog, r.FirstArgIn)
	}
	if len(r.LastArgIn) > 0 && (len(args) == 0 || !slices.Contains(r.LastArgIn, args[len(args)-1])) {
		return deny("%s: last argument must be one of %v", prog, r.LastArgIn)
	}
	for _, arg := range args {
		if slices.Contains(r.DenyWords, arg) {
			return deny("%s: argument %q is not allowed", prog, arg)
		}
		for _, p := range r.DenyPrefixes {
			if strings.HasPrefix(arg, p) {
				return deny("%s: argument %q is not allowed", prog, arg)
			}
		}
		if name, ok := r.optionName(arg); ok {
			for _, o := range r.DenyOptions {
				if strings.HasPrefix(o, name) {
					return deny("%s: option %q (%s) is not allowed", prog, arg, o)
				}
			}
		}
		if r.DenyShortFlags != "" && len(arg) > 1 && arg[0] == '-' && arg[1] != '-' &&
			strings.ContainsAny(arg[1:], r.DenyShortFlags) {
			return deny("%s: flag %q is not allowed", prog, arg)
		}
	}
	if r.ArgsPattern != nil {
		for _, arg := range args {
			if arg == "" || strings.Contains(arg, " ") {
				return deny("%s: arguments must be single non-empty words", prog)
			}
		}
		if !r.ArgsPattern.MatchString(strings.Join(args, " ")) {
			return deny("%s: arguments do not match the allowed form %s", prog, r.ArgsPattern)
		}
	}
	return nil
}

// optionName returns the option name of arg for DenyOptions matching:
// "--name[=value]" always, "-name[=value]" only with SingleDashLong.
func (r *Rule) optionName(arg string) (string, bool) {
	var name string
	switch {
	case strings.HasPrefix(arg, "--"):
		name = arg[2:]
	case r.SingleDashLong && strings.HasPrefix(arg, "-"):
		name = arg[1:]
	default:
		return "", false
	}
	name, _, _ = strings.Cut(name, "=")
	return name, name != ""
}

// pathCandidates are the parts of arg that may name a path: the whole
// argument, the value of --opt=value and, for a single-dash argument with a
// letter and more text ("-f/etc/shadow", "-rf/etc/shadow"), every remainder
// after its first two characters – a short option's value may be attached.
func pathCandidates(arg string) []string {
	candidates := []string{arg}
	if i := strings.IndexByte(arg, '='); i >= 0 {
		candidates = append(candidates, arg[i+1:])
	}
	if len(arg) > 2 && arg[0] == '-' && isLetter(arg[1]) {
		for i := 2; i < len(arg); i++ {
			candidates = append(candidates, arg[i:])
		}
	}
	return candidates
}

func isLetter(b byte) bool { return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' }

// procLinks are the entries of /proc/<pid> that lead to other files
// ("/proc/self/root/etc/shadow", "/proc/1/cwd/x", "/proc/self/fd/3").
var procLinks = []string{"root", "cwd", "fd", "exe", "task", "map_files"}

// evasivePath reports (a reason, or "") whether arg could name a path that
// deny_paths cannot judge: one with a ".." segment (relative to an unknown
// directory, "../etc/shadow") or one through a procLinks entry of
// /proc/<pid>. The rest of /proc stays readable. Only for allowlists with
// denied paths.
func (a *Allowlist) evasivePath(arg string) string {
	if len(a.DenyPaths) == 0 {
		return ""
	}
	for _, c := range pathCandidates(arg) {
		if slices.Contains(strings.Split(c, "/"), "..") {
			return `has a ".." path segment`
		}
		if comps := strings.Split(path.Clean(c), "/"); len(comps) >= 4 && comps[0] == "" && comps[1] == "proc" &&
			slices.Contains(procLinks, comps[3]) {
			return "goes through a /proc link to other files"
		}
	}
	return ""
}

// deniedPath returns the matching deny pattern for arg, or "".
// All pathCandidates of the argument are checked.
func (a *Allowlist) deniedPath(arg string) string {
	for _, c := range pathCandidates(arg) {
		if c == "" {
			continue
		}
		for _, p := range a.DenyPaths {
			if MatchPath(p, c) {
				return p
			}
		}
	}
	return ""
}

// MatchPath matches a cleaned path against a glob. A leading "**/" matches any
// number of leading directories (including none).
func MatchPath(pattern, p string) bool {
	clean := path.Clean(p)
	if rest, ok := strings.CutPrefix(pattern, "**/"); ok {
		comps := strings.Split(strings.TrimPrefix(clean, "/"), "/")
		for i := range comps {
			if m, _ := path.Match(rest, strings.Join(comps[i:], "/")); m {
				return true
			}
		}
		return false
	}
	m, _ := path.Match(pattern, clean)
	return m
}

// ValidGlob reports whether pattern is a valid deny-path glob.
func ValidGlob(pattern string) bool {
	_, err := path.Match(strings.TrimPrefix(pattern, "**/"), "")
	return err == nil && pattern != ""
}
