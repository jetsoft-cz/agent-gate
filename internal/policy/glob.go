package policy

import (
	"errors"
	"path"
	"strings"
)

// Path globs of put_file (sources.*.paths, targets.*.put.roots / deny_paths,
// rw_filters.*.put): a pattern is split into segments at '/'; a segment "**"
// matches any number of whole segments (also none), every other segment is
// matched against one path segment with path.Match ('*' and '?' never match
// '/', '[…]' classes). A pattern starting with "/" is anchored at the root of
// an absolute path; a pattern starting with "**/" matches at any depth. A
// relative pattern (repository paths) is matched against a relative path.
//
// The path must already be normalised (CleanAbs / CleanRel): matching is
// purely textual, so "/config/../etc" must never reach it.

// MatchGlob reports whether p matches pattern (see above). An absolute
// pattern never matches a relative path and vice versa, except that a
// pattern starting with "**/" matches either.
func MatchGlob(pattern, p string) bool {
	if pattern == "" || p == "" {
		return false
	}
	pabs, gabs := strings.HasPrefix(p, "/"), strings.HasPrefix(pattern, "/")
	if !strings.HasPrefix(pattern, "**/") && pabs != gabs {
		return false
	}
	return matchSegs(splitSegs(pattern), splitSegs(p))
}

func splitSegs(s string) []string {
	s = strings.Trim(s, "/")
	if s == "" {
		return nil
	}
	return strings.Split(s, "/")
}

func matchSegs(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			// collapse runs of "**"
			for len(pat) > 0 && pat[0] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 0 {
				return true
			}
			for i := 0; i <= len(segs); i++ {
				if matchSegs(pat, segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// ValidPathGlob checks a put_file glob: not empty, no empty, "." or ".."
// segment, every segment a valid path.Match pattern, "**" only as a whole
// segment. abs says whether the pattern must be absolute (destinations:
// "/…" or "**/…") or relative (repository paths: no leading "/").
func ValidPathGlob(pattern string, abs bool) error {
	if pattern == "" {
		return errors.New("empty pattern")
	}
	rest := pattern
	switch {
	case abs && strings.HasPrefix(pattern, "/"):
		rest = pattern[1:]
	case strings.HasPrefix(pattern, "**/"):
	case abs:
		return errors.New(`a destination pattern starts with "/" or "**/"`)
	case strings.HasPrefix(pattern, "/"):
		return errors.New(`a repository path pattern is relative (no leading "/")`)
	}
	if rest == "" {
		return errors.New("pattern names no path")
	}
	for _, seg := range strings.Split(rest, "/") {
		switch {
		case seg == "" || seg == "." || seg == "..":
			return errors.New(`empty, "." or ".." segment`)
		case seg == "**":
		case strings.Contains(seg, "**"):
			return errors.New(`"**" must be a whole segment`)
		}
		if _, err := path.Match(seg, ""); err != nil {
			return errors.New("invalid pattern syntax")
		}
	}
	return nil
}

// CleanAbs checks that p is an absolute, normalised path: it starts with "/",
// has no empty, "." or ".." segment (no "//"), no trailing "/" and is not "/"
// itself. It returns a description of the first problem.
func CleanAbs(p string) error {
	if !strings.HasPrefix(p, "/") {
		return errors.New(`must be an absolute path (starting with "/")`)
	}
	if p == "/" {
		return errors.New(`must name a file, not "/"`)
	}
	if strings.HasSuffix(p, "/") {
		return errors.New(`must not end with "/"`)
	}
	for _, seg := range strings.Split(p[1:], "/") {
		switch seg {
		case "":
			return errors.New(`must not contain "//"`)
		case ".", "..":
			return errors.New(`must not contain "." or ".." segments`)
		}
	}
	return nil
}

// CleanRel checks that p is a relative, normalised path with forward
// slashes: no leading or trailing "/", no empty, "." or ".." segment, no
// backslash.
func CleanRel(p string) error {
	switch {
	case p == "":
		return errors.New("is empty")
	case strings.HasPrefix(p, "/"):
		return errors.New(`must be relative to the repository (no leading "/")`)
	case strings.HasSuffix(p, "/"):
		return errors.New(`must name a file (no trailing "/")`)
	case strings.Contains(p, `\`):
		return errors.New(`must use "/" as the separator (no "\")`)
	}
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "":
			return errors.New(`must not contain "//"`)
		case ".", "..":
			return errors.New(`must not contain "." or ".." segments`)
		}
	}
	return nil
}

// Within reports whether the absolute, normalised path p lies inside the
// directory root (also absolute and normalised; "/" is every path). p equal
// to root is not inside it.
func Within(root, p string) bool {
	if root == "/" {
		return p != "/"
	}
	return strings.HasPrefix(p, root+"/")
}
