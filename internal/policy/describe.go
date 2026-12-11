package policy

import (
	"fmt"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
)

// Describe renders the rule in plain English, one sentence per restriction,
// for an agent deciding what to send (gate_help target sheets). Every field
// of Rule is rendered when set (a test reflects over the struct); the zero
// Rule is "any arguments".
func (r Rule) Describe() []string {
	var out []string
	if r.NoArgs {
		out = append(out, "only without arguments")
	}
	if len(r.FirstArgIn) > 0 {
		out = append(out, "the first argument must be one of "+codeList(r.FirstArgIn))
	}
	if len(r.LastArgIn) > 0 {
		out = append(out, "the last argument must be one of "+codeList(r.LastArgIn))
	}
	if len(r.DenyWords) > 0 {
		out = append(out, "these arguments are refused: "+codeList(r.DenyWords))
	}
	if len(r.DenyPrefixes) > 0 {
		out = append(out, "arguments starting with any of these are refused: "+codeList(r.DenyPrefixes))
	}
	if len(r.DenyOptions) > 0 {
		opts := make([]string, len(r.DenyOptions))
		for i, o := range r.DenyOptions {
			opts[i] = "--" + o
		}
		o := r.DenyOptions[0]
		abbr := o[:max(1, len(o)-2)]
		out = append(out, fmt.Sprintf("these long options are refused, including any abbreviation of them (`--%s` counts as `--%s`): %s", abbr, o, codeList(opts)))
	}
	if r.SingleDashLong {
		out = append(out, "a single-dash option `-name` counts as the long option `--name`")
	}
	if r.DenyShortFlags != "" {
		var flags []string
		for _, c := range r.DenyShortFlags {
			flags = append(flags, "-"+string(c))
		}
		out = append(out, "these short flags are refused, also inside combined flags such as `-Hc`: "+codeList(flags))
	}
	if r.ArgsPattern != nil {
		out = append(out, fmt.Sprintf("the arguments, joined by single spaces, must match the regular expression `%s` as a whole; each argument must be one word without spaces", PatternSource(r.ArgsPattern.String())))
	}
	if len(out) == 0 {
		out = append(out, "any arguments")
	}
	return out
}

// PatternSource returns an args_pattern as written in the configuration,
// without the anchoring wrapper "^(?:…)$" added when it was compiled.
func PatternSource(compiled string) string {
	if s, ok := strings.CutPrefix(compiled, "^(?:"); ok {
		if s, ok := strings.CutSuffix(s, ")$"); ok {
			return s
		}
	}
	return compiled
}

func codeList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = "`" + s + "`"
	}
	return strings.Join(q, ", ")
}

// ExampleArgs proposes argument lists that the rule should accept, simplest
// first, for a worked example; the caller still checks each with
// Allowlist.Check (an args_pattern may not be satisfiable by the generated
// string, and denied paths are not considered here).
func (r Rule) ExampleArgs() [][]string {
	var out [][]string
	add := func(a []string) {
		if !slices.ContainsFunc(out, func(b []string) bool { return slices.Equal(a, b) }) {
			out = append(out, a)
		}
	}
	if r.ArgsPattern != nil {
		if s, ok := shortestMatch(r.ArgsPattern.String()); ok && s != "" {
			add(strings.Split(s, " "))
		}
	}
	switch {
	case len(r.FirstArgIn) > 0 && len(r.LastArgIn) > 0:
		add([]string{r.FirstArgIn[0], r.LastArgIn[0]})
		if slices.Contains(r.LastArgIn, r.FirstArgIn[0]) {
			add([]string{r.FirstArgIn[0]})
		}
	case len(r.FirstArgIn) > 0:
		add([]string{r.FirstArgIn[0]})
	case len(r.LastArgIn) > 0:
		add([]string{r.LastArgIn[0]})
	}
	add([]string{})
	return out
}

// Example returns a command line this allowlist accepts – one program with
// arguments, as an agent would send it – for a worked example, preferring
// programs with constrained arguments; false if none could be built. The
// command passes Split and Check.
func (a *Allowlist) Example() (string, bool) {
	progs := make([]string, 0, len(a.Programs))
	for p := range a.Programs {
		progs = append(progs, p)
	}
	slices.SortFunc(progs, func(x, y string) int {
		if d := a.Programs[x].ExampleRank() - a.Programs[y].ExampleRank(); d != 0 {
			return d
		}
		return strings.Compare(x, y)
	})
	for _, p := range progs {
		for _, args := range a.Programs[p].ExampleArgs() {
			argv := append([]string{p}, args...)
			cmd := strings.Join(argv, " ")
			if got, err := Split(cmd); err != nil || !slices.Equal(got, argv) {
				continue
			}
			if a.Check(argv) == nil {
				return cmd, true
			}
		}
	}
	return "", false
}

// ExampleRank orders programs for picking a worked example: programs whose
// arguments are constrained make more instructive examples.
func (r Rule) ExampleRank() int {
	switch {
	case r.ArgsPattern != nil:
		return 0
	case len(r.FirstArgIn) > 0:
		return 1
	case len(r.LastArgIn) > 0:
		return 2
	}
	return 3
}

// shortestMatch builds a short string matched by the regular expression
// pattern: the first alternative, no optional parts, one repetition where
// one is required, a letter or digit from a character class.
func shortestMatch(pattern string) (string, bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", false
	}
	var b strings.Builder
	ok := build(&b, re.Simplify(), 0)
	return b.String(), ok
}

func build(b *strings.Builder, re *syntax.Regexp, depth int) bool {
	if depth > 100 || b.Len() > 1024 {
		return false
	}
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpStar, syntax.OpQuest:
		return true
	case syntax.OpLiteral:
		b.WriteString(string(re.Rune))
		return true
	case syntax.OpCharClass:
		r, ok := classRune(re.Rune)
		if ok {
			b.WriteRune(r)
		}
		return ok
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte('x')
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return build(b, re.Sub[0], depth+1)
	case syntax.OpRepeat:
		for i := 0; i < re.Min; i++ {
			if !build(b, re.Sub[0], depth+1) {
				return false
			}
		}
		return true
	case syntax.OpConcat:
		for _, s := range re.Sub {
			if !build(b, s, depth+1) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		return len(re.Sub) > 0 && build(b, re.Sub[0], depth+1)
	}
	return false
}

// classRune picks a letter or digit from a character class (pairs of
// ranges), else its first printable rune that is not a space.
func classRune(ranges []rune) (rune, bool) {
	var fallback rune = -1
	for i := 0; i+1 < len(ranges); i += 2 {
		for r := ranges[i]; r <= ranges[i+1] && r-ranges[i] < 256; r++ {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return r, true
			}
			if fallback < 0 && unicode.IsPrint(r) && r != ' ' {
				fallback = r
			}
		}
	}
	return fallback, fallback >= 0
}
