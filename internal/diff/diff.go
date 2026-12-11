// Package diff computes a line diff of two texts and groups it into unified
// hunks with context, for the approval page of put_file steps (old content on
// the target → new content from git).
//
// The algorithm is Myers' O((N+M)·D) greedy diff after stripping the common
// prefix and suffix. It keeps the trace of every step, so its memory grows
// with D²; a diff needing more than MaxEdits edits is not computed (Result
// TooLarge) – the caller shows the full new content instead of hanging.
//
// Lines keep their terminator: "a" (no newline at the end of the text) and
// "a\n" are different lines, so a missing trailing newline on either side is
// a visible change (Line.NoEOL marks it, like "\ No newline at end of file").
package diff

import (
	"errors"
	"strconv"
	"strings"
)

// Op is what happens to a line.
type Op int

const (
	Equal  Op = iota // context: in both texts
	Delete           // only in the old text
	Insert           // only in the new text
)

// Line is one line of a hunk.
type Line struct {
	Op    Op
	Text  string // without its terminating newline
	NoEOL bool   // the last line of its text, not terminated by a newline
	Old   int    // line number in the old text (1-based), 0 for an insertion
	New   int    // line number in the new text (1-based), 0 for a deletion
}

// Raw is the line with its terminator, as it is in the text.
func (l Line) Raw() string {
	if l.NoEOL {
		return l.Text
	}
	return l.Text + "\n"
}

// Hunk is a group of changes with surrounding context, as in a unified diff.
// OldStart / NewStart are 1-based (0 when the hunk's side has no lines, as in
// "@@ -0,0 +1,3 @@").
type Hunk struct {
	OldStart, OldLines int
	NewStart, NewLines int
	Lines              []Line
}

// Result of Compute.
type Result struct {
	Hunks     []Hunk
	Identical bool // the texts are equal (no hunks)
	TooLarge  bool // more than MaxEdits edits: not computed (no hunks)
	Added     int  // lines inserted
	Removed   int  // lines deleted
}

// Defaults of Compute.
const (
	Context  = 3
	MaxEdits = 1500
)

// SplitLines splits s into lines, each with its terminating "\n" (the last
// one without, if s does not end with a newline). An empty s has no lines.
func SplitLines(s string) []string {
	var out []string
	for len(s) > 0 {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:i+1])
		s = s[i+1:]
	}
	return out
}

// Compute diffs old → new with context lines around each change (negative:
// Context) and at most maxEdits edits (≤ 0: MaxEdits).
func Compute(old, new string, context, maxEdits int) Result {
	if context < 0 {
		context = Context
	}
	if maxEdits <= 0 {
		maxEdits = MaxEdits
	}
	if old == new {
		return Result{Identical: true}
	}
	a, b := SplitLines(old), SplitLines(new)
	ops, err := script(a, b, maxEdits)
	if err != nil {
		return Result{TooLarge: true}
	}
	res := Result{}
	for _, o := range ops {
		switch o {
		case Insert:
			res.Added++
		case Delete:
			res.Removed++
		}
	}
	res.Hunks = hunks(a, b, ops, context)
	return res
}

var errTooLarge = errors.New("diff too large")

// script returns the edit script turning a into b: one Op per line of the
// alignment (Equal consumes a line of both, Delete one of a, Insert one of b).
func script(a, b []string, maxEdits int) ([]Op, error) {
	// intern the lines: compare ints, not strings
	ids := map[string]int{}
	intern := func(ls []string) []int {
		out := make([]int, len(ls))
		for i, l := range ls {
			id, ok := ids[l]
			if !ok {
				id = len(ids)
				ids[l] = id
			}
			out[i] = id
		}
		return out
	}
	x, y := intern(a), intern(b)

	// common prefix and suffix
	pre := 0
	for pre < len(x) && pre < len(y) && x[pre] == y[pre] {
		pre++
	}
	suf := 0
	for suf < len(x)-pre && suf < len(y)-pre && x[len(x)-1-suf] == y[len(y)-1-suf] {
		suf++
	}
	mid, err := myers(x[pre:len(x)-suf], y[pre:len(y)-suf], maxEdits)
	if err != nil {
		return nil, err
	}
	ops := make([]Op, 0, pre+len(mid)+suf)
	for i := 0; i < pre; i++ {
		ops = append(ops, Equal)
	}
	ops = append(ops, mid...)
	for i := 0; i < suf; i++ {
		ops = append(ops, Equal)
	}
	return ops, nil
}

// myers is the greedy forward algorithm of E. Myers, "An O(ND) Difference
// Algorithm and Its Variations" (1986), with the V vector of every step kept
// for the backtrack. It prefers deletions before insertions in a change.
func myers(x, y []int, maxEdits int) ([]Op, error) {
	n, m := len(x), len(y)
	switch {
	case n == 0 && m == 0:
		return nil, nil
	case n == 0:
		return repeat(Insert, m), nil
	case m == 0:
		return repeat(Delete, n), nil
	}
	max := n + m
	if max > maxEdits {
		max = maxEdits
	}
	off := max + 1
	v := make([]int32, 2*max+3)
	var trace [][]int32
	for d := 0; d <= max; d++ {
		// keep only the diagonals reachable in this step
		snap := make([]int32, 2*d+1)
		copy(snap, v[off-d:off+d+1])
		trace = append(trace, snap)
		for k := -d; k <= d; k += 2 {
			var px int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				px = int(v[off+k+1]) // down: an insertion
			} else {
				px = int(v[off+k-1]) + 1 // right: a deletion
			}
			py := px - k
			for px < n && py < m && x[px] == y[py] {
				px++
				py++
			}
			v[off+k] = int32(px)
			if px >= n && py >= m {
				return backtrack(trace, x, y, d), nil
			}
		}
	}
	return nil, errTooLarge
}

// backtrack walks the trace from (n, m) back to (0, 0). trace[d] holds the V
// values before step d (diagonals -d..d), i.e. the furthest points of step
// d-1.
func backtrack(trace [][]int32, x, y []int, dEnd int) []Op {
	px, py := len(x), len(y)
	var rev []Op
	for d := dEnd; d > 0; d-- {
		prev := trace[d] // V after step d-1, diagonals -d..d
		at := func(k int) int { return int(prev[k+d]) }
		k := px - py
		var pk int
		if k == -d || (k != d && at(k-1) < at(k+1)) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		sx := at(pk)
		sy := sx - pk
		// the snake that followed the edit of step d
		for px > sx && py > sy {
			rev = append(rev, Equal)
			px--
			py--
		}
		// the edit itself: down (insertion) or right (deletion)
		if pk == k+1 {
			rev = append(rev, Insert)
		} else {
			rev = append(rev, Delete)
		}
		px, py = sx, sy
	}
	for px > 0 && py > 0 {
		rev = append(rev, Equal)
		px--
		py--
	}
	out := make([]Op, len(rev))
	for i, o := range rev {
		out[len(rev)-1-i] = o
	}
	return out
}

func repeat(o Op, n int) []Op {
	out := make([]Op, n)
	for i := range out {
		out[i] = o
	}
	return out
}

// hunks groups an edit script into hunks with context lines.
func hunks(a, b []string, ops []Op, context int) []Hunk {
	type row struct {
		op       Op
		old, new int // 0-based indices into a / b (-1 if none)
	}
	rows := make([]row, len(ops))
	i, j := 0, 0
	for n, o := range ops {
		switch o {
		case Equal:
			rows[n] = row{o, i, j}
			i++
			j++
		case Delete:
			rows[n] = row{o, i, -1}
			i++
		case Insert:
			rows[n] = row{o, -1, j}
			j++
		}
	}
	// which rows are shown: changes and up to context equal rows around them
	show := make([]bool, len(rows))
	for n, r := range rows {
		if r.op == Equal {
			continue
		}
		for k := max(0, n-context); k <= min(len(rows)-1, n+context); k++ {
			show[k] = true
		}
	}
	line := func(r row) Line {
		var l Line
		l.Op = r.op
		var raw string
		if r.old >= 0 {
			raw, l.Old = a[r.old], r.old+1
		}
		if r.new >= 0 {
			raw, l.New = b[r.new], r.new+1
		}
		if strings.HasSuffix(raw, "\n") {
			l.Text = raw[:len(raw)-1]
		} else {
			l.Text, l.NoEOL = raw, true
		}
		return l
	}
	var out []Hunk
	for n := 0; n < len(rows); {
		if !show[n] {
			n++
			continue
		}
		var h Hunk
		// the position before the hunk in each text
		oldBefore, newBefore := 0, 0
		for k := n; k < len(rows); k++ {
			if rows[k].old >= 0 {
				oldBefore = rows[k].old
				break
			}
			if k == len(rows)-1 {
				oldBefore = len(a)
			}
		}
		for k := n; k < len(rows); k++ {
			if rows[k].new >= 0 {
				newBefore = rows[k].new
				break
			}
			if k == len(rows)-1 {
				newBefore = len(b)
			}
		}
		for ; n < len(rows) && show[n]; n++ {
			l := line(rows[n])
			h.Lines = append(h.Lines, l)
			if rows[n].old >= 0 {
				h.OldLines++
			}
			if rows[n].new >= 0 {
				h.NewLines++
			}
		}
		h.OldStart, h.NewStart = oldBefore+1, newBefore+1
		if h.OldLines == 0 {
			h.OldStart = oldBefore // "-N,0": the line after which the insertion goes
		}
		if h.NewLines == 0 {
			h.NewStart = newBefore
		}
		out = append(out, h)
	}
	return out
}

// Apply applies hunks to old and returns the new text. It verifies that the
// context and deleted lines match old; it is the inverse check of Compute
// (tests), and documents what the hunks mean.
func Apply(old string, hs []Hunk) (string, error) {
	a := SplitLines(old)
	var b strings.Builder
	pos := 0 // next line of a to copy
	for _, h := range hs {
		start := h.OldStart - 1
		if h.OldLines == 0 {
			start = h.OldStart
		}
		if start < pos || start > len(a) {
			return "", errors.New("hunk out of order")
		}
		for ; pos < start; pos++ {
			b.WriteString(a[pos])
		}
		for _, l := range h.Lines {
			switch l.Op {
			case Equal, Delete:
				if pos >= len(a) || a[pos] != l.Raw() {
					return "", errors.New("hunk does not match the old text")
				}
				if l.Op == Equal {
					b.WriteString(a[pos])
				}
				pos++
			case Insert:
				b.WriteString(l.Raw())
			}
		}
	}
	for ; pos < len(a); pos++ {
		b.WriteString(a[pos])
	}
	return b.String(), nil
}

// Unified renders hunks as the body of a unified diff ("@@ -a,b +c,d @@",
// lines prefixed with ' ', '-', '+', and "\ No newline at end of file").
func Unified(hs []Hunk) string {
	var b strings.Builder
	for _, h := range hs {
		b.WriteString(h.Header())
		b.WriteByte('\n')
		for _, l := range h.Lines {
			switch l.Op {
			case Equal:
				b.WriteByte(' ')
			case Delete:
				b.WriteByte('-')
			case Insert:
				b.WriteByte('+')
			}
			b.WriteString(l.Text + "\n")
			if l.NoEOL {
				b.WriteString("\\ No newline at end of file\n")
			}
		}
	}
	return b.String()
}

// Header is the unified-diff header of h ("@@ -a,b +c,d @@").
func (h Hunk) Header() string {
	return "@@ -" + rng(h.OldStart, h.OldLines) + " +" + rng(h.NewStart, h.NewLines) + " @@"
}

func rng(start, n int) string {
	if n == 1 {
		return strconv.Itoa(start)
	}
	return strconv.Itoa(start) + "," + strconv.Itoa(n)
}
