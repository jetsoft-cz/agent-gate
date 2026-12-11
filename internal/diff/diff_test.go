package diff

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func check(t *testing.T, old, new string) Result {
	t.Helper()
	r := Compute(old, new, -1, 0)
	if r.TooLarge {
		t.Fatalf("too large: %q → %q", old, new)
	}
	if r.Identical != (old == new) {
		t.Fatalf("identical = %v for %q → %q", r.Identical, old, new)
	}
	got, err := Apply(old, r.Hunks)
	if err != nil || got != new {
		t.Fatalf("apply(%q, hunks) = %q, %v; want %q\n%s", old, got, err, new, Unified(r.Hunks))
	}
	return r
}

func TestEmptyAndContent(t *testing.T) {
	r := check(t, "", "a\nb\n")
	if Unified(r.Hunks) != "@@ -0,0 +1,2 @@\n+a\n+b\n" || r.Added != 2 || r.Removed != 0 {
		t.Errorf("empty → content:\n%s", Unified(r.Hunks))
	}
	r = check(t, "a\nb\n", "")
	if Unified(r.Hunks) != "@@ -1,2 +0,0 @@\n-a\n-b\n" || r.Removed != 2 {
		t.Errorf("content → empty:\n%s", Unified(r.Hunks))
	}
	r = check(t, "", "")
	if !r.Identical || len(r.Hunks) != 0 {
		t.Error("empty → empty")
	}
}

func TestNoTrailingNewline(t *testing.T) {
	r := check(t, "a\nb", "a\nb\n")
	want := "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+b\n"
	if Unified(r.Hunks) != want {
		t.Errorf("old without newline:\n%s\nwant\n%s", Unified(r.Hunks), want)
	}
	r = check(t, "a\nb\n", "a\nb")
	want = "@@ -1,2 +1,2 @@\n a\n-b\n+b\n\\ No newline at end of file\n"
	if Unified(r.Hunks) != want {
		t.Errorf("new without newline:\n%s", Unified(r.Hunks))
	}
	last := r.Hunks[0].Lines[2]
	if last.Op != Insert || !last.NoEOL || last.Text != "b" || last.Raw() != "b" {
		t.Errorf("last line %+v", last)
	}
	check(t, "x", "y")
	check(t, "x", "")
	check(t, "", "x")
}

func TestIdentical(t *testing.T) {
	r := Compute("same\ntext\n", "same\ntext\n", 3, 0)
	if !r.Identical || len(r.Hunks) != 0 || r.TooLarge {
		t.Errorf("%+v", r)
	}
}

func TestAllDifferent(t *testing.T) {
	r := check(t, "a\nb\nc\n", "x\ny\nz\n")
	if r.Added != 3 || r.Removed != 3 || len(r.Hunks) != 1 {
		t.Fatalf("%+v", r)
	}
	// deletions come before insertions within a change
	if !strings.HasPrefix(Unified(r.Hunks), "@@ -1,3 +1,3 @@\n-a\n-b\n-c\n+x\n+y\n+z\n") {
		t.Errorf("\n%s", Unified(r.Hunks))
	}
}

func TestWhitespaceOnlyChangeVisible(t *testing.T) {
	r := check(t, "key: value\n  indented: 1\n", "key: value \n\tindented: 1\n")
	if r.Added != 2 || r.Removed != 2 {
		t.Errorf("whitespace changes not seen: %+v\n%s", r, Unified(r.Hunks))
	}
	r = check(t, "a\n\nb\n", "a\nb\n")
	if r.Removed != 1 || r.Added != 0 {
		t.Errorf("blank line removal: %+v", r)
	}
}

func TestHunksAndLineNumbers(t *testing.T) {
	var old, new []string
	for i := 1; i <= 40; i++ {
		old = append(old, fmt.Sprintf("line %d", i))
	}
	new = append(new, old...)
	new[4] = "changed 5"                                                 // hunk 1
	new = append(new[:30], append([]string{"inserted"}, new[30:]...)...) // hunk 2 (after line 30)
	o, n := strings.Join(old, "\n")+"\n", strings.Join(new, "\n")+"\n"
	r := check(t, o, n)
	if len(r.Hunks) != 2 {
		t.Fatalf("hunks:\n%s", Unified(r.Hunks))
	}
	h := r.Hunks[0]
	if h.OldStart != 2 || h.OldLines != 7 || h.NewStart != 2 || h.NewLines != 7 {
		t.Errorf("hunk 1 header %+v", h)
	}
	if h.Lines[0].Old != 2 || h.Lines[0].New != 2 || h.Lines[3].Op != Delete || h.Lines[3].Old != 5 || h.Lines[4].Op != Insert || h.Lines[4].New != 5 {
		t.Errorf("hunk 1 lines %+v", h.Lines)
	}
	h = r.Hunks[1]
	if h.OldStart != 28 || h.OldLines != 6 || h.NewStart != 28 || h.NewLines != 7 || len(h.Lines) != 7 {
		t.Errorf("hunk 2 %+v", h)
	}
	// two changes 6 lines apart share a hunk (context 3 + 3 overlaps)
	new2 := append([]string(nil), old...)
	new2[10], new2[16] = "x", "y"
	r = check(t, o, strings.Join(new2, "\n")+"\n")
	if len(r.Hunks) != 1 {
		t.Errorf("adjacent changes split:\n%s", Unified(r.Hunks))
	}
	new2[10], new2[18] = "x", "y"
	new2[16] = old[16]
	r = check(t, o, strings.Join(new2, "\n")+"\n")
	if len(r.Hunks) != 2 {
		t.Errorf("distant changes merged:\n%s", Unified(r.Hunks))
	}
	// context 0
	r = Compute(o, n, 0, 0)
	if len(r.Hunks) != 2 || len(r.Hunks[0].Lines) != 2 || len(r.Hunks[1].Lines) != 1 || r.Hunks[1].OldStart != 30 || r.Hunks[1].OldLines != 0 {
		t.Errorf("context 0:\n%s", Unified(r.Hunks))
	}
	if got, err := Apply(o, r.Hunks); err != nil || got != n {
		t.Errorf("apply with context 0: %v", err)
	}
}

func TestLongFiles(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&b, "entity_%d: value %d\n", i, i*7)
	}
	old := b.String()
	new := strings.Replace(old, "entity_10000: value 70000\n", "entity_10000: changed\n", 1) + "tail\n"
	start := time.Now()
	r := check(t, old, new)
	if r.Added != 2 || r.Removed != 1 || len(r.Hunks) != 2 {
		t.Errorf("%d hunks, +%d -%d", len(r.Hunks), r.Added, r.Removed)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

// A diff needing more edits than allowed is not computed, quickly.
func TestTooLarge(t *testing.T) {
	var a, b strings.Builder
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&a, "a%d\n", i)
		fmt.Fprintf(&b, "b%d\n", i)
	}
	start := time.Now()
	r := Compute(a.String(), b.String(), 3, 0)
	if !r.TooLarge || len(r.Hunks) != 0 {
		t.Errorf("not too large: %+v", r.Added)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
	r = Compute("a\nb\n", "c\nd\n", 3, 3)
	if !r.TooLarge {
		t.Error("4 edits with a limit of 3")
	}
	if r = Compute("a\nb\n", "c\nd\n", 3, 4); r.TooLarge {
		t.Error("4 edits with a limit of 4")
	}
}

// Property: applying the hunks to old yields new, for random edits of
// random texts (with and without trailing newlines, repeated lines).
func TestApplyProperty(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	alphabet := []string{"a", "b", "c", "", " ", "a ", "x: 1", "\t"}
	gen := func() string {
		n := rnd.Intn(30)
		var ls []string
		for i := 0; i < n; i++ {
			ls = append(ls, alphabet[rnd.Intn(len(alphabet))])
		}
		s := strings.Join(ls, "\n")
		if rnd.Intn(2) == 0 && s != "" {
			s += "\n"
		}
		return s
	}
	for i := 0; i < 3000; i++ {
		old, new := gen(), gen()
		if rnd.Intn(3) == 0 { // a related text: a few edits of old
			ls := SplitLines(old)
			for e := rnd.Intn(4); e > 0 && len(ls) > 0; e-- {
				k := rnd.Intn(len(ls))
				switch rnd.Intn(3) {
				case 0:
					ls = append(ls[:k], ls[k+1:]...)
				case 1:
					ls = append(ls[:k], append([]string{"new\n"}, ls[k:]...)...)
				default:
					ls[k] = "changed\n"
				}
			}
			new = strings.Join(ls, "")
		}
		for _, ctx := range []int{0, 1, 3} {
			r := Compute(old, new, ctx, 0)
			got, err := Apply(old, r.Hunks)
			if err != nil || got != new {
				t.Fatalf("context %d: apply(%q) = %q, %v; want %q\n%s", ctx, old, got, err, new, Unified(r.Hunks))
			}
			// every hunk's counts match its lines, and numbering is consistent
			for _, h := range r.Hunks {
				o, n := 0, 0
				for _, l := range h.Lines {
					if l.Op != Insert {
						if l.Old != h.OldStart+o {
							t.Fatalf("old number %d, want %d", l.Old, h.OldStart+o)
						}
						o++
					}
					if l.Op != Delete {
						if l.New != h.NewStart+n {
							t.Fatalf("new number %d, want %d", l.New, h.NewStart+n)
						}
						n++
					}
				}
				if o != h.OldLines || n != h.NewLines {
					t.Fatalf("counts %+v", h)
				}
			}
		}
	}
}

// The edit script is minimal for simple cases (Myers finds a shortest one).
func TestMinimal(t *testing.T) {
	for _, c := range []struct {
		old, new string
		edits    int
	}{
		{"a\nb\nc\na\nb\nb\na\n", "c\nb\na\nb\na\nc\n", 5}, // the example of Myers' paper (D = 5)
		{"a\nb\nc\n", "a\nc\n", 1},
		{"a\nc\n", "a\nb\nc\n", 1},
	} {
		r := check(t, c.old, c.new)
		if r.Added+r.Removed != c.edits {
			t.Errorf("%q → %q: %d edits, want %d", c.old, c.new, r.Added+r.Removed, c.edits)
		}
	}
}
