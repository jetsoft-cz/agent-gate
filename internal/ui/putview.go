package ui

// The approval view of a put_file step: labelled facts, a unified diff of the
// current file on the target (masked) against the new content from git, and
// the full new content byte for byte. Both texts are data – shown in the
// quoted "paper" blocks, labelled by origin, never with badge or alert
// styles; removed and added lines carry a −/+ gutter as well as a colour.

import (
	"strconv"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/diff"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

type putView struct {
	Source, SourceDescription, Repo, Commit, Path, Dest string
	Inline                                              bool // content sent in the request, not fetched from git
	New                                                 bool
	NewSize, OldSize                                    string
	NewSHA, OldSHA                                      string
	Mode, OldMode, OldOwner                             string
	Released                                            bool // the content was dropped (final request)
	OldShown                                            bool // the current file is shown as text
	OldMasked                                           bool // masking changed the current file as shown
	Identical                                           bool // the texts as shown are equal (only when masking hid the difference)
	TooLarge                                            bool // no diff: too many changes
	Added, Removed                                      int
	Hunks                                               []hunkView
	Full                                                string // the whole new content
	FullOpen                                            bool   // the full content is shown expanded (no diff to read)
	FromLog                                             bool   // from the audit log, which has no current file to compare with
}

type hunkView struct {
	Header string
	Lines  []lineView
}

type lineView struct {
	Class    string // ctx | del | add | note
	Sign     string // " ", "−"/"-", "+"
	SignName string // for screen readers
	Old, New string // line numbers ("" where the line is not in that text)
	Segs     []segView
}

type segView struct {
	Text   string
	Masked bool // a «masked:…» marker put in by the gate
}

// segments splits s at the gate's masking marker (only text that came from
// the target is passed with mark set).
func segments(s string, mark bool) []segView {
	if !mark || !strings.Contains(s, gate.Masked) {
		return []segView{{Text: s}}
	}
	var out []segView
	for {
		i := strings.Index(s, gate.Masked)
		if i < 0 {
			if s != "" {
				out = append(out, segView{Text: s})
			}
			return out
		}
		if i > 0 {
			out = append(out, segView{Text: s[:i]})
		}
		out = append(out, segView{Text: gate.Masked, Masked: true})
		s = s[i+len(gate.Masked):]
	}
}

func lineNo(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// putStepView builds the view of a put_file step. mask is applied once more
// to the current file (it was masked at submission; secrets loaded since are
// hidden too).
func putStepView(pf *approval.PutFile, mask func(string) string) *putView {
	v := &putView{Source: pf.Source, SourceDescription: pf.SourceDescription, Repo: pf.Repo, Commit: pf.Commit, Path: pf.Path, Dest: pf.Dest, Inline: pf.Inline,
		New: !pf.Old.Exists, NewSize: gate.Bytes(pf.NewSize), NewSHA: pf.NewSHA256, Mode: pf.Mode,
		OldSHA: pf.Old.SHA256, OldMode: pf.Old.Mode, OldOwner: pf.Old.Owner, Released: pf.Released(), OldShown: pf.OldShown, OldMasked: pf.OldMasked}
	if pf.Old.Exists {
		v.OldSize = gate.Bytes(pf.Old.Size)
	}
	if v.Released {
		return v
	}
	v.Full = string(pf.Content)
	old := ""
	if pf.OldShown {
		old = mask(pf.OldText)
		v.OldMasked = v.OldMasked || old != pf.OldText
	}
	if pf.Old.Exists && !pf.OldShown {
		v.FullOpen = true // nothing to diff against: the new content is the review
		return v
	}
	d := diff.Compute(old, v.Full, diff.Context, 0)
	v.Added, v.Removed, v.TooLarge, v.Identical = d.Added, d.Removed, d.TooLarge, d.Identical
	v.FullOpen = d.TooLarge || d.Identical
	for _, h := range d.Hunks {
		hv := hunkView{Header: h.Header()}
		for _, l := range h.Lines {
			lv := lineView{Old: lineNo(l.Old), New: lineNo(l.New)}
			switch l.Op {
			case diff.Equal:
				lv.Class, lv.Sign, lv.SignName = "ctx", " ", "unchanged"
			case diff.Delete:
				lv.Class, lv.Sign, lv.SignName = "del", "-", "removed"
			case diff.Insert:
				lv.Class, lv.Sign, lv.SignName = "add", "+", "added"
			}
			// only text from the target can carry the gate's masking marker
			lv.Segs = segments(l.Text, v.OldMasked && l.Op != diff.Insert)
			hv.Lines = append(hv.Lines, lv)
			if l.NoEOL {
				hv.Lines = append(hv.Lines, lineView{Class: "note", Segs: []segView{{Text: `\ No newline at end of file`}}})
			}
		}
		v.Hunks = append(v.Hunks, hv)
	}
	return v
}
