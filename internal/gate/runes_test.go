package gate

import (
	"context"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
)

// Characters that render differently from (or not at all compared to) the
// bytes that would be executed.
var invisible = map[string]string{
	"RLO U+202E":            string(rune(0x202e)),
	"zero width U+200B":     string(rune(0x200b)),
	"BOM U+FEFF":            string(rune(0xfeff)),
	"line separator":        string(rune(0x2028)),
	"paragraph separator":   string(rune(0x2029)),
	"private use U+E000":    string(rune(0xe000)),
	"unassigned U+0378":     string(rune(0x0378)),
	"carriage return":       "\r",
	"NUL":                   "\x00",
	"escape":                "\x1b",
	"invalid UTF-8":         "\xff",
	"no-break space U+A0":   string(rune(0x00a0)),
	"C1 control U+0085":     string(rune(0x0085)),
	"interlinear U+FFF9":    string(rune(0xfff9)),
	"tag character U+E0041": string(rune(0xe0041)),
	// Default_Ignorable_Code_Point and other blank-looking characters
	"soft hyphen U+00AD":       string(rune(0x00ad)),
	"CGJ U+034F":               string(rune(0x034f)),
	"ALM U+061C":               string(rune(0x061c)),
	"Hangul filler U+115F":     string(rune(0x115f)),
	"Hangul filler U+1160":     string(rune(0x1160)),
	"Khmer vowel U+17B4":       string(rune(0x17b4)),
	"Khmer vowel U+17B5":       string(rune(0x17b5)),
	"Mongolian FVS U+180B":     string(rune(0x180b)),
	"Mongolian VS U+180E":      string(rune(0x180e)),
	"Mongolian FVS U+180F":     string(rune(0x180f)),
	"ZWNJ U+200C":              string(rune(0x200c)),
	"ZWJ U+200D":               string(rune(0x200d)),
	"LRM U+200E":               string(rune(0x200e)),
	"RLM U+200F":               string(rune(0x200f)),
	"LRE U+202A":               string(rune(0x202a)),
	"word joiner U+2060":       string(rune(0x2060)),
	"invisible times U+2062":   string(rune(0x2062)),
	"reserved U+2065":          string(rune(0x2065)),
	"LRI U+2066":               string(rune(0x2066)),
	"nominal digit U+206F":     string(rune(0x206f)),
	"Hangul filler U+3164":     string(rune(0x3164)),
	"VS1 U+FE00":               string(rune(0xfe00)),
	"VS16 U+FE0F":              string(rune(0xfe0f)),
	"half-width filler U+FFA0": string(rune(0xffa0)),
	"reserved U+FFF0":          string(rune(0xfff0)),
	"reserved U+FFF8":          string(rune(0xfff8)),
	"shorthand format U+1BCA0": string(rune(0x1bca0)),
	"shorthand format U+1BCA3": string(rune(0x1bca3)),
	"musical format U+1D173":   string(rune(0x1d173)),
	"musical format U+1D17A":   string(rune(0x1d17a)),
	"language tag U+E0001":     string(rune(0xe0001)),
	"VS17 U+E0100":             string(rune(0xe0100)),
	"reserved U+E0FFF":         string(rune(0xe0fff)),
	"Braille blank U+2800":     string(rune(0x2800)),
	"emoji ZWJ sequence":       "\U0001F468\U0000200D\U0001F469",
}

func TestRWRejectsInvisibleCharacters(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	g.Queue.MaxPending = 100000
	// an ssh target with rw for the exec field
	tg := g.conf().Targets["box"]
	tg.RW = &config.Access{User: "root", Credential: "box"}
	g.conf().Targets["box"] = tg
	g.access.SetTargets(g.conf().AccessTargets())
	if _, err := g.access.Set("agent-gate-scope-ops", "box", access.RW); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, c := range invisible {
		cases := map[string]func() (string, []approval.Step, string){
			"exec": func() (string, []approval.Step, string) {
				return "box", []approval.Step{{Exec: "echo a" + c + "b"}}, "r"
			},
			"reason": func() (string, []approval.Step, string) {
				return "api", []approval.Step{httpStep("POST", "/x", "")}, "fix" + c + " it"
			},
			"body": func() (string, []approval.Step, string) {
				return "api", []approval.Step{httpStep("POST", "/x", `{"a":"`+c+`"}`)}, "r"
			},
			"path": func() (string, []approval.Step, string) {
				return "api", []approval.Step{httpStep("POST", "/x"+c, "")}, "r"
			},
			"query": func() (string, []approval.Step, string) {
				return "api", []approval.Step{httpStep("POST", "/x?a="+c, "")}, "r"
			},
			"header value": func() (string, []approval.Step, string) { return "api", []approval.Step{hdrStep("X-A", "v"+c)}, "r" },
			"header name":  func() (string, []approval.Step, string) { return "api", []approval.Step{hdrStep("X-A"+c, "v")}, "r" },
		}
		for field, mk := range cases {
			target, steps, reason := mk()
			if _, err := g.RWRequest(ctx, alice, target, steps, reason); code(err) != CodeBadRequest {
				t.Errorf("%s in %s: accepted (%v)", name, field, err)
			}
		}
	}
	// tabs and newlines stay allowed where content is multi-line
	ok := []struct {
		target string
		steps  []approval.Step
		reason string
	}{
		{"box", []approval.Step{{Exec: "if true; then\n\techo ok\nfi"}}, "line one\n\tline two"},
		{"api", []approval.Step{httpStep("POST", "/x", "{\n\t\"a\": \"příliš žluťoučký 😀\"\n}")}, "r"},
	}
	for _, c := range ok {
		if _, err := g.RWRequest(ctx, alice, c.target, c.steps, c.reason); err != nil {
			t.Errorf("multi-line content refused: %v", err)
		}
	}
	// but not in a header value
	if _, err := g.RWRequest(ctx, alice, "api", []approval.Step{hdrStep("X-A", "a\tb")}, "r"); err != nil {
		t.Errorf("tab in a header value refused: %v", err)
	}
	if _, err := g.RWRequest(ctx, alice, "api", []approval.Step{hdrStep("X-A", "a\nb")}, "r"); code(err) != CodeBadRequest {
		t.Errorf("newline in a header value accepted: %v", err)
	}
}

func hdrStep(k, v string) approval.Step {
	return approval.Step{HTTP: &httpexec.Request{Method: "POST", Path: "/x", Headers: map[string]string{k: v}}}
}

// Combining marks: at most three in a row after a base character, never at
// the start of a field or a line. Normal Czech text (precomposed or
// decomposed), plain emoji, tabs and newlines stay allowed.
func TestRWCombiningMarks(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	g.Queue.MaxPending = 100000
	ctx := context.Background()
	body := func(s string) error {
		_, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", s)}, "r")
		return err
	}
	reason := func(s string) error {
		_, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "")}, s)
		return err
	}
	for name, s := range map[string]string{
		"precomposed Czech":   "Příliš žluťoučký kůň úpěl ďábelské ódy",
		"decomposed Czech":    "Pr\U0000030Ci\U00000301lis\U0000030C z\U0000030Clut\U0000030Couc\U0000030Cky\U00000301 ku\U0000030An\U0000030C",
		"three marks":         "a\U00000301\U00000302\U00000303",
		"plain emoji":         "ok 😀 👍 🚀",
		"tabs and newlines":   "line\n\tindented\n",
		"mark after newline+": "a\nb\U00000301",
	} {
		if err := body(s); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
		if err := reason(s); err != nil {
			t.Errorf("%s refused in reason: %v", name, err)
		}
	}
	for name, s := range map[string]string{
		"four marks":          "a\U00000301\U00000302\U00000303\U00000304",
		"many marks":          "Z" + strings.Repeat("\U00000336", 30),
		"enclosing marks":     "a\U000020DD\U000020DE\U000020DF\U000020E0",
		"spacing marks":       "क\U0000093E\U0000093F\U00000940\U00000941", // four marks (Mc, Mn)
		"mark at field start": "\U00000301abc",
		"mark at line start":  "abc\n\U00000301def",
	} {
		if err := body(s); code(err) != CodeBadRequest {
			t.Errorf("%s accepted in body: %v", name, err)
		}
		if err := reason(s); code(err) != CodeBadRequest {
			t.Errorf("%s accepted in reason: %v", name, err)
		}
	}
	if _, err := g.RWRequest(ctx, alice, "api", []approval.Step{httpStep("POST", "/x", "a\U0000200Db")}, "r"); err == nil ||
		!strings.Contains(err.Error(), "invisible or formatting characters are not allowed") {
		t.Errorf("message: %v", err)
	}
}

// A step on a target of an unknown kind is refused (defence in depth).
func TestRWUnknownTargetKindRefused(t *testing.T) {
	g := newGate(t, "http://127.0.0.1:1")
	tg := g.conf().Targets["api"]
	tg.Kind = "ftp"
	g.conf().Targets["api"] = tg
	r, err := g.RWRequest(context.Background(), alice, "api", []approval.Step{httpStep("POST", "/x", "")}, "r")
	if code(err) != CodeBadRequest || r != nil {
		t.Fatalf("unknown kind: %+v %v", r, err)
	}
	if n := len(g.Queue.ListAll()); n != 0 {
		t.Fatalf("%d requests queued", n)
	}
}
