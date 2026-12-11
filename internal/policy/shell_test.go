package policy

import (
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestSplit(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"cat /config/a.yaml", []string{"cat", "/config/a.yaml"}},
		{"  ls   -la  /tmp ", []string{"ls", "-la", "/tmp"}},
		{`grep -n "two words" f`, []string{"grep", "-n", "two words", "f"}},
		{`grep 'it"s' f`, []string{"grep", `it"s`, "f"}},
		{`grep "it's" f`, []string{"grep", "it's", "f"}},
		{`grep '' f`, []string{"grep", "", "f"}},
		{`grep a"b c"d f`, []string{"grep", "ab cd", "f"}},
		{"cat *.yaml", []string{"cat", "*.yaml"}}, // literal after quoting
		{"cat ~/x", []string{"cat", "~/x"}},       // literal after quoting
		{"grep # f", []string{"grep", "#", "f"}},  // literal after quoting
		{"ha core logs", []string{"ha", "core", "logs"}},
	}
	for _, tt := range tests {
		got, err := Split(tt.in)
		if err != nil {
			t.Errorf("Split(%q) error: %v", tt.in, err)
			continue
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Split(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSplitRejects(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"cat a; rm -rf /",
		"cat a && reboot",
		"cat a || reboot",
		"cat a | sh",
		"cat a > /config/x",
		"cat a >> /config/x",
		"cat < /etc/passwd",
		"cat $(reboot)",
		"cat `reboot`",
		"cat ${HOME}",
		"cat $HOME",
		"cat a & reboot",
		"(reboot)",
		"{ reboot; }",
		`cat "a; reboot"`, // metacharacters are rejected even inside quotes
		`cat '$(reboot)'`,
		`cat a\ b`,
		"cat a\nreboot",
		"cat a\rreboot",
		"cat a\treboot",
		"cat a\x00b",
		"cat a reboot", // line separator
		"cat a b",      // non-breaking space looks like a space
		"cat a​b",      // zero-width space
		"cat 'unterminated",
		`cat "unterminated`,
		"cat \xff",
	}
	for _, in := range bad {
		if got, err := Split(in); err == nil {
			t.Errorf("Split(%q) = %q, want error", in, got)
		}
	}
}

func TestQuote(t *testing.T) {
	tests := map[string]string{
		"":     "''",
		"abc":  "'abc'",
		"it's": `'it'\''s'`,
		"$(x)": "'$(x)'",
		"a b":  "'a b'",
		"''":   `''\'''\'''`,
	}
	for in, want := range tests {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestRemoteCommand(t *testing.T) {
	got := RemoteCommand(". /etc/profile.d/homeassistant.sh 2>/dev/null;", []string{"ha", "core", "logs"})
	want := `. /etc/profile.d/homeassistant.sh 2>/dev/null; 'ha' 'core' 'logs'`
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if got := RemoteCommand("", []string{"cat", "it's"}); got != `'cat' 'it'\''s'` {
		t.Errorf("got %s", got)
	}
}

// TestQuoteRoundTrip runs quoted arguments through a real POSIX shell and checks
// that every argument arrives literally.
func TestQuoteRoundTrip(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not found")
	}
	args := []string{"plain", "it's", "$(echo pwned)", "`echo pwned`", "a b", "*", "~", "#x", "", `"q"`, "\\n", "${IFS}"}
	script := RemoteCommand("printf '%s\\n'", args)
	out, err := exec.Command(sh, "-c", script).Output()
	if err != nil {
		t.Fatalf("sh: %v", err)
	}
	got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if !reflect.DeepEqual(got, args) {
		t.Errorf("shell saw %q, want %q", got, args)
	}
}

func TestParseRemoteCommand(t *testing.T) {
	for _, argv := range [][]string{
		{"ha", "core", "restart"},
		{"echo", "it's a test", `a "b"`},
		{"echo", "*", "?", "~root"},
		{"echo", ""},
		{"x", "''", "'"},
	} {
		s := RemoteCommand("", argv)
		got, err := ParseRemoteCommand(s)
		if err != nil || !slices.Equal(got, argv) {
			t.Errorf("%q: %q %v", s, got, err)
		}
	}
	for _, s := range []string{"", "ha core restart", "'ha'  'core'", "'ha' core", "'ha';reboot", "'ha' 'a$b'", `'ha' 'a\b'`,
		"'unterminated", "'ha' ", " 'ha'", `'a'\''`, "'ha'\t'x'", "'ha' 'x;y'", "'ha' '\x01'"} {
		if got, err := ParseRemoteCommand(s); err == nil {
			t.Errorf("%q accepted: %q", s, got)
		}
	}
}
