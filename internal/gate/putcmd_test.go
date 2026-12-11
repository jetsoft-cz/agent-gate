package gate

import (
	"strings"
	"testing"
)

func TestParseLsMode(t *testing.T) {
	for s, want := range map[string]uint32{
		"-rw-r--r--": 0o644, "-rw-r-----.": 0o640, "-rwxr-xr-x+": 0o755, "-rwsr-xr-x": 0o4755, "-rwSr--r--": 0o4644,
		"-rwxr-sr-x": 0o2755, "-rw-r-Sr--": 0o2644, "-rwxrwxrwt": 0o1777, "-rw-rw-rwT": 0o1666, "----------": 0, "-rw-------@": 0o600,
	} {
		if got, err := parseLsMode(s); err != nil || got != want {
			t.Errorf("%q: %o %v", s, got, err)
		}
	}
	for _, s := range []string{"drwxr-xr-x", "lrwxrwxrwx", "-rw-r--r", "-rwqr--r--", "", "-r?-r--r--"} {
		if _, err := parseLsMode(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestParseState(t *testing.T) {
	st, err := parseState("agent-gate-state file\n-rw-r----- 1 0 0 6 Dec  6 10:00 /config/a b\n6\nab\ncd\n")
	if err != nil || st.Kind != fileRegular || st.Mode != "0640" || st.Owner != "0:0" || st.Size != 6 || string(st.Content) != "ab\ncd\n" || !st.Read {
		t.Fatalf("%+v %v", st, err)
	}
	// BusyBox ls pads the fields differently
	st, err = parseState("agent-gate-state file\n-rw-r--r--    1 1000     1000             0 Dec  6 10:00 /config/x\n0\n")
	if err != nil || st.Size != 0 || st.Owner != "1000:1000" || st.Mode != "0644" || len(st.Content) != 0 || !st.Read {
		t.Fatalf("%+v %v", st, err)
	}
	for _, k := range []string{fileAbsent, fileSymlink, fileDirectory, fileOther} {
		if st, err := parseState(stateMarker + k + "\n"); err != nil || st.Kind != k {
			t.Errorf("%s: %+v %v", k, st, err)
		}
	}
	big := "agent-gate-state file\n-rw-r--r-- 1 0 0 2000000 Dec  6 10:00 /x\n2000000\n"
	if st, err := parseState(big); err != nil || st.Read || st.Size != 2000000 {
		t.Errorf("big %+v %v", st, err)
	}
	for name, out := range map[string]string{
		"no marker":     "hello\n",
		"short content": "agent-gate-state file\n-rw-r--r-- 1 0 0 6 x /x\n6\nab\n",
		"long content":  "agent-gate-state file\n-rw-r--r-- 1 0 0 1 x /x\n1\nab\n",
		"bad size":      "agent-gate-state file\n-rw-r--r-- 1 0 0 1 x /x\nx\na",
		"names":         "agent-gate-state file\n-rw-r--r-- 1 root root 1 x /x\n1\na",
		"not a file":    "agent-gate-state file\ndrwxr-xr-x 1 0 0 1 x /x\n1\na",
		"absent extra":  "agent-gate-state absent\njunk\n",
		"unknown kind":  "agent-gate-state socket\n",
		"truncated":     "agent-gate-state file\n-rw-r--r-- 1 0 0 1",
		"big content":   big + "a",
	} {
		if _, err := parseState(out); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestTmpName(t *testing.T) {
	a, b := putTmpName("/config/x y/it's.yaml"), putTmpName("/config/x y/it's.yaml")
	if a == b || !strings.HasPrefix(a, "/config/x y/.agent-gate-") || !strings.HasSuffix(a, ".tmp") || len(a) != len("/config/x y/.agent-gate-")+32+4 {
		t.Fatalf("%q %q", a, b)
	}
}
