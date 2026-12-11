package policy

import (
	"errors"
	"regexp"
	"testing"
)

func testAllowlist() *Allowlist {
	return &Allowlist{
		Name: "test",
		Programs: map[string]Rule{
			"cat":        {},
			"ls":         {},
			"grep":       {},
			"hostname":   {NoArgs: true},
			"uci":        {FirstArgIn: []string{"show", "get", "export"}},
			"wg":         {FirstArgIn: []string{"show"}},
			"ip":         {LastArgIn: []string{"show", "list"}, DenyWords: []string{"add", "del", "set", "change", "replace", "flush"}, DenyOptions: []string{"batch", "force"}, SingleDashLong: true},
			"find":       {DenyPrefixes: []string{"-exec", "-ok", "-delete", "-fprint", "-fls"}},
			"dmesg":      {DenyShortFlags: "cCnDE", DenyOptions: []string{"clear", "read-clear", "console-level", "console-off", "console-on"}},
			"journalctl": {DenyOptions: []string{"rotate", "vacuum-size", "vacuum-time", "vacuum-files", "flush", "sync", "relinquish-var", "smart-relinquish-var", "setup-keys", "update-catalog", "cursor-file"}},
			"ha":         {ArgsPattern: regexp.MustCompile(`^(core|supervisor|host|os|network) (info|logs|stats|check)( --[a-z-]+( [0-9a-z_.-]+)?)*$`)},
		},
		DenyPaths: []string{"**/secrets.yaml", "**/.storage/auth*", "**/*.pem", "**/id_*", "/etc/shadow"},
	}
}

func checkCmd(a *Allowlist, cmd string) error {
	argv, err := Split(cmd)
	if err != nil {
		return err
	}
	return a.Check(argv)
}

func TestAllowlistAllows(t *testing.T) {
	a := testAllowlist()
	ok := []string{
		"cat /config/automations.yaml",
		"ls -la /config",
		"grep -rn alias /config/automations.yaml",
		"hostname",
		"uci show network",
		"uci get network.lan.ipaddr",
		"wg show",
		"wg show wg_plofka",
		"ip addr show",
		"ip -4 route show",
		"ip link list",
		"ip -br addr show",           // -brief, not -batch
		"journalctl --root /x -n 10", // --root is not a prefix of --rotate
		"find /config -name '*.yaml'",
		"find /config -newer /config/a.yaml -type f",
		"dmesg",
		"dmesg -H",
		"dmesg -T --level=err",
		"journalctl -u ssh --since today",
		// read options next to the denied names (prefix matching must not hit them)
		"journalctl --system --user --unit ssh --until now -n 10 --no-pager --reverse --after-cursor x",
		"ha core logs",
		"ha core logs --lines 100",
		"ha supervisor info",
		"cat /config/secrets.yaml.example",
		"grep -iw alias /config/automations.yaml",
		"ls -la /config/..yaml", // ".." only as a whole segment
		// /proc outside the links to other files
		"cat /proc/meminfo",
		"cat /proc/cpuinfo",
		"ls /proc",
		"cat /proc/net/dev",
		"cat /proc/1/status",
		"cat /proc/self/status",
	}
	for _, cmd := range ok {
		if err := checkCmd(a, cmd); err != nil {
			t.Errorf("%q: unexpected %v", cmd, err)
		}
	}
}

// TestAllowlistBypasses lists known ways to turn a "read" into a write or to
// read secrets directly. Every one must be refused.
func TestAllowlistBypasses(t *testing.T) {
	a := testAllowlist()
	bad := []string{
		// not allowlisted
		"rm -rf /config",
		"sh -c 'reboot'",
		"bash",
		"python3 -c 'print(1)'",
		"awk 'BEGIN{system(\"reboot\")}'",
		"sed -i s/a/b/ /config/x",
		"tee /config/x",
		"cp /a /b",
		"/bin/cat /etc/hostname", // path to an allowlisted name is a different program
		"./cat x",
		"CAT x",
		"env cat x",
		"sudo cat x",
		"busybox cat x",
		"xargs cat",
		// argument rules
		"hostname evil",
		"uci set network.lan.ipaddr=1.2.3.4",
		"uci commit",
		"uci",
		"wg set wg0 peer x",
		"ip addr add 1.2.3.4/24 dev eth0",
		"ip route", // last word must be show/list
		"ip route del default show",
		"ip -batch /tmp/cmds show",
		"ip -b /tmp/cmds show",
		"ip -force -batch x show",
		"ip --batch x show",
		"ip -ba x show",
		"ip -fo route show",
		"journalctl --rot", // getopt abbreviation of --rotate
		"journalctl --vacuum-s=1M",
		"journalctl --flu",
		"dmesg --cle", // abbreviation of --clear
		"dmesg --read-c",
		"find / -delete",
		"find / -exec rm {} ;",
		"find / -execdir reboot",
		"find / -ok rm",
		"find / -okdir rm",
		"find / -fprint /config/x",
		"find / -fprint0 /config/x",
		"find / -fprintf /config/x %p",
		"find / -fls /config/x",
		"dmesg -c",
		"dmesg -C",
		"dmesg -Hc",
		"dmesg -n 1",
		"dmesg --clear",
		"dmesg --read-clear",
		"dmesg -D",
		"dmesg --console-off",
		"journalctl --rotate",
		"journalctl --vacuum-size=1M",
		"journalctl --vacuum-time=1s",
		"journalctl --flush",
		"journalctl --setup-keys",
		"journalctl -n 1 --cursor-file=/etc/cron.d/x", // writes the cursor to the file
		"journalctl -n 1 --cursor-f /etc/cron.d/x",
		"journalctl --cursor x", // a prefix of cursor-file: refused too
		"journalctl --sync",
		"journalctl --relinquish-var",
		"journalctl --smart-relinquish-var",
		"journalctl --update-catalog",
		"ha core restart",
		"ha core update",
		"ha host reboot",
		"ha backups remove x",
		"ha core logs --lines 'a b'",
		"ha 'core logs'",
		"ha core logs ''",
		"ha",
		// denied paths
		"cat /config/secrets.yaml",
		"cat secrets.yaml",
		"cat /config/./secrets.yaml",
		"cat /config/sub/../secrets.yaml",
		"cat //config//secrets.yaml",
		"cat /config/.storage/auth",
		"cat /config/.storage/auth_provider.homeassistant",
		"cat /etc/ssl/private/key.pem",
		"cat /root/.ssh/id_ed25519",
		"cat /etc/shadow",
		"grep --file=/config/secrets.yaml x",
		"ls /config/secrets.yaml",
		// paths deny_paths cannot judge, and short options with attached values
		"cat ../etc/shadow",
		"cat ../../config/secrets.yaml",
		"cat sub/../../etc/shadow",
		"ls ..",
		"cat /proc/self/root/etc/shadow",
		"cat /proc/1/cwd/x",
		"cat /proc/thread-self/root/etc/shadow",
		"cat /proc/self/fd/3",
		"cat /proc/self/exe",
		"ls /proc/self/map_files",
		"cat /proc/self/task/1/root/etc/shadow",
		"ls //proc/self/root",
		"ls /proc/self/root",
		"grep --file=../etc/shadow x",
		"grep --file=/proc/self/root/etc/shadow x",
		"grep -f/etc/shadow x",
		"grep -rf/etc/shadow x",
		"grep -fsecrets.yaml x",
		"grep -f../x y",
		"grep -f/proc/self/root/x y",
	}
	for _, cmd := range bad {
		if err := checkCmd(a, cmd); err == nil {
			t.Errorf("%q: allowed, want denied", cmd)
		}
	}
}

// Without deny_paths there is nothing to evade: relative paths, /proc and
// attached option values stay allowed.
func TestNoDenyPathsNoPathRules(t *testing.T) {
	a := testAllowlist()
	a.DenyPaths = nil
	for _, cmd := range []string{"cat ../x", "cat /proc/meminfo", "grep -f/etc/x y"} {
		if err := checkCmd(a, cmd); err != nil {
			t.Errorf("%q: unexpected %v", cmd, err)
		}
	}
}

func TestDeniedErrorType(t *testing.T) {
	err := checkCmd(testAllowlist(), "rm x")
	var d *DeniedError
	if !errors.As(err, &d) || d.Reason == "" {
		t.Fatalf("want *DeniedError with reason, got %v", err)
	}
}

func TestMatchPath(t *testing.T) {
	tests := []struct {
		pattern, path string
		want          bool
	}{
		{"**/secrets.yaml", "secrets.yaml", true},
		{"**/secrets.yaml", "/config/secrets.yaml", true},
		{"**/secrets.yaml", "/a/b/c/secrets.yaml", true},
		{"**/secrets.yaml", "/config/secrets.yaml.bak", false},
		{"**/.storage/auth*", "/config/.storage/auth", true},
		{"**/.storage/auth*", "/config/.storage/core.config", false},
		{"/etc/shadow", "/etc/shadow", true},
		{"/etc/shadow", "/etc/../etc/shadow", true},
		{"/etc/shadow", "/etc/shadow-", false},
	}
	for _, tt := range tests {
		if got := MatchPath(tt.pattern, tt.path); got != tt.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}

func TestValidGlob(t *testing.T) {
	if !ValidGlob("**/*.pem") || ValidGlob("[") || ValidGlob("") {
		t.Error("ValidGlob")
	}
}
