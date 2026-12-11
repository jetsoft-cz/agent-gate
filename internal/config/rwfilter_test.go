package config

import (
	"os"
	"strings"
	"testing"
)

const filterAllowlist = `
[allowlists.ha-restart]
[allowlists.ha-restart.programs]
ha = { args_pattern = 'core restart' }
`

func TestRWFiltersLoad(t *testing.T) {
	c, err := loadText(t, mintedBase+filterAllowlist+`
[rw_filters.ha-lights]
description = "light and switch services only"
http = ["POST /api/services/light/*", "POST /api/services/switch/*"]

[rw_filters.ha-restart]
description = "restart Home Assistant core"
ssh_allowlist = "ha-restart"
ssh_prefix = ". /etc/profile.d/homeassistant.sh;"

[rw_filters.both]
description = "both kinds"
http = ["DELETE /x"]
ssh_allowlist = "ha-restart"
`)
	if err != nil {
		t.Fatal(err)
	}
	f := c.AccessFilters()
	if len(f) != 3 || !f["ha-lights"].HTTP || f["ha-lights"].SSH || f["ha-restart"].HTTP || !f["ha-restart"].SSH ||
		!f["both"].Applies("ssh") || !f["both"].Applies("http") || f["ha-lights"].Description != "light and switch services only" {
		t.Errorf("AccessFilters: %+v", f)
	}
	rf := c.RWFilter("ha-restart")
	if rf == nil || rf.SSHPrefix != ". /etc/profile.d/homeassistant.sh;" || c.RWFilter("both").SSHPrefix != "" {
		t.Errorf("ssh_prefix: %+v", rf)
	}
	if rf == nil || rf.SSHAllowlist == nil || rf.SSHAllowlist.Check([]string{"ha", "core", "restart"}) != nil || rf.SSHAllowlist.Check([]string{"ha", "core", "stop"}) == nil {
		t.Errorf("ssh allowlist of the filter: %+v", rf)
	}
	if c.RWFilter("nope") != nil || len(c.RWFilter("ha-lights").HTTP) != 2 {
		t.Error("RWFilter lookup")
	}
	if at := c.AccessTargets(); at["box"].Kind != "ssh" || at["github"].Kind != "http" {
		t.Errorf("kinds: %+v", at)
	}
}

func TestRWFiltersInvalid(t *testing.T) {
	tests := []struct{ name, toml, want string }{
		{"no rule", "[rw_filters.f]\ndescription = \"x\"\n", "define http routes, ssh_allowlist and/or put"},
		{"empty http", "[rw_filters.f]\ndescription = \"x\"\nhttp = []\n", "http must not be empty"},
		{"no description", "[rw_filters.f]\nhttp = [\"POST /x\"]\n", "description is required"},
		{"multi-line description", "[rw_filters.f]\ndescription = \"a\\nb\"\nhttp = [\"POST /x\"]\n", "single line"},
		{"long description", "[rw_filters.f]\ndescription = \"" + strings.Repeat("x", 201) + "\"\nhttp = [\"POST /x\"]\n", "single line"},
		{"bad name", "[rw_filters.Bad_Name]\ndescription = \"x\"\nhttp = [\"POST /x\"]\n", "invalid filter name"},
		{"unknown allowlist", "[rw_filters.f]\ndescription = \"x\"\nssh_allowlist = \"nope\"\n", "unknown allowlist"},
		{"lower-case method", "[rw_filters.f]\ndescription = \"x\"\nhttp = [\"post /x\"]\n", "METHOD /path"},
		{"query in route", "[rw_filters.f]\ndescription = \"x\"\nhttp = [\"POST /x?a=1\"]\n", "must not contain"},
		{"encoded route", "[rw_filters.f]\ndescription = \"x\"\nhttp = [\"POST /a%2fb\"]\n", "must not contain"},
		{"dot segment", "[rw_filters.f]\ndescription = \"x\"\nhttp = [\"POST /a/../b\"]\n", "'..'"},
		{"double slash", "[rw_filters.f]\ndescription = \"x\"\nhttp = [\"POST /a//b\"]\n", "empty path segment"},
		{"unknown key (regex over shell text is not offered)", "[rw_filters.f]\ndescription = \"x\"\nssh_regex = \"^ha \"\n", "unknown keys"},
		{"ssh_prefix without ssh_allowlist", "[rw_filters.f]\ndescription = \"x\"\nhttp = [\"POST /x\"]\nssh_prefix = \"sudo\"\n", "ssh_prefix needs ssh_allowlist"},
		{"multi-line ssh_prefix", "[rw_filters.f]\ndescription = \"x\"\nssh_allowlist = \"ha-restart\"\nssh_prefix = \"a\\nb\"\n", "ssh_prefix must be a single line"},
		{"keys differing only in case", "[rw_filters.f]\ndescription = \"x\"\nHTTP = [\"POST /x\"]\nhttp = [\"POST /y\"]\n", "differ only in case"},
		{"ssh_prefix with CR", "[rw_filters.f]\ndescription = \"x\"\nssh_allowlist = \"ha-restart\"\nssh_prefix = \"a\\rb\"\n", "ssh_prefix must be a single line"},
	}
	for _, tt := range tests {
		_, err := loadText(t, mintedBase+filterAllowlist+tt.toml)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: want %q, got %v", tt.name, tt.want, err)
		}
	}
}

// An allowlist that an rw filter admits writes with cannot be an ro
// allowlist: not in the file, not in a UI target.
func TestRWFilterAllowlistNotForRO(t *testing.T) {
	const filter = `
[rw_filters.ha-restart]
description = "restart Home Assistant core"
ssh_allowlist = "ha-restart"
`
	const roTarget = `
[targets.ha]
kind = "ssh"
host = "192.0.2.2"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampl3"
ro = { mode = "ssh-allowlist", user = "hassio", credential = "ha", allowlist = "ha-restart" }
`
	_, err := loadText(t, mintedBase+filterAllowlist+filter+roTarget)
	if err == nil || !strings.Contains(err.Error(), `allowlist "ha-restart" is the ssh_allowlist of rw_filters.ha-restart`) {
		t.Errorf("file target: %v", err)
	}

	c, err := loadText(t, mintedBase+filterAllowlist+filter)
	if err != nil {
		t.Fatal(err)
	}
	ui := Target{Kind: "ssh", Host: "192.0.2.2", HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampl3",
		RO: &Access{Mode: ModeSSHAllowlist, User: "hassio", Credential: "ha", Allowlist: "ha-restart"}}
	if err := c.CheckUITarget("ha", ui); err == nil || !strings.Contains(err.Error(), "rw_filters.ha-restart") {
		t.Errorf("UI target: %v", err)
	}
	if _, problems := c.WithUITargets(map[string]Target{"ha": ui}); len(problems) != 1 {
		t.Errorf("WithUITargets: %v", problems)
	}
}

// The commented rw filter example of examples/agent-gate.toml loads when
// uncommented.
func TestExampleRWFiltersBlock(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	_, block, ok := strings.Cut(src, "# --- example: rw filters ---\n")
	block, _, ok2 := strings.Cut(block, "# --- end of example ---")
	if !ok || !ok2 {
		t.Fatal("example block not found")
	}
	var lines []string
	for _, l := range strings.Split(block, "\n") {
		lines = append(lines, strings.TrimPrefix(strings.TrimPrefix(l, "#"), " "))
	}
	c, err := loadText(t, src+"\n"+strings.Join(lines, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := c.AccessFilters()
	if !f["ha-lights"].Applies("http") || !f["ha-restart"].Applies("ssh") || f["ha-restart"].Applies("http") || !f["ha-deploy"].Put {
		t.Errorf("filters %+v", f)
	}
	if c.RWFilter("ha-restart").SSHAllowlist.Check([]string{"ha", "core", "restart"}) != nil {
		t.Error("ha core restart refused")
	}
}
