package config

import (
	"strings"
	"testing"
)

// The example's targets carry agent_notes, and the notes are validated:
// one paragraph of printable characters, bounded.
func TestAgentNotes(t *testing.T) {
	c, err := Load(example)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ha-ssh", "ha-api", "router", "mikrotik"} {
		if c.Targets[name].AgentNotes == "" {
			t.Errorf("example target %s has no agent_notes", name)
		}
	}
	for _, tc := range []struct {
		notes string
		ok    bool
	}{
		{"", true},
		{"Home Assistant REST API; states are under /api/states. Markdown *stays* `as is` – [x](y) and «quotes».", true},
		{strings.Repeat("a", MaxAgentNotes), true},
		{strings.Repeat("a", MaxAgentNotes+1), false},
		{"two\nparagraphs", false},
		{"tab\there", false},
		{"cr\rhere", false},
		{"bidi ‮ override", false},
		{"zero​width", false},
		{"no-break space", false},
		{"variation️selector", false},
		{"bell\x07", false},
		{"   ", false},
		{"bad utf-8 \xff", false},
	} {
		err := CheckAgentNotes(tc.notes)
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.notes, err)
		}
	}
	// in the configuration: an invalid value is a validation error naming the target
	_, err = loadMutated(t, `kind        = "ssh"
description = "MikroTik RouterOS"
agent_notes = "RouterOS CLI`, `kind        = "ssh"
description = "MikroTik RouterOS"
agent_notes = "line\nbreak RouterOS CLI`)
	if err == nil || !strings.Contains(err.Error(), "targets.mikrotik: agent_notes must be one paragraph") {
		t.Errorf("invalid agent_notes: %v", err)
	}
}
