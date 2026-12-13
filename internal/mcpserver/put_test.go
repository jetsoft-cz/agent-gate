package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"
)

// rw_request takes put_file steps: the schema documents them and the step
// reaches the gate (here refused: the target is an http target).
func TestRWRequestPutFileStep(t *testing.T) {
	e := setup(t, nil)
	cs := e.session(t, alice)
	for _, tl := range listTools(t, cs) {
		if tl.Name != "rw_request" {
			continue
		}
		b, _ := json.Marshal(tl.InputSchema)
		for _, w := range []string{`"put_file"`, `"commit"`, `"dest"`, `"source"`, `"content"`} {
			if !strings.Contains(string(b), w) {
				t.Errorf("rw_request schema lacks %s: %s", w, b)
			}
		}
		// the output schema carries no content fields
		ob, _ := json.Marshal(tl.OutputSchema)
		for _, bad := range []string{"Content", "content\"", "old_text", "OldText"} {
			if strings.Contains(string(ob), bad) {
				t.Errorf("rw_request output schema has %s", bad)
			}
		}
	}
	text, isErr := call(t, cs, "rw_request", map[string]any{"target": "api", "reason": "deploy", "steps": []any{
		map[string]any{"put_file": map[string]any{"source": "infra", "commit": strings.Repeat("a", 40), "path": "a.yaml", "dest": "/config/a.yaml"}},
	}})
	if !isErr || !strings.Contains(text, "put_file writes files on ssh targets") {
		t.Fatalf("%v %s", isErr, text)
	}
	// inline content is accepted by the schema and reaches the gate (here
	// refused: an http target), not taken for a step from git
	text, isErr = call(t, cs, "rw_request", map[string]any{"target": "api", "reason": "deploy", "steps": []any{
		map[string]any{"put_file": map[string]any{"content": "a: 1\n", "dest": "/config/a.yaml"}},
	}})
	if !isErr || !strings.Contains(text, "put_file writes files on ssh targets") || strings.Contains(text, "commit") {
		t.Fatalf("inline: %v %s", isErr, text)
	}
}
