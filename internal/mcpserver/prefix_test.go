package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
)

// rw_request and rw_status return the request without the fixed prefix of
// an rw filter; the stored request keeps it, and its hash still covers it.
func TestAgentRequestWithoutPrefix(t *testing.T) {
	const pfx = ". /etc/profile.d/secret-env.sh;"
	steps := []approval.Step{{Exec: `'ha' 'core' 'check'`, Prefix: pfx, PrefixFilter: "restart"}, {Exec: "ls"}}
	r := &approval.Request{ID: "r1", Target: "rbox", Steps: steps, Hash: approval.Hash("rbox", steps), State: approval.Pending}

	b, err := json.Marshal(&rwOut{Request: agentRequest(r)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "profile.d") || strings.Contains(string(b), `"prefix"`) || !strings.Contains(string(b), `'ha' 'core' 'check'`) {
		t.Fatalf("agent view: %s", b)
	}
	if r.Steps[0].Prefix != pfx || r.Hash != approval.Hash("rbox", r.Steps) || r.Hash == approval.Hash("rbox", agentRequest(r).Steps) {
		t.Fatal("the stored request or its hash changed")
	}
}
