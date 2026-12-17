package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/tunnel/proto"
)

func runnerKey(t *testing.T) string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return proto.FormatKey(pub)
}

func TestRunnersAndVia(t *testing.T) {
	k1, k2 := runnerKey(t), runnerKey(t)
	runners := "\n[runners.site-a]\npublic_key = \"" + k1 + "\"\ndescription = \"rack 2\"\n\n[runners.lab]\npublic_key = \"" + k2 + "\"\ndisabled = true\n"
	src := strings.Replace(mintedBase, "[targets.box]\nkind = \"ssh\"\n", "[targets.box]\nkind = \"ssh\"\nvia = \"site-a\"\n", 1) + runners
	c, err := loadText(t, src)
	if err != nil {
		t.Fatal(err)
	}
	if c.Targets["box"].ViaRunner() != "site-a" || c.Targets["github"].ViaRunner() != "" || !c.Runners["lab"].Disabled {
		t.Fatalf("via %q, runners %+v", c.Targets["box"].ViaRunner(), c.Runners)
	}
	if h, p, ok := c.Targets["box"].Dest(); !ok || h != "192.0.2.1" || p != 22 {
		t.Fatalf("dest %s %d", h, p)
	}
	if h, p, ok := c.Targets["github"].Dest(); !ok || h != "api.github.com" || p != 443 {
		t.Fatalf("dest %s %d", h, p)
	}
	internal := strings.Replace(src, "via = \"site-a\"", "via = \"internal\"", 1)
	if c, err := loadText(t, internal); err != nil || c.Targets["box"].ViaRunner() != "" {
		t.Fatalf("via internal: %v", err)
	}
	// the export carries the runners and via, and imports again
	doc, err := ExportTOML(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, _, err := ParseImport([]byte(doc))
	if err != nil || len(ic.Runners) != 2 || ic.Targets["box"].ViaRunner() != "site-a" {
		t.Fatalf("round trip: %v\n%s", err, doc)
	}

	for name, bad := range map[string]string{
		"unknown runner":       strings.Replace(src, "via = \"site-a\"", "via = \"nope\"", 1),
		"one key, two runners": strings.Replace(src, k2, k1, 1),
		"bad key":              strings.Replace(src, k1, "ed25519:AAAA", 1),
		"reserved name":        strings.Replace(src, "[runners.lab]", "[runners.internal]", 1),
		"plain http via a runner": strings.Replace(src, "[targets.github]\nkind = \"http\"\nbase_url = \"https://api.github.com\"\n",
			"[targets.github]\nkind = \"http\"\nbase_url = \"http://api.github.com\"\nallow_plain_http = true\nvia = \"site-a\"\n", 1),
	} {
		if _, err := loadText(t, bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
