package gate_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
)

// Cloud targets: the sheet says how the token is obtained (not which
// identity), refuses GraphQL in reads on GitHub App targets, and shows no
// tenant, client or installation id, scope, permission set, key name or
// token – also after tokens were minted.
func TestCloudSheets(t *testing.T) {
	e := gatetest.NewMinted(t, nil)
	e.Activate(t, mAlice)
	mustRO(t, e, mAlice, "arm", "/subscriptions")
	mustRO(t, e, mAlice, "gh", "/repos/o/r")
	var texts []string
	for _, target := range []string{"arm", "arm-short", "gh"} {
		sh, err := e.Gate.TargetSheet(context.Background(), mAlice, target)
		if err != nil {
			t.Fatal(err)
		}
		md := sh.Markdown()
		texts = append(texts, md)
		for _, bad := range []string{gatetest.ARMReader, gatetest.ARMWriter, gatetest.ShortReader, "11111111-2222", "123456", "7890",
			"azure-reader", "azure-writer", "short-reader", "gh-app", "management.azure.com", "contents", "127.0.0.1", "key:"} {
			if strings.Contains(md, bad) {
				t.Errorf("%s sheet contains %q", target, bad)
			}
		}
		switch target {
		case "gh":
			if !strings.Contains(md, "GitHub App token") || !strings.Contains(md, "GraphQL") {
				t.Errorf("gh sheet:\n%s", md)
			}
		default:
			if !strings.Contains(md, "Entra service principal") || !strings.Contains(md, "api-version") || strings.Contains(md, "GraphQL") {
				t.Errorf("%s sheet:\n%s", target, md)
			}
		}
	}
	noLeak(t, e, texts...)
	// the viewer reads arm, cannot write, and does not see the others
	sh, err := e.Gate.TargetSheet(context.Background(), mBob, "arm")
	if err != nil || sh.Write.Scope != "none" {
		t.Fatalf("bob arm: %+v %v", sh, err)
	}
	if _, err := e.Gate.TargetSheet(context.Background(), mBob, "gh"); errCode(err) != "not_found" {
		t.Errorf("bob gh: %v", err)
	}
}
