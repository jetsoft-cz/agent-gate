package config

import (
	"strings"
	"testing"
)

const rulesBase = mintedBase + `
[targets.inv]
kind = "http"
base_url = "https://inventory.example.net"
rw = { credential = "inv-rw", auth = "bearer" }
[targets.inv.ro]
mode = "http-rules"
credential = "inv"
auth = "bearer"
why = "vendor reference"
[[targets.inv.ro.reads]]
route = "POST /rpc"
body = { method = ["getA"] }
[[targets.inv.ro.reads]]
route = "GET /api/*"
`

func TestReadRulesConfig(t *testing.T) {
	c, err := loadText(t, rulesBase)
	if err != nil {
		t.Fatal(err)
	}
	if r := c.Targets["inv"].RO.Reads; len(r) != 2 || r[0].Body["method"][0] != "getA" || r[1].Body != nil {
		t.Fatalf("%+v", r)
	}
	for _, tt := range []struct{ from, to, want string }{
		{`why = "vendor reference"`, ``, "ro.why is required for http-rules"},
		{`why = "vendor reference"`, "why = \"x\"\nextra_routes = [\"POST /x\"]", "ro.extra_routes is only for http-get"},
		{`"getA"`, `"get*"`, "ro.reads: rule 1: body field \"method\""},
		{`route = "GET /api/*"`, `route = "GET /api/**"`, "ro.reads: rule 2"},
		{`route = "GET /api/*"`, "route = \"GET /api/*\"\nheaders = [\"x\"]", "unknown keys"},
		{`mode = "http-rules"`, `mode = "http-get"`, "ro.reads is only for http-rules"},
		{`rw = { credential = "inv-rw", auth = "bearer" }`, `rw = { credential = "inv-rw", auth = "bearer", reads = [{ route = "GET /x" }] }`, "rw takes no mode"},
		{"[targets.inv]", "[sources.s]\ndescription = \"x\"\ntarget = \"inv\"\nrepo = \"a/b\"\npaths = [\"x\"]\n[targets.inv]", "reads by rules"},
	} {
		if !strings.Contains(rulesBase, tt.from) {
			t.Fatalf("setup %q", tt.from)
		}
		if _, err := loadText(t, strings.Replace(rulesBase, tt.from, tt.to, 1)); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("want %q, got %v", tt.want, err)
		}
	}
	i := strings.Index(rulesBase, "[[targets.inv")
	if _, err := loadText(t, rulesBase[:i]); err == nil || !strings.Contains(err.Error(), "at least one rule") {
		t.Errorf("no reads: %v", err)
	}
}
