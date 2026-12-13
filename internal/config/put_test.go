package config

import (
	"os"
	"strings"
	"testing"
)

// putBase adds an ssh target with rw to mintedBase (which has the github
// http target).
const putBase = mintedBase + `
[targets.ha]
kind = "ssh"
host = "192.0.2.2"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampl3"
ro = { mode = "ssh-trusted", why = "read-only user", user = "reader", credential = "ha" }
rw = { user = "root", credential = "ha-rw" }
`

const putOK = `
[sources.infra]
description = "infrastructure repository"
target = "github"
repo = "owner/infra"
paths = ["ha/site/**"]

[targets.ha.put]
sources = ["infra"]
roots = ["/config"]
deny_paths = ["**/secrets.yaml", "**/.storage/**"]
mode = "0640"

[rw_filters.deploy]
description = "deploy automations"
put = ["/config/automations/**"]
`

func TestPutLoad(t *testing.T) {
	c, err := loadText(t, putBase+putOK)
	if err != nil {
		t.Fatal(err)
	}
	s := c.Source("infra")
	if s == nil || s.Target != "github" || s.Repo != "owner/infra" || len(s.Paths) != 1 || c.Source("nope") != nil {
		t.Fatalf("source %+v", s)
	}
	p := c.Targets["ha"].Put
	if p == nil || !p.AllowsSource("infra") || p.AllowsSource("other") || p.NewMode() != 0o640 {
		t.Fatalf("put %+v", p)
	}
	if (&Put{}).NewMode() != 0o644 || (*Put)(nil).AllowsSource("infra") {
		t.Error("defaults")
	}
	f := c.AccessFilters()["deploy"]
	if !f.Put || f.SSH || f.HTTP || !f.Applies("ssh") || f.Applies("http") {
		t.Errorf("put-only filter %+v", f)
	}
	if rf := c.RWFilter("deploy"); rf == nil || len(rf.Put) != 1 {
		t.Errorf("filter %+v", rf)
	}
}

func TestPutInvalid(t *testing.T) {
	for _, tc := range []struct{ name, toml, want string }{
		{"source without paths", strings.Replace(putOK, `paths = ["ha/site/**"]`, "", 1), "paths is required"},
		{"source absolute path", strings.Replace(putOK, `"ha/site/**"`, `"/ha/**"`, 1), "relative"},
		{"source dotdot", strings.Replace(putOK, `"ha/site/**"`, `"ha/../x"`, 1), `".."`},
		{"source unknown target", strings.Replace(putOK, `target = "github"`, `target = "nope"`, 1), `unknown target "nope"`},
		{"source ssh target", strings.Replace(putOK, `target = "github"`, `target = "box"`, 1), "must be an http target"},
		{"source bad repo", strings.Replace(putOK, `"owner/infra"`, `"owner/../x"`, 1), "repo must be"},
		{"source no repo", strings.Replace(putOK, `repo = "owner/infra"`, ``, 1), "repo must be"},
		{"source provider", strings.Replace(putOK, `repo = "owner/infra"`, `repo = "owner/infra"`+"\nprovider = \"gitlab\"", 1), "provider must be"},
		{"source no description", strings.Replace(putOK, `description = "infrastructure repository"`, ``, 1), "description is required"},
		{"source bad name", strings.Replace(strings.Replace(putOK, "[sources.infra]", "[sources.Infra]", 1), `sources = ["infra"]`, `sources = ["Infra"]`, 1), "invalid source name"},
		{"put unknown source", strings.Replace(putOK, `sources = ["infra"]`, `sources = ["other"]`, 1), `unknown source "other"`},
		{"put no sources", strings.Replace(putOK, `sources = ["infra"]`, ``, 1), "sources or inline = true is required"},
		{"put no roots", strings.Replace(putOK, `roots = ["/config"]`, ``, 1), "roots is required"},
		{"put relative root", strings.Replace(putOK, `"/config"]`, `"config"]`, 1), "absolute"},
		{"put root dotdot", strings.Replace(putOK, `"/config"]`, `"/config/../etc"]`, 1), `".."`},
		{"put root trailing slash", strings.Replace(putOK, `"/config"]`, `"/config/"]`, 1), `end with "/"`},
		{"put root double slash", strings.Replace(putOK, `"/config"]`, `"//config"]`, 1), `"//"`},
		{"put bad deny glob", strings.Replace(putOK, `"**/secrets.yaml"`, `"secrets.yaml"`, 1), "deny_paths"},
		{"put bad mode", strings.Replace(putOK, `"0640"`, `"4755"`, 1), "mode must be"},
		{"put bad mode text", strings.Replace(putOK, `"0640"`, `"rw-r--r--"`, 1), "mode must be"},
		{"filter bad put glob", strings.Replace(putOK, `"/config/automations/**"`, `"config/**"`, 1), "put:"},
		{"filter empty put", strings.Replace(putOK, `put = ["/config/automations/**"]`, `put = []`, 1), "put must not be empty"},
	} {
		_, err := loadText(t, putBase+tc.toml)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want %q, got %v", tc.name, tc.want, err)
		}
	}
	// put on an http target, put on an ssh target without rw
	_, err := loadText(t, putBase+putOK+"\n[targets.github.put]\nsources = [\"infra\"]\nroots = [\"/x\"]\n")
	if err == nil || !strings.Contains(err.Error(), "only for ssh targets") {
		t.Errorf("put on http: %v", err)
	}
	_, err = loadText(t, putBase+putOK+"\n[targets.box.put]\nsources = [\"infra\"]\nroots = [\"/x\"]\n")
	if err == nil || !strings.Contains(err.Error(), "needs an rw access") {
		t.Errorf("put without rw: %v", err)
	}
	_, err = loadText(t, putBase+putOK+"\n[targets.ha.put.extra]\n")
	if err == nil || !strings.Contains(err.Error(), "unknown keys") {
		t.Errorf("unknown key: %v", err)
	}
}

// The commented put_file example of examples/agent-gate.toml loads when
// uncommented (with a GitHub target for the source).
func TestExamplePutBlock(t *testing.T) {
	b, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	_, block, ok := strings.Cut(src, "# --- example: put_file ---\n")
	block, _, ok2 := strings.Cut(block, "# --- end of example ---")
	if !ok || !ok2 {
		t.Fatal("example block not found")
	}
	var lines []string
	for _, l := range strings.Split(block, "\n") {
		lines = append(lines, strings.TrimPrefix(strings.TrimPrefix(l, "#"), " "))
	}
	gh := "\n[targets.github]\nkind = \"http\"\nbase_url = \"https://api.github.com\"\nro = { mode = \"http-trusted\", why = \"read-only token\", credential = \"gh\", auth = \"bearer\" }\n"
	c, err := loadText(t, src+gh+"\n"+strings.Join(lines, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Source("infra") == nil || c.Targets["ha-ssh"].Put == nil || !c.Targets["ha-ssh"].Put.AllowsSource("infra") {
		t.Error("put example")
	}
}

// A put section with inline content only needs no source.
func TestPutInlineOnly(t *testing.T) {
	c, err := loadText(t, putBase+`
[targets.ha.put]
inline = true
roots = ["/config"]
`)
	if err != nil {
		t.Fatal(err)
	}
	p := c.Targets["ha"].Put
	if !p.AllowsInline() || p.AllowsSource("infra") || len(p.Sources) != 0 {
		t.Fatalf("%+v", p)
	}
	var none *Put
	if none.AllowsInline() {
		t.Error("nil put allows inline")
	}
}
