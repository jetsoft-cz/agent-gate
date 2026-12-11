package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/config"
)

func cliConfig(t *testing.T) (cfgPath, stateDir string) {
	t.Helper()
	b, err := os.ReadFile("../../examples/agent-gate.toml")
	if err != nil {
		t.Fatal(err)
	}
	stateDir = t.TempDir()
	src := strings.Replace(string(b), `state_dir    = "/var/lib/agent-gate"`, `state_dir = '`+stateDir+`'`, 1)
	src = strings.Replace(src, `audit_dir    = "/var/log/agent-gate"`, `audit_dir = '`+filepath.Join(stateDir, "audit")+`'`, 1)
	if src == string(b) {
		t.Fatal("state_dir not found in the example")
	}
	if err := os.Mkdir(filepath.Join(stateDir, "audit"), 0o700); err != nil { // created by the service
		t.Fatal(err)
	}
	cfgPath = filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, stateDir
}

func TestAssignmentsCLI(t *testing.T) {
	cfg, state := cliConfig(t)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runAssignments(append([]string{"--config", cfg}, args...), &out)
		return out.String(), err
	}
	if out, err := run("list"); err != nil || !strings.Contains(out, "no assignments") {
		t.Fatalf("empty list: %q %v", out, err)
	}
	if out, err := run("set", "agent-gate-scope-site", "router", "rw"); err != nil || !strings.Contains(out, "agent-gate-scope-site → router: none → rw") {
		t.Fatalf("set: %q %v", out, err)
	}
	if out, err := run("set", "agent-gate-scope-site", "router", "rw"); err != nil || !strings.Contains(out, "unchanged") {
		t.Fatalf("set again: %q %v", out, err)
	}
	if _, err := run("set", "agent-gate-scope-viewer", "ha-api", "ro"); err != nil {
		t.Fatal(err)
	}
	// validated against the configured targets and the role rules
	for _, args := range [][]string{
		{"set", "agent-gate-scope-x", "nope", "ro"},       // unknown target
		{"set", "agent-gate-scope-x", "cameras", "rw"},    // target without rw
		{"set", "infra", "router", "ro"},                  // no agent-gate-scope- prefix
		{"set", "agent-gate-admin", "router", "ro"},       // reserved role
		{"set", "agent-gate-scope-Infra", "router", "ro"}, // upper case
		{"set", "agent-gate-scope-x", "router", "write"},  // bad right
		{"set", "agent-gate-scope-x", "router"},           // missing argument
		{"frobnicate"},
	} {
		if _, err := run(args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	out, err := run("list")
	if err != nil || !strings.Contains(out, "agent-gate-scope-site\trouter\trw") || !strings.Contains(out, "viewer\tha-api\tro") {
		t.Fatalf("list: %q %v", out, err)
	}
	if out, err := run("remove", "agent-gate-scope-viewer", "ha-api"); err != nil || !strings.Contains(out, "ro → none") {
		t.Fatalf("remove: %q %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(state, "assignments.json")); err != nil {
		t.Fatalf("file not written: %v", err)
	}
	if err := runAssignments([]string{"--config", filepath.Join(state, "missing.toml"), "list"}, &bytes.Buffer{}); err == nil {
		t.Fatal("missing config accepted")
	}
}

// Every change made with the CLI is an audit record (spec §3.3), in a file of
// its own so the CLI never creates the service's daily file.
func TestAssignmentsCLIAudited(t *testing.T) {
	cfg, state := cliConfig(t)
	run := func(args ...string) {
		t.Helper()
		if err := runAssignments(append([]string{"--config", cfg}, args...), &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	run("set", "agent-gate-scope-site", "router", "rw")
	run("set", "agent-gate-scope-site", "router", "rw") // no change, no record
	run("set", "agent-gate-scope-site", "router", "ro")
	run("remove", "agent-gate-scope-site", "router")
	dir := filepath.Join(state, "audit")
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) != 1 || !strings.HasPrefix(filepath.Base(files[0]), "audit-cli-") {
		t.Fatalf("audit files %v", files)
	}
	b, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		events = append(events, e)
	}
	want := []string{"role=agent-gate-scope-site old=none new=rw", "role=agent-gate-scope-site old=rw new=ro", "role=agent-gate-scope-site old=ro new=none"}
	if len(events) != len(want) {
		t.Fatalf("events %+v", events)
	}
	for i, e := range events {
		if e.Type != audit.TypeAssignment || e.Target != "router" || e.Message != want[i] || !strings.HasSuffix(e.PrincipalName, " (cli)") || e.Time.IsZero() {
			t.Errorf("event %d: %+v", i, e)
		}
	}
}

// Without a writable audit log nothing is changed.
func TestAssignmentsCLINoAuditNoChange(t *testing.T) {
	cfg, state := cliConfig(t)
	if err := os.Remove(filepath.Join(state, "audit")); err != nil {
		t.Fatal(err)
	}
	err := runAssignments([]string{"--config", cfg, "set", "agent-gate-scope-site", "router", "rw"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("set without audit dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "assignments.json")); err == nil {
		t.Fatal("assignment written without an audit record")
	}
}

type failingAudit struct{}

func (failingAudit) Write(audit.Event) error { return errors.New("disk full") }
func (failingAudit) Close() error            { return nil }

// If the audit write fails after the change was made, the command fails
// (non-zero exit) and says that the change WAS applied but not audited.
func TestAssignmentsCLIAuditFailsAfterChange(t *testing.T) {
	cfg, state := cliConfig(t)
	orig := openAudit
	openAudit = func(*config.Config) (auditWriter, error) { return failingAudit{}, nil }
	t.Cleanup(func() { openAudit = orig })
	err := runAssignments([]string{"--config", cfg, "set", "agent-gate-scope-site", "router", "rw"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "WAS applied") || !strings.Contains(err.Error(), "NOT audited") {
		t.Fatalf("set with a failing audit write: %v", err)
	}
	b, rerr := os.ReadFile(filepath.Join(state, "assignments.json"))
	if rerr != nil || !strings.Contains(string(b), "router") {
		t.Fatalf("change not applied: %v %s", rerr, b)
	}
}

// With [server] ui_targets = true the targets defined in the UI are in effect:
// assignments on them are listed and set like on the file's targets, and only
// assignments on no target in effect are reported as ignored – by the CLI and
// in the start log.
func TestAssignmentsCLIUITargets(t *testing.T) {
	cfg, state := cliConfig(t)
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	on := strings.Replace(string(b), "ui_targets   = false", "ui_targets   = true", 1)
	if on == string(b) {
		t.Fatal("ui_targets not found in the example")
	}
	def := "kind = \"http\"\nbase_url = \"https://example.test\"\nro = { mode = \"http-get\", credential = \"x\", auth = \"bearer\" }\n"
	tf, _ := json.Marshal(map[string]any{"version": 1, "targets": map[string]any{
		"lab": map[string]any{"definition": def},
		"bad": map[string]any{"definition": "kind = \"ssh\"\n"},
	}})
	if err := os.WriteFile(filepath.Join(state, "targets.json"), tf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "assignments.json"), []byte(`{"version":1,"roles":{"agent-gate-scope-site":{"lab":"ro","gone":"ro"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runAssignments(append([]string{"--config", cfg}, args...), &out)
		return out.String(), err
	}
	const ignored = "(target not configured – ignored)"

	// ui_targets off: the UI targets are not in effect
	out, err := run("list")
	if err != nil || !strings.Contains(out, "lab\tro  "+ignored) {
		t.Fatalf("list, ui_targets off: %q %v", out, err)
	}
	if _, err := run("set", "agent-gate-scope-viewer", "lab", "ro"); err == nil {
		t.Fatal("set on a UI target accepted with ui_targets off")
	}

	if err := os.WriteFile(cfg, []byte(on), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = run("list")
	if err != nil || !strings.Contains(out, "agent-gate-scope-site\tlab\tro\n") || !strings.Contains(out, "gone\tro  "+ignored) ||
		!strings.Contains(out, `warning: UI target "bad" is not in effect`) {
		t.Fatalf("list, ui_targets on: %q %v", out, err)
	}
	if out, err := run("set", "agent-gate-scope-viewer", "lab", "ro"); err != nil || !strings.Contains(out, "none → ro") {
		t.Fatalf("set on a UI target: %q %v", out, err)
	}
	if _, err := run("set", "agent-gate-scope-viewer", "lab", "rw"); err == nil {
		t.Fatal("rw on a UI target without rw accepted")
	}
	// targets.json is only read
	if got, _ := os.ReadFile(filepath.Join(state, "targets.json")); !bytes.Equal(got, tf) {
		t.Fatalf("targets.json changed:\n%s", got)
	}

	// the start log: warnings against the targets in effect
	c, err := config.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	store, err := access.Open(filepath.Join(state, access.FileName))
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := targetsInEffect(c, store)
	if err != nil {
		t.Fatal(err)
	}
	var logged []string
	logAssignmentWarnings(func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }, d)
	if len(logged) != 1 || !strings.Contains(logged[0], "agent-gate-scope-site → gone: target is not configured") {
		t.Fatalf("start log %q", logged)
	}

	// a targets.json that does not parse is an error, as at the gate's start
	os.WriteFile(filepath.Join(state, "targets.json"), []byte("{"), 0o600)
	if _, err := run("list"); err == nil || !strings.Contains(err.Error(), "UI targets") {
		t.Fatalf("broken targets.json: %v", err)
	}
}

func TestAssignmentsCLIFilter(t *testing.T) {
	cfg, state := cliConfig(t)
	f, err := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("\n[rw_filters.ha-lights]\ndescription = \"light services\"\nhttp = [\"POST /api/services/light/*\"]\n")
	f.Close()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runAssignments(append([]string{"--config", cfg}, args...), &out)
		return out.String(), err
	}
	if out, err := run("set", "agent-gate-scope-site", "ha-api", "rw", "--filter", "ha-lights"); err != nil || !strings.Contains(out, "none → rw:ha-lights") {
		t.Fatalf("set with filter: %q %v", out, err)
	}
	if out, err := run("set", "--filter=ha-lights", "agent-gate-scope-site", "ha-api", "rw"); err != nil || !strings.Contains(out, "unchanged (rw:ha-lights)") {
		t.Fatalf("flag first: %q %v", out, err)
	}
	for _, args := range [][]string{
		{"set", "agent-gate-scope-site", "ha-api", "ro", "--filter", "ha-lights"}, // filter with ro
		{"set", "agent-gate-scope-site", "ha-api", "rw", "--filter", "gone"},      // unknown filter
		{"set", "agent-gate-scope-site", "router", "rw", "--filter", "ha-lights"}, // http filter on an ssh target
		{"set", "agent-gate-scope-site", "ha-api", "rw", "--filter", ""},          // empty name
		{"set", "agent-gate-scope-site", "ha-api", "rw", "--filter"},              // no value
		{"set", "agent-gate-scope-site", "ha-api", "rw", "--filter", "a", "--filter", "b"},
		{"remove", "agent-gate-scope-site", "ha-api", "--filter", "ha-lights"},
		{"list", "--filter", "ha-lights"},
	} {
		if _, err := run(args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	out, err := run("list")
	if err != nil || !strings.Contains(out, "agent-gate-scope-site\tha-api\trw filter=ha-lights") {
		t.Fatalf("list: %q %v", out, err)
	}
	b, _ := os.ReadFile(filepath.Join(state, "assignments.json"))
	if !strings.Contains(string(b), `"version": 2`) || !strings.Contains(string(b), `"filter": "ha-lights"`) {
		t.Fatalf("file:\n%s", b)
	}
	// plain set drops the filter (and the file goes back to version 1)
	if out, err := run("set", "agent-gate-scope-site", "ha-api", "rw"); err != nil || !strings.Contains(out, "rw:ha-lights → rw") {
		t.Fatalf("drop filter: %q %v", out, err)
	}
	b, _ = os.ReadFile(filepath.Join(state, "assignments.json"))
	if !strings.Contains(string(b), `"version": 1`) {
		t.Fatalf("file:\n%s", b)
	}
	// the CLI audit records carry the filter
	var msgs []string
	entries, _ := os.ReadDir(filepath.Join(state, "audit"))
	for _, de := range entries {
		data, _ := os.ReadFile(filepath.Join(state, "audit", de.Name()))
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var ev audit.Event
			if json.Unmarshal([]byte(line), &ev) == nil && ev.Type == audit.TypeAssignment {
				msgs = append(msgs, ev.Message)
			}
		}
	}
	want := []string{
		"role=agent-gate-scope-site old=none new=rw filter_old=none filter_new=ha-lights",
		"role=agent-gate-scope-site old=rw new=rw filter_old=ha-lights filter_new=none",
	}
	if strings.Join(msgs, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit %q", msgs)
	}
	// an assignment whose filter disappeared from the configuration is flagged
	os.WriteFile(filepath.Join(state, "assignments.json"), []byte(`{"version":2,"roles":{"agent-gate-scope-site":{"ha-api":{"right":"rw","filter":"gone"}}}}`), 0o600)
	if out, err := run("list"); err != nil || !strings.Contains(out, `rw filter=gone  (rw filter "gone" is not defined in the configuration – grants only ro)`) {
		t.Fatalf("list unusable: %q %v", out, err)
	}
}
