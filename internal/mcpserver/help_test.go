package mcpserver

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jetsoft-cz/agent-gate/internal/entra/entratest"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/gate/gatetest"
	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

// The instructions sent with initialize: short, generic, and what the server
// actually sends.
func TestInstructions(t *testing.T) {
	if n := len([]rune(instructions)); n > 1500 {
		t.Errorf("instructions are %d characters, keep them at most 1500", n)
	}
	for _, want := range []string{"list_targets", "gate_help", "rw_request", "rw_status", "ro_exec", "ro_http", "locked", "approves", "Never"} {
		if !strings.Contains(instructions, want) {
			t.Errorf("instructions lack %q", want)
		}
	}
	e := setup(t, nil)
	cs := e.session(t, alice)
	if got := cs.InitializeResult().Instructions; got != instructions {
		t.Errorf("initialize sends %q", got)
	}
	t.Logf("instructions (%d characters):\n%s", len([]rune(instructions)), instructions)
}

func listTools(t *testing.T, cs *mcp.ClientSession) []*mcp.Tool {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Tools
}

// Every registered tool is documented (and only those), with annotations,
// a bounded description, and a place in the overview topic.
func TestToolsDocumented(t *testing.T) {
	e := setup(t, nil)
	cs := e.session(t, alice)
	tools := listTools(t, cs)
	var names []string
	overview := topicOverview(docData{lim: e.Gate.Limits()})
	readOnly := map[string]bool{"list_targets": true, "ro_exec": true, "ro_http": true, "rw_status": true, "gate_help": true}
	for _, tl := range tools {
		names = append(names, tl.Name)
		if tl.Description == "" || len(tl.Description) > 1600 {
			t.Errorf("%s: description of %d bytes", tl.Name, len(tl.Description))
		}
		if !strings.Contains(tl.Description, "Example") || !strings.Contains(tl.Description, "Errors") {
			t.Errorf("%s: description lacks an example or the errors", tl.Name)
		}
		if !strings.Contains(overview, "`"+tl.Name+"`") {
			t.Errorf("%s is missing from the overview topic", tl.Name)
		}
		a := tl.Annotations
		if a == nil || a.Title == "" {
			t.Errorf("%s: no annotations", tl.Name)
			continue
		}
		if a.ReadOnlyHint != readOnly[tl.Name] {
			t.Errorf("%s: readOnlyHint %v", tl.Name, a.ReadOnlyHint)
		}
		if tl.Name == "rw_request" && (a.DestructiveHint == nil || !*a.DestructiveHint || !strings.Contains(tl.Description, "does not run")) {
			t.Errorf("rw_request annotations: %+v", a)
		}
	}
	slices.Sort(names)
	want := registeredTools()
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("tools/list %v, documented %v", names, want)
	}
}

// Numbers in the tool descriptions and topics are the gate's constants.
func TestDocsFollowConstants(t *testing.T) {
	e := setup(t, nil)
	d := docData{lim: e.Gate.Limits()}
	h := &helpSource{g: e.Gate}
	desc := func(name string) string { return h.tool(name).Description }
	for name, wants := range map[string][]string{
		"ro_exec":    {strconv.Itoa(gate.MaxCommandLen), gate.Bytes(d.lim.MaxOutput), gate.Masked},
		"ro_http":    {strconv.Itoa(gate.MaxPathLen), gate.Bytes(gate.MaxBodyLen), strconv.Itoa(gate.MaxHeaders)},
		"rw_request": {strconv.Itoa(gate.MaxReasonLen), strconv.Itoa(gate.MaxSteps), gate.Duration(d.lim.RequestTTL), gate.Bytes(gate.MaxPutFile), gate.Bytes(gate.MaxPutTotal), "put_file", gate.CodeUnchanged},
		"rw_status":  {strconv.Itoa(int(gate.MaxWait.Seconds())), gate.CodeTargetChanged},
		"gate_help":  topicNames(),
	} {
		for _, w := range wants {
			if !strings.Contains(desc(name), w) {
				t.Errorf("%s description lacks %q", name, w)
			}
		}
	}
	limits := topicLimits(d)
	for _, it := range append(d.lim.Items(), mcpLimits()...) {
		if !strings.Contains(limits, "| "+it.Label+" | "+it.Value+" |") {
			t.Errorf("limits topic lacks %s = %s", it.Label, it.Value)
		}
	}
	if !strings.Contains(limits, gate.Duration(sessionIdle)) || !strings.Contains(limits, "| "+strconv.Itoa(maxSessionsPerPerson)+" |") {
		t.Error("limits topic lacks the MCP session limits")
	}
	reading := topicReading(d)
	for _, w := range append(append(httpexec.DeniedRequestHeaders(), policy.OverrideHeaders()...), httpexec.DroppedResponseHeaders()...) {
		if !strings.Contains(reading, "`"+w+"`") {
			t.Errorf("reading topic lacks %q", w)
		}
	}
	if !strings.Contains(reading, gate.MarkdownChars(policy.ForbiddenChars)) || !strings.Contains(reading, gate.Masked) {
		t.Error("reading topic lacks the forbidden characters or the masking marker")
	}
	for _, m := range gate.Modes {
		if !strings.Contains(reading, "`"+m.Mode+"`") {
			t.Errorf("reading topic lacks mode %s", m.Mode)
		}
	}
	writing := topicWriting(d)
	for _, w := range []string{strconv.Itoa(gate.MaxSteps), gate.Bytes(gate.MaxReasonLen), gate.Duration(d.lim.StepTimeout), gate.Duration(d.lim.RequestTTL),
		strconv.Itoa(d.lim.MaxPending), strconv.Itoa(gate.MaxCombining),
		gate.Bytes(gate.MaxPutFile), gate.Bytes(gate.MaxPutTotal), gate.Bytes(gate.MaxPutOld), "`" + gate.CodeUnchanged + "`", "`" + gate.CodeTargetChanged + "`", "put_file"} {
		if !strings.Contains(writing, w) {
			t.Errorf("writing topic lacks %q", w)
		}
	}
	// the topics are the ones the gate's error pointers may name
	if !slices.Equal(topicNames(), gate.HelpTopics) {
		t.Errorf("topics %v, gate.HelpTopics %v", topicNames(), gate.HelpTopics)
	}
}

// The errors topic lists every code of the gate's table, agent codes with
// what to do.
func TestErrorsTopicComplete(t *testing.T) {
	text := topicErrors(docData{})
	for _, c := range gate.Codes {
		if !strings.Contains(text, "| `"+c.Code+"` |") {
			t.Errorf("errors topic lacks %s", c.Code)
		}
		if c.Agent && !strings.Contains(text, c.Action) {
			t.Errorf("errors topic lacks the action of %s", c.Code)
		}
	}
}

func help(t *testing.T, cs *mcp.ClientSession, args map[string]any) (string, bool) {
	t.Helper()
	return call(t, cs, "gate_help", args)
}

// gate_help works while locked, lists only the person's targets, and a
// target the person cannot see answers like one that does not exist.
func TestHelpTool(t *testing.T) {
	e := setup(t, nil)
	e.Gate.UIURL = "https://gate.test/admin"
	cs := e.session(t, alice)
	idx, isErr := help(t, cs, map[string]any{})
	if isErr {
		t.Fatal(idx)
	}
	for _, want := range append(topicNames(), "`api`", "`box`", "`short`", `gate_help(target="box")`) {
		if !strings.Contains(idx, want) {
			t.Errorf("index lacks %q:\n%s", want, idx)
		}
	}
	if strings.Contains(idx, "hidden") {
		t.Errorf("index shows a target alice cannot see:\n%s", idx)
	}
	for _, name := range topicNames() {
		text, isErr := help(t, cs, map[string]any{"topic": name})
		if isErr || !strings.HasPrefix(text, "# ") {
			t.Errorf("topic %s: %v %.80s", name, isErr, text)
		}
	}
	// locked: the sheet says so and names the UI
	sheet, isErr := help(t, cs, map[string]any{"target": "box"})
	if isErr || !strings.Contains(sheet, "# Target `box`") || !strings.Contains(sheet, "Locked") || !strings.Contains(sheet, "https://gate.test/admin") ||
		!strings.Contains(sheet, `ro_exec {"target":"box","command":"cat"}`) {
		t.Errorf("box sheet: %v\n%s", isErr, sheet)
	}
	// no right = does not exist, for every person without a right
	for _, u := range []entratest.User{alice, bob, mallory, admin} {
		ucs := e.session(t, u)
		a, isErrA := help(t, ucs, map[string]any{"target": "hidden"})
		b, isErrB := help(t, ucs, map[string]any{"target": "nonexistent"})
		if !isErrA || !isErrB || strings.ReplaceAll(a, "hidden", "X") != strings.ReplaceAll(b, "nonexistent", "X") || !strings.HasPrefix(a, "not_found") {
			t.Errorf("%s: %q vs %q", u.Name, a, b)
		}
	}
	bobCS := e.session(t, bob)
	idx, _ = help(t, bobCS, map[string]any{})
	if !strings.Contains(idx, "`api`") || strings.Contains(idx, "`box`") || strings.Contains(idx, "`short`") {
		t.Errorf("bob's index:\n%s", idx)
	}
	if text, isErr := help(t, bobCS, map[string]any{"target": "box"}); !isErr || !strings.HasPrefix(text, "not_found") {
		t.Errorf("bob box: %s", text)
	}
	malCS := e.session(t, mallory)
	if idx, _ := help(t, malCS, map[string]any{}); !strings.Contains(idx, "None:") {
		t.Errorf("mallory's index:\n%s", idx)
	}
	// bad input
	if text, isErr := help(t, cs, map[string]any{"topic": "writing", "target": "box"}); !isErr || !strings.HasPrefix(text, "bad_request") {
		t.Errorf("both: %s", text)
	}
	long := strings.Repeat("x", 500)
	if text, isErr := help(t, cs, map[string]any{"topic": long}); !isErr || !strings.HasPrefix(text, "bad_request") || strings.Contains(text, long) || !strings.Contains(text, "rw-filters") {
		t.Errorf("unknown topic: %s", text)
	}
	// after activation the sheet says until when
	e.Activate(t, principalOf(alice))
	if sheet, _ := help(t, cs, map[string]any{"target": "api"}); !strings.Contains(sheet, "Active until") {
		t.Errorf("active sheet:\n%s", sheet)
	}
}

// The help topics are resources; the list is the same for everybody and
// holds nothing target-specific.
func TestHelpResources(t *testing.T) {
	e := setup(t, nil)
	var lists []string
	for _, u := range []entratest.User{alice, bob, mallory} {
		cs := e.session(t, u)
		res, err := cs.ListResources(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var uris []string
		for _, r := range res.Resources {
			uris = append(uris, r.URI)
			if r.MIMEType != "text/markdown" {
				t.Errorf("%s: %s", r.URI, r.MIMEType)
			}
		}
		lists = append(lists, strings.Join(uris, " "))
		for _, name := range topicNames() {
			rr, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: helpURIPrefix + name})
			if err != nil || len(rr.Contents) != 1 {
				t.Fatalf("%s: %v", name, err)
			}
			tp, _ := topicByName(name)
			if rr.Contents[0].Text != tp.render(docData{lim: e.Gate.Limits()}) {
				t.Errorf("resource %s differs from the topic", name)
			}
		}
		if _, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: helpURIPrefix + "target/api"}); err == nil {
			t.Error("a target sheet is readable as a resource")
		}
	}
	if lists[0] != lists[1] || lists[1] != lists[2] || strings.Count(lists[0], helpURIPrefix) != len(topicNames()) {
		t.Errorf("resource lists: %q", lists)
	}
}

// The generic documentation – instructions, tool descriptions and input
// schemas, topics, resources – contains nothing of the deployment, and the
// person-specific help nothing secret.
func TestHelpNoLeak(t *testing.T) {
	e := setup(t, nil)
	e.Gate.UIURL = "https://gate.test/admin"
	e.Activate(t, principalOf(alice))
	cs := e.session(t, alice)
	var generic strings.Builder
	generic.WriteString(instructions)
	for _, tl := range listTools(t, cs) {
		b, _ := json.Marshal(tl)
		generic.Write(b)
	}
	d := docData{lim: e.Gate.Limits()}
	for _, tp := range topics {
		generic.WriteString(tp.render(d))
	}
	res, _ := cs.ListResources(context.Background(), nil)
	b, _ := json.Marshal(res)
	generic.Write(b)
	text := strings.ReplaceAll(generic.String(), helpURIPrefix, "")
	for _, n := range []string{"://", "gate.test", "passbolt.test", gatetest.Secret, "not-a-real-key", "127.0.0.1", "11111111-2222", "aaaaaaaa-bbbb",
		"cccccccc-0000", "`api`", "`box`", "`short`", "`hidden`", `"hidden"`, "light services only", "test API", "token:", "ssh:", "key:", "/config/", "homeassistant"} {
		if strings.Contains(text, n) {
			t.Errorf("generic documentation contains %q", n)
		}
	}
	// person-specific: index, sheets, list_targets
	var personal strings.Builder
	idx, _ := help(t, cs, map[string]any{})
	personal.WriteString(idx)
	lt, _ := call(t, cs, "list_targets", map[string]any{})
	personal.WriteString(lt)
	for _, name := range targetNames(t, lt) {
		s, isErr := help(t, cs, map[string]any{"target": name})
		if isErr {
			t.Fatal(s)
		}
		personal.WriteString(s)
	}
	for _, n := range []string{gatetest.Secret, "not-a-real-key", "127.0.0.1", "passbolt", "hidden", "host_key", "AAAAC3Nza"} {
		if strings.Contains(personal.String(), n) {
			t.Errorf("person-specific help contains %q", n)
		}
	}
	// list_targets: the compact form only
	var st gate.Status
	json.Unmarshal([]byte(lt), &st)
	for _, ti := range st.Targets {
		if ti.Help != `gate_help(target="`+ti.Name+`")` || ti.ReadSummary == "" || ti.WriteSummary == "" {
			t.Errorf("%s: %+v", ti.Name, ti)
		}
	}
	if strings.Contains(lt, "Allowed programs") || len(lt) > 4000 {
		t.Errorf("list_targets carries more than the compact form (%d bytes)", len(lt))
	}
}
