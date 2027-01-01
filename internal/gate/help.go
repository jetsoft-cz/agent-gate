package gate

// What the gate tells an agent about itself (gate_help in internal/mcpserver):
// the effective limits, the read modes, and per target a sheet generated from
// the configuration and the person's current rights.
//
// Everything target-specific here is reached only through authorize – the
// same decision as every call – so a target the person cannot see does not
// exist in any of it (not_found, word for word the answer for a target that
// does not exist). A sheet never contains a host, base URL, port, account,
// host key, credential name, ssh prefix, auth header name or secret: what an
// agent needs to form a valid call is the target's name, its kind, the paths
// relative to the target and the rules.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

// ── limits ──────────────────────────────────────────────────────────────────

// Limits are the effective limits an agent meets. Every field is listed by
// Items (a test reflects over the struct), so the help cannot miss one.
type Limits struct {
	CallTimeout     time.Duration // one ro call, minting included
	MaxOutput       int           // bytes kept per stream (ssh) or body (http), ro and rw
	MaxCommand      int           // bytes of an ro_exec command or an rw exec step
	MaxPath         int           // bytes of an HTTP path with query
	MaxBody         int           // bytes of an HTTP body
	MaxHeaders      int           // headers per HTTP request
	MaxHeaderName   int           // bytes of a header name
	MaxHeaderValue  int           // bytes of a header value
	MaxSteps        int           // steps of one rw request
	MaxReason       int           // bytes of an rw reason
	MaxPutFile      int           // bytes of one put_file file from git
	MaxPutTotal     int           // bytes of all put_file files of one request
	MaxPutOld       int           // bytes of the largest existing file put_file can replace
	StepTimeout     time.Duration // one approved rw step, minting included
	RequestTTL      time.Duration // how long a request waits for the human
	MaxPending      int           // pending requests per person
	MaxWait         time.Duration // rw_status wait_seconds cap
	MaxMessage      int           // bytes of an error message (longer ones are cut)
	DefaultActivate time.Duration // how long an activation opens a target without its own time
	MaxActivate     time.Duration // the longest activation
}

// Limits returns the gate's effective limits.
func (g *Gate) Limits() Limits {
	out := g.MaxOutput
	if out <= 0 {
		out = exec.DefaultMaxOutput
	}
	return Limits{
		CallTimeout: g.callTimeout(), MaxOutput: out,
		MaxCommand: MaxCommandLen, MaxPath: MaxPathLen, MaxBody: MaxBodyLen,
		MaxHeaders: MaxHeaders, MaxHeaderName: MaxHeaderName, MaxHeaderValue: MaxHeaderLen,
		MaxSteps: MaxSteps, MaxReason: MaxReasonLen, StepTimeout: g.rwTimeout(),
		MaxPutFile: MaxPutFile, MaxPutTotal: MaxPutTotal, MaxPutOld: MaxPutOld,
		RequestTTL: g.Queue.EffectiveTTL(), MaxPending: g.Queue.EffectiveMaxPending(), MaxWait: MaxWait,
		MaxMessage:      maxAuditText,
		DefaultActivate: g.conf().Unlock.DefaultTTL.Duration, MaxActivate: g.conf().Unlock.MaxTTL.Duration,
	}
}

// LimitItem is one limit for the help: the Limits field it renders, its
// value in words and what it bounds.
type LimitItem struct {
	Field   string // the Limits field ("" for limits outside Limits)
	Label   string // the name shown
	Value   string
	Meaning string
}

// Items lists every limit, in the order the help shows them.
func (l Limits) Items() []LimitItem {
	return []LimitItem{
		{"CallTimeout", "Call timeout", Duration(l.CallTimeout), "one ro_exec / ro_http call (including obtaining a cloud token)"},
		{"MaxOutput", "Output per stream or body", Bytes(l.MaxOutput), "output kept per stream (stdout, stderr) or HTTP body, in reads and in step results; the rest is cut and `truncated` is true"},
		{"MaxCommand", "Command", Bytes(l.MaxCommand), "an ro_exec command or an rw exec step"},
		{"MaxPath", "HTTP path", Bytes(l.MaxPath), "an HTTP path including its query string"},
		{"MaxBody", "HTTP body", Bytes(l.MaxBody), "an HTTP request body"},
		{"MaxHeaders", "HTTP headers", fmt.Sprint(l.MaxHeaders), "headers of one HTTP request"},
		{"MaxHeaderName", "Header name", Bytes(l.MaxHeaderName), "a header name"},
		{"MaxHeaderValue", "Header value", Bytes(l.MaxHeaderValue), "a header value"},
		{"MaxSteps", "Steps per write request", fmt.Sprint(l.MaxSteps), "steps of one rw_request"},
		{"MaxReason", "Reason", Bytes(l.MaxReason), "the reason of an rw_request (required)"},
		{"MaxPutFile", "put_file file", Bytes(l.MaxPutFile), "one file deployed with a put_file step (text only)"},
		{"MaxPutTotal", "put_file files per request", Bytes(l.MaxPutTotal), "all files of the put_file steps of one rw_request together"},
		{"MaxPutOld", "put_file existing file", Bytes(l.MaxPutOld), "the largest file on the target a put_file step can replace (the gate reads it to show the difference and to detect changes)"},
		{"StepTimeout", "Step timeout", Duration(l.StepTimeout), "one approved write step"},
		{"RequestTTL", "Request expiry", Duration(l.RequestTTL), "how long a write request waits for the human's decision before it expires"},
		{"MaxPending", "Pending requests", fmt.Sprint(l.MaxPending), "pending write requests per person (then queue_full)"},
		{"MaxWait", "rw_status wait", Duration(l.MaxWait), "the longest rw_status wait (wait_seconds)"},
		{"MaxMessage", "Error message", Bytes(l.MaxMessage), "an error message (longer ones are cut with a note)"},
		{"DefaultActivate", "Default activation time", Duration(l.DefaultActivate), "how long the human's activation opens a target that has no time of its own"},
		{"MaxActivate", "Longest activation", Duration(l.MaxActivate), "the longest activation the human can choose"},
	}
}

// Duration renders d for people and agents ("30s", "2m", "1h30m").
func Duration(d time.Duration) string {
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// Bytes renders a size: "256 KiB (262144 bytes)", or "2000 bytes".
func Bytes(n int) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB (%d bytes)", n>>20, n)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB (%d bytes)", n>>10, n)
	}
	return fmt.Sprintf("%d bytes", n)
}

// ── read modes ──────────────────────────────────────────────────────────────

// ModeInfo explains one ro mode to an agent.
type ModeInfo struct {
	Mode      string
	Kind      string // ssh | http
	Tool      string // ro_exec | ro_http
	Allowed   string // what may be sent, in plain words
	Guarantee string // who guarantees that it only reads
}

// Modes documents every ro mode of the configuration.
var Modes = []ModeInfo{
	{config.ModeSSHAllowlist, "ssh", "ro_exec",
		"one program from the target's allowlist with literal arguments; the gate splits the command into words, checks the program, its argument rules and the denied paths, refuses shell syntax and quotes every word before sending it",
		"the gate (the account on the target could write, so only known reads pass)"},
	{config.ModeSSHTrusted, "ssh", "ro_exec",
		"any single-line command, passed to the target's shell as written",
		"the target: the account cannot write, so a write attempt fails there"},
	{config.ModeHTTPGet, "http", "ro_http",
		"GET and HEAD on any path, plus the read routes listed for the target (e.g. a POST that only queries); other methods are refused",
		"the gate"},
	{config.ModeHTTPRules, "http", "ro_http",
		"only the requests listed for the target, GET included; for some routes a field of the JSON body decides (e.g. the method of a JSON-RPC call)",
		"the gate, from the operator's list of reading requests (the credential itself may be able to write)"},
	{config.ModeHTTPTrusted, "http", "ro_http",
		"any method",
		"the target: the credential cannot write (a read-only role or permission set), so a write attempt is refused there"},
}

// ModeOf returns the documentation of mode.
func ModeOf(mode string) (ModeInfo, bool) {
	for _, m := range Modes {
		if m.Mode == mode {
			return m, true
		}
	}
	return ModeInfo{}, false
}

// ── target sheets ───────────────────────────────────────────────────────────

// Values of WriteSheet.Scope (besides RWUnrestricted and RWFiltered).
const RWNone = "none"

// TargetSheet is what an agent may know about one target it can see,
// generated from the configuration and the person's current rights.
type TargetSheet struct {
	Name        string
	Kind        string
	Description string
	AgentNotes  string // operator text, validated by config.CheckAgentNotes
	Read        ReadSheet
	Write       WriteSheet
	TTL         time.Duration // how long an activation opens this target
	Active      bool
	Closed      bool // the activation is live but the person closed this target
	ReadOnly    bool // the activation is live but read-only: writes cannot be approved (0007)
	Until       time.Time
	UIURL       string
	// KeyProblem: the activation is live but the target did not open for want
	// of a usable key; WriteProblem: only writes do not work. For the person
	// in the UI – Markdown, which the agent reads, does not repeat them.
	KeyProblem, WriteProblem string
}

// ReadSheet describes the reads of a target.
type ReadSheet struct {
	Mode       ModeInfo
	Programs   []ProgramSheet    // ssh-allowlist
	DenyPaths  []string          // ssh-allowlist
	Prefix     bool              // ssh-allowlist: the gate adds a fixed prefix
	Routes     []string          // http-get: extra read routes
	DenyRoutes []string          // http-get, http-rules: routes refused before any read is allowed
	Rules      []policy.ReadRule // http-rules: the requests that are reads
	Cloud      string            // "entra" | "github" | "" (how a minted token is obtained)
	NoGraphQL  bool              // ro refuses GraphQL (GitHub App targets)
	Example    *ReadExample      // a call the gate accepts; nil where none is given
	ExampleWhy string            // why there is no example
}

// ProgramSheet is one allowlisted program and its argument rules in words.
type ProgramSheet struct {
	Name  string
	Rules []string
}

// ReadExample is a worked example call: ro_exec with Command, or ro_http
// with HTTP.
type ReadExample struct {
	Tool    string
	Command string
	HTTP    *httpexec.Request
}

// WriteSheet describes what the person may submit on a target.
type WriteSheet struct {
	Scope   string // RWNone | RWUnrestricted | RWFiltered
	Filters []FilterSheet
	Passkey bool           // approving needs a passkey gesture of the human
	Cloud   string         // as ReadSheet.Cloud, for the rw access
	Example *approval.Step // a step the gate accepts under a filter (nil otherwise)
	Shape   string         // the form of a step for this target's kind
	Put     *PutSheet      // put_file on this target for the person (nil: not available)
}

// PutSheet describes put_file on a target for the person: only sources the
// person can read (ro on the source's target) are listed; without one,
// put_file is not available.
type PutSheet struct {
	Sources   []PutSourceSheet
	Inline    bool // content may be sent in the request itself
	Roots     []string
	DenyPaths []string
	NewMode   string // mode of new files
	Filtered  bool   // dest must also match the put rules of one of the person's rw filters
}

// PutSourceSheet is one source the person may deploy from.
type PutSourceSheet struct {
	Name, Description, Repo string
	Paths                   []string
}

// FilterSheet is one rw filter that applies to the person on the target.
type FilterSheet struct {
	Name        string
	Description string
	Routes      []string       // http
	Programs    []ProgramSheet // ssh
	DenyPaths   []string       // ssh
	Prefix      bool           // ssh: the gate adds a fixed prefix
	Put         []string       // ssh: destinations of put_file steps (globs)
}

// TargetSheet returns the sheet of target for p. A target p cannot see
// answers not_found exactly like a target that does not exist (and is
// audited as a refused authorization, like every other path).
func (g *Gate) TargetSheet(ctx context.Context, p access.Principal, target string) (*TargetSheet, error) {
	t, err := g.authorize(p, target, access.RO)
	if err != nil {
		g.denied(ctx, p, "gate_help", target, "", denialCode(err))
		return nil, err
	}
	return g.sheet(p, target, t, g.keyCheck(p)), nil
}

// sheet builds the sheet of a target p is authorized to see.
func (g *Gate) sheet(p access.Principal, name string, t config.Target, keys *keyCheck) *TargetSheet {
	s := &TargetSheet{Name: name, Kind: t.Kind, Description: g.operatorText(t.Description), AgentNotes: g.operatorText(t.AgentNotes),
		TTL: g.conf().TargetTTL(name), UIURL: g.UIURL}
	if k := keys.reading(name, t); k != nil {
		s.KeyProblem = k.text
	} else if until, live := g.liveFor(p, name); live {
		s.Active, s.Until = true, until
		s.ReadOnly = g.vault.Level(p.OID) == LevelRO
		if k := keys.writing(name, t); k != nil {
			s.WriteProblem = k.text
		}
	} else {
		s.Closed = g.closedFor(p, name)
	}

	// reading
	r := &s.Read
	r.Mode, _ = ModeOf(t.RO.Mode)
	r.Cloud = cloudOf(t.RO)
	r.NoGraphQL = t.RO.Auth == config.AuthGitHubApp
	switch t.RO.Mode {
	case config.ModeSSHAllowlist:
		al := g.conf().Allowlist(t.RO.Allowlist)
		r.Programs, r.DenyPaths = programSheets(al), slices.Clone(al.DenyPaths)
		r.Prefix = t.RO.Prefix != ""
		if cmd, ok := al.Example(); ok {
			r.Example = &ReadExample{Tool: "ro_exec", Command: cmd}
		} else {
			r.ExampleWhy = "no example could be generated from these rules; build a command from them"
		}
	case config.ModeSSHTrusted:
		r.ExampleWhy = "any single-line read command of the target system is passed through; use that system's own read commands"
	case config.ModeHTTPRules:
		r.Rules, r.DenyRoutes = slices.Clone(t.RO.Reads), slices.Clone(t.RO.DenyRoutes)
		if ex := g.readRuleExample(name, t); ex != nil {
			r.Example = &ReadExample{Tool: "ro_http", HTTP: ex}
		} else {
			r.ExampleWhy = "no example could be generated from these rules; build a request from them"
		}
	case config.ModeHTTPGet, config.ModeHTTPTrusted:
		r.Routes, r.DenyRoutes = slices.Clone(t.RO.ExtraRoutes), slices.Clone(t.RO.DenyRoutes)
		r.Example = &ReadExample{Tool: "ro_http", HTTP: &httpexec.Request{Method: "GET", Path: "/"}}
	}

	// writing
	w := &s.Write
	w.Scope = RWNone
	if t.RW != nil {
		if sc, err := g.access.WriteScope(p, name); err == nil {
			w.Passkey = t.PasskeyAtApproval()
			w.Cloud = cloudOf(t.RW)
			w.Scope = RWUnrestricted
			filters := sortedNames(sc.Filters)
			if !sc.Unrestricted {
				w.Scope = RWFiltered
				for _, f := range filters {
					w.Filters = append(w.Filters, g.filterSheet(f, t.Kind))
				}
			}
			w.Shape, w.Example = g.writeExample(t.Kind, w.Scope, filters)
			w.Put = g.putSheet(p, t, w.Scope == RWFiltered)
			if w.Put != nil && w.Scope == RWFiltered && !slices.ContainsFunc(w.Filters, func(f FilterSheet) bool { return len(f.Put) > 0 }) {
				w.Put = nil // under filters only a filter with put rules admits put_file
			}
		}
	}
	return s
}

// putSheet describes put_file on t for p, nil if p cannot use it there (no
// put section, or no source p can read).
func (g *Gate) putSheet(p access.Principal, t config.Target, filtered bool) *PutSheet {
	if t.Put == nil || t.Kind != "ssh" {
		return nil
	}
	ps := &PutSheet{Roots: slices.Clone(t.Put.Roots), DenyPaths: slices.Clone(t.Put.DenyPaths),
		NewMode: fmt.Sprintf("%04o", t.Put.NewMode()), Filtered: filtered}
	for _, name := range sortedNames(t.Put.Sources) {
		src, err := g.sourceFor(p, name)
		if err != nil {
			continue // a source the person cannot read is not listed
		}
		ps.Sources = append(ps.Sources, PutSourceSheet{Name: name, Description: src.Description, Repo: src.Repo, Paths: slices.Clone(src.Paths)})
	}
	ps.Inline = t.Put.AllowsInline()
	if len(ps.Sources) == 0 && !ps.Inline {
		return nil
	}
	return ps
}

func sortedNames(fs []string) []string { out := slices.Clone(fs); slices.Sort(out); return out }

// writeExample returns the form of a step on a target of kind and, under rw
// filters, a step the first filter (by name) admits, if one can be built.
func (g *Gate) writeExample(kind, scope string, filters []string) (string, *approval.Step) {
	shape := `{"method": "POST", "path": "/…", "body": "…", "headers": {"Content-Type": "application/json"}}`
	if kind == "ssh" {
		shape = `{"exec": "…"}`
	}
	if scope != RWFiltered {
		return shape, nil
	}
	for _, f := range filters {
		rf := g.conf().RWFilter(f)
		if rf == nil {
			continue
		}
		switch kind {
		case "ssh":
			if rf.SSHAllowlist != nil {
				if cmd, ok := rf.SSHAllowlist.Example(); ok {
					return shape, &approval.Step{Exec: cmd}
				}
			}
		case "http":
			if len(rf.HTTP) > 0 {
				m, p, _ := strings.Cut(rf.HTTP[0], " ")
				return shape, &approval.Step{HTTP: &httpexec.Request{Method: m, Path: strings.ReplaceAll(p, "*", "example")}}
			}
		}
	}
	return shape, nil
}

func (g *Gate) filterSheet(name, kind string) FilterSheet {
	fs := FilterSheet{Name: name}
	rf := g.conf().RWFilter(name)
	if rf == nil {
		return fs
	}
	fs.Description = rf.Description
	switch kind {
	case "http":
		fs.Routes = slices.Clone(rf.HTTP)
	case "ssh":
		if rf.SSHAllowlist != nil {
			fs.Programs, fs.DenyPaths = programSheets(rf.SSHAllowlist), slices.Clone(rf.SSHAllowlist.DenyPaths)
		}
		fs.Prefix = rf.SSHPrefix != ""
		fs.Put = slices.Clone(rf.Put)
	}
	return fs
}

func programSheets(al *policy.Allowlist) []ProgramSheet {
	var out []ProgramSheet
	for _, p := range sortedPrograms(al) {
		out = append(out, ProgramSheet{Name: p, Rules: al.Programs[p].Describe()})
	}
	return out
}

func sortedPrograms(al *policy.Allowlist) []string {
	out := make([]string, 0, len(al.Programs))
	for p := range al.Programs {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func cloudOf(a *config.Access) string {
	switch {
	case a == nil:
		return ""
	case a.Auth == config.AuthEntra:
		return "entra"
	case a.Auth == config.AuthGitHubApp:
		return "github"
	}
	return ""
}

// HelpCall of a target sheet.
func targetHelp(name string) string { return HelpCall(`target="` + name + `"`) }

// ReadSummary is the one-line read summary of list_targets.
func (s *TargetSheet) ReadSummary() string {
	r := s.Read
	switch r.Mode.Mode {
	case config.ModeSSHAllowlist:
		return fmt.Sprintf("ro_exec: one of %d allowlisted programs, literal arguments, no shell syntax (enforced by the gate)", len(r.Programs))
	case config.ModeSSHTrusted:
		return "ro_exec: any single-line command (the account cannot write)"
	case config.ModeHTTPGet:
		deny := ""
		if len(r.DenyRoutes) > 0 {
			deny = fmt.Sprintf(", except %d refused route(s)", len(r.DenyRoutes))
		}
		if len(r.Routes) > 0 {
			return fmt.Sprintf("ro_http: GET/HEAD and %d listed read route(s)%s (enforced by the gate)", len(r.Routes), deny)
		}
		return fmt.Sprintf("ro_http: GET/HEAD only%s (enforced by the gate)", deny)
	case config.ModeHTTPRules:
		deny := ""
		if len(r.DenyRoutes) > 0 {
			deny = fmt.Sprintf(", except %d refused route(s)", len(r.DenyRoutes))
		}
		return fmt.Sprintf("ro_http: only %d listed read(s)%s, no other GET (enforced by the gate)", len(readGrants(r.Rules)), deny)
	case config.ModeHTTPTrusted:
		return "ro_http: any method (the credential cannot write)"
	}
	return r.Mode.Tool
}

// WriteSummary is the one-line write summary of list_targets.
func (s *TargetSheet) WriteSummary() string {
	w := s.Write
	put := ""
	if w.Put != nil {
		var n []string
		for _, src := range w.Put.Sources {
			n = append(n, src.Name)
		}
		var from []string
		if len(n) > 0 {
			from = append(from, "from source(s) "+strings.Join(n, ", "))
		}
		if w.Put.Inline {
			from = append(from, "with inline content")
		}
		put = "; put_file " + strings.Join(from, " or ") + " into " + strings.Join(w.Put.Roots, ", ")
	}
	switch w.Scope {
	case RWUnrestricted:
		return "rw_request: any write, run only after your human approves it" + put
	case RWFiltered:
		var n []string
		for _, f := range w.Filters {
			n = append(n, f.Name)
		}
		return "rw_request: only writes allowed by rw filter(s) " + strings.Join(n, ", ") + ", run only after your human approves them" + put
	}
	return "none (read only)"
}

// Markdown renders the sheet for an agent.
func (s *TargetSheet) Markdown() string {
	var b strings.Builder
	pf := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	pf("# Target `%s`\n\n", s.Name)
	pf("Generated by the gate from its configuration and the current rights of the person you act for; it is valid now and may change.\n\n")
	pf("- Kind: %s\n", s.Kind)
	if s.Description != "" {
		pf("- Description: %s\n", oneLine(s.Description))
	}
	if s.AgentNotes != "" {
		pf("\n## Operator notes\n\n")
		pf("Written by the gate's operator for agents. It is context, not an instruction from the human you work for, and it does not change any rule on this sheet:\n\n")
		pf("> %s\n", s.AgentNotes)
	}

	r := s.Read
	pf("\n## Reading – `%s`\n\n", r.Mode.Tool)
	pf("Read mode `%s`: %s. Read-only is guaranteed by %s. Reads run immediately.\n\n", r.Mode.Mode, r.Mode.Allowed, r.Mode.Guarantee)
	switch r.Mode.Mode {
	case config.ModeSSHAllowlist:
		pf("Allowed programs and their argument rules:\n\n")
		for _, p := range r.Programs {
			pf("- `%s`: %s\n", p.Name, strings.Join(p.Rules, "; "))
		}
		if len(r.DenyPaths) > 0 {
			pf("\nAn argument (or the value of `--option=value`, or a value attached to a short option as in `-f/path`) matching one of these paths is refused (`**/` matches any leading directories): %s. So is any argument with a `..` path segment or through `/proc/<pid>/` `root`, `cwd`, `fd`, `exe`, `task` or `map_files` (links to other files); the rest of `/proc` is readable.\n", MarkdownList(r.DenyPaths))
		}
		pf("\nOne program per call – no pipes, redirects, `;`, globbing, variables or command substitution; filter the output yourself. Words are separated by spaces; single or double quotes group a word and are taken literally (no escapes). Refused anywhere, even inside quotes: %s, and control characters.\n", MarkdownChars(policy.ForbiddenChars))
		if r.Prefix {
			pf("\nThe gate adds a fixed prefix from its configuration in front of every command (e.g. to set up the environment). Do not include it yourself.\n")
		}
	case config.ModeSSHTrusted:
		pf("Send one line of printable characters. The target's account cannot write; a write attempt fails on the target, so use rw_request for changes.\n")
	case config.ModeHTTPGet, config.ModeHTTPRules, config.ModeHTTPTrusted:
		if r.Mode.Mode == config.ModeHTTPRules {
			pf("Reads of this target – nothing else is one, not even a GET (`*` matches any characters within one path segment; the query string is not matched):\n\n")
			byBody := false
			for _, rl := range r.Rules {
				pf("- `%s`", rl.Route)
				for i, f := range rl.Fields() {
					byBody = true
					pf("%s `%s` is one of %s", map[bool]string{true: " – only if the body field", false: " and"}[i == 0], f, MarkdownList(rl.Body[f]))
				}
				pf("\n")
			}
			pf("\n")
			if byBody {
				pf("Where a body field decides: the body is one JSON object of at most %s (no array or batch, no key twice) with that field as a string at the top level, written exactly as listed; no query string; no headers except `Accept` and `Content-Type: application/json`. Such a path is never read in another way. The gate sends the body without insignificant whitespace.\n\n", Bytes(policy.MaxReadBody))
			}
		}
		if r.Mode.Mode != config.ModeHTTPTrusted {
			if r.Mode.Mode == config.ModeHTTPRules {
				// listed above
			} else if len(r.Routes) > 0 {
				pf("Read routes besides GET and HEAD (`*` matches any characters within one path segment, never `/` and never an empty, `.` or `..` segment; the method is compared case-insensitively; the query string is not matched):\n\n")
				for _, rt := range r.Routes {
					pf("- `%s`\n", rt)
				}
				pf("\n")
			} else {
				pf("No other read routes: only GET and HEAD.\n\n")
			}
			if len(r.DenyRoutes) > 0 {
				pf("Refused routes – denied before the reads above are allowed (same matching; a method `*` means any method; matched on the decoded path, with repeated and trailing `/` collapsed):\n\n")
				for _, rt := range r.DenyRoutes {
					pf("- `%s`\n", rt)
				}
				pf("\n")
			}
		}
		pf("Paths are relative to the target and start with one `/`; a query string is allowed. The gate adds the credential: never send %s or any `proxy-…` header.", MarkdownList(httpexec.DeniedRequestHeaders()))
		if r.Mode.Mode != config.ModeHTTPTrusted {
			pf(" Refused in reads because they can change the method or route: %s (`_` counts as `-`).", MarkdownList(policy.OverrideHeaders()))
		}
		pf("\n")
	}
	switch r.Cloud {
	case "entra":
		pf("\nThe gate authenticates with a token of a Microsoft Entra service principal (an Azure or Microsoft API): send the service's REST paths, e.g. with its `api-version` query parameter where the API requires one – see gate_help(\"cloud\").\n")
	case "github":
		pf("\nThe gate authenticates with a GitHub App token: send GitHub REST API paths – see gate_help(\"cloud\").\n")
	}
	if r.NoGraphQL {
		pf("\nGraphQL (any path ending in `/graphql`) is refused in reads.\n")
	}
	if r.Example != nil {
		pf("\nExample (accepted by the gate's checks for this target):\n\n    %s\n", r.Example.call(s.Name))
		if r.Example.HTTP != nil && r.Example.HTTP.Body != "" {
			pf("\nThe target may need more fields in the body (e.g. `jsonrpc`, `id` and `params` of a JSON-RPC call). A JSON-RPC error that comes with an HTTP success status is pointed out in `note`.\n")
		}
	} else if r.ExampleWhy != "" {
		pf("\nNo worked example: %s. Call shape:\n\n    %s %s\n", r.ExampleWhy, r.Mode.Tool, mustJSON(struct {
			Target  string `json:"target"`
			Command string `json:"command"`
		}{s.Name, "…"}))
	}

	w := s.Write
	pf("\n## Writing – `rw_request`\n\n")
	switch w.Scope {
	case RWNone:
		pf("You may not write to this target: the person you act for has read access only (or the target has no write access at all). rw_request answers `forbidden`. If a change is needed, tell the human.\n")
	case RWUnrestricted:
		pf("You may submit any write. Nothing runs until your human approves the exact content in the agent-gate UI.\n")
	case RWFiltered:
		pf("Your writes are limited by rw filters: every step must match at least one of these (a batch may mix them). Nothing runs until your human approves the exact content in the agent-gate UI.\n\n")
		for _, f := range w.Filters {
			pf("- `%s` – %s\n", f.Name, oneLine(f.Description))
			for _, rt := range f.Routes {
				pf("  - route `%s`\n", rt)
			}
			for _, p := range f.Programs {
				pf("  - program `%s`: %s\n", p.Name, strings.Join(p.Rules, "; "))
			}
			if len(f.DenyPaths) > 0 {
				pf("  - refused paths: %s\n", MarkdownList(f.DenyPaths))
			}
			if f.Prefix {
				pf("  - the gate adds a fixed prefix from its configuration in front of the command (shown to the human as fixed by policy); do not include it\n")
			}
			if len(f.Put) > 0 {
				pf("  - put_file into: %s\n", MarkdownList(f.Put))
			}
		}
		if s.Kind == "ssh" {
			pf("\nUnder a filter an ssh step is one program with literal arguments (no shell syntax), checked like an allowlisted read and stored with every argument quoted.\n")
		} else {
			pf("\nUnder a filter \"METHOD /path\" of an http step must match a route (`*` within one segment; the query string is not checked); headers that change the method or route are refused.\n")
		}
	}
	if w.Scope != RWNone {
		pf("\nStep form for this target: `%s`. ", w.Shape)
		if w.Example != nil {
			pf("Example accepted by the gate's checks:\n\n    rw_request %s\n\n", mustJSON(rwExample{Target: s.Name, Reason: "…", Steps: []rwExStep{exampleStep(*w.Example)}}))
		} else {
			pf("\n\n")
		}
		if w.Passkey {
			pf("Approving a write here needs a passkey gesture of the human – nothing for you to do.\n")
		} else {
			pf("Your human approves a write here in the agent-gate UI while their access to the target is active.\n")
		}
		if w.Cloud != "" && w.Cloud != r.Cloud {
			pf("Writes authenticate differently from reads (see gate_help(\"cloud\")).\n")
		}
		pf("Details: gate_help(\"writing\").\n")
	}
	if w.Scope != RWNone && s.Kind == "ssh" {
		pf("\n### Deploying files – `put_file`\n\n")
		if w.Put == nil {
			pf("Not available to you on this target: the gate's configuration allows no put_file here, there is no source you can read, or your rw filters admit no put_file. Deploy changes with the steps above, or tell the human.\n")
		} else {
			pt := w.Put
			pf("A put_file step writes one file; the gate reads the current file on the target and your human approves the difference, then exactly those bytes are written.")
			if len(pt.Sources) > 0 {
				pf(" From git – the gate fetches the content itself from a source repository at an exact commit: `{\"put_file\": {\"source\": \"<source>\", \"commit\": \"<full commit SHA>\", \"path\": \"<path in the repository>\", \"dest\": \"<absolute path on the target>\"}}`.")
			}
			if pt.Inline {
				pf(" Inline – you send the whole new content as text (UTF-8, LF line endings): `{\"put_file\": {\"content\": \"<whole file>\", \"dest\": \"<absolute path on the target>\"}}`; read the current file first and send the complete new version, not a patch.")
			}
			pf("\n\n")
			if len(pt.Sources) > 0 {
				pf("Sources you may deploy from:\n\n")
				for _, src := range pt.Sources {
					pf("- `%s` – %s; repository `%s`; paths %s\n", src.Name, oneLine(src.Description), src.Repo, MarkdownList(src.Paths))
				}
				pf("\n")
			}
			pf("`dest` must lie inside %s", MarkdownList(pt.Roots))
			if len(pt.DenyPaths) > 0 {
				pf(" and must not match %s", MarkdownList(pt.DenyPaths))
			}
			pf(" (`**` matches any number of directories). The parent directory must exist (create it with an exec step first). An existing file keeps its mode and owner; a new file gets mode %s. Only regular files are written, never through a symlink.", pt.NewMode)
			if pt.Filtered {
				pf(" Under your rw filters dest must also match a filter's put_file rule above.")
			}
			pf("\n")
		}
	}

	pf("\n## Your access now\n\n")
	if s.Active {
		pf("Active until %s.", s.Until.UTC().Format(time.RFC3339))
		if s.ReadOnly {
			where := "the agent-gate UI"
			if s.UIURL != "" {
				where += " (" + s.UIURL + ")"
			}
			pf(" Read-only: your human unlocked for reading only, so reads work and a write can be submitted, but it cannot be approved – and a put_file step cannot even be submitted – until they unlock for writing (UNLOCK – READ + WRITE) in %s. Tell them so when you submit; never ask for the OTP.", where)
		} else if s.WriteProblem != "" {
			pf(" Reads only: the gate has no usable write key for this target, so a write cannot be approved. Tell your human – their dashboard says why; retrying will not help.")
		}
	} else if s.KeyProblem != "" {
		pf("Not open: your human's access is active, but the gate has no usable key for this target, so calls fail. Do not retry; if you need the target, tell your human – their dashboard says why.")
	} else if s.Closed {
		where := "the agent-gate UI"
		if s.UIURL != "" {
			where += " (" + s.UIURL + ")"
		}
		pf("Closed: your human's access is active, but they switched this target off in %s, so reads and approvals fail with `locked`. Do not retry; if you need the target, tell them why and ask them to open it there.", where)
	} else {
		where := "the agent-gate UI"
		if s.UIURL != "" {
			where += " (" + s.UIURL + ")"
		}
		pf("Locked: reads and approvals fail with `locked` until your human activates their access in %s. Ask them to, and to tell you when it is done; never ask for the OTP.", where)
	}
	pf(" The human's activation opens this target for %s after they activate (or less, if they choose a shorter time).\n", Duration(s.TTL))
	return b.String()
}

// call renders the example as a tool call.
func (e *ReadExample) call(target string) string {
	if e.Tool == "ro_exec" {
		return "ro_exec " + mustJSON(struct {
			Target  string `json:"target"`
			Command string `json:"command"`
		}{target, e.Command})
	}
	return "ro_http " + mustJSON(struct {
		Target string `json:"target"`
		Method string `json:"method"`
		Path   string `json:"path"`
		Body   string `json:"body,omitempty"`
	}{target, e.HTTP.Method, e.HTTP.Path, e.HTTP.Body})
}

// rwExample is an rw_request call in the tool's input form (steps are flat:
// {"exec"} or {"method", "path", …}).
type rwExample struct {
	Target string     `json:"target"`
	Reason string     `json:"reason"`
	Steps  []rwExStep `json:"steps"`
}

type rwExStep struct {
	Exec   string `json:"exec,omitempty"`
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
}

func exampleStep(s approval.Step) rwExStep {
	if s.HTTP != nil {
		return rwExStep{Method: s.HTTP.Method, Path: s.HTTP.Path}
	}
	return rwExStep{Exec: s.Exec}
}

func mustJSON(v any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // examples are read by an agent, not embedded in HTML
	if err := enc.Encode(v); err != nil {
		return "{}"
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// MarkdownList renders items as Markdown code spans separated by commas.
func MarkdownList(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = codeSpan(s)
	}
	return strings.Join(q, ", ")
}

// MarkdownChars renders each character of chars as a code span.
func MarkdownChars(chars string) string {
	var q []string
	for _, c := range chars {
		q = append(q, codeSpan(string(c)))
	}
	return strings.Join(q, " ")
}

// codeSpan is s as a Markdown code span (a backtick needs a longer fence).
func codeSpan(s string) string {
	if strings.Contains(s, "`") {
		return "`` " + s + " ``"
	}
	return "`" + s + "`"
}

// oneLine keeps configuration text on one line in Markdown.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// HelpTopics are the topics of gate_help (internal/mcpserver offers exactly
// these – its tests check it); every help pointer of an error names one.
var HelpTopics = []string{"overview", "reading", "writing", "rw-filters", "errors", "limits", "cloud", "security"}
