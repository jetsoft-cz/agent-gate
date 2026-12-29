package ui

// The policy on the settings page (administrators only, 0006 §6): an editor
// per item (allowlists, rw filters, sources, targets, the general settings,
// the Passbolt connection), import and export of a whole agent-gate.toml,
// the review of a prepared change and its confirmation with the
// administrator's passkey, and the review of a policy whose seal does not
// match. The gate decides everything (gate/policy.go); these pages only
// render and pass the forms on, with the administrator's address for the
// self-lockout check.
//
//	GET  /settings/edit?kind=…&name=…     the editor of an item (no name: a new one)
//	POST /settings/prepare                check and keep a change → its page
//	GET  /settings/import                 paste or upload an agent-gate.toml
//	POST /settings/import                 check and keep it as one change
//	GET  /settings/export                 the policy as TOML (download)
//	GET  /settings/seal                   the review after a seal mismatch
//	POST /settings/seal/reseal            prepare adopting the files on disk
//	POST /settings/seal/restore           prepare writing back the last verified policy
//	GET  /settings/change/{id}            the change: diff, passkey button
//	POST /settings/change/{id}/begin      the passkey ceremony (JSON)
//	POST /settings/change/{id}/apply      put it into effect
//	POST /settings/change/{id}/cancel     drop it

import (
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/diff"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/ratelimit"
)

// kindInfo describes a kind of policy item on the pages.
type kindInfo struct {
	Kind, Title, Icon, Help, Example string
	Singleton                        bool // one item without a name
}

var kindInfos = []kindInfo{
	{Kind: config.KindSettings, Title: "General settings", Icon: "settings", Singleton: true,
		Help: "Source restrictions of the MCP endpoint and the UI, unlock times and audit forwarding: the keys of [server] (only mcp_allowed_sources and ui_allowed_sources), [unlock] and [audit].",
		Example: `[server]
# ui_allowed_sources  = ["10.0.0.0/8"]
# mcp_allowed_sources = ["10.0.0.0/8"]

[unlock]
max_ttl     = "8h"
default_ttl = "1h"

[audit]
# forward = "syslog+tls://logs.example.net:6514"
# forward_content = true   # also send bodies, files and outputs (default: they stay in the local log)
`},
	{Kind: config.KindPassbolt, Title: "Passbolt connection", Icon: "plug", Singleton: true,
		Help:    "Optional: credentials are also loaded from this Passbolt folder at every unlock (the account key is a record of the secret store). Remove it to use the secret store alone.",
		Example: "url       = \"https://passbolt.example.net\"\nfolder_id = \"00000000-0000-0000-0000-000000000000\"\n"},
	{Kind: config.KindAllowlist, Title: "Allowlists", Icon: "list",
		Help:    "The commands an ssh-allowlist read may run: the keys of an [allowlists.<name>] table.",
		Example: "deny_paths = [\"**/secrets.yaml\"]\n\n[programs]\ncat    = {}\nuptime = { no_args = true }\nuci    = { first_arg_in = [\"show\", \"get\"] }\n"},
	{Kind: config.KindRWFilter, Title: "rw filters", Icon: "filter",
		Help:    "What a role narrowed by the filter may submit for writing: the keys of an [rw_filters.<name>] table.",
		Example: "description = \"What the filter allows, in one line\"\nhttp        = [\"POST /api/services/light/*\"]\n"},
	{Kind: config.KindRunner, Title: "Runners", Icon: "radio",
		Help:    "Runners approved on Settings → Runners: the keys of a [runners.<name>] table – public_key (as the runner reported it), disabled, description. Approve, disable and remove them on the Runners page.",
		Example: "public_key  = \"ed25519:…\"\ndescription = \"Site A, rack 2\"\n# disabled  = true\n"},
	{Kind: config.KindTarget, Title: "Targets", Icon: "server",
		Help:    "The keys of a [targets.<name>] table. Every credential is used only where its record in the secret store allows it: the URI names the target's address, for ssh the username is the access's user (a trusted read, extra_routes, reads, a prefix or a tls_fingerprint need nothing more in the record). via = \"<runner>\" reaches the target through an approved runner (Settings → Runners) instead of the gate's own network (default \"internal\"); an http target through a runner must use https.",
		Example: exampleHTTP},
	{Kind: config.KindSource, Title: "Sources", Icon: "file-text",
		Help:    "Files a put may take from a target: the keys of a [sources.<name>] table.",
		Example: "description = \"Home Assistant configuration\"\ntarget      = \"github\"\nrepo        = \"owner/ha-config\"\npaths       = [\"automations/**\"]\n"},
}

func kindOf(kind string) (kindInfo, bool) {
	for _, k := range kindInfos {
		if k.Kind == kind {
			return k, true
		}
	}
	return kindInfo{}, false
}

// exampleSSH and exampleHTTP prefill the editor of a new target.
const exampleSSH = `kind        = "ssh"
description = "What the target is, in one line"
agent_notes = "For agents: what the system is and where things are (no secrets, no hosts)."
host        = "192.168.1.12"
port        = 22
host_key    = "ssh-ed25519 AAAA…"
# via       = "site-a"   # an approved runner (Settings → Runners); default "internal"
ro = { mode = "ssh-allowlist", user = "claude-ro", credential = "name-ro", allowlist = "linux-read" }
rw = { user = "claude-rw", credential = "name-rw" }
# auth = "password" in ro / rw: log in with the password ssh-password:<credential> – only for a device that takes no key
# approval_passkey = "required"   # approving each write needs your passkey; default: a click while the target is active
`

const exampleHTTP = `kind        = "http"
description = "What the target is, in one line"
agent_notes = "For agents: what the API is and where things are (no secrets, no hosts)."
base_url    = "https://192.168.1.12:8123"
# tls_server_name = "ha.example.net"
# via = "site-a"   # an approved runner (Settings → Runners); default "internal"
ro = { mode = "http-get", credential = "name", auth = "bearer" }
rw = { credential = "name", auth = "bearer" }
# approval_passkey = "required"   # approving each write needs your passkey; default: a click while the target is active
`

// exampleRules shows the reads of an http-rules target.
const exampleRules = `kind        = "http"
description = "What the target is, in one line"
base_url    = "https://inventory.example.net"
rw = { credential = "name-rw", auth = "bearer" }

[ro]   # only the requests listed below are reads, not even another GET
mode       = "http-rules"
credential = "name-ro"
auth       = "bearer"
why        = "How you know that these requests only read (the gate cannot check it)"

[[ro.reads]]   # every request on this route
route = "POST /api/search"

[[ro.reads]]   # the JSON body decides: a top-level field and its allowed values
route = "POST /api/jsonrpc/inventory"
body  = { method = ["getDeviceList", "getDeviceDetails"] }
`

// policySection is one kind's list on the settings page.
type policySection struct {
	kindInfo
	Items []gate.PolicyItem
}

// clientAddr is the administrator's address as the router sees it (for the
// self-lockout check of ui_allowed_sources).
func clientAddr(r *http.Request) netip.Addr {
	ip, _ := ratelimit.RemoteAddr(r)
	return ip
}

var adminItemEditPage = parse("adminitemedit", `{{template "start" .}}
<div class="page-head"><h1>{{if .Info.Singleton}}{{.Info.Title}}{{else if .Existing}}{{.Info.Title}}: <span class="mono">{{.Item}}</span>{{else}}{{.Info.Title}}: new{{end}}</h1>
<a href="{{path "/settings"}}#policy">{{icon "arrow-right"}}Back to settings</a></div>
{{if .Error}}{{template "alert" (alert "danger" .Error)}}{{end}}
<div class="alert alert-info">{{icon "info"}}<div class="alert-body"><p>{{.Info.Help}}</p>
<p>Write it like the table of an agent-gate.toml, without the header: the same keys and rules. You review the change and confirm it with your passkey on the next page; it takes effect at once.</p></div></div>
<section class="card" aria-label="Definition">
<form id="item-form" method="post" action="{{path "/settings/prepare"}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="kind" value="{{.Info.Kind}}"><input type="hidden" name="expect" value="{{.Expect}}">
{{if or .Existing .Info.Singleton}}<input type="hidden" name="name" value="{{.Item}}">{{else}}
<div class="field"><label for="i-name">Name</label><input id="i-name" name="name" value="{{.Item}}" size="32" maxlength="63" required autocomplete="off" spellcheck="false">
<p class="help">Lower-case letters, digits and <code>-</code>. It cannot be changed later (remove the item and create it again).</p></div>{{end}}
<div class="field"><label for="i-def">Definition (TOML)</label>
<textarea id="i-def" name="definition" class="code-input" rows="18" spellcheck="false" autocomplete="off">
{{.Definition}}</textarea></div>
<div class="form-row"><button class="btn-primary">{{icon "arrow-right"}}Review change</button></div>
</form>
{{if .Existing}}<form class="form-row remove-target" method="post" action="{{path "/settings/prepare"}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="kind" value="{{.Info.Kind}}"><input type="hidden" name="name" value="{{.Item}}"><input type="hidden" name="expect" value="{{.Expect}}"><input type="hidden" name="remove" value="1">
<button class="btn-danger-outline">{{icon "trash"}}Remove…</button><span class="help">You review and confirm the removal on the next page. Something still in use cannot be removed.</span></form>{{end}}
</section>
<details class="card examples"><summary class="disclosure">{{icon "file-text"}}Example</summary><pre class="code">
{{.Info.Example}}</pre>{{if eq .Info.Kind "targets"}}<p class="sub">ssh</p><pre class="code">
{{.ExampleSSH}}</pre><p class="sub">http, reads by rules</p><pre class="code">
{{.ExampleRules}}</pre>{{end}}</details>
{{template "end"}}`+diffTemplate)

type itemEditData struct {
	header
	Info       kindInfo
	Item       string // the item's name (header.Name is the person's)
	Existing   bool
	Definition string
	Expect     string
	Error      string
	ExampleSSH string
	// ExampleRules: an http target with mode http-rules
	ExampleRules string
}

func (s *Server) itemEditor(w http.ResponseWriter, ss *session, status int, d itemEditData) {
	d.header = s.header(ss, "Settings – "+d.Info.Title, "settings")
	d.ExampleSSH, d.ExampleRules = exampleSSH, exampleRules
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	adminItemEditPage.Execute(w, d)
}

func (s *Server) itemEdit(w http.ResponseWriter, r *http.Request, ss *session) {
	v, err := s.gate.Policy(ss.p)
	if err != nil {
		adminOnly(w)
		return
	}
	info, ok := kindOf(r.URL.Query().Get("kind"))
	if !ok || !v.Stored {
		errorPage(w, http.StatusNotFound, "no such kind of policy item")
		return
	}
	name := r.URL.Query().Get("name")
	if info.Singleton {
		name = ""
	}
	d := itemEditData{Info: info, Item: name, Definition: info.Example}
	if it := v.Item(info.Kind, name); it != nil {
		d.Existing, d.Definition, d.Expect = true, it.Definition, it.Hash
	} else if name != "" {
		errorPage(w, http.StatusNotFound, "no such "+info.Title)
		return
	} else if info.Kind == config.KindTarget && r.URL.Query().Get("example") == "ssh" {
		d.Definition = exampleSSH
	}
	s.itemEditor(w, ss, http.StatusOK, d)
}

// statusOf is the HTTP status of a refused change.
func statusOf(err error) int {
	var ge *gate.Error
	if errors.As(err, &ge) {
		switch ge.Code {
		case gate.CodeForbidden:
			return http.StatusForbidden
		case gate.CodeConflict:
			return http.StatusConflict
		case gate.CodeUnavailable:
			return http.StatusServiceUnavailable
		case gate.CodeLocked:
			return http.StatusForbidden
		}
	}
	return http.StatusBadRequest
}

func isForbidden(err error) bool {
	var ge *gate.Error
	return errors.As(err, &ge) && ge.Code == gate.CodeForbidden
}

func (s *Server) itemPrepare(w http.ResponseWriter, r *http.Request, ss *session) {
	kind, name, def, expect := r.PostFormValue("kind"), r.PostFormValue("name"), r.PostFormValue("definition"), r.PostFormValue("expect")
	remove := r.PostFormValue("remove") == "1"
	c, err := s.gate.PreparePolicyItem(r.Context(), ss.p, clientAddr(r), kind, name, def, expect, remove)
	if err == nil {
		http.Redirect(w, r, path("/settings/change/"+c.ID), http.StatusSeeOther)
		return
	}
	if isForbidden(err) {
		adminOnly(w)
		return
	}
	info, ok := kindOf(kind)
	if !ok {
		errorPage(w, http.StatusBadRequest, errMsg(err))
		return
	}
	if len(def) > 2*maxDefinitionEcho {
		def = def[:2*maxDefinitionEcho]
	}
	s.itemEditor(w, ss, statusOf(err), itemEditData{Info: info, Item: gate.Clip(name), Existing: expect != "", Definition: def, Expect: expect,
		Error: "Nothing was changed: " + errMsg(err)})
}

// maxDefinitionEcho bounds the definition refilled into the editor after a
// refusal (twice this, in bytes).
const maxDefinitionEcho = 16 << 10

var adminImportPage = parse("adminimport", `{{template "start" .}}
<div class="page-head"><h1>Import a policy</h1><a href="{{path "/settings"}}#policy">{{icon "arrow-right"}}Back to settings</a></div>
{{if .Error}}{{template "alert" (alert "danger" .Error)}}{{end}}
<div class="alert alert-info">{{icon "info"}}<div class="alert-body">
<p>Paste or upload a complete <code>agent-gate.toml</code> – or an export of this page. It <strong>replaces the whole policy</strong>: every allowlist, rw filter, source and target,
the general settings and the Passbolt connection; the assignments only if the document has an <code>[assignments]</code> section.
Bootstrap settings in it (URL, sign-in mode, Entra, listen, directories) are ignored, with a note. You see what is created, replaced and removed and confirm it with your passkey as one change.</p></div></div>
<section class="card" aria-label="Document">
<form method="post" action="{{path "/settings/import"}}" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="field"><label for="imp-file">File</label><input id="imp-file" type="file" name="file" accept=".toml,text/plain"></div>
<div class="field"><label for="imp-text">or the text</label><textarea id="imp-text" name="text" class="code-input" rows="18" spellcheck="false" autocomplete="off">
{{.Text}}</textarea></div>
<div class="form-row"><button class="btn-primary">{{icon "arrow-right"}}Review import</button>
<a class="btn" href="{{path "/settings/export"}}">{{icon "file-text"}}Export the current policy</a></div>
</form></section>
{{template "end"}}`+diffTemplate)

type importData struct {
	header
	Text, Error string
}

func (s *Server) importPage(w http.ResponseWriter, r *http.Request, ss *session) {
	if _, err := s.gate.Policy(ss.p); err != nil {
		adminOnly(w)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminImportPage.Execute(w, importData{header: s.header(ss, "Import a policy", "settings")})
}

func (s *Server) importPrepare(w http.ResponseWriter, r *http.Request, ss *session) {
	text := r.PostFormValue("text")
	if f, _, err := r.FormFile("file"); err == nil {
		b, rerr := io.ReadAll(io.LimitReader(f, config.MaxImport+1))
		f.Close()
		if rerr == nil && len(b) > 0 {
			text = string(b)
		}
	}
	if len(text) > config.MaxImport {
		errorPage(w, http.StatusRequestEntityTooLarge, "the document is too large")
		return
	}
	c, err := s.gate.PrepareImport(r.Context(), ss.p, clientAddr(r), []byte(text))
	if err == nil {
		http.Redirect(w, r, path("/settings/change/"+c.ID), http.StatusSeeOther)
		return
	}
	if isForbidden(err) {
		adminOnly(w)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(statusOf(err))
	adminImportPage.Execute(w, importData{header: s.header(ss, "Import a policy", "settings"), Text: text, Error: "Nothing was changed: " + errMsg(err)})
}

func (s *Server) exportPolicy(w http.ResponseWriter, r *http.Request, ss *session) {
	txt, err := s.gate.ExportPolicy(r.Context(), ss.p)
	switch {
	case isForbidden(err):
		adminOnly(w)
		return
	case err != nil:
		errorPage(w, http.StatusInternalServerError, "the policy cannot be exported: "+errMsg(err))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="agent-gate-policy.toml"`)
	io.WriteString(w, txt)
}

var adminSealPage = parse("adminseal", `{{template "start" .}}
<div class="page-head"><h1>Policy seal</h1><a href="{{path "/settings"}}#policy">{{icon "arrow-right"}}Back to settings</a></div>
{{if not .Review}}<div class="alert alert-success">{{icon "shield-check"}}<div class="alert-body"><p>{{if eq .State "ok"}}The stored policy matches its seal: verified at the last unlock and kept since by the gate itself.{{else if eq .State "unverified"}}The stored policy has not been verified yet: the seal is checked when the first person unlocks after the start.{{else}}This gate does not keep a stored policy.{{end}}</p></div></div>
{{else}}{{$r := .Review}}<div class="alert alert-danger alert-banner" role="alert">{{icon "alert-octagon"}}<div class="alert-body">
<strong>The stored policy does not match its seal – agents are refused.</strong><p>{{$r.Reason}} (since {{ts $r.Since}})</p>
<p>Somebody changed the policy files in the state directory outside the gate, or a change was interrupted. Review what is on disk. Then either
<strong>restore</strong> the last verified policy, <strong>re-seal</strong> the files as they are (only if you know where the change came from), or <strong>import</strong> a policy.
Each needs your passkey and is audited.</p></div></div>
<section class="card" aria-label="On disk"><div class="card-head"><h2>{{icon "file-text"}}On disk</h2></div>
{{if $r.DiskError}}<p class="alert alert-warning">{{$r.DiskError}}</p>{{else}}{{template "diffview" .Diff}}<pre class="code">
{{$r.Disk}}</pre>{{end}}</section>
<div class="actions">
{{if $r.Verified}}<form method="post" action="{{path "/settings/seal/restore"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-primary">{{icon "shield-check"}}Restore the last verified policy…</button></form>{{end}}
{{if not $r.DiskError}}<form method="post" action="{{path "/settings/seal/reseal"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-danger-outline">{{icon "shield"}}Re-seal the files on disk as they are…</button></form>{{end}}
<a class="btn" href="{{path "/settings/import"}}">{{icon "file-text"}}Import a policy…</a></div>
{{end}}
{{template "end"}}`+diffTemplate)

type diffData struct {
	Shown    bool
	Title    string
	Hunks    []hunkView
	Added    int
	Removed  int
	TooLarge bool
}

const diffTemplate = `{{define "diffview"}}{{if .Shown}}<p class="sub">{{.Title}}</p>{{if .TooLarge}}<p class="diff-empty">Too many changes to show a difference – review the full text below.</p>{{else if not .Hunks}}<p class="diff-empty">No difference.</p>{{else}}
<div class="diff-wrap"><table class="diff">
<thead><tr><th scope="col">current</th><th scope="col">new</th><th scope="col"><span class="vh">change</span></th><th scope="col">line</th></tr></thead>
{{range .Hunks}}<tbody><tr class="diff-hunk"><td colspan="4">{{.Header}}</td></tr>
{{range .Lines}}<tr class="diff-{{.Class}}"><td class="diff-num">{{.Old}}</td><td class="diff-num">{{.New}}</td><td class="diff-sign">{{.Sign}}{{if .SignName}}<span class="vh"> {{.SignName}}</span>{{end}}</td><td class="diff-text">{{range .Segs}}{{.Text}}{{end}}</td></tr>
{{end}}</tbody>
{{end}}</table></div><p class="help">{{.Removed}} lines removed, {{.Added}} added.</p>{{end}}{{end}}{{end}}`

// diffOf is the line diff of old → new for the pages.
func diffOf(title, old, new string) diffData {
	d := diffData{Shown: true, Title: title}
	res := diff.Compute(old, new, diff.Context, 0)
	d.Added, d.Removed, d.TooLarge = res.Added, res.Removed, res.TooLarge
	for _, h := range res.Hunks {
		hv := hunkView{Header: h.Header()}
		for _, l := range h.Lines {
			lv := lineView{Old: lineNo(l.Old), New: lineNo(l.New), Segs: []segView{{Text: l.Text}}}
			switch l.Op {
			case diff.Equal:
				lv.Class, lv.Sign, lv.SignName = "ctx", " ", "unchanged"
			case diff.Delete:
				lv.Class, lv.Sign, lv.SignName = "del", "-", "removed"
			case diff.Insert:
				lv.Class, lv.Sign, lv.SignName = "add", "+", "added"
			}
			hv.Lines = append(hv.Lines, lv)
		}
		d.Hunks = append(d.Hunks, hv)
	}
	return d
}

type sealData struct {
	header
	Review *gate.SealReview
	Diff   diffData
	State  gate.SealState
}

func (s *Server) sealPage(w http.ResponseWriter, r *http.Request, ss *session) {
	rv, err := s.gate.SealReview(ss.p)
	if err != nil {
		adminOnly(w)
		return
	}
	d := sealData{header: s.header(ss, "Policy seal", "settings"), Review: rv}
	if v, err := s.gate.Policy(ss.p); err == nil {
		d.State = v.State
	}
	if rv != nil && rv.Verified != "" && rv.DiskError == "" {
		d.Diff = diffOf("The last verified policy → the files on disk", rv.Verified, rv.Disk)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminSealPage.Execute(w, d)
}

func (s *Server) sealReseal(w http.ResponseWriter, r *http.Request, ss *session) {
	s.afterPrepare(w, r, ss, func() (*gate.PolicyChange, error) { return s.gate.PrepareReseal(r.Context(), ss.p, clientAddr(r)) }, "/settings/seal")
}

func (s *Server) sealRestore(w http.ResponseWriter, r *http.Request, ss *session) {
	s.afterPrepare(w, r, ss, func() (*gate.PolicyChange, error) { return s.gate.PrepareRestore(r.Context(), ss.p, clientAddr(r)) }, "/settings/seal")
}

// afterPrepare sends a prepared change to its page, a refusal back with a
// message.
func (s *Server) afterPrepare(w http.ResponseWriter, r *http.Request, ss *session, prepare func() (*gate.PolicyChange, error), back string) {
	c, err := prepare()
	switch {
	case err == nil:
		http.Redirect(w, r, path("/settings/change/"+c.ID), http.StatusSeeOther)
	case isForbidden(err):
		adminOnly(w)
	default:
		s.setFlash(ss, toneDanger, "Nothing was changed: "+errMsg(err))
		http.Redirect(w, r, path(back), http.StatusSeeOther)
	}
}

var adminPolicyChangePage = parse("adminpolicychange", `{{template "start" .}}{{$c := .Change}}
<div class="page-head"><h1>Confirm: {{.What}}</h1><a href="{{path "/settings"}}#policy">{{icon "arrow-right"}}Back to settings</a></div>
<section class="card" aria-label="The change">
<div class="card-head"><h2>{{icon "settings"}}{{.Subject}}</h2>{{template "badge" (badge "change" $c.Op)}}</div>
<p>The change takes effect at once, for everybody. Pending writes on every target whose definition (or what it relies on) changes are rejected: they were submitted for the old one.</p>
{{if $c.Summary}}<p class="sub">What changes</p><ul>{{range $c.Summary}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if $c.Notes}}<div class="alert alert-warning">{{icon "alert-triangle"}}<div class="alert-body"><ul>{{range $c.Notes}}<li>{{.}}</li>{{end}}</ul></div></div>{{end}}
{{template "diffview" .Diff}}
{{if $c.New}}<p class="sub">New</p><pre class="code">
{{$c.New}}</pre>{{else if $c.Old}}<p class="sub">Being removed</p><pre class="code">
{{$c.Old}}</pre>{{end}}
<dl class="facts"><div class="full"><dt>Change hash (sha256)</dt><dd class="mono">{{$c.Hash}}</dd></div>
<div><dt>Policy revision</dt><dd>{{$c.Revision}}</dd></div><div><dt>Prepared</dt><dd>{{ts $c.Created}}</dd></div><div><dt>Expires</dt><dd>{{ts $c.Expires}}</dd></div></dl>
<div class="actions">
<form id="pc-cancel" class="act act-reject" method="post" action="{{path "/settings/change/"}}{{$c.ID}}/cancel"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-danger-outline btn-act">{{icon "x"}}Cancel</button></form>
{{if .HasPasskey}}<form id="pc-{{$c.ID}}" class="act act-approve" method="post" action="{{path "/settings/change/"}}{{$c.ID}}/apply"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="hash" value="{{$c.Hash}}"><input type="hidden" name="passkey" value=""><input type="hidden" name="prf" value="">
<button type="button" class="btn-approve btn-act" data-passkey-approve data-form="pc-{{$c.ID}}" data-begin="{{path "/settings/change/"}}{{$c.ID}}/begin" data-field="passkey">{{icon "key"}}Confirm with passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Confirming needs your passkey, and that needs JavaScript – enable it for this page.</span></noscript></form>
{{else}}<div class="alert alert-warning">{{icon "key"}}<div class="alert-body"><p>Every change of the policy needs your passkey, and you have none registered.
<a href="{{path "/passkeys"}}">Register a passkey</a>, then prepare the change again.</p></div></div>{{end}}
</div></section>
{{scripts}}{{template "end"}}`+diffTemplate)

type policyChangeData struct {
	header
	Change     *gate.PolicyChange
	What       string
	Subject    string
	Diff       diffData
	HasPasskey bool
}

func changeWhat(c *gate.PolicyChange) (what, subject string) {
	label := c.Name
	if info, ok := kindOf(c.Kind); ok {
		label = info.Title
		if !info.Singleton {
			label += " " + c.Name
		}
	}
	switch c.Op {
	case gate.PolicyCreate:
		return "new item", label
	case gate.PolicyUpdate:
		return "change", label
	case gate.PolicyDelete:
		return "removal", label
	case gate.PolicyAssign:
		return "change of an assignment", c.Name
	case gate.PolicyImport:
		return "import of a policy", "The whole policy"
	case gate.PolicyReseal:
		return "re-seal the policy found on disk", "The whole policy"
	case gate.PolicyRestore:
		return "restore the last verified policy", "The whole policy"
	}
	return c.Op, label
}

func (s *Server) policyChange(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		errorPage(w, http.StatusNotFound, "no such policy change")
		return
	}
	c, err := s.gate.PolicyChangeGet(ss.p, id)
	switch {
	case isForbidden(err):
		adminOnly(w)
		return
	case err != nil:
		errorPage(w, http.StatusNotFound, "no such policy change (it may have expired – prepare it again)")
		return
	}
	d := policyChangeData{header: s.header(ss, "Confirm policy change", "settings"), Change: c}
	d.What, d.Subject = changeWhat(c)
	if c.Old != "" && c.New != "" && c.Op != gate.PolicyAssign {
		d.Diff = diffOf("Current → new", c.Old, c.New)
	}
	if creds, err := s.gate.Passkeys(ss.p); err == nil && len(creds) > 0 {
		d.HasPasskey = true
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminPolicyChangePage.Execute(w, d)
}

func (s *Server) policyChangeBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		jsonError(w, http.StatusNotFound, "no such policy change")
		return
	}
	options, pending, err := s.gate.BeginPolicyChange(r.Context(), ss.p, id)
	if err != nil {
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.mu.Lock()
	ss.approval = &ceremony{requestID: "policy:" + id, pending: pending} // replaces any earlier one
	s.mu.Unlock()
	jsonOptions(w, options)
}

func (s *Server) policyChangeApply(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	c := s.takeApproval(ss) // one use, whatever happens next
	if !idPattern.MatchString(id) {
		errorPage(w, http.StatusNotFound, "no such policy change")
		return
	}
	proof := &gate.PasskeyProof{Response: []byte(r.PostFormValue("passkey")), PRF: r.PostFormValue("prf")}
	if c != nil && c.requestID == "policy:"+id {
		proof.Pending = c.pending
	}
	if len(proof.Response) == 0 {
		proof = nil
	}
	err := s.gate.ApplyPolicyChange(r.Context(), ss.p, clientAddr(r), id, r.PostFormValue("hash"), proof)
	switch {
	case isForbidden(err):
		adminOnly(w)
		return
	case err != nil:
		s.setFlash(ss, toneDanger, "the policy was not changed: "+errMsg(err))
	default:
		s.setFlash(ss, toneSuccess, "the policy change is in effect")
	}
	http.Redirect(w, r, path("/settings")+"#policy", http.StatusSeeOther)
}

func (s *Server) policyChangeCancel(w http.ResponseWriter, r *http.Request, ss *session) {
	s.gate.CancelPolicyChange(ss.p, r.PathValue("id"))
	s.setFlash(ss, toneInfo, "the policy change was cancelled – nothing was changed")
	http.Redirect(w, r, path("/settings")+"#policy", http.StatusSeeOther)
}

// policySections groups the stored items for the settings page.
func policySections(v *gate.PolicyView) []policySection {
	var out []policySection
	for _, k := range kindInfos {
		sec := policySection{kindInfo: k}
		for _, it := range v.Items {
			if it.Kind == k.Kind {
				sec.Items = append(sec.Items, it)
			}
		}
		out = append(out, sec)
	}
	return out
}

// firstLine is the first non-comment line of a definition (a list's hint).
func firstLine(def string) string {
	for _, l := range strings.Split(def, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			if len(l) > 80 {
				l = l[:80] + "…"
			}
			return l
		}
	}
	return ""
}
