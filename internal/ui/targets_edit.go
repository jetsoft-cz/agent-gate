package ui

// Targets defined in the UI (administrators only): the editor, the review of
// a prepared change and its confirmation with the administrator's passkey.
// The gate decides everything (gate/targets.go); these pages only render
// and pass the forms on.
//
//	GET  /settings/targets/new               the editor for a new target
//	GET  /settings/targets/edit/{name}       the editor for a UI target
//	POST /settings/targets/prepare           check and keep a change → its page
//	GET  /settings/targets/change/{id}       the change: diff, passkey button
//	POST /settings/targets/change/{id}/begin the passkey ceremony (JSON)
//	POST /settings/targets/change/{id}/apply put it into effect
//	POST /settings/targets/change/{id}/cancel drop it

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/diff"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
)

// exampleSSH and exampleHTTP prefill the editor of a new target.
const exampleSSH = `kind        = "ssh"
description = "What the target is, in one line"
agent_notes = "For agents: what the system is and where things are (no secrets, no hosts)."
host        = "192.168.1.12"
port        = 22
host_key    = "ssh-ed25519 AAAA…"
ro = { mode = "ssh-allowlist", user = "claude-ro", credential = "name-ro", allowlist = "linux-read" }
rw = { user = "claude-rw", credential = "name-rw" }
`

const exampleHTTP = `kind        = "http"
description = "What the target is, in one line"
agent_notes = "For agents: what the API is and where things are (no secrets, no hosts)."
base_url    = "https://192.168.1.12:8123"
# tls_server_name = "ha.example.net"
ro = { mode = "http-get", credential = "name", auth = "bearer" }
rw = { credential = "name", auth = "bearer" }
`

type targetEditData struct {
	header
	Name        string
	Existing    bool
	Definition  string
	Expect      string
	Problem     string // the stored target is not in effect
	Error       string
	ExampleSSH  string
	ExampleHTTP string
}

type targetChangeData struct {
	header
	Change     *gate.TargetChange
	Opened     bool // the change replaces or removes an existing definition
	Hunks      []hunkView
	Added      int
	Removed    int
	TooLarge   bool
	HasPasskey bool
	Lines      int
}

var adminTargetEditPage = parse("admintargetedit", `{{template "start" .}}
<div class="page-head"><h1>{{if .Existing}}Edit target <span class="mono">{{.Name}}</span>{{else}}New target{{end}}</h1>
<a href="{{path "/settings"}}#targets">{{icon "arrow-right"}}Back to settings</a></div>
{{if .Error}}{{template "alert" (alert "danger" .Error)}}{{end}}
{{if .Problem}}<div class="alert alert-warning" role="alert">{{icon "alert-triangle"}}<div class="alert-body"><strong>This target is not in effect.</strong>
<p class="small">{{.Problem}}</p></div></div>{{end}}
<div class="alert alert-info">{{icon "info"}}<div class="alert-body">
<p>Write the target like a <code>[targets.&lt;name&gt;]</code> table of the configuration file, without the header: the same keys and rules.
Allowlists, rw filters and sources come from the configuration file and are named here. Minted credentials stay in the file.</p>
<p><strong>Credentials are used only where the secret store allows it.</strong> The resource of each credential in the gate's secret store (its Passbolt folder, or the gate's own store) needs its
<em>URI</em> set to the target's address (<code>ssh://host[:port]</code>, or the scheme, host and port of <code>base_url</code>) and, for ssh, its
<em>username</em> set to the access's user. A trusted read (<code>ssh-trusted</code>, <code>http-trusted</code>) and a read with
<code>extra_routes</code> also need a line <code>agent-gate:read-only</code> in the resource's description. With
<code>tls_server_name</code>, the URI names that server name instead of the host of <code>base_url</code>. Without that the target gets no credential.</p>
<p>Unlike the file, a target here cannot set <code>tls_fingerprint</code> or <code>approval_passkey = "off"</code>, and its
<code>ro.prefix</code> can only source a file under <code>/etc</code> (<code>. /etc/profile.d/homeassistant.sh;</code>).</p>
<p>You review and confirm every change on the next page (with your passkey where approvals need one).</p></div></div>

<section class="card" aria-label="Definition">
<form id="target-form" method="post" action="{{path "/settings/targets/prepare"}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="expect" value="{{.Expect}}">
{{if .Existing}}<input type="hidden" name="name" value="{{.Name}}">{{else}}
<div class="field"><label for="t-name">Name</label><input id="t-name" name="name" value="{{.Name}}" size="32" maxlength="63" required autocomplete="off" spellcheck="false" placeholder="e.g. ha-plofka-api">
<p class="help">Lower-case letters, digits and <code>-</code>. It cannot be changed later (remove the target and create it again).</p></div>{{end}}
<div class="field"><label for="t-def">Definition (TOML)</label>
<textarea id="t-def" name="definition" class="code-input" rows="18" spellcheck="false" autocomplete="off" required>
{{.Definition}}</textarea></div>
<div class="form-row"><button class="btn-primary">{{icon "arrow-right"}}Review change</button></div>
</form>
{{if .Existing}}<form class="form-row remove-target" method="post" action="{{path "/settings/targets/prepare"}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="name" value="{{.Name}}"><input type="hidden" name="expect" value="{{.Expect}}"><input type="hidden" name="remove" value="1">
<button class="btn-danger-outline">{{icon "trash"}}Remove this target…</button><span class="help">You review and confirm the removal on the next page.</span></form>{{end}}
</section>

<details class="card examples"><summary class="disclosure">{{icon "file-text"}}Examples</summary>
<p class="sub">ssh</p><pre class="code">
{{.ExampleSSH}}</pre>
<p class="sub">http</p><pre class="code">
{{.ExampleHTTP}}</pre></details>
{{template "end"}}`)

var adminTargetChangePage = parse("admintargetchange", `{{template "start" .}}{{$c := .Change}}
<div class="page-head"><h1>Confirm: {{if eq $c.Op "create"}}new target{{else if eq $c.Op "update"}}change of target{{else}}removal of target{{end}} <span class="mono">{{$c.Name}}</span></h1>
<a href="{{path "/settings"}}#targets">{{icon "arrow-right"}}Back to settings</a></div>
<section class="card" aria-label="The change">
<div class="card-head"><h2>{{icon "server"}}<span class="mono">{{$c.Name}}</span></h2>{{template "badge" (badge "change" $c.Op)}}</div>
{{if eq $c.Op "delete"}}<p>The target is removed at once. Its assignments are kept but ignored (they appear under <em>Needs attention</em>), and its pending writes are rejected.</p>
{{else if eq $c.Op "update"}}<p>The new definition takes effect at once. Pending writes on this target are rejected: they were submitted for the old definition.</p>
{{else if $c.Inherits}}<p>The target takes effect at once. <strong>Rights on this name are still stored from an earlier target of the same name, and the new target gets them at once:</strong></p>
<ul class="inherits">{{range $c.Inherits}}<li><span class="mono">{{.Role}}</span>: {{.Right}}{{if .Filter}} (rw filter <span class="mono">{{.Filter}}</span>){{end}}</li>{{end}}</ul>
<p>If that is not intended, remove them under <em>Permissions</em> first, or choose another name.</p>
{{else}}<p>The target takes effect at once. Nobody can use it until a permission role is given a right on it.</p>{{end}}
{{if $c.New}}{{if .Opened}}{{if .TooLarge}}<p class="diff-empty">Too many changes to show a difference – review the full definition below.</p>{{else}}
<div class="diff-wrap"><table class="diff">
<thead><tr><th scope="col">current</th><th scope="col">new</th><th scope="col"><span class="vh">change</span></th><th scope="col">line</th></tr></thead>
{{range .Hunks}}<tbody><tr class="diff-hunk"><td colspan="4">{{.Header}}</td></tr>
{{range .Lines}}<tr class="diff-{{.Class}}"><td class="diff-num">{{.Old}}</td><td class="diff-num">{{.New}}</td><td class="diff-sign">{{.Sign}}{{if .SignName}}<span class="vh"> {{.SignName}}</span>{{end}}</td><td class="diff-text">{{range .Segs}}{{.Text}}{{end}}</td></tr>
{{end}}</tbody>
{{end}}</table></div><p class="help">{{.Removed}} lines removed, {{.Added}} added.</p>{{end}}{{end}}
<p class="sub">The new definition ({{.Lines}} lines)</p>
<pre class="code">
{{$c.New}}</pre>
{{else}}<p class="sub">The definition being removed</p><pre class="code">
{{$c.Old}}</pre>{{end}}
<dl class="facts"><div class="full"><dt>Change hash (sha256)</dt><dd class="mono">{{$c.Hash}}</dd></div>
<div><dt>Prepared</dt><dd>{{ts $c.Created}}</dd></div><div><dt>Expires</dt><dd>{{ts $c.Expires}}</dd></div></dl>
<div class="actions">
<form id="tc-cancel" class="act act-reject" method="post" action="{{path "/settings/targets/change/"}}{{$c.ID}}/cancel"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-danger-outline btn-act">{{icon "x"}}Cancel</button></form>
{{if not $c.NeedsPasskey}}<form id="tc-{{$c.ID}}" class="act act-approve" method="post" action="{{path "/settings/targets/change/"}}{{$c.ID}}/apply"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="hash" value="{{$c.Hash}}">
<button class="btn-approve btn-act">{{icon "check"}}Confirm change</button></form>
{{else if .HasPasskey}}<form id="tc-{{$c.ID}}" class="act act-approve" method="post" action="{{path "/settings/targets/change/"}}{{$c.ID}}/apply"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="hash" value="{{$c.Hash}}"><input type="hidden" name="passkey" value="">
<button type="button" class="btn-approve btn-act" data-passkey-approve data-form="tc-{{$c.ID}}" data-begin="{{path "/settings/targets/change/"}}{{$c.ID}}/begin" data-field="passkey">{{icon "key"}}Confirm with passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Confirming needs your passkey, and that needs JavaScript – enable it for this page.</span></noscript></form>
{{else}}<div class="alert alert-warning">{{icon "key"}}<div class="alert-body"><p>This change needs your passkey (approvals on this gate need one), and you have none registered.
<a href="{{path "/passkeys"}}">Register a passkey</a>, then prepare the change again.</p></div></div>{{end}}
</div></section>
{{scripts}}{{template "end"}}`)

func (s *Server) targetEditor(w http.ResponseWriter, ss *session, status int, d targetEditData) {
	d.header = s.header(ss, "Settings", "settings")
	d.ExampleSSH, d.ExampleHTTP = exampleSSH, exampleHTTP
	if d.Existing {
		d.header.Title = "Edit target " + d.Name
	} else {
		d.header.Title = "New target"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	adminTargetEditPage.Execute(w, d)
}

func (s *Server) targetNew(w http.ResponseWriter, r *http.Request, ss *session) {
	if _, err := s.gate.UITargets(ss.p); err != nil {
		adminOnly(w)
		return
	}
	if !s.gate.UITargetsEnabled() {
		errorPage(w, http.StatusNotFound, uiTargetsOff)
		return
	}
	def := exampleHTTP
	if r.URL.Query().Get("kind") == "ssh" {
		def = exampleSSH
	}
	s.targetEditor(w, ss, http.StatusOK, targetEditData{Definition: def})
}

func (s *Server) targetEdit(w http.ResponseWriter, r *http.Request, ss *session) {
	list, err := s.gate.UITargets(ss.p)
	if err != nil {
		adminOnly(w)
		return
	}
	if !s.gate.UITargetsEnabled() {
		errorPage(w, http.StatusNotFound, uiTargetsOff)
		return
	}
	name := r.PathValue("name")
	for _, t := range list {
		if t.Name == name {
			s.targetEditor(w, ss, http.StatusOK, targetEditData{Name: t.Name, Existing: true, Definition: t.Definition, Expect: t.Hash, Problem: t.Problem})
			return
		}
	}
	errorPage(w, http.StatusNotFound, "no such target defined in the UI (targets of the configuration file are changed there)")
}

func (s *Server) targetPrepare(w http.ResponseWriter, r *http.Request, ss *session) {
	name, def, expect := r.PostFormValue("name"), r.PostFormValue("definition"), r.PostFormValue("expect")
	remove := r.PostFormValue("remove") == "1"
	c, err := s.gate.PrepareTargetChange(r.Context(), ss.p, name, def, expect, remove)
	if err == nil {
		http.Redirect(w, r, path("/settings/targets/change/"+c.ID), http.StatusSeeOther)
		return
	}
	var ge *gate.Error
	status := http.StatusBadRequest
	switch {
	case errors.As(err, &ge) && ge.Code == gate.CodeForbidden:
		adminOnly(w)
		return
	case errors.As(err, &ge) && ge.Code == gate.CodeConflict:
		status = http.StatusConflict
	case errors.As(err, &ge) && ge.Code == gate.CodeUnavailable:
		status = http.StatusServiceUnavailable
	}
	existing := expect != ""
	d := targetEditData{Name: gate.Clip(name), Existing: existing, Definition: def, Expect: expect, Error: "Nothing was changed: " + errMsg(err)}
	if len(d.Definition) > 2*maxDefinitionEcho {
		d.Definition = d.Definition[:2*maxDefinitionEcho]
	}
	s.targetEditor(w, ss, status, d)
}

// maxDefinitionEcho bounds the definition refilled into the editor after a
// refusal (twice this, in bytes).
const maxDefinitionEcho = 16 << 10

func (s *Server) targetChange(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		errorPage(w, http.StatusNotFound, "no such target change")
		return
	}
	c, err := s.gate.TargetChangeGet(ss.p, id)
	var ge *gate.Error
	switch {
	case errors.As(err, &ge) && ge.Code == gate.CodeForbidden:
		adminOnly(w)
		return
	case err != nil:
		errorPage(w, http.StatusNotFound, "no such target change (it may have expired – prepare it again)")
		return
	}
	d := targetChangeData{header: s.header(ss, "Confirm target change", "settings"), Change: c, Opened: c.Old != ""}
	if creds, err := s.gate.Passkeys(ss.p); err == nil && len(creds) > 0 {
		d.HasPasskey = true
	}
	if c.New != "" && c.Old != "" {
		res := diff.Compute(c.Old, c.New, diff.Context, 0)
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
	}
	d.Lines = strings.Count(c.New, "\n")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminTargetChangePage.Execute(w, d)
}

func (s *Server) targetChangeBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		jsonError(w, http.StatusNotFound, "no such target change")
		return
	}
	options, pending, err := s.gate.BeginTargetChange(r.Context(), ss.p, id)
	if err != nil {
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.mu.Lock()
	ss.approval = &ceremony{requestID: "target:" + id, pending: pending} // replaces any earlier one
	s.mu.Unlock()
	jsonOptions(w, options)
}

func (s *Server) targetChangeApply(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	c := s.takeApproval(ss) // one use, whatever happens next
	if !idPattern.MatchString(id) {
		errorPage(w, http.StatusNotFound, "no such target change")
		return
	}
	proof := &gate.PasskeyProof{Response: []byte(r.PostFormValue("passkey"))}
	if c != nil && c.requestID == "target:"+id {
		proof.Pending = c.pending
	}
	if len(proof.Response) == 0 {
		proof = nil
	}
	err := s.gate.ApplyTargetChange(r.Context(), ss.p, id, r.PostFormValue("hash"), proof)
	var ge *gate.Error
	switch {
	case errors.As(err, &ge) && ge.Code == gate.CodeForbidden:
		adminOnly(w)
		return
	case err != nil:
		s.setFlash(ss, toneDanger, "the target was not changed: "+errMsg(err))
	default:
		s.setFlash(ss, toneSuccess, "the target change is in effect")
	}
	http.Redirect(w, r, path("/settings")+"#targets", http.StatusSeeOther)
}

func (s *Server) targetChangeCancel(w http.ResponseWriter, r *http.Request, ss *session) {
	s.gate.CancelTargetChange(ss.p, r.PathValue("id"))
	s.setFlash(ss, toneInfo, "the target change was cancelled – nothing was changed")
	http.Redirect(w, r, path("/settings")+"#targets", http.StatusSeeOther)
}

// uiTargetsOff is shown where a target editor is asked for on a gate that
// does not allow targets in the UI.
const uiTargetsOff = "targets cannot be defined in the UI on this gate – they come only from the configuration file ([server] ui_targets is off)"
