package ui

import (
	"net/http"

	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/runner"
)

// The Runners settings (administrators only, 0006 §7): the gate's identity
// public key and the runner's file to start from; the runners waiting for
// approval (compare the id with the runner's own output, give it a name,
// confirm with a passkey: a policy change of kind runners); the approved
// runners with their state and what they report about themselves. Every
// change is a policy change confirmed on the change page; dismissing a
// pending runner is not (nothing of it is policy).

func (s *Server) runnerRoutes() []route {
	return []route{
		{"GET " + path("/settings/runners"), s.withPage(s.runnersPage)},
		{"POST " + path("/settings/runners/approve"), s.withSession(s.runnerApprove)},
		{"POST " + path("/settings/runners/state"), s.withSession(s.runnerState)},
		{"POST " + path("/settings/runners/remove"), s.withSession(s.runnerRemove)},
		{"POST " + path("/settings/runners/dismiss"), s.withSession(s.runnerDismiss)},
	}
}

const runnersSubnav = `<nav class="subnav" aria-label="Sections"><a href="{{path "/settings"}}#policy">{{icon "settings"}}Policy</a><a href="{{path "/settings"}}#targets">{{icon "server"}}Targets</a><a href="{{path "/settings"}}#permissions">{{icon "users"}}Permissions</a><a href="{{path "/settings/secrets"}}">{{icon "key"}}Secrets</a><a href="{{path "/settings/runners"}}" aria-current="page">{{icon "radio"}}Runners</a></nav>`

var adminRunnersPage = parse("adminrunners", `{{template "start" .}}
<div class="page-head"><h1>Settings</h1>`+runnersSubnav+`</div>
{{$v := .View}}
<section class="settings-section" aria-labelledby="runners">
<h2 id="runners" class="section-h">{{icon "radio"}}Runners</h2>
<p class="help">A runner is a small program in a private network that the gate cannot reach. It connects out to the gate and, when a call needs it,
opens a TCP connection to one of the destinations listed in <em>its own</em> file. SSH host keys and TLS are still verified by the gate; the runner sees only ciphertext
and holds no credential. A target uses a runner with <code>via = "&lt;runner&gt;"</code> (default <code>"internal"</code>: the gate's own network).
Agents never see which targets go through a runner.</p>

<section class="card" aria-labelledby="rn-identity">
<div class="card-head"><h3 id="rn-identity">{{icon "shield-check"}}The gate's identity</h3></div>
{{if $v.NoStore}}<p class="empty">{{icon "info"}}The secret store does not exist yet: the gate's identity key is generated with it.</p>
{{else if $v.Identity}}<p class="help">Every runner checks that the gate holds the private half of this key – it exists only inside the gate's secret store – before it opens anything,
and every open is signed with it. Copy it into the runner's file as <code>gate_key</code>.</p>
<pre class="code wrap" aria-label="Identity public key">{{$v.Identity}}</pre>
{{if $v.IdentityProblem}}<div class="alert alert-danger" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>The identity key is not usable.</strong><p class="small">{{$v.IdentityProblem}}</p></div></div>
{{else if $v.IdentityReady}}<p class="help small">{{template "badge" (badgeText "success" "check-circle" "ready")}} The gate can prove itself now (somebody is activated).</p>
{{else}}<p class="help small">{{template "badge" (badgeText "neutral" "lock" "locked")}} Nobody is activated: runners wait (<em>waitingForGate</em>) and nothing is opened until the next unlock.</p>{{end}}
<details><summary>Install a runner</summary>
<p class="help">On a Linux machine in the private network: <code>agent-gate runner --config /etc/agent-gate/runner.toml</code> with this file (list the destinations the gate may reach there).
At the first start the runner creates its key and prints its id; it then appears below as pending.</p>
<pre class="code">{{.Example}}</pre></details>
{{else}}<p class="empty">{{icon "info"}}The identity key is generated at the next unlock.</p>{{end}}
</section>

<section class="card" aria-labelledby="rn-pending">
<div class="card-head"><h3 id="rn-pending">{{icon "clock"}}Waiting for approval</h3></div>
{{if $v.Pending}}<p class="help">Compare the id with what the runner printed at its start (<code>agent-gate runner status</code> shows it too) before approving. Approving is a policy change confirmed with your passkey.
Pending entries are kept in memory only, for an hour after the runner was last seen.</p>
<div class="table-wrap"><table><thead><tr><th scope="col">Runner id</th><th scope="col">As reported by the runner</th><th scope="col">Seen</th><th scope="col"><span class="vh">Actions</span></th></tr></thead><tbody>
{{range $v.Pending}}<tr><th scope="row"><span class="mono">{{.ID}}</span></th>
<td class="small">{{if .Info.Machine}}machine <span class="mono">{{.Info.Machine}}</span>, {{end}}version <span class="mono">{{.Info.Version}}</span>, {{.Info.Connections}} connections, from <span class="mono">{{.Source}}</span>
{{if .Info.Destinations}}<span class="desc">destinations: {{range $i, $d := .Info.Destinations}}{{if $i}}, {{end}}<span class="mono">{{$d}}</span>{{end}}</span>{{else}}<span class="desc">no destinations listed</span>{{end}}</td>
<td class="time">first {{ts .FirstSeen}}<span class="desc">last {{ts .LastSeen}} ({{.Attempts}} attempts)</span></td>
<td>{{if $v.CanChange}}<form method="post" action="{{path "/settings/runners/approve"}}" class="form-row tight"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}">
<label class="vh" for="rn-name-{{.ID}}">Name</label><input id="rn-name-{{.ID}}" name="name" size="16" maxlength="64" required placeholder="name, e.g. site-a" autocomplete="off" spellcheck="false">
<label class="vh" for="rn-desc-{{.ID}}">Description</label><input id="rn-desc-{{.ID}}" name="description" size="20" maxlength="200" placeholder="description (optional)" autocomplete="off">
<button class="btn-primary btn-small">{{icon "check"}}Approve…</button></form>{{end}}
<form method="post" action="{{path "/settings/runners/dismiss"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}">
<button class="btn-danger-outline btn-small">{{icon "x"}}Dismiss<span class="vh"> {{.ID}}</span></button></form></td></tr>{{end}}
</tbody></table></div>{{else}}<p class="empty">{{icon "info"}}No runner is waiting. A new runner appears here after its first connection attempt.</p>{{end}}
</section>

<section class="card" aria-labelledby="rn-approved">
<div class="card-head"><h3 id="rn-approved">{{icon "radio"}}Approved</h3></div>
{{if not $v.CanChange}}<div class="alert alert-info">{{icon "lock"}}<div class="alert-body"><p>Approving, disabling and removing runners are policy changes: <a href="{{path "/"}}">unlock with your passkey</a> first.</p></div></div>{{end}}
{{if $v.Runners}}<div class="table-wrap"><table><thead><tr><th scope="col">Runner</th><th scope="col">State</th><th scope="col">As reported by the runner</th><th scope="col">Used by</th><th scope="col"><span class="vh">Actions</span></th></tr></thead><tbody>
{{range $v.Runners}}<tr{{if eq .State "offline"}} class="row-warning"{{end}}><th scope="row"><span class="tname">{{.Name}}</span><span class="desc mono">{{.ID}}</span>{{if .Description}}<span class="desc">{{.Description}}</span>{{end}}</th>
<td>{{if eq .State "connected"}}{{template "badge" (badgeText "success" "check-circle" "connected")}}
{{else if eq .State "waitingForGate"}}{{template "badge" (badgeText "neutral" "lock" "waiting for the gate")}}
{{else if eq .State "disabled"}}{{template "badge" (badgeText "neutral" "ban" "disabled")}}
{{else}}{{template "badge" (badgeText "warning" "alert-triangle" "offline")}}{{end}}
{{if .Connections}}<span class="desc">{{.Connections}}{{if .Configured}}/{{.Configured}}{{end}} connections, {{.Streams}} open</span>{{end}}
{{if not .LastSeen.IsZero}}<span class="desc">last seen {{ts .LastSeen}}</span>{{else}}<span class="desc">not seen since the gate started</span>{{end}}</td>
<td class="small">{{with .Reported}}{{if .Machine}}<span class="mono">{{.Machine}}</span>, {{end}}version <span class="mono">{{.Version}}</span>
{{if .Destinations}}<span class="desc">{{range $i, $d := .Destinations}}{{if $i}}, {{end}}<span class="mono">{{$d}}</span>{{end}}</span>{{else}}<span class="desc">no destinations listed</span>{{end}}{{else}}<span class="muted">–</span>{{end}}</td>
<td class="small">{{if .UsedBy}}{{range $i, $u := .UsedBy}}{{if $i}}, {{end}}<span class="tname">{{$u}}</span>{{end}}{{else}}<span class="muted">no target</span>{{end}}</td>
<td>{{if $v.CanChange}}<span class="form-row tight"><form method="post" action="{{path "/settings/runners/state"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}">
{{if .Disabled}}<button class="btn btn-small">{{icon "power"}}Enable…</button>{{else}}<input type="hidden" name="disabled" value="1"><button class="btn-danger-outline btn-small">{{icon "ban"}}Disable…</button>{{end}}</form>
<form method="post" action="{{path "/settings/runners/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}">
<button class="btn-danger-outline btn-small"{{if .UsedBy}} disabled title="Used by a target – change its via first"{{end}}>{{icon "trash"}}Remove…<span class="vh"> {{.Name}}</span></button></form></span>{{end}}</td></tr>{{end}}
</tbody></table></div>
<p class="help small">The destination lists are what each runner reports; the runner alone enforces its own file. Disabling or removing a runner closes its connections at once.</p>
{{else}}<p class="empty">{{icon "info"}}No runner yet.</p>{{end}}
</section>
</section>
{{template "end"}}`)

type runnersData struct {
	header
	View    *gate.RunnersView
	Example string
}

func (s *Server) runnersPage(w http.ResponseWriter, r *http.Request, ss *session) {
	v, err := s.gate.Runners(ss.p)
	switch {
	case isForbidden(err):
		adminOnly(w)
		return
	case err != nil:
		errorPage(w, statusOf(err), errMsg(err))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminRunnersPage.Execute(w, runnersData{header: s.header(ss, "Settings – Runners", "settings"), View: v,
		Example: runner.ExampleConfig(v.GateURL, v.Identity)})
}

// runnerChange redirects to a prepared policy change, or back with the error.
func (s *Server) runnerChange(w http.ResponseWriter, r *http.Request, ss *session, c *gate.PolicyChange, err error) {
	switch {
	case err == nil:
		http.Redirect(w, r, path("/settings/change/"+c.ID), http.StatusSeeOther)
	case isForbidden(err):
		adminOnly(w)
	default:
		s.setFlash(ss, toneDanger, "Nothing was changed: "+errMsg(err))
		http.Redirect(w, r, path("/settings/runners"), http.StatusSeeOther)
	}
}

func (s *Server) runnerApprove(w http.ResponseWriter, r *http.Request, ss *session) {
	c, err := s.gate.PrepareRunnerApproval(r.Context(), ss.p, clientAddr(r), r.PostFormValue("id"), r.PostFormValue("name"), r.PostFormValue("description"))
	s.runnerChange(w, r, ss, c, err)
}

func (s *Server) runnerState(w http.ResponseWriter, r *http.Request, ss *session) {
	c, err := s.gate.PrepareRunnerState(r.Context(), ss.p, clientAddr(r), r.PostFormValue("name"), r.PostFormValue("disabled") == "1")
	s.runnerChange(w, r, ss, c, err)
}

func (s *Server) runnerRemove(w http.ResponseWriter, r *http.Request, ss *session) {
	c, err := s.gate.PrepareRunnerRemoval(r.Context(), ss.p, clientAddr(r), r.PostFormValue("name"))
	s.runnerChange(w, r, ss, c, err)
}

func (s *Server) runnerDismiss(w http.ResponseWriter, r *http.Request, ss *session) {
	switch err := s.gate.DismissRunner(r.Context(), ss.p, r.PostFormValue("id")); {
	case isForbidden(err):
		adminOnly(w)
		return
	case err != nil:
		s.setFlash(ss, toneDanger, errMsg(err))
	default:
		s.setFlash(ss, toneSuccess, "The pending runner was dismissed; its key is refused for a day.")
	}
	http.Redirect(w, r, path("/settings/runners"), http.StatusSeeOther)
}
