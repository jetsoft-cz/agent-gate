package ui

// adminSettingsPage is the administrators' settings: the targets (from the
// configuration, read-only) and the permissions – permission role → target –
// editor (assignments.go).
var adminSettingsPage = parse("adminsettings", `{{template "start" .}}
<div class="page-head"><h1>Settings</h1>
<nav class="subnav" aria-label="Sections"><a href="{{path "/settings"}}#targets">{{icon "server"}}Targets</a><a href="{{path "/settings"}}#permissions">{{icon "users"}}Permissions</a></nav></div>
{{if .Error}}{{template "alert" (alert "danger" .Error)}}{{end}}

<section class="settings-section" aria-labelledby="targets">
<h2 id="targets" class="section-h">{{icon "server"}}Targets</h2>
{{if .UIEnabled}}<p class="help">Targets come from the configuration file (changed only there) or are defined here; allowlists and rw filters are always from the file.
A target defined here can use a secret of the gate's secret store only where the secret's resource allows it (URI, username, read-only mark).</p>
{{else}}<p class="help">Targets come only from the configuration file and are changed there. Defining targets here is off on this gate
(<code>[server] ui_targets = false</code>, the default).</p>{{end}}
<section class="card" aria-label="Targets">
{{if .UIEnabled}}<div class="card-head"><span class="muted small">{{len .Targets}} in effect</span>
<span class="form-row tight"><a class="btn btn-small" href="{{path "/settings/targets/new"}}?kind=http">{{icon "plus"}}New http target</a><a class="btn btn-small" href="{{path "/settings/targets/new"}}?kind=ssh">{{icon "plus"}}New ssh target</a></span></div>{{end}}
<div class="table-wrap"><table><thead><tr><th scope="col">Target</th><th scope="col">Kind</th><th scope="col">Read mode</th><th scope="col">rw defined</th><th scope="col">Open after activation</th><th scope="col">Defined in</th></tr></thead><tbody>
{{range .Targets}}<tr><th scope="row"><span class="tname">{{.Name}}</span>{{if .Description}}<span class="desc">{{.Description}}</span>{{end}}</th>
<td>{{template "badge" (badge "kind" .Kind)}}</td><td>{{template "badge" (badge "mode" .ROMode)}}</td>
<td>{{if .RW}}{{template "badge" (badge "right" "rw")}}{{else}}<span class="muted">no – only ro can be assigned</span>{{end}}</td><td class="time">{{.UnlockTTL}}</td>
<td>{{if eq .Origin "ui"}}<a href="{{path "/settings/targets/edit/"}}{{.Name}}">{{icon "pencil"}}settings – edit</a>{{else}}<span class="muted">configuration file</span>{{end}}</td></tr>{{end}}
{{range .Broken}}<tr class="row-warning"><th scope="row"><span class="tname">{{.Name}}</span><span class="desc">not in effect: {{.Problem}}</span></th>
<td colspan="4">{{template "badge" (badgeText "warning" "alert-triangle" "not in effect")}}</td>
<td><a href="{{path "/settings/targets/edit/"}}{{.Name}}">{{icon "pencil"}}settings – edit</a></td></tr>{{end}}
</tbody></table></div></section>

{{if .Filters}}<section class="card" aria-labelledby="filters-h">
<div class="card-head"><h3 id="filters-h">{{icon "filter"}}rw filters</h3><span class="muted small">from the configuration; read-only</span></div>
<div class="table-wrap"><table><thead><tr><th scope="col">Filter</th><th scope="col">Allows</th><th scope="col">For targets of kind</th></tr></thead><tbody>
{{range .Filters}}<tr><th scope="row"><span class="mono">{{.Name}}</span></th><td>{{.Description}}</td><td>{{.Kinds}}</td></tr>{{end}}
</tbody></table></div></section>{{end}}
</section>

<section class="settings-section" aria-labelledby="permissions">
<h2 id="permissions" class="section-h">{{icon "users"}}Permissions</h2>
{{if .Problem}}<div class="alert alert-danger alert-banner" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>The assignments file was changed outside the gate and does not load.</strong>
<p>The assignments shown below – the last good state – stay in effect. Changes here are refused until the file is fixed
(run <code>agent-gate assignments list</code> on the gate to see the error, or restore the file).</p>
<p class="small">{{.Problem.Message}} (noticed {{ts .Problem.Since}})</p></div></div>{{end}}
<div class="alert alert-info">{{icon "info"}}<div class="alert-body"><p>Changes apply <strong>immediately</strong> to every subsequent request of every person holding the role.
Which people hold a role is decided in <strong>Entra</strong> (the gate's enterprise application → Users and groups), not here.</p>
<p>Permission roles are the Entra app roles <code>agent-gate-scope-&lt;name&gt;</code>; <code>agent-gate-member</code> and <code>agent-gate-admin</code> grant no target.
An <strong>rw filter</strong> narrows what a role may <em>submit</em> for writing; every write is still approved by the person.
If a person holds several roles with rw on a target, unfiltered rw wins; otherwise any of their filters may be used.</p></div></div>

{{if .Flagged}}<section class="card card-danger" aria-labelledby="flagged-h">
<div class="card-head"><h3 id="flagged-h">{{icon "alert-triangle"}}Needs attention</h3></div>
<div class="table-wrap"><table><thead><tr><th scope="col">Permission role</th><th scope="col">Target</th><th scope="col">Stored right</th><th scope="col">Problem</th><th scope="col"><span class="vh">Action</span></th></tr></thead><tbody>
{{range .Flagged}}<tr class="row-warning"><td class="mono">{{.Role}}</td><td><span class="tname">{{.Target}}</span></td><td>{{template "badge" (grant .Value)}}</td><td>{{template "badge" (badge "flag" .Flag)}} {{.Why}}</td>
<td><form method="post" action="{{path "/assignments/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="role" value="{{.Role}}"><input type="hidden" name="target" value="{{.Target}}"><input type="hidden" name="expect" value="{{.Value}}">
<button class="btn-danger-outline btn-small"{{if $.Problem}} disabled{{end}}>{{icon "trash"}}Remove</button></form></td></tr>{{end}}
</tbody></table></div></section>{{end}}

{{range $ri, $r := .Roles}}{{$role := .Role}}<section class="card role-card" aria-label="Permission role {{.Role}}">
<div class="card-head"><h3 class="mono">{{.Role}}</h3><span class="muted small">{{len .Cells}} {{if eq (len .Cells) 1}}target{{else}}targets{{end}}</span></div>
{{if .Cells}}<div class="table-wrap"><table><thead><tr><th scope="col">Target</th><th scope="col">Right</th><th scope="col"><span class="vh">Remove</span></th></tr></thead><tbody>
{{range $ci, $c := .Cells}}<tr><th scope="row"><span class="tname">{{.Target}}</span>{{if .Capped}} {{template "badge" (badgeText "warning" "arrow-down" "acts as ro")}}{{end}}{{if .Unusable}} {{template "badge" (badgeText "warning" "filter" "filter unusable – acts as ro")}}{{end}}</th>
<td><form class="form-row tight" method="post" action="{{path "/assignments/set"}}"><label class="vh" for="right-{{$ri}}-{{$ci}}">Right of {{$role}} on {{.Target}}</label><input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="role" value="{{$role}}"><input type="hidden" name="target" value="{{.Target}}"><input type="hidden" name="expect" value="{{.Current}}">
<select name="right" id="right-{{$ri}}-{{$ci}}">{{$cur := .Current}}{{range .Options}}<option value="{{.Value}}"{{if eq .Value $cur}} selected{{end}}>{{.Label}}</option>{{end}}</select>
<button{{if $.Problem}} disabled{{end}}>Save</button></form></td>
<td class="cell-remove"><form method="post" action="{{path "/assignments/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="role" value="{{$role}}"><input type="hidden" name="target" value="{{.Target}}"><input type="hidden" name="expect" value="{{.Current}}">
<button class="btn-danger-outline btn-small" title="Remove {{.Target}} from {{$role}}"{{if $.Problem}} disabled{{end}}>{{icon "trash"}}<span class="vh">Remove {{.Target}} from {{$role}}</span></button></form></td></tr>{{end}}
</tbody></table></div>{{else}}<p class="empty">{{icon "info"}}No configured target – only entries that need attention.</p>{{end}}
{{if .Available}}<form class="form-row tight add-row" method="post" action="{{path "/assignments/set"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="role" value="{{$role}}"><input type="hidden" name="expect" value="none">
<label class="vh" for="addt-{{$ri}}">Target to add to {{$role}}</label><select name="target" id="addt-{{$ri}}">{{range .Available}}<option value="{{.Name}}">{{.Name}}{{if not .RW}} (ro only){{end}}</option>{{end}}</select>
<label class="vh" for="addr-{{$ri}}">Right</label><select name="right" id="addr-{{$ri}}">{{range $.AddOptions}}<option value="{{.Value}}">{{.Label}}</option>{{end}}</select>
<button class="btn-small"{{if $.Problem}} disabled{{end}}>{{icon "plus"}}Add target</button></form>{{end}}
</section>{{else}}<p class="empty">{{icon "info"}}No assignments yet. Add a first permission role below.</p>{{end}}

<section class="card" aria-labelledby="add-h">
<div class="card-head"><h3 id="add-h">{{icon "plus"}}Add a permission role</h3></div>
<p class="help">The role must be an app role of the gate's registration in Entra, named <code>agent-gate-scope-&lt;name&gt;</code> – lower case letters,
digits, <code>.</code>, <code>_</code>, <code>-</code>, at most 63 characters. The gate cannot check that the role exists in Entra. Give it a first target here;
more targets are added in the role's card. An rw filter must have a rule for the target's kind.</p>
<form class="form-row" method="post" action="{{path "/assignments/set"}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="form" value="add"><input type="hidden" name="expect" value="none">
<div class="field"><label for="add-role">Permission role</label><input id="add-role" name="role" value="{{.Add.Role}}" placeholder="agent-gate-scope-…" size="32" maxlength="63" required autocomplete="off" spellcheck="false"></div>
<div class="field"><label for="add-target">Target</label><select id="add-target" name="target">{{$t := .Add.Target}}{{range .Targets}}<option value="{{.Name}}"{{if eq .Name $t}} selected{{end}}>{{.Name}}{{if not .RW}} (ro only){{end}}</option>{{end}}</select></div>
<div class="field"><label for="add-right">Right</label><select id="add-right" name="right">{{$r := .Add.Right}}{{range .AddOptions}}<option value="{{.Value}}"{{if eq .Value $r}} selected{{end}}>{{.Label}}</option>{{end}}</select></div>
<button class="btn-primary"{{if .Problem}} disabled{{end}}>{{icon "plus"}}Add role</button></form></section>
</section>
{{template "end"}}`)
