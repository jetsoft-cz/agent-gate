package ui

// The passkey page (passkeys.go): the person's own passkeys and, for
// administrators, the passkeys of all people below them.

var passkeysTmpl = parse("passkeys", `{{template "start" .}}
<div class="page-head"><h1>My passkeys</h1></div>
<section class="card" aria-labelledby="pk-h">
<div class="card-head"><h2 id="pk-h">{{icon "key"}}Your passkeys</h2></div>
<p class="small">Approving write requests on targets that require it needs a passkey: a passkey of your device (Windows Hello, Touch ID, Android, iCloud/Google password manager) or a security key with a PIN or fingerprint. Whoever holds a passkey registered here can approve your requests – keep them on devices only you use.</p>
{{if .Unavailable}}<div class="alert alert-danger alert-banner" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>Passkeys cannot be used right now</strong><p>{{.Unavailable}}</p></div></div>{{else}}
{{if .Creds}}<div class="table-wrap"><table><thead><tr><th scope="col">Label</th><th scope="col">Created</th><th scope="col">Last used</th><th scope="col">Synced / backup</th><th scope="col"><span class="vh">Action</span></th></tr></thead><tbody>
{{range .Creds}}<tr><th scope="row">{{.Label}}</th><td class="time">{{lt .Created}}</td><td class="time">{{lt .LastUsed}}</td><td>{{template "badge" (badge "passkey" .Synced)}}</td>
<td><form method="post" action="{{path "/passkeys/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="btn-danger-outline btn-small">{{icon "trash"}}Remove</button></form></td></tr>{{end}}
</tbody></table></div>{{else}}<p class="empty">{{icon "info"}}You have no passkey registered.</p>{{end}}
{{if .MayRegister}}<form id="pk-register" class="form-row" method="post" action="{{path "/passkeys/register"}}">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="response" value="">
<div class="field"><label for="pk-label">Label</label><input id="pk-label" name="label" placeholder="e.g. Work laptop" size="28" maxlength="64" autocomplete="off"></div>
<button type="button" class="btn-primary" data-passkey-register data-form="pk-register" data-begin="{{path "/passkeys/register/begin"}}" data-field="response">{{icon "plus"}}Register passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Registering a passkey needs JavaScript – enable it for this page.</span></noscript></form>
<p class="help">You signed in again just now: you may register one passkey within the next few minutes.</p>
{{else}}<form class="form-row" method="post" action="{{path "/passkeys/step-up"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-primary">{{icon "plus"}}Add a passkey</button></form>
<p class="help">Adding a passkey first asks you to sign in to Microsoft again (at most {{.Max}} passkeys).</p>{{end}}
{{end}}</section>
{{if .PeopleShown}}<section class="card" aria-labelledby="people-h">
<div class="card-head"><h2 id="people-h">{{icon "users"}}Passkeys of all people</h2>{{template "badge" (badge "role" "admin")}}</div>
<p class="small">Remove a person's passkeys when a device is lost; they then register a new one (with a fresh sign-in).</p>
{{if and .PeopleUnavailable (ne .PeopleUnavailable .Unavailable)}}<div class="alert alert-danger alert-banner" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>Passkeys cannot be used right now</strong><p>{{.PeopleUnavailable}}</p></div></div>{{end}}
{{if .People}}<div class="table-wrap"><table><thead><tr><th scope="col">Person (oid)</th><th scope="col">Name last seen</th><th scope="col">Passkeys</th><th scope="col"><span class="vh">Action</span></th></tr></thead><tbody>
{{range .People}}<tr><td class="mono">{{.OID}}</td><td>{{.Name}}</td><td>{{.Count}}</td>
<td><form method="post" action="{{path "/passkeys/people/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="oid" value="{{.OID}}"><button class="btn-danger-outline btn-small">{{icon "trash"}}Remove all</button></form></td></tr>{{end}}
</tbody></table></div>{{else if not .PeopleUnavailable}}<p class="empty">{{icon "info"}}Nobody has a passkey registered.</p>{{end}}</section>{{end}}
{{scripts}}{{template "end"}}`)
