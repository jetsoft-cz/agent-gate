package ui

// The passkey page (passkeys.go): the person's own passkeys and, for
// administrators, the passkeys of all people below them.

var passkeysTmpl = parse("passkeys", `{{template "start" .}}
<div class="page-head"><h1>My passkeys</h1></div>
<section class="card" aria-labelledby="pk-h">
<div class="card-head"><h2 id="pk-h">{{icon "key"}}Your passkeys</h2></div>
<p class="small">Approving write requests on targets that require it needs a passkey: a passkey of your device (Windows Hello, Touch ID, Android, iCloud/Google password manager) or a security key with a PIN or fingerprint. Whoever holds a passkey registered here can approve your requests – keep them on devices only you use.</p>
{{if .Unavailable}}<div class="alert alert-danger alert-banner" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>Passkeys cannot be used right now</strong><p>{{.Unavailable}}</p></div></div>{{else}}
{{if .Creds}}<div class="table-wrap"><table><thead><tr><th scope="col">Label</th><th scope="col">Created</th><th scope="col">Last used</th><th scope="col">Synced / backup</th>{{if .Vault.Local}}<th scope="col">Unlocking</th>{{end}}<th scope="col"><span class="vh">Action</span></th></tr></thead><tbody>
{{range $i, $_ := .Creds}}<tr><th scope="row">{{.Label}}</th><td class="time">{{lt .Created}}</td><td class="time">{{lt .LastUsed}}</td><td>{{template "badge" (badge "passkey" .Synced)}}</td>
{{if $.Vault.Local}}<td>{{template "badge" (badge "vault" .Vault)}}</td>{{end}}
<td>{{if .Gesture}}<form id="pk-rm-{{$i}}" method="post" action="{{path "/passkeys/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="passkey" value=""><input type="hidden" name="prf" value=""><button type="button" class="btn-danger-outline btn-small" data-passkey-approve data-form="pk-rm-{{$i}}" data-begin="{{path "/passkeys/remove/begin"}}" data-field="passkey" title="{{if and $.SingleUser (ne .Vault "granted")}}Removing a passkey is confirmed with one of your passkeys{{else}}It holds the secret store: removing it is confirmed with a passkey that holds the store{{end}}">{{icon "trash"}}Remove</button><span class="status-line" data-status role="status" aria-live="polite"></span></form>{{else}}<form method="post" action="{{path "/passkeys/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="btn-danger-outline btn-small">{{icon "trash"}}Remove</button></form>{{end}}</td></tr>{{end}}
</tbody></table></div>{{else}}<p class="empty">{{icon "info"}}You have no passkey registered.</p>{{end}}
{{if and .Vault.Local .Creds}}{{if .Vault.Problem}}<div class="alert alert-danger" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>The secret store cannot be used</strong><p>{{.Vault.Problem}}</p></div></div>{{else if and .Vault.NoStore (not .Vault.MayCreate)}}<div class="alert alert-info" role="status">{{icon "info"}}<div class="alert-body"><strong>The secret store does not exist yet</strong><p>An administrator creates it by enrolling the first passkey. Enrol yours after that; then an administrator grants the store to it.</p></div></div>{{else}}
<form id="pk-enroll" class="form-row" method="post" action="{{path "/passkeys/vault/enroll"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="response" value=""><input type="hidden" name="prf" value="">
<button type="button" class="{{if .Vault.MayCreate}}btn-primary{{else}}btn-info{{end}}" data-passkey-unlock data-form="pk-enroll" data-begin="{{path "/passkeys/vault/enroll/begin"}}">{{icon "key"}}{{if .Vault.MayCreate}}Enrol a passkey and create the secret store{{else}}Enrol a passkey for unlocking{{end}}</button>
<span class="status-line" data-status role="status" aria-live="polite"></span></form>
{{if and .Vault.Waiting .Vault.CanUnlock}}<form id="pk-grant-self" class="form-row" method="post" action="{{path "/passkeys/vault/grant"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="oid" value="{{.OID}}"><input type="hidden" name="response" value=""><input type="hidden" name="prf" value="">
<button type="button" class="btn-primary" data-passkey-unlock data-form="pk-grant-self" data-begin="{{path "/passkeys/vault/grant/begin"}}">{{icon "unlock"}}Grant the store to my waiting passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span></form>{{end}}
{{if .Vault.MayCreate}}<div class="alert alert-info" role="status">{{icon "info"}}<div class="alert-body"><strong>The secret store does not exist yet</strong><p>You are an administrator: the passkey you enrol now creates the store and holds it at once, and you become the person who grants it to everybody else. Choose the passkey you will keep. Right after the enrolment the gate shows the store's <b>recovery key, once</b> – have a safe place ready to store it offline.</p></div></div>{{end}}
<p class="help">This gate keeps its secrets in its own store, and UNLOCK is done with a passkey. Enrol the passkey you want to unlock with (it must support the WebAuthn PRF extension – current Windows Hello, Google Password Manager, iCloud Keychain and most security keys do). An enrolled passkey opens nothing until it is granted the store: by an administrator, or by you with another passkey of yours that already unlocks.</p>{{end}}{{end}}
{{if .MayRegister}}<form id="pk-register" class="form-row" method="post" action="{{path "/passkeys/register"}}">
<input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="response" value="">
<div class="field"><label for="pk-label">Label</label><input id="pk-label" name="label" placeholder="e.g. Work laptop" size="28" maxlength="64" autocomplete="off"></div>
<button type="button" class="btn-primary" data-passkey-register data-form="pk-register" data-begin="{{path "/passkeys/register/begin"}}" data-field="response">{{icon "plus"}}Register passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Registering a passkey needs JavaScript – enable it for this page.</span></noscript></form>
<p class="help">{{if .SingleUser}}You confirmed with your passkey just now{{else}}You signed in again just now{{end}}: you may register one passkey within the next few minutes.</p>
{{else if .SingleUser}}<form id="pk-stepup" class="form-row" method="post" action="{{path "/passkeys/step-up"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="response" value="">
<button type="button" class="btn-primary" data-passkey-approve data-form="pk-stepup" data-begin="{{path "/passkeys/step-up/begin"}}" data-field="response">{{icon "plus"}}Add a passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span></form>
<p class="help">Adding a passkey first asks for one of your registered passkeys again (at most {{.Max}} passkeys). Your last passkey cannot be removed: without one nobody can sign in to this gate.</p>
{{else}}<form class="form-row" method="post" action="{{path "/passkeys/step-up"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-primary">{{icon "plus"}}Add a passkey</button></form>
<p class="help">Adding a passkey first asks you to sign in to Microsoft again (at most {{.Max}} passkeys).</p>{{end}}
{{end}}</section>
{{if .PeopleShown}}<section class="card" aria-labelledby="people-h">
<div class="card-head"><h2 id="people-h">{{icon "users"}}Passkeys of all people</h2>{{template "badge" (badge "role" "admin")}}</div>
<p class="small">Remove a person's passkeys when a device is lost; they then register a new one (with a fresh sign-in).{{if .SingleUser}} On this single-user gate the owner's passkeys are removed one by one, never all at once.{{end}} Removing is confirmed with your own passkey that holds the secret store.</p>
{{if and .PeopleUnavailable (ne .PeopleUnavailable .Unavailable)}}<div class="alert alert-danger alert-banner" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>Passkeys cannot be used right now</strong><p>{{.PeopleUnavailable}}</p></div></div>{{end}}
{{if .People}}<div class="table-wrap"><table><thead><tr><th scope="col">Person (oid)</th><th scope="col">Name last seen</th><th scope="col">Passkeys</th><th scope="col"><span class="vh">Action</span></th></tr></thead><tbody>
{{range $i, $_ := .People}}<tr><td class="mono">{{.OID}}</td><td>{{.Name}}</td><td>{{.Count}}</td>
<td><form id="pp-rm-{{$i}}" method="post" action="{{path "/passkeys/people/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="oid" value="{{.OID}}"><input type="hidden" name="passkey" value=""><input type="hidden" name="prf" value=""><input type="hidden" name="recovery" value=""><button type="button" class="btn-danger-outline btn-small"{{if .LastHolder}} data-confirm="{{.Name}} is the last holder of the secret store. Removing their passkeys leaves the recovery key as the only way to open it. Do you have the recovery key at hand?" data-confirm-field="recovery"{{end}} data-passkey-approve data-form="pp-rm-{{$i}}" data-begin="{{path "/passkeys/people/remove/begin"}}" data-field="passkey">{{icon "trash"}}Remove all</button><span class="status-line" data-status role="status" aria-live="polite"></span></form></td></tr>{{end}}
</tbody></table></div>{{else if not .PeopleUnavailable}}<p class="empty">{{icon "info"}}Nobody has a passkey registered.</p>{{end}}</section>{{end}}
{{if .VaultShown}}<section class="card" aria-labelledby="vault-h">
<div class="card-head"><h2 id="vault-h">{{icon "lock"}}Secret store – who can unlock</h2>{{template "badge" (badge "role" "admin")}}</div>
<p class="small">People whose passkeys are enrolled in the gate's secret store. <b>Grant</b> gives the store to a person's waiting passkeys – check with them first that the enrolment is theirs; it asks for your own passkey. <b>Remove</b> takes the store away from a person and locks their access. Secrets themselves are entered on <a href="{{path "/settings/secrets"}}">Settings → Secrets</a>.</p>
{{if .VaultUnavailable}}<div class="alert alert-danger alert-banner" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>The secret store cannot be used</strong><p>{{.VaultUnavailable}}</p></div></div>{{end}}
{{if .VaultPeople}}<div class="table-wrap"><table><thead><tr><th scope="col">Person (oid)</th><th scope="col">Name last seen</th><th scope="col">Passkeys that unlock</th><th scope="col">Waiting for a grant</th><th scope="col"><span class="vh">Action</span></th></tr></thead><tbody>
{{range $i, $v := .VaultPeople}}<tr><td class="mono">{{$v.OID}}</td><td>{{$v.Name}}</td><td>{{$v.Granted}}</td><td>{{$v.Waiting}}</td>
<td>{{if $v.Waiting}}<form id="pk-grant-{{$i}}" class="form-row" method="post" action="{{path "/passkeys/vault/grant"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="oid" value="{{$v.OID}}"><input type="hidden" name="response" value=""><input type="hidden" name="prf" value="">
<button type="button" class="btn-primary btn-small" data-passkey-unlock data-form="pk-grant-{{$i}}" data-begin="{{path "/passkeys/vault/grant/begin"}}">{{icon "unlock"}}Grant</button><span class="status-line" data-status role="status" aria-live="polite"></span></form>{{end}}
<form id="vr-{{$i}}" method="post" action="{{path "/passkeys/vault/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="oid" value="{{$v.OID}}"><input type="hidden" name="passkey" value=""><input type="hidden" name="prf" value=""><input type="hidden" name="recovery" value=""><button type="button" class="btn-danger-outline btn-small"{{if $v.LastHolder}} data-confirm="{{$v.Name}} is the last holder of the secret store. Removing them leaves the recovery key as the only way to open it. Do you have the recovery key at hand?" data-confirm-field="recovery"{{end}} data-passkey-approve data-form="vr-{{$i}}" data-begin="{{path "/passkeys/vault/remove/begin"}}" data-field="passkey">{{icon "trash"}}Remove</button><span class="status-line" data-status role="status" aria-live="polite"></span></form></td></tr>{{end}}
</tbody></table></div>{{else if not .VaultUnavailable}}<p class="empty">{{icon "info"}}Nobody has enrolled a passkey for unlocking yet.{{if not .Vault.CanUnlock}} Nobody who can unlock is left to grant: the holder of the recovery key gives the store to a person offline, on a copy of <code>secrets.json</code> (<code>agent-gate recover</code>).{{end}}</p>{{end}}</section>{{end}}
{{scripts}}{{template "end"}}`)

// The recovery key of a new secret store (vault.go, showRecoveryKey): shown
// once, in the response of the enrolment that created the store.
var recoveryTmpl = parse("recovery", `{{template "start" .}}
<div class="page-head"><h1>Recovery key of the secret store</h1></div>
<section class="card" aria-labelledby="rk-h">
<div class="card-head"><h2 id="rk-h">{{icon "key"}}Store this offline now</h2></div>
<div class="alert alert-warning alert-banner" role="alert">{{icon "alert-triangle"}}<div class="alert-body"><strong>It is shown only once</strong><p>The gate does not keep this key and cannot show it again – not after a reload, not to anybody. Write it down or print it and keep it in a safe place, away from this computer and from the gate.</p></div></div>
<p>Your passkey created the gate's secret store and holds it. The recovery key opens the store without any passkey: it is the way back when every passkey that unlocks is lost (<code>agent-gate recover</code>, run offline on a copy of <code>secrets.json</code>). Whoever has it and a copy of that file can read every secret.</p>
<pre class="code">{{.Key}}</pre>
<dl class="facts"><dt>Store key fingerprint</dt><dd class="mono">{{.StoreKey}}</dd><dt>Recovery key fingerprint</dt><dd class="mono">{{.Recovery}}</dd></dl>
<form class="form-row" method="post" action="{{path "/passkeys/vault/recovery"}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<div class="field"><label><input type="checkbox" name="stored" value="yes" required> I have stored the recovery key offline</label></div>
<button class="btn-primary">{{icon "check"}}Done</button></form>
</section>
{{template "end"}}`)
