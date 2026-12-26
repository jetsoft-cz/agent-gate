package ui

import (
	"encoding/pem"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// The Secrets settings (administrators only): the records of the gate's
// store – never a secret – and the forms that add, replace, generate and
// remove them. A secret is sent once, in the body of a same-origin POST; the
// gate seals it at once and the change waits for the administrator's passkey
// (gate/secrets.go). No page ever shows a secret, and a form refused for a
// mistake comes back without it.

// secretForm bounds the body of a secret form (a PEM bundle or an armored
// OpenPGP key with the passphrase, with the form's encoding).
const secretForm = 4 * local.MaxSecretSize

func (s *Server) secretRoutes() []route {
	return []route{
		{"GET " + path("/settings/secrets"), s.withPage(s.secretsPage)},
		{"GET " + path("/settings/secrets/new"), s.withPage(s.secretNew)},
		{"POST " + path("/settings/secrets/prepare"), s.withSessionLimit(secretForm, s.secretPrepare)},
		{"POST " + path("/settings/secrets/remove"), s.withSession(s.secretRemove)},
		{"GET " + path("/settings/secrets/public"), s.withPage(s.secretPublic)},
		{"GET " + path("/settings/secrets/change/{id}"), s.withPage(s.secretChange)},
		{"POST " + path("/settings/secrets/change/{id}/begin"), s.withSession(s.secretChangeBegin)},
		{"POST " + path("/settings/secrets/change/{id}/apply"), s.withSession(s.secretChangeApply)},
		{"POST " + path("/settings/secrets/change/{id}/cancel"), s.withSession(s.secretChangeCancel)},
	}
}

const secretsSubnav = `<nav class="subnav" aria-label="Sections"><a href="{{path "/settings"}}#policy">{{icon "settings"}}Policy</a><a href="{{path "/settings"}}#targets">{{icon "server"}}Targets</a><a href="{{path "/settings"}}#permissions">{{icon "users"}}Permissions</a><a href="{{path "/settings/secrets"}}" aria-current="page">{{icon "key"}}Secrets</a><a href="{{path "/settings/runners"}}">{{icon "radio"}}Runners</a></nav>`

// secretBinding is the binding of a record as a definition list.
const secretBinding = `{{define "secretbinding"}}<dl class="facts">
<div><dt>Name</dt><dd class="mono">{{.Name}}</dd></div><div><dt>Kind</dt><dd>{{.Kind}}</dd></div>
{{if .Username}}<div><dt>Username</dt><dd class="mono">{{.Username}}</dd></div>{{end}}
{{if .URI}}<div><dt>URI</dt><dd class="mono">{{.URI}}</dd></div>{{end}}
{{if .ReadOnly}}<div><dt>Account</dt><dd>{{template "badge" (badgeText "info" "eye" "read-only")}}</dd></div>{{end}}
{{range .Pins}}<div class="full"><dt>Noted certificate (sha256)</dt><dd class="mono small">{{.}}</dd></div>{{end}}
{{if .Note}}<div class="full"><dt>Description</dt><dd>{{.Note}}</dd></div>{{end}}
{{if .PublicFingerprint}}<div class="full"><dt>Public key fingerprint</dt><dd class="mono small">{{.PublicFingerprint}}</dd></div>{{end}}
{{if not .CertExpires.IsZero}}<div><dt>Certificate expires</dt><dd>{{ts .CertExpires}}</dd></div>{{end}}
{{if .AddedBy}}<div><dt>Added</dt><dd>{{if not .AddedAt.IsZero}}{{ts .AddedAt}} {{end}}by {{.AddedBy}}</dd></div>{{end}}
</dl>{{end}}`

// publicHalf shows the public half of a generated key.
const publicHalf = `{{define "publichalf"}}{{if .Public}}{{if eq .Kind "ssh"}}<p class="sub">Public key – add this line to <code>~/.ssh/authorized_keys</code> of the user on the server</p>
<pre class="code wrap">{{.Public}}</pre>{{else}}<p class="sub">Certificate – upload it to the service principal (Entra → App registrations → Certificates &amp; secrets → Certificates)</p>
<pre class="code">{{.Public}}</pre>{{end}}{{end}}{{end}}`

var adminSecretsPage = parse("adminsecrets", `{{template "start" .}}
<div class="page-head"><h1>Settings</h1>`+secretsSubnav+`</div>
{{$v := .View}}
{{if $v.Problem}}<div class="alert alert-danger" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>The secret store cannot be read.</strong><p class="small">{{$v.Problem}}</p></div></div>{{end}}
<section class="settings-section" aria-labelledby="secrets">
<h2 id="secrets" class="section-h">{{icon "key"}}Secrets</h2>
{{if $v.NoStore}}<div class="alert alert-info">{{icon "info"}}<div class="alert-body"><p>The secret store does not exist yet. The first administrator creates it by
<a href="{{path "/passkeys"}}">enrolling a passkey</a>; then secrets are added here.</p></div></div>{{else}}
<p class="help">The credentials the gate uses for the targets, sealed in its own store. A secret is entered or generated here once and never shown again – not to you, not in the audit log.
Every addition, replacement and removal is confirmed with a passkey that holds the store, and audited (name, binding and fingerprints only).
The name, username, URI and description of a record are sealed with its secret: a record whose binding is changed in the file stops opening.</p>
{{if not $v.CanChange}}<div class="alert alert-warning">{{icon "key"}}<div class="alert-body"><p>Changing a secret needs a passkey that holds the secret store, and none of yours does.
Another administrator grants the store to your passkey on the <a href="{{path "/passkeys"}}">passkeys page</a>.</p></div></div>{{end}}
<p class="help small">{{icon "info"}}A record's binding is verified when it is opened. An unlock opens only the records its person needs, and an approval with a passkey opens a write key for one request: “Opened” says when this process last opened each record; “not opened since the start” means the binding shown is what the file says.{{if not $v.LastUnlock.IsZero}} Last unlock: {{ts $v.LastUnlock}}.{{end}}</p>
{{range $v.Records}}{{if .Broken}}<div class="alert alert-danger" role="alert">{{icon "alert-octagon"}}<div class="alert-body"><strong>Record <span class="mono">{{.Name}}</span> does not open – it is not used.</strong>
<p>{{.Broken}}</p><p>Its name, binding or secret was changed in the file outside the gate. Enter the secret again (replace) or remove the record.</p></div></div>{{end}}{{end}}

<section class="card" aria-labelledby="sec-records">
<div class="card-head"><h3 id="sec-records">{{icon "lock"}}In the store</h3><span class="form-row tight">
<a class="btn btn-small" href="{{path "/settings/secrets/new"}}?op=put">{{icon "plus"}}Add a secret</a>
<a class="btn btn-small" href="{{path "/settings/secrets/new"}}?op=generate-ssh">{{icon "terminal"}}Generate an SSH key</a>
<a class="btn btn-small" href="{{path "/settings/secrets/new"}}?op=generate-cert">{{icon "shield"}}Generate a certificate</a></span></div>
{{if $v.Records}}<div class="table-wrap"><table><thead><tr><th scope="col">Name</th><th scope="col">Binding</th><th scope="col">Added</th><th scope="col">Opened</th><th scope="col">Used by</th><th scope="col"><span class="vh">Actions</span></th></tr></thead><tbody>
{{range $v.Records}}<tr{{if .Broken}} class="row-danger"{{end}}><th scope="row"><span class="mono">{{.Name}}</span>{{if .Broken}} {{template "badge" (badgeText "danger" "alert-octagon" "does not open")}}{{end}}</th>
<td class="small">{{if .Username}}<span class="mono">{{.Username}}</span>{{if .URI}} @ {{end}}{{end}}{{if .URI}}<span class="mono">{{.URI}}</span>{{end}}
{{if .ReadOnly}} {{template "badge" (badgeText "info" "eye" "read-only")}}{{end}}{{if .Pins}} {{template "badge" (badgeText "info" "shield-check" "pinned")}}{{end}}
{{if .PublicFingerprint}}<span class="desc mono">{{.PublicFingerprint}}</span>{{end}}{{if not .CertExpires.IsZero}}<span class="desc">certificate expires {{ts .CertExpires}}</span>{{end}}
{{if .Note}}<span class="desc">{{.Note}}</span>{{end}}</td>
<td class="time">{{if not .AddedAt.IsZero}}{{ts .AddedAt}}{{end}}{{if .AddedBy}} by {{.AddedBy}}{{end}}</td>
<td class="time">{{if .Broken}}<span class="muted">does not open</span>{{else if .OpenedAt.IsZero}}<span class="muted">not opened since the start</span>{{else}}{{ts .OpenedAt}}{{end}}</td>
<td class="small">{{if .UsedBy}}{{range $i, $u := .UsedBy}}{{if $i}}, {{end}}{{$u}}{{end}}{{else}}<span class="muted">unused</span>{{end}}</td>
<td><span class="form-row tight">{{if .Public}}<a class="btn btn-small" href="{{path "/settings/secrets/public"}}?name={{.Name}}">{{icon "arrow-down"}}{{if eq .Kind "ssh"}}.pub{{else}}PEM{{end}}</a>{{if eq .Kind "key"}}<a class="btn btn-small" href="{{path "/settings/secrets/public"}}?name={{.Name}}&amp;format=cer">{{icon "arrow-down"}}CER</a>{{end}}{{end}}
{{if not .Passbolt}}<a class="btn btn-small" href="{{path "/settings/secrets/new"}}?op={{if eq .Name "passbolt:account"}}passbolt-key{{else}}put{{end}}&amp;name={{.Name}}">{{icon "pencil"}}Replace</a>
<form method="post" action="{{path "/settings/secrets/remove"}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="name" value="{{.Name}}">
<button class="btn-danger-outline btn-small"{{if .UsedBy}} disabled title="In use – change what uses it first"{{end}}>{{icon "trash"}}Remove<span class="vh"> {{.Name}}</span></button></form>{{end}}</span></td></tr>{{end}}
</tbody></table></div>{{else}}<p class="empty">{{icon "info"}}No secret yet. Import the policy first, then add the secrets its targets name.</p>{{end}}
</section>

{{if $v.PassboltConfigured}}<section class="card" aria-labelledby="sec-pb">
<div class="card-head"><h3 id="sec-pb">{{icon "cloud"}}Passbolt</h3>
<a class="btn btn-small" href="{{path "/settings/secrets/new"}}?op=passbolt-key">{{icon "key"}}{{if $v.PassboltKeyMissing}}Enter{{else}}Replace{{end}} the account key</a></div>
{{if $v.PassboltKeyMissing}}<div class="alert alert-warning">{{icon "alert-triangle"}}<div class="alert-body"><p>The Passbolt account key is not in the store: until it is entered, unlocking is possible only without Passbolt.</p></div></div>{{end}}
<p class="help">Records loaded from the Passbolt folder at the last unlock are read-only here: they are changed in Passbolt. A name may be in only one of the two sources – if both have it, the unlock is refused and names the record.</p>
{{if $v.Passbolt}}<div class="table-wrap"><table><thead><tr><th scope="col">Name</th><th scope="col">Binding</th><th scope="col">Used by</th></tr></thead><tbody>
{{range $v.Passbolt}}<tr><th scope="row"><span class="mono">{{.Name}}</span> {{template "badge" (badgeText "neutral" "cloud" "Passbolt")}}</th>
<td class="small">{{if .Username}}<span class="mono">{{.Username}}</span>{{if .URI}} @ {{end}}{{end}}{{if .URI}}<span class="mono">{{.URI}}</span>{{end}}{{if .ReadOnly}} {{template "badge" (badgeText "info" "eye" "read-only")}}{{end}}</td>
<td class="small">{{if .UsedBy}}{{range $i, $u := .UsedBy}}{{if $i}}, {{end}}{{$u}}{{end}}{{else}}<span class="muted">unused</span>{{end}}</td></tr>{{end}}
</tbody></table></div>{{else}}<p class="empty">{{icon "info"}}None loaded since the start (they are listed after the next unlock).</p>{{end}}
</section>{{end}}
{{end}}</section>
{{template "end"}}`)

type secretsData struct {
	header
	View *gate.SecretsView
}

func (s *Server) secretsPage(w http.ResponseWriter, r *http.Request, ss *session) {
	v, err := s.gate.Secrets(ss.p)
	switch {
	case isForbidden(err):
		adminOnly(w)
		return
	case err != nil:
		errorPage(w, statusOf(err), errMsg(err))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminSecretsPage.Execute(w, secretsData{header: s.header(ss, "Settings – Secrets", "settings"), View: v})
}

// ── the forms ───────────────────────────────────────────────────────────────

var adminSecretFormPage = parse("adminsecretform", `{{template "start" .}}{{$f := .Form}}
<div class="page-head"><h1>{{.Title}}</h1><a href="{{path "/settings/secrets"}}">{{icon "arrow-right"}}Back to secrets</a></div>
{{if .Error}}{{template "alert" (alert "danger" .Error)}}{{end}}
<div class="alert alert-info">{{icon "info"}}<div class="alert-body">
{{if eq $f.Op "generate-ssh"}}<p>The gate generates an Ed25519 key pair. The private key goes straight into the store and never leaves it; you get the public key
(<code>ssh-ed25519 AAAA… agent-gate:&lt;name&gt;</code>) to add to the server's <code>authorized_keys</code>. The public key stays visible in the list.</p>
{{else if eq $f.Op "generate-cert"}}<p>The gate generates an RSA key and a self-signed certificate, valid for the time you choose (1 year by default), for an Entra service principal (client credentials).
The key stays in the store; you get the certificate (PEM or CER) to upload to the app registration. The gate warns before it expires.</p>
<p>A GitHub App's key cannot be generated: GitHub creates it. Paste the downloaded <code>.pem</code> with <a href="{{path "/settings/secrets/new"}}?op=put">Add a secret</a> (<code>key:&lt;name&gt;</code>).</p>
{{else if eq $f.Op "passbolt-key"}}<p>The OpenPGP private key of the gate's Passbolt account (armored, as Passbolt's recovery kit gives it) and its passphrase.
The gate checks that the passphrase opens the key, then seals both in the store as <code>passbolt:account</code>.</p>
{{else}}<p>The secret is sent once, sealed in the store at once, and never shown again. Name it <code>kind:name</code>: <code>ssh:</code> an OpenSSH private key without passphrase,
<code>ssh-password:</code> the password of an ssh account, for devices that take no key (<code>auth = "password"</code> in the target; a key is safer),
<code>token:</code> a token, header value or password (by the target's <code>auth</code>), <code>key:</code> a PEM private key – a GitHub App's key, or a service principal's key with its certificate.</p>
<p>A GitHub App's key is always pasted here (GitHub generates it). An SSH key or a service principal's certificate can instead be generated in the gate.</p>{{end}}
<p>You review the change and confirm it with your passkey on the next page.</p></div></div>
<section class="card" aria-label="Record">
<form method="post" action="{{path "/settings/secrets/prepare"}}" autocomplete="off"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="op" value="{{$f.Op}}">
{{if ne $f.Op "passbolt-key"}}
{{if .Replace}}<input type="hidden" name="replace" value="1"><input type="hidden" name="name" value="{{$f.Name}}"><p>Replaces <span class="mono">{{$f.Name}}</span> – the binding below and the secret together.</p>{{else}}
<div class="field"><label for="s-name">Name</label><input id="s-name" name="name" value="{{$f.Name}}" size="40" maxlength="72" required autocomplete="off" spellcheck="false" placeholder="{{.NameHint}}">
<p class="help">{{.NameHint}} – the name the targets' <code>credential</code> uses, with its kind.</p></div>{{end}}
<div class="field"><label for="s-user">Username</label><input id="s-user" name="username" value="{{$f.Username}}" size="40" maxlength="256" autocomplete="off" spellcheck="false"></div>
<div class="field"><label for="s-uri">URI</label><input id="s-uri" name="uri" value="{{$f.URI}}" size="60" maxlength="1024" autocomplete="off" spellcheck="false">
<p class="help">Where the credential belongs (shown to approvers). A target refuses a record whose URI does not match its host, when it has one.</p></div>
<div class="field"><label for="s-desc">Description</label><textarea id="s-desc" name="description" rows="3" maxlength="1024" autocomplete="off">{{$f.Description}}</textarea></div>
<div class="field"><input id="s-ro" type="checkbox" name="read_only" value="1"{{if $f.ReadOnly}} checked{{end}}> <label for="s-ro">Read-only account</label><p class="help">A label for people (this page, the audit). The gate does not check it: what a target reads or writes is set in its definition.</p></div>
{{if ne $f.Op "generate-ssh"}}<div class="field"><label for="s-pin">TLS certificate (sha256, optional)</label><input id="s-pin" name="pin" value="{{$f.Pin}}" size="72" maxlength="100" autocomplete="off" spellcheck="false">
<p class="help">A note of the certificate a device with a self-signed certificate presents: its SHA-256, hex (colons allowed). The certificate is checked by the target's <code>tls_fingerprint</code>, not by this field.</p></div>{{end}}
{{if eq $f.Op "generate-cert"}}<div class="field"><label for="s-years">Validity</label><select id="s-years" name="cert_years">{{range .CertYears}}<option value="{{.}}"{{if eq . $.Years}} selected{{end}}>{{.}} year{{if ne . 1}}s{{end}}</option>{{end}}</select>
<p class="help">How long the certificate is valid. A longer validity keeps a leaked key usable longer; an Entra app-management policy may refuse a long-lived credential.</p></div>{{end}}
{{if eq $f.Op "put"}}<div class="field"><label for="s-secret">Secret</label><textarea id="s-secret" name="secret" class="code-input" rows="8" required autocomplete="off" autocapitalize="off" spellcheck="false" data-lpignore="true"></textarea>
<p class="help">Never pre-filled and never shown again. For a key, paste the whole PEM. An <code>ssh-password:</code> has at least 8 characters and is taken with its blanks.</p></div>{{end}}
{{else}}
<div class="field"><label for="s-key">Armored private key</label><textarea id="s-key" name="secret" class="code-input" rows="10" required autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="-----BEGIN PGP PRIVATE KEY BLOCK-----"></textarea></div>
<div class="field"><label for="s-pass">Passphrase</label><input id="s-pass" type="password" name="passphrase" required autocomplete="new-password" size="40"></div>
{{end}}
<div class="form-row"><button class="btn-primary">{{icon "arrow-right"}}{{if eq $f.Op "generate-ssh"}}Generate and review{{else if eq $f.Op "generate-cert"}}Generate and review{{else}}Review{{end}}</button></div>
</form></section>
{{template "end"}}`)

type secretFormData struct {
	header
	Title    string
	Form     gate.SecretForm // never with Secret or Passphrase
	Replace  bool
	NameHint string
	Error    string
}

// CertYears are the validities offered for a generated certificate.
func (d secretFormData) CertYears() []int { return gate.CertYears }

// Years is the validity selected in the form.
func (d secretFormData) Years() int {
	if d.Form.CertYears == 0 {
		return gate.DefaultCertYears
	}
	return d.Form.CertYears
}

func secretFormTitle(op string, replace bool) (title, hint string) {
	switch op {
	case gate.SecretGenerateSSH:
		return "Generate an SSH key", "ssh:<name>"
	case gate.SecretGenerateCert:
		return "Generate a service principal certificate", "key:<name>"
	case gate.SecretPassbolt:
		return "Passbolt account key", ""
	}
	if replace {
		return "Replace a secret", "kind:name"
	}
	return "Add a secret", "kind:name"
}

func (s *Server) secretFormPage(w http.ResponseWriter, ss *session, status int, d secretFormData) {
	d.Form.Secret, d.Form.Passphrase = nil, nil
	d.Title, d.NameHint = secretFormTitle(d.Form.Op, d.Replace)
	d.header = s.header(ss, "Settings – "+d.Title, "settings")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	adminSecretFormPage.Execute(w, d)
}

func validSecretOp(op string) bool {
	switch op {
	case gate.SecretPut, gate.SecretGenerateSSH, gate.SecretGenerateCert, gate.SecretPassbolt:
		return true
	}
	return false
}

// secretNew is the empty form; for a replacement, with the record's binding
// (never its secret).
func (s *Server) secretNew(w http.ResponseWriter, r *http.Request, ss *session) {
	v, err := s.gate.Secrets(ss.p)
	if err != nil {
		if isForbidden(err) {
			adminOnly(w)
		} else {
			errorPage(w, statusOf(err), errMsg(err))
		}
		return
	}
	op := r.URL.Query().Get("op")
	if !validSecretOp(op) {
		errorPage(w, http.StatusNotFound, "no such form")
		return
	}
	d := secretFormData{Form: gate.SecretForm{Op: op}}
	if name := r.URL.Query().Get("name"); name != "" && op == gate.SecretPut {
		rec := v.Record(name)
		if rec == nil || rec.Passbolt {
			errorPage(w, http.StatusNotFound, "no such record in the store")
			return
		}
		d.Replace = true
		d.Form.Name, d.Form.Username, d.Form.URI, d.Form.Description, d.Form.ReadOnly = rec.Name, rec.Username, rec.URI, rec.Note, rec.ReadOnly
		if len(rec.Pins) > 0 {
			d.Form.Pin = rec.Pins[0]
		}
		if rec.Kind == string(vault.KindSSH) && rec.Public != "" {
			d.Form.Op = gate.SecretGenerateSSH // a generated key is replaced by a new one
		} else if rec.Kind == string(vault.KindKey) && rec.Public != "" {
			d.Form.Op = gate.SecretGenerateCert
		}
	}
	s.secretFormPage(w, ss, http.StatusOK, d)
}

// takeSecret reads a form field into a fresh slice and drops it from the
// parsed form (the parser's own copy is an immutable string the runtime
// frees; it is not kept beyond this request).
func takeSecret(r *http.Request, field string) []byte {
	v := r.PostFormValue(field)
	delete(r.PostForm, field)
	delete(r.Form, field)
	if v == "" {
		return nil
	}
	return []byte(v)
}

func (s *Server) secretPrepare(w http.ResponseWriter, r *http.Request, ss *session) {
	f := gate.SecretForm{
		Op: r.PostFormValue("op"), Name: strings.TrimSpace(r.PostFormValue("name")),
		Username: r.PostFormValue("username"), URI: r.PostFormValue("uri"), Description: r.PostFormValue("description"),
		ReadOnly: r.PostFormValue("read_only") == "1", Pin: r.PostFormValue("pin"),
	}
	if v := r.PostFormValue("cert_years"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			f.CertYears = n
		} else {
			f.CertYears = -1 // refused by the gate
		}
	}
	f.Secret, f.Passphrase = takeSecret(r, "secret"), takeSecret(r, "passphrase")
	replace := r.PostFormValue("replace") == "1"
	c, err := s.gate.PrepareSecret(r.Context(), ss.p, f) // wipes f.Secret and f.Passphrase
	if err == nil {
		http.Redirect(w, r, path("/settings/secrets/change/"+c.ID), http.StatusSeeOther)
		return
	}
	if isForbidden(err) {
		adminOnly(w)
		return
	}
	if !validSecretOp(f.Op) {
		errorPage(w, http.StatusBadRequest, errMsg(err))
		return
	}
	// refilled bounded and without the secret; the template escapes it
	f.Name, f.Username, f.URI, f.Pin = gate.Clip(f.Name), gate.Clip(f.Username), gate.Clip(f.URI), gate.Clip(f.Pin)
	if len(f.Description) > 2048 {
		f.Description = f.Description[:2048]
	}
	s.secretFormPage(w, ss, statusOf(err), secretFormData{Form: f, Replace: replace, Error: "Nothing was changed: " + errMsg(err)})
}

func (s *Server) secretRemove(w http.ResponseWriter, r *http.Request, ss *session) {
	c, err := s.gate.PrepareSecretRemove(r.Context(), ss.p, r.PostFormValue("name"))
	switch {
	case err == nil:
		http.Redirect(w, r, path("/settings/secrets/change/"+c.ID), http.StatusSeeOther)
	case isForbidden(err):
		adminOnly(w)
	default:
		s.setFlash(ss, toneDanger, "Nothing was changed: "+errMsg(err))
		http.Redirect(w, r, path("/settings/secrets"), http.StatusSeeOther)
	}
}

// secretPublic downloads the public half of a record: an authorized_keys
// line (.pub), a certificate as PEM (.crt) or DER (format=cer).
func (s *Server) secretPublic(w http.ResponseWriter, r *http.Request, ss *session) {
	name := r.URL.Query().Get("name")
	pub, err := s.gate.SecretPublic(ss.p, name)
	switch {
	case isForbidden(err):
		adminOnly(w)
		return
	case err != nil || pub == "":
		errorPage(w, http.StatusNotFound, "this record has no public half")
		return
	}
	_, short, _ := strings.Cut(name, ":")
	file := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			return c
		}
		return '_'
	}, short)
	body, ext, ctype := pub, ".pub", "text/plain; charset=utf-8"
	if strings.HasPrefix(name, string(vault.KindKey)+":") {
		ext, ctype = ".crt", "application/x-pem-file"
		if r.URL.Query().Get("format") == "cer" {
			b, _ := pem.Decode([]byte(pub))
			if b == nil {
				errorPage(w, http.StatusNotFound, "this record has no certificate")
				return
			}
			body, ext, ctype = string(b.Bytes), ".cer", "application/pkix-cert"
		}
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="agent-gate-`+file+ext+`"`)
	io.WriteString(w, body)
}

// ── the confirmation ────────────────────────────────────────────────────────

var adminSecretChangePage = parse("adminsecretchange", `{{template "start" .}}{{$c := .Change}}
<div class="page-head"><h1>Confirm: {{.What}}</h1><a href="{{path "/settings/secrets"}}">{{icon "arrow-right"}}Back to secrets</a></div>
<section class="card" aria-label="The change">
<div class="card-head"><h2>{{icon "key"}}<span class="mono">{{$c.Name}}</span></h2>{{if eq $c.Op "remove"}}{{template "badge" (badgeText "danger" "trash" "remove")}}{{else if $c.Replaces}}{{template "badge" (badgeText "warning" "pencil" "replace")}}{{else}}{{template "badge" (badgeText "info" "plus" "add")}}{{end}}</div>
{{if eq $c.Op "remove"}}<p>The record is removed from the store. Nothing uses it now; it cannot be brought back – only entered again.</p>
{{else if $c.Replaces}}<p>The record is replaced – secret and binding – for everybody at the next unlock; activations already open keep the old one until they end.</p>
{{else}}<p>The record is added to the store and used from the next unlock.</p>{{end}}
{{if $c.OpenPGP}}<dl class="facts"><div class="full"><dt>OpenPGP key fingerprint</dt><dd class="mono">{{$c.OpenPGP}}</dd></div></dl>{{end}}
{{template "secretbinding" $c.Record}}
{{if ne $c.Op "remove"}}{{template "publichalf" $c.Record}}{{end}}
<p class="help">The secret itself is already sealed to the store; it is not shown and not kept anywhere else. The change expires {{ts $c.Expires}}.</p>
<dl class="facts"><div class="full"><dt>Change hash (sha256)</dt><dd class="mono">{{$c.Hash}}</dd></div></dl>
<div class="actions">
<form class="act act-reject" method="post" action="{{path "/settings/secrets/change/"}}{{$c.ID}}/cancel"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-danger-outline btn-act">{{icon "x"}}Cancel</button></form>
{{if .CanChange}}<form id="sc-{{$c.ID}}" class="act act-approve" method="post" action="{{path "/settings/secrets/change/"}}{{$c.ID}}/apply"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="hash" value="{{$c.Hash}}"><input type="hidden" name="passkey" value=""><input type="hidden" name="prf" value="">
<button type="button" class="btn-approve btn-act" data-passkey-approve data-form="sc-{{$c.ID}}" data-begin="{{path "/settings/secrets/change/"}}{{$c.ID}}/begin" data-field="passkey">{{icon "key"}}Confirm with passkey</button>
<span class="status-line" data-status role="status" aria-live="polite"></span>
<noscript><span class="status-line">Confirming needs your passkey, and that needs JavaScript – enable it for this page.</span></noscript></form>
{{else}}<div class="alert alert-warning">{{icon "key"}}<div class="alert-body"><p>A change of a secret is confirmed with a passkey that holds the secret store, and none of yours does.
Another administrator grants the store to your passkey on the <a href="{{path "/passkeys"}}">passkeys page</a>.</p></div></div>{{end}}
</div></section>
{{scripts}}{{template "end"}}`+secretBinding+publicHalf)

type secretChangeData struct {
	header
	Change    *gate.SecretChange
	What      string
	CanChange bool
}

func secretWhat(c *gate.SecretChange) string {
	switch {
	case c.Op == gate.SecretRemove:
		return "remove a secret"
	case c.Op == gate.SecretPassbolt:
		return "the Passbolt account key"
	case c.Op == gate.SecretGenerateSSH:
		return "a generated SSH key"
	case c.Op == gate.SecretGenerateCert:
		return "a generated certificate"
	case c.Replaces:
		return "replace a secret"
	}
	return "add a secret"
}

func (s *Server) secretChange(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		errorPage(w, http.StatusNotFound, "no such change")
		return
	}
	c, err := s.gate.SecretChangeGet(ss.p, id)
	switch {
	case isForbidden(err):
		adminOnly(w)
		return
	case err != nil:
		errorPage(w, http.StatusNotFound, "no such change (it may have expired – prepare it again)")
		return
	}
	d := secretChangeData{header: s.header(ss, "Confirm a change of a secret", "settings"), Change: c, What: secretWhat(c)}
	if v, err := s.gate.Secrets(ss.p); err == nil {
		d.CanChange = v.CanChange
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	adminSecretChangePage.Execute(w, d)
}

func (s *Server) secretChangeBegin(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	if !idPattern.MatchString(id) {
		jsonError(w, http.StatusNotFound, "no such change")
		return
	}
	options, pending, err := s.gate.BeginSecretChange(r.Context(), ss.p, id)
	if err != nil {
		jsonError(w, http.StatusForbidden, errMsg(err))
		return
	}
	s.mu.Lock()
	ss.approval = &ceremony{requestID: "secret:" + id, pending: pending} // replaces any earlier one
	s.mu.Unlock()
	jsonOptions(w, options)
}

func (s *Server) secretChangeApply(w http.ResponseWriter, r *http.Request, ss *session) {
	id := r.PathValue("id")
	c := s.takeApproval(ss) // one use, whatever happens next
	if !idPattern.MatchString(id) {
		errorPage(w, http.StatusNotFound, "no such change")
		return
	}
	proof := &gate.PasskeyProof{Response: []byte(r.PostFormValue("passkey")), PRF: r.PostFormValue("prf")}
	if c != nil && c.requestID == "secret:"+id {
		proof.Pending = c.pending
	}
	if len(proof.Response) == 0 {
		proof = nil
	}
	done, err := s.gate.ApplySecretChange(r.Context(), ss.p, id, r.PostFormValue("hash"), proof)
	switch {
	case err != nil:
		s.setFlash(ss, toneDanger, "the secret was not changed: "+errMsg(err))
	case done.Op == gate.SecretRemove:
		s.setFlash(ss, toneSuccess, done.Name+" was removed from the store")
	case done.Op == gate.SecretGenerateSSH:
		s.setFlash(ss, toneSuccess, done.Name+" is in the store – add its public key (in the list below) to the server's authorized_keys")
	case done.Op == gate.SecretGenerateCert:
		s.setFlash(ss, toneSuccess, done.Name+" is in the store – upload its certificate (in the list below) to the service principal")
	default:
		s.setFlash(ss, toneSuccess, done.Name+" is in the store; it is used from the next unlock")
	}
	http.Redirect(w, r, path("/settings/secrets"), http.StatusSeeOther)
}

func (s *Server) secretChangeCancel(w http.ResponseWriter, r *http.Request, ss *session) {
	s.gate.CancelSecretChange(ss.p, r.PathValue("id"))
	s.setFlash(ss, toneInfo, "the change was cancelled – nothing was changed")
	http.Redirect(w, r, path("/settings/secrets"), http.StatusSeeOther)
}
