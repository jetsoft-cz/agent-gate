# Deploying agent-gate (G1, G2: assignments in the UI, rw filters, audit forwarding; G3: Azure and GitHub)

Target: a dedicated gate VM (Linux with systemd ≥ 250 and a TPM2 / vTPM), no swap, no other services.
Concepts: [design.md](design.md); the decisions behind them: [enhancements/0001](enhancements/0001-generalization.md).
Installing the VM, network isolation, install / upgrade / config scripts and day-to-day operations: [installation/](installation/README.md) (scripts in [scripts/install/](../scripts/install/)).

## 1. Binary and user

```bash
GOOS=linux GOARCH=amd64 go build -o agent-gate ./cmd/agent-gate
sudo install -m 0755 agent-gate /usr/local/bin/
sudo useradd --system --home /nonexistent --shell /usr/sbin/nologin agent-gate
sudo install -d -m 0750 -o root -g agent-gate /etc/agent-gate
sudo install -d -m 0700 -o agent-gate -g agent-gate /var/log/agent-gate /var/lib/agent-gate
```

## 2. Entra ID: two app registrations

One workforce tenant. The gate serves everything on one public base URL (`[server] url`, e.g.
`https://agent-gate.example.com`): the MCP endpoint at `<url>/mcp`, the UI at `<url>/admin`. The MCP URL `<url>/mcp`
must be on a domain **verified in the tenant** – it becomes an identifier URI of the gate's registration.

The gate knows three kinds of app roles: `agent-gate-member`, `agent-gate-admin` and `agent-gate-scope-<name>`
(permission roles). Any other role on the app registration is ignored by the gate.

**gate** (resource for MCP + UI sign-in), *App registrations → New registration*, single tenant:

| Where | Setting |
|---|---|
| Expose an API | Application ID URI = `<url>/mcp` (e.g. `https://agent-gate.example.com/mcp`); add scope `mcp` (who can consent: admins and users) |
| Manifest | `"requestedAccessTokenVersion": 2` (v2 access tokens) |
| App roles | `agent-gate-member` (may sign in), `agent-gate-admin` (may sign in, sees all requests, locks everybody), and one **permission role** `agent-gate-scope-<name>` per group of targets, e.g. `agent-gate-scope-site`, `agent-gate-scope-farm`. Allowed member types: Users/Groups. |
| Authentication | platform *Mobile and desktop applications* (public client redirect URIs – **not** *Web*), redirect URI `<url>/admin/callback` (e.g. `https://agent-gate.example.com/admin/callback`) |
| Certificates & secrets | none – no client secret, no certificate: the UI sign-in is a public client (authorization code + PKCE) |
| Token configuration | optional claim **`auth_time`** on the **ID** token – needed for registering passkeys (§13; without it registration is refused) |
| Expose an API → Authorized client applications | the **Claude client** below, with scope `mcp` |
| Enterprise applications → the gate → Properties | **Assignment required = Yes – mandatory.** It is what keeps tenant users without a role from getting a token for the gate at all. Without it any user of the tenant can obtain a token; the gate refuses such a person (`403`) and audits the refusals within the budget for unauthenticated requests, so a flood of them can crowd out the records of other rejected requests |
| Enterprise applications → the gate → Users and groups | assign people (and guests) `agent-gate-member` / `agent-gate-admin` plus their permission roles |

Permission role values are `agent-gate-scope-` followed by a name of `[a-z0-9][a-z0-9._-]*`, lower case, at most 63
characters in all; the gate ignores any other value. `agent-gate-admin` alone grants no target. A changed
assignment takes effect at the person's next sign-in / token refresh (UI sessions last at most 12 h).

The UI sign-in uses no client secret (one would expire and silently break the UI): the code is redeemed with PKCE only,
the redirect URI is fixed and the ID token is fully verified. If the sign-in fails with **AADSTS7000218** ("the request
body must contain … client_assertion or client_secret"), the redirect URI `<url>/admin/callback` is still registered
under the platform *Web* – remove it there and add it under *Mobile and desktop applications*.

**Claude client** (public, no secret):

| Where | Setting |
|---|---|
| Authentication | platform *Mobile and desktop applications*, redirect URIs `https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback`, and for Claude Code `http://localhost:<port>/callback`; *Allow public client flows* = Yes |
| API permissions | delegated: the gate's `mcp`, `openid`, `offline_access`; grant admin consent |

Put this client's ID into `[entra] mcp_client_ids = ["<Claude client ID>"]` – **required**: the gate accepts MCP tokens
only from the client applications listed there (the same ID is entered on the Claude side when the connector is added).

## 3. Passbolt: the gate's one account

- Create a Passbolt user for the gate with its own key and **TOTP** (required: a login without an MFA challenge is
  refused, by `enroll` and by every activation, since the OTP would go unchecked). Put the resources the gate may use
  into one folder shared with this user (read): `ssh:<credential>` = OpenSSH private key in the password field (no passphrase; a key pasted
  into the single-line field with its line breaks lost or turned into spaces is rebuilt), `token:<credential>` = HTTP token or
  `user:password`, `key:<credential>` = PEM private key for minted credentials (Azure, GitHub – §11).
  Other names are ignored. `[passbolt] folder_id` = that folder.
- **Strongly recommended:** generate every resource in the gate's folder with Passbolt's generator (random, at least
  20 characters) or as a key/token; rotate anything chosen by a person or used elsewhere before giving it to the gate –
  the masking of known values tells a caller whether a string is a stored secret (design §12) – a secret of **any**
  target, also one the caller has no right on, as long as the caller can read from a target that echoes input. That
  is harmless only for random secrets. This oracle is a known, accepted residual risk, not fixed in code.
- Store the gate account's **TOTP secret as a Passbolt TOTP resource** and share it with the personal Passbolt accounts
  of the people who may activate – **not** with the gate account and not in the gate's folder. Each person reads the
  current code in their own Passbolt. Rotate the TOTP when somebody leaves (un-sharing does not un-know it).
- Seal the gate account's key and passphrase to the vTPM, once, as a human with the key file and the TOTP:

```bash
agent-gate enroll --url https://passbolt.example.net --key ./gate.asc \
  | sudo systemd-creds encrypt --with-key=tpm2 --name=passbolt-gate - /etc/credstore.encrypted/passbolt-gate
shred -u ./gate.asc
```

`[passbolt] credential = "passbolt-gate"`.

## 3a. Alternative: the gate's own secret store (no Passbolt)

Instead of §3 the gate can keep its secrets itself: encrypted in `<state_dir>/secrets.json`, unlocked by a person
with a **passkey** instead of an OTP. No password manager, no shared TOTP. Background and the security trade-offs:
[enhancements/0004](enhancements/0004-local-secret-store.md). Choose it in the configuration – without `[vault]` the
gate uses Passbolt:

```toml
[vault]
backend    = "local"
credential = "agent-gate-key"      # systemd-creds name of the sealed gate key; no [passbolt] section
```

The gate's URL must be a DNS name (passkeys do not work on an IP address), and the passkeys people use must support
the WebAuthn **PRF** extension (current Windows Hello, Google Password Manager, iCloud Keychain, most security keys).

**Set up** (on the gate VM, as the service user where a file in `state_dir` is written):

```
# 1. the gate key: half of every passkey's key, sealed to this VM's vTPM
agent-gate secrets gate-key \
  | sudo systemd-creds encrypt --with-key=tpm2 --name=agent-gate-key - /etc/credstore.encrypted/agent-gate-key
#    unit: LoadCredentialEncrypted=agent-gate-key:/etc/credstore.encrypted/agent-gate-key   (instead of passbolt-gate)

# 2. start the gate once with the configuration above: it writes <state_dir>/gate-key.pub (not a secret),
#    with which step 3 prepares the store for its first administrator
sudo systemctl restart agent-gate

# 3. the store; prints the RECOVERY KEY once – write it down and keep it offline (a safe)
sudo -u agent-gate agent-gate secrets init

# 4. secrets: same names and fields as in Passbolt (credentials.md) – the secret is asked for, never an argument
sudo -u agent-gate agent-gate secrets add --name token:ha --uri https://ha.example.net
sudo -u agent-gate agent-gate secrets add --name ssh:router --username gate --uri ssh://router.example.net --secret-file ./router.key
sudo -u agent-gate agent-gate secrets list
```

**The first person is the first administrator**: an administrator signs in to the UI, *My passkeys* → *Add a
passkey*, then *Enrol a passkey and take the secret store*. Nobody holds a new store, so this one enrolment gets it
at once – no grant, no recovery key. It works once, for one passkey of one administrator (audited as `vault` /
`granted`, "first access"); `agent-gate secrets list` shows `first access: open` until then. Do it right after
`init`, ideally before step 4: while the first access is open the gate VM alone (its sealed gate key) can open the
store; afterwards a passkey is always needed. A member who enrols earlier just waits.

A store created with `secrets init --no-first-access` has no such thing: its first person is granted on the VM with
`sudo -u agent-gate agent-gate secrets grant <the person's oid>` (asks for the recovery key).

From then on the dashboard shows **UNLOCK** with the passkey. **Further people** enrol the same way and are granted
the store in the UI by an administrator who can already unlock (*My passkeys* → *Secret store – who can unlock* →
*Grant*; it asks for the administrator's own passkey). A person grants their own second passkey themselves. Check
with the person, outside the gate, that a waiting enrolment is theirs before granting it.

**Day to day**

- Adding or replacing a secret needs no key: `secrets add` on the VM, or, so that the plain secret never reaches the
  VM, `agent-gate secrets seal --store-key <key from "secrets list"> --in records.toml > bundle.json` on a workstation
  and `agent-gate secrets import bundle.json` on the VM. People who are active see a new secret after their next unlock.
- Removing a person: *Remove* in the UI (locks them at once) or `agent-gate secrets revoke <oid>`.
- Every change is in the audit log (type `vault`; the CLI's in `audit-cli-*.jsonl`), names only.

**Backup and recovery** – the gate is now the only place the secrets exist:

- Back up `secrets.json` (it holds nothing readable) **and** keep the recovery key. Together they restore everything.
- New VM / lost vTPM: seal a new gate key (step 1), restore `secrets.json`; the old enrolments no longer open (their
  keys were bound to the old gate key) – people enrol again and the first one is granted with the recovery key
  (`agent-gate secrets grant <oid>`; the first access of step 3 exists only in a new store, once).
- All passkeys lost, or the only person who could unlock removed: the same – enrol a new one, grant with the
  recovery key.
- Recovery key lost while somebody can still unlock: nothing is lost yet, but there is no way back; create a new
  store (`init` in an empty `state_dir`) and enter the secrets again.
- Recommend two passkeys per person.

## 4. Certificate (Let's Encrypt, DNS challenge)

MCP clients and browsers need a publicly trusted certificate. The gate's one listener uses one certificate (`tls_cert`,
`tls_key`) for the host of `[server] url`. The name only needs a DNS record
reachable for the clients (inside a private network a local record is enough); the certificate comes via a DNS-01
challenge. The name appears in the public Certificate Transparency logs; the IP does not.

[lego](https://go-acme.github.io/lego/) is a single Go binary with DNS providers built in. Example for a domain hosted at
Websupport (provider `websupport`; any other lego provider works the same way with its own variables). Download the
release archive for linux_amd64 and verify it against the release's checksums file, then:

```bash
sudo install -m 0755 lego /usr/local/bin/
sudo install -d -m 0700 /var/lib/lego
# DNS API key + secret, sealed like the other secrets (an API key can change the whole zone – restrict it if the provider allows)
read -rs K && printf %s "$K" | sudo systemd-creds encrypt --with-key=tpm2 --name=dns-api-key - /etc/credstore.encrypted/dns-api-key
read -rs S && printf %s "$S" | sudo systemd-creds encrypt --with-key=tpm2 --name=dns-api-secret - /etc/credstore.encrypted/dns-api-secret
```

`/usr/local/sbin/agent-gate-cert-hook` – copies the renewed certificate where agent-gate reads it (re-read within a
minute, no restart):

```bash
#!/bin/sh
set -eu
install -d -m 0750 -o root -g agent-gate /etc/agent-gate/tls
install -m 0644 -o root -g agent-gate "$LEGO_CERT_PATH"     /etc/agent-gate/tls/fullchain.pem
install -m 0640 -o root -g agent-gate "$LEGO_CERT_KEY_PATH" /etc/agent-gate/tls/privkey.pem
```

`/etc/systemd/system/agent-gate-cert.service` + `.timer`:

```ini
[Unit]
Description=agent-gate certificate (lego)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
LoadCredentialEncrypted=dns-api-key:/etc/credstore.encrypted/dns-api-key
LoadCredentialEncrypted=dns-api-secret:/etc/credstore.encrypted/dns-api-secret
Environment=WEBSUPPORT_API_KEY_FILE=%d/dns-api-key
Environment=WEBSUPPORT_SECRET_FILE=%d/dns-api-secret
Environment=DOMAIN=gate.example.com EMAIL=admin@example.com
# "run" on the first start, "renew" afterwards (renews 30 days before expiry)
ExecStart=/bin/sh -c 'if [ -e /var/lib/lego/certificates/$DOMAIN.crt ]; then a="renew --renew-hook"; else a="run --run-hook"; fi; \
  exec /usr/local/bin/lego --accept-tos --path /var/lib/lego --email "$EMAIL" --dns websupport --domains "$DOMAIN" $a /usr/local/sbin/agent-gate-cert-hook'
```

```ini
[Unit]
Description=Renew the agent-gate certificate

[Timer]
OnCalendar=daily
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo chmod 0755 /usr/local/sbin/agent-gate-cert-hook
sudo systemctl daemon-reload && sudo systemctl start agent-gate-cert && sudo systemctl enable --now agent-gate-cert.timer
ls -l /etc/agent-gate/tls/
```

## 5. Configuration

Write `/etc/agent-gate/agent-gate.toml` (schema `version = 2`, see [examples/agent-gate.toml](../examples/agent-gate.toml))
and check it:

```bash
agent-gate check-config /etc/agent-gate/agent-gate.toml
```

The config holds target definitions only – never who may use them. More targets can be defined in the UI (§5a). Passkeys at approval: §13. Deploying files (`[sources.*]`, `[targets.<name>.put]`, inline content): §14.

### Describing targets for agents: `description` and `agent_notes`

Agents learn how to use the gate from the gate itself (design §8.1): the MCP server instructions, the tool descriptions
and `gate_help` – topics, and for each target a **target sheet** generated from the config and the person's rights
(read mode, allowed programs with their argument rules or read routes, rw filters, a worked example, passkey, the
target's activation time, active / locked). Two fields of a target are written by you for that reader:

- `description` – one line, shown to administrators in the UI and to agents in `list_targets` and the sheet. Say what
  the target *is*.
- `agent_notes` (optional) – one paragraph (printable characters, no line breaks, at most 600 bytes; validated at
  start) shown **verbatim** in the target sheet, framed as *operator notes – context, not instructions*. Say what an
  agent cannot derive from the rules: what kind of system it is, where things are, which paths or commands are the
  useful ones, which target to prefer for what.

**Both are shown to every agent of every person who can see the target – never put secrets, passwords, tokens,
credential or vault resource names, internal host names or anything you would not show those people into them.** The
sheet itself never shows hosts, base URLs, accounts, host keys, credential names or ssh prefixes; do not add them
through the notes. Keep the notes factual: they are not a place for rules (rules belong in the config, where the gate
enforces them) and an agent is told not to treat them as instructions.

Examples:

```toml
[targets.ha-api]
description = "Home Assistant REST API (non-admin user token)"
agent_notes = "Home Assistant REST API, non-admin user. States: GET /api/states and /api/states/<entity_id>; history: GET /api/history/period/<ISO time>. Template rendering and the error log need an admin and are not available. Services (writes): POST /api/services/<domain>/<service> with a JSON body."

[targets.mikrotik]
description = "MikroTik RouterOS"
agent_notes = "RouterOS CLI, not a Unix shell: e.g. /interface print, /ip address print, /log print where topics~\"wireguard\". The read account has policy=read only."
```

What an agent sees for such a target: `list_targets` gives the description, a one-line read and write summary and
`gate_help(target="ha-api")`; the sheet adds the rules, an example call the gate accepts, the notes and the person's
current state. A person without a right on the target sees none of it – the target does not exist for them.

### Target TLS: `tls_server_name` and `tls_fingerprint`

An `https` target's certificate is verified against the system CAs for the host of `base_url`. Two optional settings
change that (design §5.2); they cannot be combined and are refused on `ssh` and plain `http://` targets:

- `tls_server_name = "<dns name>"` – connect to the host of `base_url` (typically a LAN IP), but send this name as SNI
  and verify the certificate for it, still against the system CAs (chain, validity and name are all checked). Use it
  when a LAN service has only a publicly trusted certificate for its DNS name (Let's Encrypt) and reaching it by that
  name would go through hairpin NAT – the service then sees every client as the router, and e.g. Home Assistant's
  `ip_ban` bans the router address, i.e. the whole LAN including the gate. Renewals need no change. The `Host` header
  stays the host of `base_url`. The value is a host name only: no scheme, port, path, IP address, wildcard or
  trailing dot.
- `tls_fingerprint = "<sha-256 hex>"` – pin the leaf certificate instead of verifying a CA chain (self-signed
  certificates on LAN devices). It must be updated whenever the certificate changes, so it does not suit certificates
  that renew automatically.

```toml
[targets.ha-api]
kind            = "http"
base_url        = "https://192.168.1.10:8123"
tls_server_name = "ha.example.net"
```

A name that does not match the certificate fails with `x509: certificate is valid for …, not …`; without
`tls_server_name` on an IP it fails as before (the certificate has no IP address in it).

## 5a. Targets defined in the UI

A new target does not need a change of the config file and a restart. Administrators define it on the settings page
(*Settings → Targets → New http target / New ssh target*), and it takes effect at once without ending anybody's
activation. Design: [enhancement 0002](enhancements/0002-targets-in-ui.md), design §4.5.

**Off by default.** Only with `ui_targets = true` in `[server]`. Without it targets come only from the config file:
the settings page lists them read-only, the editor is not served, the gate refuses every change, and an existing
`targets.json` is ignored (not loaded, not changed; the start log says so). Turning it off again takes the UI targets
out of effect at the next start – their rights stay stored and return when it is turned on.

**Before the first one:**

0. **In the config**, set `ui_targets = true` in `[server]` and restart the gate.
1. **In Passbolt**, for every credential the target will use (in the gate's folder, named `ssh:<name>` /
   `token:<name>` as usual; field layout in [credentials.md](credentials.md)):
   - set the resource's **URI** to the target's address: `ssh://192.168.1.12` (or `ssh://host:2222`) for ssh, the
     scheme, host and port of `base_url` for http (`https://192.168.1.12:8123`; the path does not matter). Use the
     same host spelling as in the target: a name and its IP address are different hosts. A target with
     `tls_server_name` uses that name instead (`https://router.example.net:8443`);
   - for ssh, set the resource's **username** to the access's `user`;
   - for an account used for a **trusted read** (`ssh-trusted`, `http-trusted`, e.g. a MikroTik user with
     `policy=read`, a camera viewer), and for an `http-get` read with `extra_routes`, add a line
     `agent-gate:read-only` to the resource's **description** (on a line of its own). Only do this when the account
     really cannot write.

   Without this the target exists but gets no credential: its calls fail with `target_error`, and the audit log
   has an `error` / `credential_binding` record saying why. The gate reads the metadata at activation, so after
   changing a resource, activate again.
2. **Passkey – only if approvals need one.** With `[approval] passkey = "required"` (or a UI target with
   `approval_passkey = "required"`) a target change is confirmed with the administrator's passkey; register one
   at `/admin/passkeys` first. With `"off"` a change is confirmed with a plain button after the review.

**A change:** write the definition like a `[targets.<name>]` table of the config file without the header (examples
are on the page). Allowlists, rw filters and sources are named from the config file. Minted credentials,
`tls_fingerprint` and `approval_passkey = "off"` are possible only in the file, and `ro.prefix` can only source a file
under `/etc` (`. /etc/profile.d/homeassistant.sh;`). *Review change* validates it and shows the diff. *Confirm change* (or *Confirm with passkey*) puts it into effect.
Pending writes on a changed or removed target are rejected, because they were submitted for the old definition, and
an approved write still running stops before its next step. Then give a permission role a right on it in
*Permissions*. If the name still has rights from an earlier target of that name, the review page lists them.

**Where it is kept:** `<state_dir>/targets.json` (mode 0600, written atomically). Back it up with `assignments.json`.
Do not edit it by hand. A file that does not parse stops the start. A target that no longer validates against the
config (e.g. its allowlist was removed from the file) is left out, reported in the start log and on the settings
page, and can be fixed there. Each change is an audit record of type `target` with the new definition.

## 6. Assignments (permission role → target)

Two things decide who reaches a target, in two places:

- **Who holds a permission role** (`agent-gate-scope-<name>`) – in **Entra** (the gate's enterprise application →
  *Users and groups*). The app role must exist on the app registration (§2) before it can be assigned.
- **What a permission role grants** – `ro` or `rw` per target, in the gate: `<state_dir>/assignments.json`.

### In the UI (normal way)

Sign in with `agent-gate-admin`, open **Settings** (`<url>/admin/settings`; the former `<url>/admin/targets` redirects there) – sections *Targets* and *Permissions*:

- The *Targets* table shows the targets in effect (kind, description, read mode, whether `rw` is defined, where each
  one is defined). Targets of the config file are changed only there. Targets defined in the UI have an *edit* link
  (§5a).
- *Permissions* has a card per permission role that has an assignment, listing only its targets: change the right
  (`ro`, `rw`, `rw` with a filter) and *Save*, or remove the target with the trash button. `rw` is offered only on
  targets that define `rw`. *Add target* at the bottom of the card offers the targets the role does not have yet.
- *Add a permission role* adds the first assignment of a new role: type the role exactly as the
  Entra app role value (`agent-gate-scope-<name>`, lower case), choose the target and the right.
- *Needs attention* lists assignments of targets that are no longer configured (ignored), `rw` on targets without
  `rw` (acts as `ro`) and `rw` with an rw filter that is not defined in the config or has no rule for the target's
  kind (acts as `ro`), each with *Remove*.
- Where rw filters are defined (below), the select also offers `rw – filter <name>: <description>` for the filters
  that apply to the target's kind.

A change applies immediately to every following request of everybody holding the role and is an audit record
(`type: "assignment"`, your Entra identity, target, `role=… old=… new=…`). If somebody else (another administrator or
the CLI) changed the same assignment after your page was loaded, nothing is changed and the page shows the current
state – check it and save again.

### With the CLI (bootstrap and scripting)

Before anybody uses the UI – or from scripts – edit the file with the CLI, **as the service user** (the file is
written with mode 0600). **No restart is needed:** the running gate re-reads a changed file on the next load of the
admin page, before every change in the UI and otherwise within 30 s.

```bash
sudo -u agent-gate agent-gate assignments set agent-gate-scope-site router rw
sudo -u agent-gate agent-gate assignments set agent-gate-scope-site ha-api ro
sudo -u agent-gate agent-gate assignments list
sudo -u agent-gate agent-gate assignments remove agent-gate-scope-site ha-api
```

Changes are validated against the configured targets (`rw` only where the target defines `rw`). Assignments naming a
target that is no longer configured are kept but ignored and reported (`list`, the startup log, *Targets &
assignments* in the UI).

Do not edit `assignments.json` by hand. If the file is broken while the gate runs (bad JSON, a non-scope role, a
deleted file), the gate keeps the assignments it had, writes one audit `error` (`assignments_invalid`), shows a red
warning on the admin page and refuses changes in the UI until the file is valid again (`agent-gate assignments list`
shows the error; restore the file, an empty policy is `{}`). At start a broken file stops the gate.

Every CLI change is an audit record (`type: "assignment"`, actor = the OS user + ` (cli)`, target, `role=… old=… new=…`)
appended to `<audit_dir>/audit-cli-YYYY-MM-DD.jsonl` – same format as the service's `audit-YYYY-MM-DD.jsonl`, but a
separate file, so that the CLI never creates the service's daily file with an owner the service cannot write. The
audit directory must exist (the service creates it); if the CLI cannot open its audit file, nothing is changed.

### rw filters: narrowing what a role may submit

`rw` normally means "may submit any write, executed after the person's own approval". An **rw filter** narrows what
may be *submitted* at all – e.g. "may restart Home Assistant" or "may call light and switch services" – and never
replaces the approval. Filters are part of the target policy: they are **defined in the config** (deployed by a human,
never editable in the UI) and **attached to an assignment** (role → target) by an administrator.

```toml
[allowlists.ha-restart]                  # the shell-free argv engine of ssh-allowlist
[allowlists.ha-restart.programs]
ha = { args_pattern = 'core restart' }

[rw_filters.ha-lights]
description = "light and switch services only"           # shown to administrators and to agents
http = ["POST /api/services/light/*", "POST /api/services/switch/*"]

[rw_filters.ha-restart]
description = "restart Home Assistant core"
ssh_allowlist = "ha-restart"
ssh_prefix = ". /etc/profile.d/homeassistant.sh;"   # optional, fixed by policy, sent before the command
```

- `http`: `METHOD /path` routes relative to the target's `base_url`; `*` matches any characters within one path
  segment (never `/`), the method is compared case-insensitively, the query string is not matched (as with ro
  `extra_routes`, which use the same matcher). Routes are written decoded, without `?`, `#`, `%`, empty or `.`/`..`
  segments. The submitted path is resolved exactly as the executor sends it (no dot segments, no encoded `.`, `/`, `\`
  or `?`) and stored in that form; headers that change the method or route (`X-HTTP-Method-Override`,
  `X-Original-URL`, …) are refused.
- `ssh_allowlist`: the command is parsed and checked like an ro `ssh-allowlist` command (no shell metacharacters,
  program and argument rules, denied paths) and stored with every argument re-quoted – what is approved and executed
  is `'ha' 'core' 'restart'`. Free-form shell is not available under a filter. An allowlist named by a filter's
  `ssh_allowlist` cannot also be the `allowlist` of an ro access (of a config or a UI target); give reads their own.
- `ssh_prefix` (optional, with `ssh_allowlist`, one line): sent before every command the filter admits, like the
  `prefix` of an ro `ssh-allowlist` access – e.g. `. /etc/profile.d/homeassistant.sh;` for `ha` in the Home Assistant
  SSH add-on, which needs the login profile for `SUPERVISOR_TOKEN`. It comes from the config only, never from the
  agent. The prefix is stored with the request and covered by its hash; the approval page shows the full string that
  will be sent (`. /etc/profile.d/homeassistant.sh; 'ha' 'core' 'restart'`) with the prefix marked as *fixed by
  policy*. If several of a person's filters admit a command, the first by name decides (the page names it). If the
  prefix in the config changes after a request was submitted, that request can no longer be approved or run (it is
  rejected as not fitting the filters) – the agent submits it again.
- A filter may have both rules; it applies to targets of the kinds it has a rule for. A regex over raw shell text is
  deliberately not offered.

Attach a filter in the UI (pick `rw – filter <name>` instead of `rw`) or with the CLI:

```bash
sudo -u agent-gate agent-gate assignments set agent-gate-scope-ha-ops ha-api rw --filter ha-lights
sudo -u agent-gate agent-gate assignments list      # agent-gate-scope-ha-ops  ha-api  rw filter=ha-lights
```

How it is decided, for a person on a target: if **any** of their roles grants `rw` without a filter, their writes are
unrestricted; otherwise every step of a request must match **at least one** of the filters of their roles that grant
`rw` there (a batch may mix steps matching different filters). `ro` is unaffected. An assignment naming a filter that
is not in the config, or one without a rule for the target's kind, grants **only `ro`** (and is flagged). The check
runs when the request is submitted (the refusal names the allowed filters by description), again when it is approved
and again before every step, each time with the assignments and config of that moment – narrowing a filter blocks the
approval of requests that no longer fit, removing one makes them approvable. The agent sees `"rw": "filtered"` and the
filters' descriptions in `list_targets`. Assignment changes are audited with the old and the new filter
(`filter_old=… filter_new=…`), refusals are `denied` with code `rw_filter`.

`assignments.json` stays in its version 1 format (strings only) as long as no assignment has a filter; with a filter
the gate writes version 2, where such a value is `{"right": "rw", "filter": "<name>"}`. Both versions are read.

## 7. systemd unit

`/etc/systemd/system/agent-gate.service`:

```ini
[Unit]
Description=agent-gate
After=network-online.target
Wants=network-online.target

[Service]
User=agent-gate
Group=agent-gate
ExecStart=/usr/local/bin/agent-gate serve --config /etc/agent-gate/agent-gate.toml
# the name matches [passbolt] credential (with [vault] backend = "local": the sealed gate key, §3a)
LoadCredentialEncrypted=passbolt-gate:/etc/credstore.encrypted/passbolt-gate
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_IPC_LOCK
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_IPC_LOCK
LimitMEMLOCK=infinity
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
ReadWritePaths=/var/log/agent-gate /var/lib/agent-gate
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now agent-gate
journalctl -u agent-gate -f
```

A restart ends every activation (secrets live only in memory), drops pending write requests and invalidates sign-ins
in progress. If Entra's discovery document cannot be fetched at start, the gate exits and `Restart=on-failure` starts
it again. If Entra's signing keys cannot be downloaded for 48 h, every MCP sign-in fails (`401`) until a download
succeeds (design §3) – watch the journal for "fetching keys" errors.

## 8. Network

- The gate needs outbound HTTPS to `login.microsoftonline.com` (token keys, sign-in; also the token endpoint for
  Azure targets), Passbolt and the targets (for G3 e.g. `management.azure.com`, `graph.microsoft.com`, `api.github.com`)
  and, if configured, the syslog receiver of `[audit] forward` (§12) – nothing else.
- One port (`[server] listen`, usually 443) carries both `/mcp` (agents' clients – for claude.ai connectors from
  Anthropic's published ranges) and `/admin` (people). Firewall: open that one port to everybody who needs either.
  The split by path is done by the gate: `mcp_allowed_sources` optionally restricts `/mcp` and the metadata (e.g. to
  Anthropic's ranges plus the internal network), `ui_allowed_sources` restricts `/admin`. **Whenever the port is
  reachable from outside the people's network (e.g. so that claude.ai can connect), set `ui_allowed_sources` to the
  people's internal ranges** – the UI is then refused (`403`) from anywhere else. Both lists match the connection's
  address; behind a reverse proxy or NAT that hides addresses they cannot work (TLS terminates on the gate – use a
  plain port-forward).
- Every open page with live updates (the dashboard, a request's page) keeps one long-lived response
  open: `GET /admin/live`, a Server-Sent Events stream of notifications (design.md §9). It ends itself after about
  150 s and the browser reconnects; over HTTP/1.1 each such page holds one of the connections counted below (at most
  4 streams per sign-in session, 8 per person; browsers speak HTTP/2 to the gate, where they share one connection).
  **If a reverse proxy is ever put in front of the gate, it must not buffer this response** – the gate sends
  `X-Accel-Buffering: no` (nginx); for other proxies disable response buffering for `/admin/live` – and its read
  timeout must be longer than the 20 s heartbeat.
- Per source (an IPv4 address or an IPv6 /64): at most 32 concurrent connections (one more is closed at once),
  1024 in total (at the cap the longest idle keep-alive connection is closed to make room); rejected MCP requests 30
  per minute, then `429`; starting a UI sign-in (`GET /admin/login`) and completing one with Entra
  (`GET /admin/callback`) 20 per minute each, then `429`. Behind a NAT or proxy that hides the people's addresses they
  share these budgets – 32 connections are plenty for a handful of browsers and MCP clients, not for a whole office
  behind one address.
- A restart of the gate invalidates sign-ins in progress (the browser shows "sign-in state mismatch"; start again).

## 9. Connecting agents

Every agent signs in **as the person it works for**; it sees exactly that person's targets.

- **claude.ai / Claude apps:** *Settings → Connectors → Add custom connector*, URL = `<url>/mcp`, under advanced settings
  the **OAuth Client ID** of the Claude client registration (no secret). Connecting opens the Microsoft sign-in.
- **Claude Code:** add an HTTP MCP server with the URL `<url>/mcp` and the Claude client ID as a pre-registered OAuth
  client with a fixed callback port that matches a `http://localhost:<port>/callback` redirect URI of the Claude client;
  sign in when prompted (`/mcp`).
- Allow the tools in the project's `.claude/settings.json` – the gate is the real control:
  `{ "permissions": { "allow": ["mcp__agent-gate__*"] } }`.

Check: `list_targets` shows your targets; `gate_help` (no arguments) lists the help topics and your targets – agents need no separate skill file to use the gate. An unauthenticated request gets `401` with a `WWW-Authenticate` header pointing
to `/.well-known/oauth-protected-resource/mcp`; a signed-in person without `agent-gate-member` gets `403`.

## 10. Using it

- Sign in to the UI (`<url>/admin`; `<url>` alone redirects there) and **activate** with the gate account's OTP from your Passbolt. Your
  activation is personal; each target stays open for its `unlock_ttl` (or `default_ttl`), at most for the time you
  choose. *Lock mine* ends it; an admin can *Lock all*. OTPs rejected by Passbolt are limited: 5 per person in
  15 minutes block that person for 15 minutes, 30 of all persons together in 15 minutes block every activation for
  15 minutes (audited as `otp_lockout` / `otp_lockout_global` – repeated global lockouts mean somebody is guessing:
  rotate the gate account's TOTP). A malformed OTP and "Passbolt unavailable" do not count.
- A write: the agent calls `rw_request` and gives you the link (`<url>/admin/rw/<id>`); your pending requests
  are also on the dashboard. Only you can approve your agent's request, while your activation for the target is live;
  review the verbatim content, then **Approve and run** (or, where a passkey is required, **Approve with passkey**, §13)
  or **Reject** with a note. An admin sees all requests (dashboard, switch *View all*) and can
  reject them. A request that contains the target's own stored credential cannot be approved – the UI says so and
  offers only *Reject*.
- The agent picks up the result with `rw_status`. Everything is in the audit log (`/var/log/agent-gate/audit-*.jsonl`)
  under your Entra object ID (`principal`) and name. Caller-supplied text in a record is cut to a few KiB
  (`…(truncated, N bytes)`) and a record never exceeds 64 KiB. Requests rejected before sign-in (bad tokens, failed
  sign-in callbacks, TLS errors, malformed requests) leave at most 5 records and 5 log lines per 30 s for the whole
  process, then one
  `audit_suppressed` record – the requests are still refused. Panics and accept errors of the HTTP server are always
  written to the journal, whatever the budget.

## 11. Cloud APIs: Azure and GitHub (minted credentials)

> **Tested only against fakes.** The minted-credential flows (Entra client credentials with a certificate, GitHub App
> installation tokens) are covered by tests against fake token providers and fake targets, **not yet against the live
> Entra ID, Azure Resource Manager, Microsoft Graph or GitHub**. Verify each step below with a harmless read first.

One solution per service, so the two look alike: **Azure – a service principal authenticating with a certificate;
GitHub – a GitHub App.** In both cases a private key in the gate's Passbolt folder (`key:<credential>`), a short-lived
token minted in memory, a read-only identity / permission set for `ro` and a separate one for `rw` (design §5.4). The
config refuses a target whose `ro` and `rw` would mint the same token.

### Azure: two service principals with certificates

Per tenant two app registrations (Entra admin center → *App registrations* → *New registration*, single tenant, no
redirect URI), e.g. `agent-gate-azure-reader` and `agent-gate-azure-writer`. Note each one's *Application (client) ID*
and the *Directory (tenant) ID*.

1. **A key and a self-signed certificate per principal**, on an administrator's machine (not the gate VM), with a
   validity you choose – e.g. 5 years:

   ```bash
   openssl req -x509 -newkey rsa:2048 -sha256 -days 1826 -nodes \
     -subj "/CN=agent-gate-azure-reader" -keyout reader.key -out reader.crt
   cat reader.key reader.crt > reader.pem          # the bundle the gate needs: private key + certificate
   openssl x509 -in reader.crt -noout -enddate      # the expiry date – write it down (step 4)
   ```

   RSA, at least 2048 bits (the gate refuses shorter keys and EC keys); PKCS#1 or PKCS#8, unencrypted. 2048 bits keep
   the bundle (about 2.8 KB) well within the length Passbolt accepts for a secret.
2. **Upload the public certificate** (`reader.crt`, never the key) to the app registration: *Certificates & secrets →
   Certificates → Upload certificate*. Do **not** create a client secret – the gate does not support them (they expire
   within two years at most and would be sent to the token endpoint on every mint; with a certificate only a signed
   5-minute assertion leaves the gate).
3. **Store the bundle in Passbolt**: a resource named `key:azure-reader` in the gate's folder, whose secret
   (password field) is the whole content of `reader.pem`. The generated-secrets rule (§3) is satisfied – the key is
   random. Then delete the local copies: `shred -u reader.key reader.pem` (`reader.crt` is public).
4. **Note the expiry date where the operators see it** (the infrastructure repository's inventory, a calendar). The gate
   helps too: when a bundle is first used for minting it writes a `warning` / `certificate_expiring` audit record if the
   certificate expires within 60 days, and refuses an expired one (`credential_rejected`, audit
   `error` / `credential_expired`). Rotation: create a new key and certificate, upload the certificate (both may be
   registered at once), replace the Passbolt secret, activate again (the reload drops the old tokens), then remove the
   old certificate from the app registration.
5. Repeat for the writer (`key:azure-writer`, its own key – the config requires a different `client_id` **and**
   `credential` for `ro` and `rw`).
6. **Role assignments** (subscription or resource group → *Access control (IAM)* → *Add role assignment* →
   *Members: User, group, or service principal*, search for the app's name):
   - reader: **`Reader`** on the scope the agents may see (subscription, resource group). This is what makes
     `mode = "http-trusted"` true – write `why = "service principal has only the Reader role"` and give it nothing
     else. For Log Analytics queries add `Log Analytics Reader`. Reader does not read the secrets of resources (listing
     storage account keys, for example, is a `POST …/listKeys` that Reader cannot call).
   - writer: the narrowest role that covers the writes you intend (e.g. `Contributor` on one resource group, or a
     specific role such as `Website Contributor`) – never `Owner` / `User Access Administrator` unless the agents are
     meant to change access. Every write still needs the requester's approval.
   - Microsoft Graph (a separate target, `base_url = "https://graph.microsoft.com"`,
     `scope = "https://graph.microsoft.com/.default"`): *API permissions → Microsoft Graph → Application permissions*,
     then *Grant admin consent*. Application permissions are tenant-wide: reader e.g. `User.Read.All`,
     `Group.Read.All`; writer only what the writes need. Only read permissions on the reader justify `http-trusted`.

Config (the client IDs are not secret):

```toml
[targets.azure-arm]
kind = "http"
base_url = "https://management.azure.com"

[targets.azure-arm.ro]
mode       = "http-trusted"
why        = "service principal has only the Reader role"
auth       = "entra-client-credentials"
credential = "azure-reader"
tenant_id  = "<tenant id>"
client_id  = "<reader application id>"
scope      = "https://management.azure.com/.default"

[targets.azure-arm.rw]
auth       = "entra-client-credentials"
credential = "azure-writer"
tenant_id  = "<tenant id>"
client_id  = "<writer application id>"
scope      = "https://management.azure.com/.default"
```

(The `[targets.<name>.ro]` sub-table form is the same as `ro = { … }` on one line; TOML inline tables cannot span
lines.)

Read routes that are `POST`: with `http-trusted` and a Reader principal nothing needs listing; on an `http-get`
target list them in `extra_routes`, e.g. Azure Resource Graph `POST /providers/Microsoft.ResourceGraph/resources`, or –
on its own target with `base_url = "https://api.loganalytics.io"` and `scope = "https://api.loganalytics.io/.default"` –
Log Analytics `POST /v1/workspaces/*/query`. A sovereign cloud sets `mint_authority` (e.g.
`https://login.microsoftonline.us`) and its own `base_url` / `scope`.

### GitHub: one GitHub App

1. **Create the App** under the organization (*Settings → Developer settings → GitHub Apps → New GitHub App*):
   name e.g. `agent-gate-<org>`, any homepage URL, **webhook off**, *Where can this GitHub App be installed: Only on
   this account*.
2. **Permissions of the App itself = the union of the `ro` and the `rw` sets** – a token can be requested with at most
   what the App has. E.g. *Repository permissions*: Contents read & write, Pull requests read & write, Issues read &
   write, Metadata read (mandatory). Nothing beyond what the `rw` set needs; the `ro` set in the config requests only
   `read` (validation refuses anything else there), and the gate discards a token whose reported grant is wider than
   requested (`error` / `mint_escalated_grant` – check the App's permissions if you see it).
3. **Install the App** on the organization → *Only select repositories* → the repositories the agents may see. The
   installation ID is the number at the end of the installation's settings URL
   (`…/settings/installations/<installation_id>`); the *App ID* is on the App's page.
4. **Private key**: on the App's page *Private keys → Generate a private key*; GitHub downloads a PEM file (RSA,
   PKCS#1). Store its content in Passbolt as the secret of `key:github-app-key` in the gate's folder, then `shred -u`
   the file. GitHub App keys do not expire; rotate by generating a new key, replacing the Passbolt secret, activating
   again and deleting the old key on GitHub.

```toml
[targets.github]
kind = "http"
base_url = "https://api.github.com"

[targets.github.ro]
mode            = "http-trusted"
why             = "token minted with read-only permissions, verified"
auth            = "github-app"
credential      = "github-app-key"
app_id          = "<app id>"
installation_id = "<installation id>"
permissions     = { contents = "read", pull_requests = "read", issues = "read", metadata = "read" }
repositories    = []              # optional: names (without owner) to narrow the token further

[targets.github.rw]
auth            = "github-app"
credential      = "github-app-key"
app_id          = "<app id>"
installation_id = "<installation id>"
permissions     = { contents = "write", pull_requests = "write", issues = "write", metadata = "read" }
```

The same App and key serve `ro` and `rw`; the permission sets differ (required). GitHub GraphQL (`POST /graphql`) is
refused in `ro` on such a target – a query and a mutation cannot be told apart by the method – and allowed in `rw`,
where the human sees the body. GitHub Enterprise Server: `base_url` and `api_base` = `https://<host>/api/v3`.

### Vault resource names

| Passbolt resource | Content | Used by |
|---|---|---|
| `key:azure-reader` | PEM: private key + certificate of the reader principal | `ro` of Azure targets |
| `key:azure-writer` | PEM: private key + certificate of the writer principal | `rw` of Azure targets |
| `key:github-app-key` | PEM: the GitHub App's private key | `ro` and `rw` of GitHub targets |

The names after `key:` are yours – they only have to match `credential` in the config. Several Azure targets (ARM,
Graph, Log Analytics) may share a principal's key; each target has its own `scope`.

## 12. Forwarding the audit log to a syslog receiver

A gate that is compromised must not be able to rewrite its own history. With `[audit] forward` every audit record is
additionally sent to a remote syslog receiver as it is written – set it up before any multi-user or exposed use.

```toml
[audit]
forward    = "syslog+tls://logs.example.com:6514"   # or syslog+tcp://host:port, syslog+udp://host:port; absent = off
forward_ca = "/etc/agent-gate/log-ca.pem"            # optional CA bundle (syslog+tls only); default: system roots
```

- **Format:** one record = one RFC 5424 message, facility `authpriv`; severity `warning` for `denied` and `warning`
  records, `err` for `error`, `info` for everything else; APP-NAME `agent-gate`, PROCID the process id, MSGID the record
  type (`rw_request`, `denied`, …), no structured data; the MSG is exactly the JSON line of the local file (masked and
  size-capped; no BOM).
- **Framing over TCP and TLS is octet counting** (RFC 6587 §3.4.1, `<length> <message>`) – the receiver must support
  it (rsyslog `imtcp` and syslog-ng `syslog()` sources do) and must accept messages up to about 65 KiB (a record is at
  most 64 KiB plus the header; rsyslog's default limit is 8 KiB – raise `maxMessageSize`). Over UDP each record is one
  datagram of at most 2048 bytes; a longer record is re-serialized with its text fields cut and `"truncated": true`
  (the local file keeps it whole). Prefer TLS: UDP is unauthenticated and lossy.
- **TLS:** the receiver's certificate is always verified (system roots or `forward_ca`), TLS 1.2 or newer; there is no
  option to disable verification. `check-config` validates the URL; the CA file is read at start (a bad one stops the
  gate).
- **Never blocking:** the local file is written first, exactly as without forwarding. Records are queued in memory (at
  most 10 000 records / 16 MiB) and sent by one background sender that reconnects with a backoff of 1 s to 30 s; when
  the queue is full the **oldest** queued records are dropped and counted. A gate operation never waits for the sink.
- **Loss is visible:** when records were dropped, or the receiver has been unreachable for more than a minute, the
  gate writes **one** local `warning` record `audit_forward_lost` for that incident, and one `audit_forward_recovered`
  (with how many were dropped) once everything queued has reached the receiver again – both are forwarded as well.
  The dashboard of an administrator with *View all* on shows the forwarder: connected / down since …, queued, sent, dropped in
  total, the last error.
- **Delivery:** order is preserved. A record whose write failed is sent again on the next connection (at least once –
  the receiver may see it twice); a connection the receiver closed is noticed before the next write; syslog has no
  acknowledgements, so records written shortly before a connection broke can still be lost without notice. On
  shutdown the gate sends what is queued for at most 3 s.
- **What it protects:** the history up to the moment of a compromise. From then on an attacker in control of the gate
  can stop forwarding or send false records – the receiver must therefore be append-only for the gate (no delete or
  rewrite right, ideally another administrative domain) and should alert on gaps and on `audit_forward_lost`.
- Changes made with the `agent-gate assignments` CLI are written to `audit-cli-*.jsonl` and are not forwarded
  themselves; the running gate picks the change up and writes an `assignment` / `reloaded` record, which is.

A minimal **rsyslog** receiver (TLS on 6514, octet counting is detected automatically by `imtcp`):

```
# /etc/rsyslog.d/agent-gate.conf
global(DefaultNetstreamDriver="gtls" maxMessageSize="128k"
       DefaultNetstreamDriverCAFile="/etc/rsyslog/tls/ca.pem"
       DefaultNetstreamDriverCertFile="/etc/rsyslog/tls/server.pem"
       DefaultNetstreamDriverKeyFile="/etc/rsyslog/tls/server.key")
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
input(type="imtcp" port="6514" ruleset="agent-gate")
template(name="msgonly" type="string" string="%msg%\n")
ruleset(name="agent-gate") {
  if $app-name == "agent-gate" then action(type="omfile" file="/var/log/agent-gate/remote.jsonl" template="msgonly")
  stop
}
```

The same with **syslog-ng**:

```
source s_agent_gate {
  syslog(transport("tls") port(6514) flags(syslog-protocol)
         tls(key-file("/etc/syslog-ng/tls/server.key") cert-file("/etc/syslog-ng/tls/server.pem") peer-verify(optional-untrusted))
         log-msg-size(131072));
};
destination d_agent_gate { file("/var/log/agent-gate/remote.jsonl" template("${MSG}\n")); };
log { source(s_agent_gate); filter { program("agent-gate"); }; destination(d_agent_gate); };
```

`StreamDriver.AuthMode="anon"` / `peer-verify(optional-untrusted)` mean the receiver does not check a client
certificate (the gate presents none); restrict who may connect with the firewall. The file written by both examples
holds the same JSON lines as the gate's own audit files.

## 13. Passkey at approval

Why: an agent that can drive your browser (a browser-controlling AI tool, an extension) in a profile where you are
signed in to the gate could press *Approve* on its own request. With the passkey required, approving needs a
user-verified gesture on your authenticator (fingerprint, face, device PIN) bound to that exact request.

**What a person needs:** a platform passkey (Windows Hello, Touch ID / iCloud Keychain, Android / Google Password
Manager) or a security key **with user verification** (PIN or biometrics) – a key without a PIN does not work, the
gate requires user verification. A current browser with JavaScript enabled for the gate (passkey pages use two small
same-origin scripts; everything else in the UI works without JavaScript).

**Switching it on:**

1. `server.url` must be a DNS name (not an IP address) – passkeys are bound to it (RP ID = its host, origin = the
   URL). **Changing the host later makes every registered passkey unusable** (everybody registers again).
2. In the gate's app registration (*Token configuration → Add optional claim → ID → `auth_time`*) add the optional
   claim **`auth_time`** to the ID token. Registering a passkey needs a fresh sign-in, and the gate checks it with
   `auth_time`; without the claim registration is refused ("Microsoft Entra did not report when you signed in").
3. Let people register first (with the setting still `off`): *passkeys* in the top bar → *Add a passkey* → Microsoft
   asks for a new sign-in (`prompt=login`) → back on the page, within 5 minutes, *Register passkey* with a label. One
   registration per fresh sign-in; at most 10 passkeys per person. Registering two (e.g. laptop + phone, or a passkey +
   a security key) avoids being locked out by one lost device.
4. Require it, globally or per target – the target's value wins in both directions:

   ```toml
   [approval]
   passkey = "required"          # default "off"

   [targets.router]
   approval_passkey = "off"      # this target: plain approval
   ```

   `agent-gate check-config` reports a `required` setting with an IP-address URL. Restart the gate.

Where required, the request page shows **Approve with passkey** instead of *Approve and run*; somebody without a
passkey sees a link to register one. There is no override – not even for an administrator (who cannot approve other
people's requests anyway). Passkeys are stored in `passkeys.json` in `state_dir` (public keys only; whoever can write
the file could add a key – it belongs to the gate's user, mode 0600). If the file is damaged or deleted, approvals
that need a passkey are refused with a message naming the file until it is restored from backup (an empty store is
`{"version":1,"people":{}}`); the gate keeps running.

**Lost or replaced device:** remove that passkey on *passkeys* from another device (no fresh sign-in needed to
remove), or ask an administrator: *My passkeys → Passkeys of all people → Remove all* for the person. Then register a
new one. The audit log records `passkey_registered` / `passkey_removed` (who removed whose), approvals name the passkey
used, and `passkey_clone_suspected` (an `error` record) means an authenticator reported a signature counter that did
not increase – remove that passkey and look into it.

**Verification status:** implemented and tested end to end with a software authenticator (no browser). Not yet tried
with a real browser and authenticator, nor against the real Entra behaviour of `prompt=login`, `max_age=0` and the
`auth_time` claim – check those at the first deployment (register, approve, and a step-up refusal after more than
5 minutes).

## 14. Deploying files: `put_file` (from git or inline)

A `put_file` step deploys one file of a git repository, at an exact commit, to a path on an ssh target (design §6,
*put_file*). The agent commits and pushes its change and names the file; the gate fetches the content itself, shows
the human a diff against the file on the target, and after approval writes exactly the bytes it fetched. Two pieces
of configuration are needed: a **source** (where content comes from) and a target's **`put` section** (where it may
go).

### The source

A source is a GitHub repository read through an existing `http` target of the gate whose API is the GitHub REST API
(`base_url = "https://api.github.com"`, or `https://<host>/api/v3` for GitHub Enterprise Server). The gate uses that
target's **`ro`** access – a static bearer token or, better, the GitHub App of §11 – and asks for two things:
`GET /repos/{repo}/commits/{commit}` (with `Accept: application/vnd.github.sha`; the answer must be exactly the
requested SHA, so an abbreviated or foreign object id cannot slip through) and
`GET /repos/{repo}/contents/{path}?ref={commit}` (with `Accept: application/vnd.github.raw+json`: the raw bytes).

```toml
[sources.site-infra]
description = "infrastructure repository"   # shown to the approver and to agents
target      = "github"                      # an http target of this config (its ro access is used)
repo        = "example-org/site-infra"       # owner/name
paths       = ["ha/site/**"]                # repository paths that may be deployed (globs; required, no default)
# provider  = "github"                      # the only provider (default)
```

- **The GitHub App needs `contents: read` in its `ro` permission set** (and *Contents: read* among the App's own
  repository permissions), with the source repository among the repositories it is installed on (and in
  `repositories`, if that list is used). `metadata: read` is always part of it.
- **Organisation vs. personal account:** a GitHub App installed on an *organisation* reaches only that
  organisation's repositories. A repository owned by a **personal account** is reachable only if the App is also
  installed on that account (an App created "only on this account" under the organisation cannot be installed
  elsewhere – make it installable on any account, or move the repository into the organisation). Until then the
  commit check answers 404 and the agent gets "is not a commit of …".
- A person can deploy from a source only if they have at least `ro` on the source's target (otherwise the source does
  not exist for them) and their activation for it is live when they submit.
- `paths` globs: `*` and `?` within one path segment, `**` as a whole segment for any number of directories,
  relative to the repository root.

### The target's `put` section

```toml
[targets.ha-site-ssh.put]
sources    = ["site-infra"]                                   # which sources may be deployed here
roots      = ["/config"]                                      # dest must lie inside one of these directories
deny_paths = ["**/secrets.yaml", "**/.storage/**", "**/*.pem", "**/id_*"]   # never written this way
mode       = "0644"                                           # mode of NEW files; existing files keep theirs
```

- Only `ssh` targets with an `rw` access; files are written with the `rw` account. Without a `put` section
  `put_file` is refused on the target. `check-config` validates that the sources exist, roots are absolute and
  normalised (no `..`, `//` or trailing `/`), globs are valid (destination globs start with `/` or `**/`) and `mode`
  is permission bits only (no setuid, setgid or sticky bit).
- The person needs `rw` on the target and a live activation for it **at submission** (the gate reads the current file
  to show the diff and to detect later changes).
- **The target's shell tools:** the gate runs `sh -c '…'` with POSIX `test`, `ls -ldn`, `wc -c`, `cat`, `chown`,
  `chmod`, `mv -f` and `rm -f` (GNU coreutils or BusyBox; the account's login shell may be anything that passes one
  single-quoted argument through, as for allowlisted reads). Content travels on standard input. No `sha256sum`, `stat`
  or `mktemp` is needed. The directory of `dest` must exist and be writable by the account; the temporary file
  (`.agent-gate-<random>.tmp`) is created next to `dest` and removed on any failure. An `ssh_prefix` of an rw filter is
  **not** used for these commands (it prepares a login environment, e.g. for `ha`; file operations do not need it).
- **Owner:** an existing file keeps its owner only where the account may `chown` (root); otherwise the new file
  belongs to the account and the step result says "owner … NOT kept". For the Home Assistant SSH add-on (root) owners
  are kept.

### Inline content (no source)

Where a git source is more than needed – a private repository the gate would need a token for, or files that are
reviewed in the approval anyway – a target may accept the content in the request itself:

```toml
[targets.ha-site-ssh.put]
inline     = true                                             # put_file with {"content", "dest"}; sources may be omitted
roots      = ["/config"]
deny_paths = ["**/secrets.yaml", "**/.storage/**", "**/*.pem", "**/id_*"]
```

The agent sends `{"put_file": {"content": "<whole file>", "dest": "/config/automations.yaml"}}` – content instead of
source, commit and path. Everything else is as for a file from git: the gate reads the current file at submission and
pins it, the human sees the diff and the full new content (labelled as sent by the agent, not from git), the same text
rules, limits, roots, `deny_paths`, rw filters and own-credential check apply, and after approval exactly the sent bytes
are written – or nothing (`target_changed`). What the gate cannot vouch for is where the content came from: the
approval *is* the review. `inline` and `sources` may be combined; at least one is required.

### rw filters

A filter may admit `put_file` with destination globs:

```toml
[rw_filters.ha-automations]
description = "deploy automations and packages"
put = ["/config/automations.yaml", "/config/packages/**"]
```

Under a filtered `rw` a `put_file` step must match the `put` rules of one of the person's filters; a filter without
`put` admits no `put_file` step (an unfiltered `rw` admits it, subject to the target's `put` section). A filter may
combine `put` with `ssh_allowlist` (e.g. deploy and then `ha core check`).

### Limits and behaviour

A file is at most 256 KiB of reviewable text (valid UTF-8, LF line endings, no control or invisible characters), at
most 1 MiB per request; the existing file at most 1 MiB (larger ones cannot be replaced this way). The content is kept
in memory with the request only and released when the request ends. If the file on the target changed in any way
between approval and execution, the step fails with `target_changed` and nothing is written.

**Verification status:** tested against a fake GitHub API and an in-process sshd (a fake file system that checks every
command byte for byte, and real `sh`/`dash` on a local directory). Not yet tried against the real GitHub API, BusyBox
or OpenWrt, nor a real Home Assistant – check at the first deployment: a new file, an overwrite (mode and owner kept),
and a deliberately edited file between approval and execution (`target_changed`).
