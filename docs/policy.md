# Writing the policy: targets, accounts, filters, cloud APIs, deploying files

The **policy** is everything that says what agents may reach and how: targets, allowlists, rw filters, sources,
runners, unlock times, audit forwarding, source restrictions, the Passbolt connection and the role → target
assignments. It is not read from a file. It is stored in the gate's state directory, sealed, and changed by an
administrator on **Settings** (`<url>/admin/settings`), each change reviewed with a diff and confirmed with the
administrator's passkey (design: [enhancements/0006](enhancements/0006-hosted-gate-and-runners.md) §6, §12).
[deploy.md](deploy.md) says how to get the gate running and how to put a first policy in; this page is the reference
for what goes into it.

Each item of the policy is the body of a TOML table, written in the editor of its card on Settings (*Targets*, *Allowlists*,
*rw filters*, *Sources*, *Runners*, *General settings*, *Passbolt connection*). The examples below are shown as a
complete `agent-gate.toml` would hold them – `[targets.ha-api]` followed by keys – and in the editor you write the keys
only, without the header line. A whole file in that form can be imported (*Settings → Import*, validated beforehand with
`agent-gate check-config <file>`), and *Export as TOML* gives the policy back. [examples/agent-gate.toml](../examples/agent-gate.toml) is a
complete one.

| Item | Settings card | Referenced by |
|---|---|---|
| `[targets.<name>]` | Targets | assignments, sources (`target`), rw filters |
| `[allowlists.<name>]` | Allowlists | a target's `ro.allowlist`, an rw filter's `ssh_allowlist` |
| `[rw_filters.<name>]` | rw filters | an assignment (*rw – filter …*) |
| `[sources.<name>]` | Sources | a target's `put.sources` |
| `[runners.<name>]` | Runners (page: Settings → Runners) | a target's `via` ([runner.md](runner.md)) |
| `[server]` source restrictions, `[unlock]`, `[audit]` | General settings | – |
| `[passbolt]` | Passbolt connection | – |
| `[assignments]` | Permissions | – |

The credentials a target names are not part of the policy: they are records in the gate's secret store
([credentials.md](credentials.md)).

## 1. Preparing the accounts on a target

The `ro` channel is only as safe as the path it uses: **a read must go through an identity that cannot write.** Where
the target can enforce that, let it. Fall back to the gate's shell-less allowlist only where it cannot.

| Target | `ro` | `rw` (always approved) |
|---|---|---|
| MikroTik RouterOS | user in a group with `policy=read` (plus `ssh`). Any command is fine, the router refuses writes. `mode = "ssh-trusted"` | user with `read,write,test` (not `policy`, so it cannot change users) |
| Linux VM / host | non-root user in `adm` and `systemd-journal` + `ssh-allowlist`; the few reads that need root through **named** sudo lines (below) | separate user with sudo, or root |
| Proxmox API | API token with role `PVEAuditor` | root over SSH (approved commands), rather than a broad API token |
| Cameras | viewer account | – |
| Home Assistant REST | non-admin user token; `http-get` | the same token (`POST /api/services/...`) |
| Home Assistant OS (SSH add-on), OpenWrt | no read-only user exists: `ssh-allowlist` with a tight list | the same account |
| Azure, GitHub | separate reader identity (Reader role / read-only permission set) | writer identity, narrowest role (§6) |

### Linux targets: the `claude-ro` / `claude-rw` pattern

```bash
# read: non-root, can read logs and the journal
useradd -m -s /bin/bash -G adm,systemd-journal -p '*' claude-ro
# write: sudo without password. Every command is approved verbatim in the gate
useradd -m -s /bin/bash -p '*' claude-rw
echo 'claude-rw ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/91-claude-rw && chmod 0440 /etc/sudoers.d/91-claude-rw && visudo -cf /etc/sudoers.d/91-claude-rw
# keys: one per role (the public lines come from Settings → Secrets → Generate an SSH key)
install -d -m 0700 -o claude-ro -g claude-ro ~claude-ro/.ssh
echo 'restrict,from="<the gate'"'"'s address>" ssh-ed25519 AAAA… agent-gate:ssh:<target>-ro' > ~claude-ro/.ssh/authorized_keys
# … the same for claude-rw with the -rw key; chown/chmod 0600
```

- **Password `*`, not `!`.** sshd treats `!` as a locked account and refuses the key as well. `*` means "no password,
  key login allowed".
- Reads that need root go into a sudoers list of **exact read commands**, nothing that changes state:

  ```
  Cmnd_Alias GATE_RO = /usr/sbin/zpool status, /usr/sbin/zpool status *, /usr/sbin/zfs list, /usr/sbin/zfs list *, \
    /usr/sbin/smartctl -H -A /dev/sd[a-z], /usr/sbin/qm list, /usr/sbin/qm config [0-9]*, /usr/sbin/nft list ruleset
  claude-ro ALL=(root) NOPASSWD: GATE_RO
  ```

  and the gate's allowlist admits `sudo -n <those commands>`. Test the refusal too: `sudo -n qm stop 201` must be refused
  by the allowlist *and* by sudo.
- Manage these users with your configuration management, not by hand. A later run then does not remove them, and
  you can see them in git.

### Keys and records

- **One key per target and role** (`ssh:<target>-ro`, `ssh:<target>-rw`). Let the gate generate it
  (*Settings → Secrets → Generate an SSH key*): the private key is created inside the gate and never seen by a person or
  a browser; the page shows the public line for `authorized_keys`. A key you generated elsewhere can be pasted
  (ed25519, no passphrase), at the price that it has existed outside the gate.
- **Every secret the gate holds is generated** (keys, tokens, at least 20 random characters). Never use a password a person
  chose or one used elsewhere: masking in `ro` output tells a caller whether a string is a stored secret, which is a
  dictionary oracle for human passwords ([design.md §12](design.md#12-threat-model)).
- **A record names where it may be used.** Its URI is the target's address and its username the ssh user
  ([credentials.md](credentials.md)). Without that the target gets no credential. What the read may do (trusted,
  `extra_routes`, `reads`, `ro.prefix`) is the target's definition alone: give a trusted read an account that cannot write.
- **Pin host keys.** `host_key` in the target comes from `ssh-keyscan` *checked against a fingerprint you obtained
  another way* (console, your own `known_hosts`).
- Shorter `unlock_ttl` (e.g. `2h`) on targets with root-level writes. Since 0007 a credential is wiped when the last target
  time that needs it has passed, so a short `unlock_ttl` also shortens how long the key is in memory.
- `approval_passkey = "required"` on targets with dangerous writes: besides the gesture, the target's write key is then not
  loaded by any unlock – only by the approval of each request, for that request (0007). Not for a target that accepts
  `put_file`: submitting a `put_file` reads the destination with the write key, so such a target keeps it loaded at read + write.
  Setting it on a target while people are unlocked drops that write key from their activations at once.
  People who only read unlock **read-only**: then no write key is in memory for them at all – **except** a credential that
  is one target's `ro` credential and another target's `rw` credential: the read side needs it, so it is loaded at
  read-only too (served only for the target that reads with it, never for the other one's writes). Give write keys their
  own records where that matters.

### Which address will the target see?

Every account the gate uses on a target should be restricted to the address the target sees for the gate:

| Target | Restriction |
|---|---|
| Linux / OpenSSH | `restrict,from="<address>" ssh-ed25519 …` in `authorized_keys` (`restrict` = no forwarding, no agent, no X11, no PTY) |
| Proxmox root key | `from="<address>",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 …` in `/etc/pve/priv/authorized_keys` |
| MikroTik RouterOS | `/user set <user> address=<address>/32` |
| HTTP tokens | usually no per-address restriction on the target. Where the service has one (an allowed-IP list, a firewall in front of the API), use it |

Which address that is depends on how the gate reaches the target:

- **`via = "<runner>"`** – the address of the machine where the runner runs. This is the usual case for a private
  network, and gives a stable, own address.
- **`via = "internal"`** from a hosted gate – the platform's outbound address. On Azure App Service that is shared with
  other customers (0006 H8), so a `from=` restriction to it is weak. Use a runner next to the target, or a NAT gateway
  with an address of its own.
- Check the address in the target's log after the first call.

**Avoid hairpin NAT.** If a LAN service has a public name that resolves to the router's public address, the router
forwards traffic back in and rewrites the source to its own LAN address. Then `from=` cannot tell the gate apart, and an
`ip_ban` on the service (Home Assistant) can ban the router, so the whole LAN is locked out. Point the target at the LAN
address and keep certificate checks with `tls_server_name` (§3).

### Allowlists that do not leak secrets stored on the target

The gate masks only the secrets **it holds**. Secrets that live on the target (a WireGuard private key in the router
config, a Wi-Fi password, integration credentials in Home Assistant) come back in plain text if the allowlist lets a
command print them. Things that leaked or would have:

- `uci show network` / `uci show wireless`, `cat /etc/config/*`: WireGuard keys, Wi-Fi passwords,
- `wg show <if> private-key`, `wg show <if> preshared-keys`,
- `ubus call network.wireless status` (includes the key),
- `ha addons info <slug>` (add-on options with passwords), `/config/.storage/core.config_entries`, `/data/options.json`,
- `grep -r … /etc`: recursion reads denied files without naming them.

What to do:

- `deny_paths` always with a `**/` prefix (`**/etc/shadow`, `**/config/wireless`), so relative paths (`../etc/shadow`)
  are caught too.
- No recursion: `grep` with `deny_short_flags = "rRd"` and the long forms (`--recursive`, `--dereference-recursive`,
  `--directories`) denied.
- Admit whole subcommands only for packages without secrets. For the rest, admit `get` of named safe options only.
- `wg show` without the key arguments; `ubus call` only for named objects (`system`, `network.interface…`, `dhcp`).
- Ask for every new allowlist: *what that this list admits prints a secret the gate does not hold?* Configuration
  dumps, `status`/`info` subcommands and recursive reads are the usual suspects. A deny list is never complete:
  where you can, give the target an account that cannot see the secrets in the first place.

### Target-specific notes

- **Home Assistant SSH add-on**: `ha …` needs the login profile for `SUPERVISOR_TOKEN`. Use a fixed `prefix` /
  `ssh_prefix` `. /etc/profile.d/homeassistant.sh;` from the policy, never from the agent.
- **Home Assistant `ip_ban`**: failed requests (an agent trying an admin-only route with a non-admin token counts)
  accumulate until the next restart. Reach HA by its LAN address.
- **Permanent changes belong in configuration management.** Ad-hoc writes through the gate (restart a service, take a
  snapshot) are fine; a configuration change made only through the gate is undone by the next playbook run.

## 2. Describing targets for agents: `description` and `agent_notes`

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


## 3. Target TLS: `tls_server_name` and `tls_fingerprint`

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
  certificates on LAN devices). The pin is part of the sealed policy; the credential's record need not repeat it (since
  1.2.2, [0006 §12.7](enhancements/0006-hosted-gate-and-runners.md#127-the-former-rules-of-ui-targets)). It must be updated whenever the certificate changes, so it does not suit certificates
  that renew automatically.

```toml
[targets.ha-api]
kind            = "http"
base_url        = "https://192.168.1.10:8123"
tls_server_name = "ha.example.net"
```

A name that does not match the certificate fails with `x509: certificate is valid for …, not …`; without
`tls_server_name` on an IP it fails as before (the certificate has no IP address in it).


## 4. Targets

*Settings → Policy → Targets → New http target / New ssh target* (or *Edit* on an existing one) opens the editor with an
example. Write the keys of a `[targets.<name>]` table. *Review change* validates the whole proposed policy and shows the
diff; *Confirm with passkey* puts it into effect at once, without ending anybody's activation. Design: [design.md §4.5](design.md#45-targets-in-the-policy-and-credential-binding),
[enhancements/0006](enhancements/0006-hosted-gate-and-runners.md) §12.

**Before the first target:** create the credential records it names (Settings → Secrets, [credentials.md](credentials.md)).
Each record's URI must name the target's address and, for ssh, its username must be the access's `user` (no marker lines are
needed: since 1.2.2 a trusted read, `extra_routes`, `ro.prefix` and `tls_fingerprint` rest on the sealed policy alone). Without that the target exists
but does not open at an unlock: the dashboard shows it as *not opened* with the reason, its calls fail with `target_error`, and
the audit log has a `warning` / `target_not_opened` record. Hosts are compared literally: a name and its IP address are different hosts, and one record cannot serve two
targets with different addresses or users – create one record each. The gate reads the records at an unlock, so after
changing one, unlock again.

**Where a target is reached from:** `via = "internal"` (the default: the gate dials it itself) or `via = "<runner>"`
([runner.md](runner.md)). A plain `http://` target cannot use a runner.

**What a change does.** Pending writes on a changed or removed target are rejected, because they were submitted for the
old definition, and an approved write that is still running stops before its next step. An allowlist, rw filter or source
that a target still uses cannot be removed (the refusal lists the references), and `ui_allowed_sources` must still admit
the administrator's own address. Each change is one `policy` audit record with old → new. The stored files must not be
edited by hand: the policy seal notices and the gate refuses agents until an administrator repairs it
([deploy.md §11](deploy.md#11-restarts-the-policy-seal-and-a-broken-state)).

A target needs a right before anybody can use it: §5.

### Reads that are `POST`: `http-get` with `extra_routes`, or `http-rules`

- **A path that only reads:** `extra_routes = ["POST /api/search"]` on an `http-get` target. Every request on it is then a read.
- **A path that reads and writes, told apart by the body** (JSON-RPC, an `action` field), or an API where not even every `GET` is
  a read: `mode = "http-rules"`. Only what `reads` lists is a read, `GET` included:

```toml
[ro]
mode       = "http-rules"
credential = "inventory-ro"
auth       = "bearer"
why        = "vendor API reference 2026-12: these requests only return data"

[[ro.reads]]                              # every request on the route
route = "POST /api/search"

[[ro.reads]]                              # only with one of these values in the JSON body
route = "POST /api/jsonrpc/inventory"
body  = { method = ["getDeviceList", "getDeviceDetails"] }
```

**A wrong entry is a write without approval**: the gate checks which request runs, not what it does. Before listing one:

- read the vendor's documentation of that call, not only its name, and try it;
- leave out calls that run other calls (a dispatcher, a multicall), start something (a scan, a report, an export), or write
  depending on another field;
- give `ro` a key of its own, limited to what these reads need where the service allows it: this key is loaded also at a read-only
  unlock;
- keep other routes narrow: no wide `*` around a path whose body decides;
- review the list when the API changes.

A source of `put_file` cannot use such a target. Design and limits: [enhancements/0009](enhancements/0009-read-rules.md).

## 5. Assignments (permission role → target) and rw filters

Two things decide who reaches a target, in two places:

- **Who holds a permission role** (`agent-gate-scope-<name>`) – in **Entra** (the gate's enterprise application →
  *Users and groups*). The app role must exist on the app registration ([deploy.md §2](deploy.md#2-entra-id-two-app-registrations)) before it can be assigned.
- **What a permission role grants** – `ro` or `rw` per target, in the gate: the *Permissions* section of Settings (stored in
  `assignments.json`, covered by the policy seal).

### In the UI

Sign in with `agent-gate-admin` and open **Settings** (`<url>/admin/settings`). Unlock first: every change to the policy needs your
own live activation and your passkey.

- *Targets in effect* shows what is defined (kind, description, read mode, whether `rw` is defined, where it is reached
  from, time open after activation).
- *Permissions* has a card per permission role that has an assignment, listing only its targets: change the right
  (`ro`, `rw`, `rw` with a filter) and *Save*, or remove the target with the trash button. `rw` is offered only on
  targets that define `rw`. *Add target* at the bottom of the card offers the targets the role does not have yet.
- *Add a permission role* adds the first assignment of a new role: type the role exactly as the
  Entra app role value (`agent-gate-scope-<name>`, lower case), choose the target and the right.
- *Needs attention* lists assignments of targets that are no longer configured (ignored), `rw` on targets without
  `rw` (acts as `ro`) and `rw` with an rw filter that is not defined or has no rule for the target's
  kind (acts as `ro`), each with *Remove*.
- Where rw filters are defined (below), the select also offers `rw – filter <name>: <description>` for the filters
  that apply to the target's kind.

A change is reviewed, confirmed with your passkey, applies immediately to every following request of everybody holding
the role, and is an audit record (`type: "policy"`, your Entra identity, old → new). If somebody else changed the same
assignment after your page was loaded, nothing is changed and the page shows the current state – check it and save again.
An import with an `[assignments]` section replaces the assignments as part of the one change; without it an import keeps them.

`assignments.json` is written by the gate only. Changed outside the gate it no longer matches the policy seal: at the next
unlock agents are refused until an administrator re-seals, restores or imports
([deploy.md §11](deploy.md#11-restarts-the-policy-seal-and-a-broken-state)). A file that does not parse at start is not put
into effect (an empty policy is served) and Settings names the problem.

### rw filters: narrowing what a role may submit

`rw` normally means "may submit any write, executed after the person's own approval". An **rw filter** narrows what
may be *submitted* at all – e.g. "may restart Home Assistant" or "may call light and switch services" – and never
replaces the approval. Filters are part of the policy (Settings → rw filters, changed with a passkey like every item)
and are **attached to an assignment** (role → target) by an administrator.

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
  `ssh_allowlist` cannot also be the `allowlist` of an ro access (of any target); give reads their own.
- `ssh_prefix` (optional, with `ssh_allowlist`, one line): sent before every command the filter admits, like the
  `prefix` of an ro `ssh-allowlist` access – e.g. `. /etc/profile.d/homeassistant.sh;` for `ha` in the Home Assistant
  SSH add-on, which needs the login profile for `SUPERVISOR_TOKEN`. It comes from the policy only, never from the
  agent. The prefix is stored with the request and covered by its hash; the approval page shows the full string that
  will be sent (`. /etc/profile.d/homeassistant.sh; 'ha' 'core' 'restart'`) with the prefix marked as *fixed by
  policy*. If several of a person's filters admit a command, the first by name decides (the page names it). If the
  prefix in the policy changes after a request was submitted, that request can no longer be approved or run (it is
  rejected as not fitting the filters) – the agent submits it again.
- A filter may have both rules; it applies to targets of the kinds it has a rule for. A regex over raw shell text is
  deliberately not offered.

Attach a filter in the UI (Settings → Permissions: pick `rw – filter <name>` instead of `rw`), or in an imported
`[assignments]` section as `"rw:<filter>"`.

How it is decided, for a person on a target: if **any** of their roles grants `rw` without a filter, their writes are
unrestricted; otherwise every step of a request must match **at least one** of the filters of their roles that grant
`rw` there (a batch may mix steps matching different filters). `ro` is unaffected. An assignment naming a filter that
is not in the policy, or one without a rule for the target's kind, grants **only `ro`** (and is flagged). The check
runs when the request is submitted (the refusal names the allowed filters by description), again when it is approved
and again before every step, each time with the assignments and policy of that moment – narrowing a filter blocks the
approval of requests that no longer fit, removing one makes them approvable. The agent sees `"rw": "filtered"` and the
filters' descriptions in `list_targets`. Refusals are `denied` audit records with code `rw_filter`.

## 6. Cloud APIs: Azure and GitHub (minted credentials)

> **Tested only against fakes.** The minted-credential flows (Entra client credentials with a certificate, GitHub App
> installation tokens) are covered by tests against fake token providers and fake targets, **not yet against the live
> Entra ID, Azure Resource Manager, Microsoft Graph or GitHub**. Verify each step below with a harmless read first.
> The generated service-principal certificate (Settings → Secrets) is likewise untried against a real Entra tenant.

One solution per service, so the two look alike: **Azure – a service principal authenticating with a certificate;
GitHub – a GitHub App.** In both cases a private key in the gate's secret store (`key:<credential>`), a short-lived
token minted in memory, a read-only identity / permission set for `ro` and a separate one for `rw` (design §5.4). The
policy refuses a target whose `ro` and `rw` would mint the same token.

As for every credential, each record's URI names where it may be used: **the origin of the target's `base_url`**
(`https://management.azure.com`); for a GitHub App also the host of its `api_base`. So one record serves one target:
ARM, Graph and Log Analytics each get a record of their own (their own certificate, all uploaded to the same app
registration). The reader's record may be labelled read-only; the gate does not check the label – keeping the reader to
`Reader` is the role assignment's job.

### Azure: two service principals with certificates

Per tenant two app registrations (Entra admin center → *App registrations* → *New registration*, single tenant, no
redirect URI), e.g. `agent-gate-azure-reader` and `agent-gate-azure-writer`. Note each one's *Application (client) ID*
and the *Directory (tenant) ID*.

1. **Generate the key and certificate in the gate**: *Settings → Secrets → Generate a certificate*. Name it
   `key:azure-reader-arm` (one per target and principal), URI `https://management.azure.com`, optionally tick *Read-only account*
   for the reader (a label), and choose the **validity**: 1, 2, 3, 5 or 10 years (1 by default). The gate creates an RSA 3072 key and a
   self-signed certificate valid for the chosen time; the key never leaves the store. A longer validity means fewer
   rotations but keeps a leaked key usable longer; an Entra app-management policy may limit how long a credential
   may be valid (the upload is then refused – choose a shorter one). Confirm with your passkey, then download the
   certificate (PEM or CER).
2. **Upload the public certificate** to the app registration: *Certificates & secrets → Certificates → Upload
   certificate*. Do **not** create a client secret – the gate does not support them (they expire within two years at
   most and would be sent to the token endpoint on every mint; with a certificate only a signed 5-minute assertion
   leaves the gate).
3. **Note the expiry date where the operators see it** (the infrastructure repository's inventory, a calendar). The gate
   helps too: when a bundle is first used for minting it writes a `warning` / `certificate_expiring` audit record if the
   certificate expires within 60 days, and refuses an expired one (`credential_rejected`, audit
   `error` / `credential_expired`). Rotation, before the chosen validity runs out: *Replace* the record with *Generate a certificate*, upload the new
   certificate (both may be registered at once), unlock again (the reload drops the old tokens), then remove the old
   certificate from the app registration.
   A certificate made elsewhere (RSA, at least 2048 bits – the gate refuses shorter keys and EC keys; the secret is the
   private key and the certificate in one PEM bundle) can be pasted with *Add a secret* instead.
4. Repeat for the writer (`key:azure-writer-arm`, its own key – the policy requires a different `client_id` **and**
   `credential` for `ro` and `rw`).
5. **Role assignments** (subscription or resource group → *Access control (IAM)* → *Add role assignment* →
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

The target (the client IDs are not secret):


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


The `[targets.<name>.ro]` sub-table form is the same as `ro = { … }` on one line (in the Settings editor, which holds
the keys of one target, write `[ro]` and `[rw]`); TOML inline tables cannot span lines.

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
   write, Metadata read (mandatory). Nothing beyond what the `rw` set needs; the `ro` set in the policy requests only
   `read` (validation refuses anything else there), and the gate discards a token whose reported grant is wider than
   requested (`error` / `mint_escalated_grant` – check the App's permissions if you see it).
3. **Install the App** on the organization → *Only select repositories* → the repositories the agents may see. The
   installation ID is the number at the end of the installation's settings URL
   (`…/settings/installations/<installation_id>`); the *App ID* is on the App's page.
4. **Private key**: on the App's page *Private keys → Generate a private key*; GitHub downloads a PEM file (RSA,
   PKCS#1). Paste its content with *Settings → Secrets → Add a secret*: name `key:github-app-key`, URI
   `https://api.github.com` (for GitHub Enterprise Server the host of its `api_base`), not read-only (the same key serves
   `rw`). Then delete the downloaded file. GitHub App keys do not expire; rotate by generating a new key, *Replace* the
   record, unlock again and delete the old key on GitHub.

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


### Record names

| Record | Content | Used by |
|---|---|---|
| `key:azure-reader-arm` | private key + certificate of the reader principal (generated in the gate) | `ro` of that Azure target |
| `key:azure-writer-arm` | private key + certificate of the writer principal | `rw` of that Azure target |
| `key:github-app-key` | the GitHub App's private key (pasted) | `ro` and `rw` of the GitHub target |

The names after `key:` are yours – they only have to match `credential` in the target. Each Azure target (ARM, Graph, Log
Analytics) has its own `scope` and its own records.

## 7. Deploying files: `put_file` (from git or inline)

A `put_file` step deploys one file of a git repository, at an exact commit, to a path on an ssh target (design §6,
*put_file*). The agent commits and pushes its change and names the file; the gate fetches the content itself, shows
the human a diff against the file on the target, and after approval writes exactly the bytes it fetched. Two pieces
of policy are needed: a **source** (where content comes from) and a target's **`put` section** (where it may
go).

### The source

A source is a GitHub repository read through an existing `http` target of the gate whose API is the GitHub REST API
(`base_url = "https://api.github.com"`, or `https://<host>/api/v3` for GitHub Enterprise Server). The gate uses that
target's **`ro`** access – a static bearer token or, better, the GitHub App of §6 – and asks for two things:
`GET /repos/{repo}/commits/{commit}` (with `Accept: application/vnd.github.sha`; the answer must be exactly the
requested SHA, so an abbreviated or foreign object id cannot slip through) and
`GET /repos/{repo}/contents/{path}?ref={commit}` (with `Accept: application/vnd.github.raw+json`: the raw bytes).

```toml
[sources.site-infra]
description = "infrastructure repository"   # shown to the approver and to agents
target      = "github"                      # an http target of the policy (its ro access is used)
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
  or `mktemp` is needed. The directory of `dest` must exist and be writable by the account; the temporary directory
  (`.agent-gate-<random>.tmp`, mode 0700, holding the one file being written) is created next to `dest` and removed on any
  failure. An `ssh_prefix` of an rw filter is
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
