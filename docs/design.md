# agent-gate – design

Status: draft v0.8 (2026-12-06); M1, M2, G1, G2 (assignments UI, rw filters, audit forwarding, passkeys at approval), G3 (minted credentials) and the self-documenting MCP interface (§8.1) of [enhancement 0001](enhancements/0001-generalization.md), and `put_file` of M4 (§6.1) implemented, not deployed; targets defined in the UI with credentials bound in Passbolt ([enhancement 0002](enhancements/0002-targets-in-ui.md), §4.5) implemented 2026-12-09, not deployed.

This document describes the tool as built. Where it is heading is described in [enhancements/](enhancements/) – [0001 – generalization](enhancements/0001-generalization.md) (G4 open) and [0002 – targets in the UI](enhancements/0002-targets-in-ui.md).

## 1. Goals and non-goals

**Goals**
1. The agent never holds secrets – not even while access is activated.
2. Full read access (SSH and HTTPS) for diagnostics without prompts; the guarantee that a read is only a read comes **from the target or the gate**, never from the agent.
3. Generic writes (no catalogue of operations); every write is held, approved by a human over its verbatim content, and executed exactly as approved.
4. Secrets live only in Passbolt; a person activates their own, time-limited access by entering an OTP in the UI.
   (Changed 2026-12-17 by [0006](enhancements/0006-hosted-gate-and-runners.md) §5: the secrets live encrypted in the
   gate's own store, unlocked with a passkey; Passbolt is an optional additional source behind the passkey – §4 below.)
5. People sign in with Microsoft Entra ID – in the UI and from MCP clients – and reach exactly the targets their Entra app roles allow.
6. A general-purpose tool – nothing specific to one infrastructure in the code.

**Non-goals**
- Deciding whether an SSH command writes (not reliably possible – see §5).
- Interactive shells / PTYs for the agent.
- Protecting against a human who approves a harmful write (the gate only shows exactly what is being approved).
- High availability; one process on one VM.

## 2. Components and network

```
 people (browser)            agents (Claude Code, claude.ai connector, …)
      │ Entra sign-in              │ MCP + Entra access token (as the person)
      ▼ https://<host>/admin       ▼ https://<host>/mcp      (one address, one port)
┌──────────────────────────────────────────────────────┐
│ agent-gate (single Go process, dedicated VM)          │
│  entra      token validation, UI sign-in               │
│  access     role → target → ro|rw (assignments.json)   │
│  policy     ro modes, allowlist, masking               │
│  vault      one Passbolt account, RAM only,            │
│             personal activations with per-target TTL   │
│  executors  ssh │ http                                 │
│  approvals  rw queue, one owner per request            │
│  audit      JSONL, per person; → remote syslog         │
└─────────┬──────────────────────┬─────────────┬────────┘
     SSH / HTTPS            Passbolt API    login.microsoftonline.com
     targets
```

- **One listener:** everything is served on one address and port (`[server] listen`), TLS with one publicly trusted certificate (renewed in place, re-read without a restart), under one public base URL (`[server] url`, e.g. `https://agent-gate.example.com`). Paths (`internal/router`): `/mcp` – the MCP endpoint for agents; `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp` – its RFC 9728 metadata; `/admin/…` – the UI for people; `/` – redirect to `/admin/`; anything else `404`. Derived, not configured: MCP URL `<url>/mcp` (the Entra identifier URI), UI base `<url>/admin`, sign-in redirect URI `<url>/admin/callback`.
- **Source restrictions per path group:** `mcp_allowed_sources` applies to `/mcp` and the metadata, `ui_allowed_sources` to everything under `/admin`; both are optional and empty by default (no restriction) and are matched against the client address: the connection's remote address, and forwarded headers are never trusted – except `X-Forwarded-For` when `[server] trusted_proxy_hops = N` is set (hosted behind a TLS-terminating proxy, `docs/hosting.md`): then the address is the N-th entry from the right, a request without it is refused with 400, and `X-Forwarded-Host`/`-Proto` are never used. An exposed deployment sets `ui_allowed_sources` to the people's internal ranges – this replaces the earlier separate, private UI listener.
- **What the two sides share and do not share:** the UI's cookies (`__Host-` prefix, hence `Path=/`) are removed before a request reaches the MCP side, which takes identity from the bearer token only; no UI route exists outside `/admin`. UI security headers (CSP, `X-Frame-Options`, …) are set only on UI responses; the metadata's CORS header only on the metadata. Write deadlines are set per path group instead of server-wide: 1 minute on `/mcp`, lifted only once a request has passed the source filter, the rejected-request limiter, token verification and the role check (long-lived streaming responses of signed-in agents), 3 minutes on the UI (long enough for an activation – a Passbolt login takes up to ~30 s and activations queue), 1 minute on the rest.
- The **gate VM** is treated as a vault: no other services, SSH for humans only, automatic security updates, outbound traffic only to the targets, Passbolt and Entra.
- **Runners (2026-12-17, [0006](enhancements/0006-hosted-gate-and-runners.md) §7, §14; [runner.md](runner.md)):** a target with `via = "<runner>"` is reached through a runner in a private network: the runner connects out to `/runner/control` (WebSocket), and for each connection the gate needs it dials the target's `host:port` from its own literal list and copies bytes over one more WebSocket (`/runner/stream`). The executors are unchanged above the TCP connection: host keys and TLS are verified in the gate. Both sides prove their keys on every connection (the runner's key is approved into the sealed policy; the gate's identity key is a record of its store, usable only while somebody is activated), and every open is signed by the gate. `via` is never shown to agents.

## 3. People, roles and identity

| | |
|---|---|
| Identity | a person in one Entra tenant, identified by the token's **`oid`**; name and e-mail are labels. The same account signs in to the UI (authorization code + PKCE) and from MCP clients (the client runs the OAuth flow against Entra with a manually entered client ID; the gate only validates the v2 access token: signature, tenant issuer, `aud` = gate app, `scp` contains `mcp`). |
| Sign-in roles | Entra app roles `agent-gate-member` (may use the gate) and `agent-gate-admin` (may use the gate, sees all requests, locks everybody, edits role → target assignments in the UI). Without one of them the gate refuses the person entirely (UI: a refusal page; MCP: `403`). |
| Permission roles | app roles named `agent-gate-scope-<name>` (`<name>` = `[a-z0-9][a-z0-9._-]*`, whole value at most 63 characters, lower case), e.g. `agent-gate-scope-site`. So there are three kinds of app roles – `agent-gate-member`, `agent-gate-admin` and `agent-gate-scope-<name>`; any other role on the app registration is ignored by the gate, and an `assignments.json` keyed by anything but a scope role does not load. `assignments.json` in the state directory maps permission role → target → `ro` \| `rw` (optionally narrowed by an rw filter, §6); the person's right on a target is the highest over their roles, capped to `ro` where the target defines no `rw`. `agent-gate-admin` alone grants no target. |
| Targets | defined in the config (deployed by humans) or by administrators on the settings page, each change reviewed and confirmed, with their passkey where approvals need one (§4.5); neither holds assignments. A target defined in the UI uses a credential only where the credential's Passbolt resource allows it. |

> **Changed 2026-12-17** ([0006](enhancements/0006-hosted-gate-and-runners.md) §6, §12): nothing of the policy is
> deployed from a file any more. Targets (of every kind, minted credentials included), allowlists, rw filters,
> sources, unlock times, audit forwarding, the source restrictions, the Passbolt connection **and the role → target
> assignments** are stored in the state directory and changed by administrators under `/admin/settings`, each change
> confirmed with the administrator's passkey bound to that change (I4′). The `agent-gate assignments` command is gone.
> The rows above describe the earlier model.

**One decision point.** `internal/access` answers what a person may do on a target; every entry point – MCP tools, UI pages, approval, execution – goes through it. A target the person has no right on answers exactly like a target that does not exist (`not_found`), on every path, before anything else is looked at – so a person without rights never learns whether a target exists or is "locked".

**Order of checks** for every call: sign-in allowed → authorization → the person's activation for the target (`locked`) → policy / allowlist → execution. In the gate the first three are one function that returns the only handle through which a credential can be read; the vault re-checks the activation on every read.

**MCP specifics.** An unauthenticated request gets `401` with `WWW-Authenticate: Bearer resource_metadata=…, scope=…` (RFC 9728 metadata at `/.well-known/oauth-protected-resource/mcp`). Roles are taken from the token of every HTTP request, so a refreshed token takes effect at once; an MCP session can only be used by the person who created it. Rejected requests are limited per source (IPv4 address or IPv6 /64; at most 10 000 sources tracked, the least active evicted first; the limiter lives in `internal/ratelimit` and is shared with the UI). Every rejection counts in that limiter and is audited (`denied`) within the process-wide budget for unauthenticated requests (§12, *Unauthenticated clients*): a `403` (a valid token without the sign-in role) with the verified person, a `401` with the source address only. A person has at most 20 MCP sessions (creating another closes their oldest; a request that creates no session closes nothing, and concurrent initializes cannot exceed the cap); idle sessions close after 1 h.

**Signing keys** (Entra JWKS) are cached process-wide. A token that does not verify with the cached keys makes the gate download the keys again, at most once per 30 s measured from the end of the last completed download attempt (successful or not). The download runs detached from the requesting call (own 10 s timeout) and is shared by every verification waiting for it, so a client that gives up cannot use the slot up. Keys older than 24 h are refreshed on the next verification (same interval), so a key Entra removed stops being trusted; if that refresh fails, the cached keys keep working until they are 48 h old, then verification fails closed until a download succeeds – **after 48 h without a successful key download every MCP sign-in fails** (`401`) until Entra is reachable again. A failure (or a panic) of the download is a failed attempt: waiters get an error, nobody is stuck, the process keeps running. Entra discovery happens once at start: if it is unreachable, the gate exits and systemd restarts it (`Restart=on-failure`). RS256 only, RSA keys only, `use` other than `sig` ignored, an empty cache fails closed. Only the MCP client applications listed in `[entra] mcp_client_ids` (required) are accepted. A stolen MCP sign-in is worth nothing while its owner has no live activation, and never more than `ro` plus queuing writes.

**UI sessions** carry the roles of the sign-in and last at most 12 h; cookie `Secure`, `HttpOnly`, `SameSite=Strict`, CSRF token on every action.

## 4. Vault and activation

> **Changed 2026-12-17** ([0006](enhancements/0006-hosted-gate-and-runners.md) §5.5, decision 6): the gate always
> has its own secret store and the passkey is the only way to unlock. Passbolt is optional (`[passbolt]`): the
> account key and passphrase are one record of the store (`passbolt:account`, added with
> *Settings → Secrets* since 0006 §13; the `secrets` CLI is gone), nothing is sealed with `systemd-creds` and `agent-gate enroll` is gone. An unlock
> then takes the passkey **and** an OTP in one step: the store opens, the key in it logs in with the OTP as described
> below (same OTP limits, error classes, logout and wipe), and the records of both sources are served together; a
> name in both refuses the unlock ([credentials.md](credentials.md)). §4.1 and §4.2 below describe the former
> Passbolt-only gate and hold for the Passbolt step only.

### 4.1 What is stored on the gate VM
**Only the private key of the gate's one Passbolt account** – no separate password is ever typed:
- The armored private key and its passphrase are stored together as one **`systemd-creds` credential sealed to the gate VM's vTPM** (`--with-key=tpm2`). A copy of the disk is useless on another machine.
- Rationale: Passbolt account keys always carry a passphrase (go-passbolt-cli does not support passphrase-less keys), and `go-passbolt` needs both to log in. Sealing them together with the TPM is equivalent to "storing just the key" – the second factor is the OTP, verified by the Passbolt server.
- The account's **TOTP secret is a Passbolt resource shared with the personal accounts** of the people who may activate (never with the gate account itself); who may activate is managed by sharing. Rotate it when somebody leaves.
- Enrolment (one-off, by a human on the gate VM): `agent-gate enroll` reads the key file and passphrase from the terminal, verifies the login (asks for an OTP), and writes the sealed credential.

### 4.2 Activation
1. In the UI the signed-in person enters the OTP (from their own Passbolt) and optionally a maximum time.
2. The gate unseals the credential, creates a `go-passbolt` client, sets `MFACallback` to submit **that one OTP** (`POST mfa/verify/totp.json` → `passbolt_mfa` cookie; no retries – a wrong code is reported back) and logs in. **Every activation logs in**, even when secrets are already loaded, so every OTP is checked by Passbolt; a login that got no MFA challenge is refused (the account must have TOTP), not counted as a wrong OTP; a failed login changes nothing.
3. It fetches and decrypts the resources in the gate's folder and keeps them in memory (`mlock`, no swap) – one set shared by everybody – and records an activation **for that person only**: start time and TTL.
4. It logs out of Passbolt immediately and wipes the unsealed key and passphrase. The `passbolt_mfa` cookie is never persisted.

**Per target:** person P may use target T while `now < start + min(TTL, T.unlock_ttl or [unlock] default_ttl)`. A sensitive target can close after 30 minutes while others stay open for the day. Without a chosen time each target gets its own time; the activation never outlasts the longest target time of the person's targets. **OTP guessing.** Only an OTP that the Passbolt server actually rejected counts as a wrong OTP; a malformed OTP (not 6–8 digits) is refused before anything else and counts nowhere, and so does "Passbolt unavailable" (network, TLS, server error) – the vault returns the three outcomes as distinct errors, classified in one place. The limits live in the gate and a limited attempt never reaches Passbolt: per person at most 5 rejected OTPs in a sliding 15-minute window, then that person is refused for 15 minutes; gate-wide, because everybody types the same TOTP, at most 30 rejected OTPs of all persons in 15 minutes, then every activation is refused for 15 minutes (`rate_limited`). With the per-person cap, a global lockout takes six member accounts guessing together. Bounds: 480 guesses a day per account (p ≈ 0.14 % of success a day with ~3 valid codes per window), 2 880 a day in total (p ≈ 0.86 %), see `internal/gate`. A slot is reserved per person and gate-wide before Passbolt is asked (parallel attempts cannot exceed either limit) and released by `defer`; the UI keeps only one activation per person in flight. Each lockout is audited once when it starts (`denied`, `otp_lockout` / `otp_lockout_global`) – repeated global lockouts mean somebody is guessing: rotate the TOTP. A *Lock* or *Lock all* that happens while an activation's Passbolt login is in flight, or while the activation waits for another person's login to finish, wins: the activation is discarded ("locked while activating").

**End:** *Lock mine* (that person only), *Lock all* (admin), expiry, process restart. The secrets are wiped when the last live activation of anybody ends. Consequence, accepted (enhancement §3.4): which person reaches which secret rests on the gate's authorization alone.

A call without a live activation returns `locked`: "ask the user to activate their access in the agent-gate UI".

### 4.3 Resource naming in Passbolt
Credential forms: `ssh:<credential>` = OpenSSH private key, `token:<credential>` = HTTP token or `user:password`, `key:<credential>` = PEM private key material for [minted credentials](#54-minted-credentials) (an Entra service principal's RSA private key together with its certificate, or a GitHub App's private key). Other names (`wg:…`, the TOTP resource, unknown kinds) are ignored. Targets in the config refer to credential names, never to values; which kind is read follows from the access: `ssh` targets → `ssh:`, `http` with `auth = bearer | basic | digest | header:<Name>` → `token:` (`basic` and `digest` take `user:password`: with the resource's username field set, the gate sends that username, a colon and the resource's password, which may then contain colons; without it the password field holds `user:password` itself, and a password already starting with `<username>:` is taken as it is – added 2026-12-12), `http` with a minted `auth` → `key:`.

### 4.4 Verified about `go-passbolt` (2026-11-18)
- Latest tag `v0.8.4` (2026-11-05), MIT, tested against Passbolt API ≥ 5.6.1.
- `Client.MFACallback func(ctx, *Client, *APIResponse) (http.Cookie, error)` is invoked on a 403 from `/mfa/verify/error.json`; the original request is retried once. go-passbolt-cli implements interactive TOTP exactly this way – so an OTP from the UI can be passed in.
- Login is GPGAuth; no "remember this device" option on the client side.
- To verify before M1: Passbolt server version ≥ 5.6.1, and the server-side lifetime of the `passbolt_mfa` cookie (irrelevant if we log out right away).

### 4.5 Targets defined in the UI and credential binding

> **Changed 2026-12-17** ([0006](enhancements/0006-hosted-gate-and-runners.md) §6 and §12 "As built"): there is no
> `ui_targets` switch and no `targets.json` any more – every target is part of the stored policy (`policy.json`,
> sealed), edited on the same pages, and every policy change needs the administrator's activation and a passkey
> assertion bound to `policy:<change id>` and the hash of the whole proposed policy. The binding rules below now
> apply to **every** target: `tls_fingerprint` is allowed when the record carries the pin
> (`agent-gate:tls-fingerprint <hex>` in its description), minted credentials are allowed (the GitHub App's
> `api_base` host must match the record's URI), `approval_passkey` no longer exists (approval always needs a
> passkey), and the read-only mark is required wherever this section required it for UI targets. Audit: one `policy`
> record per change instead of `target` / `assignment`.
Administrators may define targets on the settings page in addition to the config's ([enhancement 0002](enhancements/0002-targets-in-ui.md)). Only where the config turns it on: `[server] ui_targets = true`; it is off by default, and then targets come only from the config, the settings page lists them read-only, the editor is not served, every change is refused by the gate and an existing `targets.json` is neither loaded nor changed (a warning in the start log). A UI target is the body of a `[targets.<name>]` table. It is validated by the config's rules against the config as loaded (`config.WithUITargets`): no name of the config, no minted credentials, and allowlists, rw filters and sources are named from the config. It is stored in `<state_dir>/targets.json` (`version` 1, the TOML text per target with who changed it and when; written atomically) and takes effect at once: the configuration in effect is replaced as a whole (an atomic pointer in the gate) together with the decider's catalogue. There is no restart and no activation is lost. A stored UI target that no longer validates is left out and reported (start log, settings page); a file that does not parse stops the start.

A change is prepared (validated, kept for 15 min, owned by the administrator), shown with a diff and confirmed. The confirmation needs the administrator's **passkey** where approvals need one (`[approval] passkey = "required"`, or the target's current or new definition sets `approval_passkey = "required"`); otherwise it is plain (Entra sign-in, CSRF, same origin), and a passkey offered anyway is still verified. The assertion is bound to `target:<change id>` and the change's hash; `gate.ApplyTargetChange` checks it with the same code as a write approval. The editor carries the hash of the definition it showed, so a change prepared against an older state is a conflict, also at confirmation. Writes and target changes are ordered by a read-write lock (`Gate.defMu`): submitting a write (checks and queuing, re-checking the revision after `preparePuts`), approving it and admitting each executed step hold it for reading (never over network I/O), a target change for writing. A change first rejects the pending writes on the target (`rw_decision`), then takes effect and raises the target's revision; an approved write carries the revisions it was approved for, and a step that finds one changed is not run. When a target is created under a name with stored rights, the review page lists them, and a confirmation is refused if they changed since. Every change is one `target` record (`code` create | update | delete, old and new hash, the new definition – in full, up to its limit of 16 KiB; the 4 KiB bound of other audit messages does not apply to it).

**Credential binding (I5).** The vault keeps each resource's URI, username and description next to its secret (`vault.Meta`, read with the secrets at activation). For a UI target, `lease.secret` hands out a credential only if `config.CheckBinding` passes for every access of the target that uses it:

- ssh: the URI is `ssh://host[:port]` or `host[:port]` and names the target's host and port (default 22), and the resource's username is the access's `user`;
- http: the URI has the scheme, host and port of `base_url` (default ports; the path does not matter);
- with `tls_server_name`, the URI's host is that name (the identity the certificate is verified for) instead of `base_url`'s host;
- a trusted read (`ssh-trusted`, `http-trusted`) and an `http-get` read with `extra_routes` also need a line `agent-gate:read-only` in the description (only on a line of its own, so "not agent-gate:read-only" is no mark).

A UI target also cannot set `tls_fingerprint` or `approval_passkey = "off"`, and its `ro.prefix` can only source a file under `/etc` (`. /etc/…;`). No ro access – of a UI target or of the config – may name an allowlist that an rw filter uses as its `ssh_allowlist` (that allowlist admits writes, which need approval). Hosts are compared literally. A refusal is an `error` / `credential_binding` record with the reason; the caller gets the generic `target_error`. The config's targets are not bound (deployed by a human).

## 5. `ro` channel

Each target has an **ro mode** in the config. The gate decides based on that alone, never by guessing what a command does.

| ro mode | For | Allowed | Read-only guaranteed by |
|---|---|---|---|
| `ssh-trusted` | MikroTik `policy=read`, Linux non-root user | any command | the target (account cannot write) |
| `ssh-allowlist` | Home Assistant SSH add-on, OpenWrt – root only | allowlisted program, parsed into argv | the gate (§5.1) |
| `http-get` | HA REST, cameras, Proxmox API | `GET`/`HEAD` + explicitly allowed read routes (e.g. `POST /api/template`) | the gate |
| `http-trusted` | APIs with a read-only token (Proxmox `PVEAuditor`), Azure with a `Reader` service principal, GitHub with a read-only App token (§5.4) | any method | the target |

### 5.1 `ssh-allowlist` – why it holds

An SSH `exec` request is **always** run by the remote user's shell (`$SHELL -c`). Therefore the gate:

1. Rejects input containing `; | & > < $ \` ( ) { } \n \r` or other control characters.
2. Splits it into argv (POSIX quoting rules).
3. Requires `argv[0]` to be on the target's allowlist; selected programs also have argument rules (below).
4. **Re-quotes every argument in single quotes** (`'…'`, `'` → `'\''`) and joins them – the remote shell sees only literals.
5. Prepends a **fixed prefix from the config** (e.g. `. /etc/profile.d/homeassistant.sh 2>/dev/null;`) – the prefix never comes from the agent.

Example allowlist (defined in the deployment config; full example in [examples/agent-gate.toml](../examples/agent-gate.toml)):
```toml
[allowlists.linux-read]
deny_paths = ["**/secrets.yaml", "**/*.pem", "**/id_*", "/etc/shadow"]

[allowlists.linux-read.programs]
cat        = {}
hostname   = { no_args = true }                       # with an argument it sets the hostname
find       = { deny_prefixes = ["-exec", "-ok", "-delete", "-fprint", "-fls"] }
# ip: read forms only; iproute2 abbreviations ("ip link se" == set) defeat deny_words
ip         = { args_pattern = '((-4|-6|-s|-d|-j|-br|-brief|-o) )*(a|addr|address|l|link|r|route|n|neigh|neighbor|neighbour|ru|rule)( (show|list)( (up|(dev|table|to|from|proto|scope|type|vrf|master|label) [A-Za-z0-9_.:/][A-Za-z0-9_.:/-]*))*)?' }
journalctl = { deny_options = ["rotate", "vacuum-size", "vacuum-time", "vacuum-files", "flush", "sync", "relinquish-var", "smart-relinquish-var", "cursor-file", "setup-keys", "update-catalog"] }   # refuses --cursor too (a prefix of cursor-file); --after-cursor passes
dmesg      = { deny_short_flags = "cCnDE", deny_options = ["clear", "read-clear"] }
ha         = { args_pattern = '(core|supervisor) (info|logs|stats|check)( --raw-json| --no-progress| --lines [0-9]+)*' }
```

Rule fields: `no_args`, `first_arg_in`, `last_arg_in`, `deny_words`, `deny_prefixes`, `deny_options`, `single_dash_long`, `deny_short_flags`, `args_pattern` (anchored regex over the arguments joined by spaces).

- **`deny_options` catches abbreviations.** getopt_long accepts any unambiguous prefix (`journalctl --rot` == `--rotate`, `dmesg --cle` == `--clear`), so an option is rejected when its name is a *prefix* of a denied name. `deny_prefixes` alone would miss these.
- **`deny_short_flags`** also catches combined flags (`dmesg -Hc`).
- Prefer **`args_pattern` listing read subcommands** over listing forbidden verbs – new write subcommands then stay denied. Programs that accept abbreviated subcommands defeat `deny_words` entirely (iproute2: `ip link se …` is `set`, `ip netns ex …` is `exec`), so for them `args_pattern` is the only safe form.
- Never allowed: interpreters (`sh`, `python`, `awk`, `sed`), editors, `tee`, `dd`, `cp`, `mv`, and programs that set state when given arguments (`date`, `hostname` with args).

Output filtering (`grep`, `jq`) is done by the agent locally – the gate runs a single program, no pipes.

### 5.2 `http-get`
- The agent sends a method, a path (relative to the target's `base_url`) and an optional body. Absolute URLs, `..`, other hosts → rejected.
- `extra_routes` are `METHOD /path` with `*` matching any characters within one path segment (never `/`, never an empty, `.` or `..` segment); the method is compared case-insensitively, the query string is not matched (`policy.RouteMatch` – the same matcher as the http rules of rw filters, §6). Until 2026-12-05 the matcher compared the route literally, although `*` was already documented.
- `deny_routes` (http-get only, added 2026-12-15) are written like `extra_routes`, and the method may also be `*` (any method), e.g. `deny_routes = ["* /goform/*"]` for a device whose GET handlers change settings. They are checked first: a request matching one is refused (`denied`) even if it is a GET/HEAD or matches an `extra_routes` entry. They are matched against the decoded path the target receives (`httpexec.ResolvePath`, so `%67oform` is `goform`) with repeated and trailing `/` collapsed (`/goform//x/` is `/goform/x`); paths stay case-sensitive and `*` stays within one segment – `/goform/a/b` needs `* /goform/*/*`. They only narrow reads, so a UI target needs no read-only mark for them. `rw` takes none (writes are approved one by one). The target sheet lists them under "Refused routes" and `list_targets` counts them.
- The gate adds the authorization header from the vault (the agent never sees it) and refuses (`bad_request`, before anything is sent) `Authorization`, `Cookie` and the other credential, routing and framing headers an agent may not set (`httpexec.DeniedRequestHeaders`, any `proxy-…`). Until 2026-12-06 such a header in `ro` was refused only by the executor and reported as `target_error`.
- `auth = "digest"` (HTTP Digest, RFC 7616 / 2617 – IP cameras, NVRs and similar devices often accept nothing else): the gate sends the request without a credential, and when the answer is `401` with a Digest challenge it sends the request once more with the answer to it (`httpexec`, `digest.go`); the password itself never goes over the wire. Supported: `MD5`, `MD5-sess`, `SHA-256`, `SHA-256-sess` (preferred when offered), `qop=auth` or none; `auth-int` only, `userhash` and other algorithms fail with an error and no credential is sent. A `401` without a usable Digest challenge is an error, not passed back. The first, unauthenticated request reaches the target too (audit shows one call); a body is sent with both requests. Added 2026-12-12.
- Headers that make servers treat a request as another method or route (`X-HTTP-Method-Override`, `X-Original-URL`, …) are refused in `ro`; names are compared case-insensitively and with `_` equal to `-` (CGI/PHP-style stacks treat them the same).
- Target TLS is verified: by default against the system CAs for the host of `base_url`; with `tls_fingerprint` by pinning the SHA-256 of the leaf certificate instead (self-signed LAN devices; breaks at every certificate renewal); with `tls_server_name` against the system CAs for that DNS name instead of the host of `base_url`. `tls_server_name` is for a target reached by its LAN address whose certificate (e.g. Let's Encrypt) names only a DNS name – reaching it through its public name would go through hairpin NAT and the target would see every client as the router. The connection goes to the host of `base_url`; the name is sent as SNI and the certificate's chain, validity and name are verified as usual (`tls.Config.ServerName`) – nothing is skipped. The `Host` header stays the host of `base_url`: it then names what the gate really connected to, matches what the approval page and audit show, and the targets this is for (Home Assistant) do not route by `Host`; a target that does needs its own option, not a side effect of this one. `tls_server_name` takes a host name only (no scheme, port, path, IP, wildcard or trailing dot), needs an `https` `base_url`, is refused on `ssh` targets and together with `tls_fingerprint` (two different verification policies). `tls_legacy_rsa = true` (https only, any verification policy) additionally offers the TLS 1.2 RSA key exchange suites (`TLS_RSA_WITH_AES_128/256_GCM_SHA*`) that Go dropped from its defaults – for old devices such as IP cameras that offer nothing else; no forward secrecy, the certificate is verified as configured (added 2026-12-12). Both settings apply to every request to the target – `ro_http`, approved `rw` steps and `put_file` source fetches.

### 5.3 Limits
Input is bounded before anything else is done with it: a target name that cannot be a target name (`^[a-z0-9][a-z0-9-]{0,62}$`) answers `not_found` without being echoed; an `ro_exec` command and an `ro_http` path at most 16 KiB, a body at most 256 KiB, at most 32 headers (name ≤ 256 B, value ≤ 8 KiB) – the same caps as in `rw`. Timeout (default 30 s), output size (default 256 KiB, truncated with a note). Concurrency per target and a rate limit per person are planned.

### 5.4 Minted credentials

Azure Resource Manager, Microsoft Graph and the GitHub REST API are ordinary `kind = "http"` targets. One solution per service, so the two look alike:

- **Azure:** a service principal authenticating with a **certificate**; **GitHub:** a **GitHub App**.
- In both cases a **private key in the gate's Passbolt folder** (`key:<credential>`), a **short-lived token minted in memory** (`internal/mint`), and a **read-only identity / permission set for `ro` and a separate one for `rw`**.

Everything else about such a target – ro modes, rw approval, roles, per-person activation, audit – is unchanged; only where the bearer token comes from differs.

```toml
[targets.azure-arm]
kind = "http"
base_url = "https://management.azure.com"

[targets.azure-arm.ro]                     # = ro = { … } on one line (TOML inline tables cannot span lines)
mode       = "http-trusted"
why        = "service principal has only the Reader role"
auth       = "entra-client-credentials"
credential = "azure-reader"                # Passbolt: key:azure-reader
tenant_id  = "…"
client_id  = "…"                           # the reader principal
scope      = "https://management.azure.com/.default"

[targets.azure-arm.rw]
auth       = "entra-client-credentials"
credential = "azure-writer"                # another principal, its own key
tenant_id  = "…"
client_id  = "…"
scope      = "https://management.azure.com/.default"

[targets.github]
kind = "http"
base_url = "https://api.github.com"

[targets.github.ro]
mode            = "http-trusted"
why             = "token minted with read-only permissions, verified"
auth            = "github-app"
credential      = "github-app-key"         # Passbolt: key:github-app-key
app_id          = "123456"
installation_id = "7890"
permissions     = { contents = "read", pull_requests = "read", issues = "read", metadata = "read" }
repositories    = []                       # optional

[targets.github.rw]
auth            = "github-app"
credential      = "github-app-key"         # the same App, a wider permission set
app_id          = "123456"
installation_id = "7890"
permissions     = { contents = "write", pull_requests = "write", issues = "write", metadata = "read" }
```

| Field | `auth = "entra-client-credentials"` | `auth = "github-app"` |
|---|---|---|
| `credential` | `key:<credential>`: PEM bundle – RSA private key (PKCS#1 or PKCS#8, ≥ 2048 bits) **and** its certificate | `key:<credential>`: the App's private key (PEM) |
| identity | `tenant_id`, `client_id` (GUIDs) | `app_id` (numeric id or client id), `installation_id` |
| what the token may do | `scope`: exactly one `…/.default` resource scope; the rights are the principal's role assignments | `permissions`: the requested set (`read` < `write` < `admin`); optional `repositories` (names without owner) |
| override (tests, sovereign clouds, GitHub Enterprise) | `mint_authority` (https only; default `https://login.microsoftonline.com`) | `api_base` (https only; default `https://api.github.com`, GHES `https://<host>/api/v3`) |

Validation (all problems reported at once, construction of the minters at config load is part of it): client secrets are not supported – there is no `client_auth` setting, an Entra key is always a certificate bundle; for GitHub there is no "all permissions of the installation" mode; `ro` and `rw` of a target must not produce the same minter (Entra: different `client_id` **and** different `credential`; GitHub: a different permission set); every permission of a GitHub `ro` must be `read` – so `http-trusted` on a GitHub App target is guaranteed by the target: GitHub never issues more than requested, and the gate additionally discards a token whose reported grant is wider than requested; the minted-credential fields are refused on `ssh` targets, on static `auth` values, and the Entra fields with `github-app` (and vice versa); a target with a minted access must have an `https` `base_url`. Both ro modes work: `http-trusted` (the identity cannot write) and `http-get` (the gate allows only `GET`/`HEAD` and the listed `extra_routes`).

**Call path.** A minted token is obtained only through the path every credential takes: sign-in → authorization → the person's live activation for that target (`admit`) → lease → `vault.Get` of `key:<credential>`, which re-checks the activation. Only then is the process-wide token cache asked (`mint.Cache`): a cached token is returned, otherwise one mint runs (concurrent callers share it). The key is wiped as soon as the cache has its copy; the token is handed to the HTTP executor as a bearer credential and wiped after the call. Each call needs its own live activation, also when the token is cached – a token is never served to anybody who did not just pass the same checks. `ro` uses the `ro` minter (Reader principal / read permission set); an `rw` step uses the `rw` minter, only when the approved step executes.

**Lifetime and wiping.** Tokens live only in memory, until shortly before they expire (2 min margin, at most 24 h). The cache is wiped whenever the vault wipes or replaces its secrets – the last live activation ends (expiry, the last *Lock*, *Lock all*) or a further activation reloads them – and on shutdown (which also ends mints in flight and waits for them). The cache generation is taken before the key is read, so a key read before a wipe cannot mint, and a mint in flight during a wipe never repopulates the cache (its caller gets `locked`). If a target answers `401` to a minted token, that token is dropped so the next call mints afresh; the call itself is **not** retried (the result says so: `note` in `ro_http`, the step error in `rw`).

**Timeouts.** Minting happens inside the call's deadline (`ro`: the per-call timeout, default 30 s; `rw`: the step timeout). A slow token endpoint makes the call fail with `unavailable`; the detached mint is bounded by its own timeout (10 s per request, 30 s overall), its result is cached if it succeeds.

**Errors towards the agent** are generic; the provider's error code and a bounded, sanitized description go to the audit record only:

| `mint` error | Agent sees | Audit |
|---|---|---|
| `ErrRejected`, `ErrInvalidSecret` (incl. an expired certificate) | `credential_rejected`: "credential for this target was rejected by the provider; tell the operator" | `error` `mint_rejected` (`credential_expired` for an expired certificate) |
| `ErrUnavailable` (network, 5xx, 429) | `unavailable`, "try again later" / "try again in N seconds" (Retry-After) | `error` `mint_unavailable` |
| `ErrBadResponse` | `target_error`: "unexpected answer from the token provider; tell the operator" | `error` `mint_bad_response`; a GitHub grant wider than requested is `error` **`mint_escalated_grant`** – the App is misconfigured |
| `ErrWiped` (locked meanwhile) | `locked` | – |
| the call's deadline | `unavailable`, "did not answer in time" | `error` `mint_timeout` |

**Audit.** No record per call beyond the usual `ro` / `rw_result`: a `mint` record is written once per newly minted token (target, `ro`/`rw`, the person on whose behalf, the expiry – never the token), and every failure is recorded. **Certificate expiry:** the gate cannot see a certificate before the key is loaded, so when an Entra bundle is first used for minting it checks the certificate: expiring within 60 days → one `warning` record `certificate_expiring` (once per process, minter and certificate); already expired → refused before anything is sent (`credential_rejected`, `error` `credential_expired`).

**Masking.** Tokens currently cached are masked in `ro` output and results like loaded secrets (§7), and the token of the current call even if it was just dropped. The approval / execution check "request contains the target's own credential" (§6) covers the target's PEM keys and its currently cached tokens.

**Read routes that are `POST`** use the existing `extra_routes` of an `http-get` target – no new mechanism. Examples: Azure Resource Graph `POST /providers/Microsoft.ResourceGraph/resources`; Log Analytics `POST /v1/workspaces/*/query` (another host, `https://api.loganalytics.io` – its own target). With `http-trusted` and a `Reader` principal they need no listing.

**GitHub GraphQL is not offered for reads.** A query and a mutation are both `POST /graphql`; the method cannot tell them apart. On a target whose `ro` uses `auth = "github-app"`, `ro_http` refuses any path ending in `/graphql` in any mode (`denied`, before anything is minted). In `rw` it can be submitted – the human sees the body.

## 6. `rw` channel

1. The agent calls `rw_request` with the target, the content (SSH command as a string / HTTP method + path + body) and a reason.
2. The gate creates a request: `id`, **requester** (Entra `oid` + name of the person the agent signed in as), session (informational only), target, **canonical content**, `sha256(content)`, timestamp, expiry (default 30 min). State `pending`.
3. The UI shows it to the requester: verbatim content (for SSH exactly the string that will be sent; for HTTP method, URL, formatted body), reason, target – unmasked; a request containing the target's stored credential cannot be approved (see below).
4. **Only the requester approves**, or rejects. Approval is bound to `id` + hash and executes **only once**.
5. The gate executes exactly the stored content with the target's `rw` credential and records output and exit code → `done` / `failed`.
6. The agent fetches the result via `rw_status(id)` (a long blocking call would hit the MCP timeout).

In `rw`, SSH commands are sent **as is** (the target's shell interprets them) – by design: generic writes, the verbatim text is what gets approved. Under an rw filter (below) they are parsed and re-quoted instead.

**Batch:** an `rw_request` may contain a list of steps; it is approved as a whole, executed in order, and stops at the first failure.

**As implemented (M2 + G1):**
- A request is validated when submitted (the person has `rw` on the target, 1–20 steps, `reason` required (≤ 2000 B); SSH text max 16 KiB; HTTP path ≤ 16 KiB, body ≤ 256 KiB, ≤ 32 headers; method, path, headers and body checked as in `ro`) – a malformed request never reaches the human.
- **What the approver reads is what runs:** every text field (SSH command, reason, HTTP path and query, header names and values, body) must be valid UTF-8 of printable characters, plus tab and – in multi-line fields – newline. Control characters (including CR), format characters (bidirectional overrides, zero-width characters, BOM), private-use and unassigned code points, U+2028/U+2029 and non-ASCII spaces are refused, and so is everything with the Unicode property Default_Ignorable_Code_Point (variation selectors, Hangul fillers, invisible operators, …; table from Unicode 16.0) and the blank Braille pattern U+2800. Emoji ZWJ sequences are refused as a consequence (U+200D); plain emoji are fine. At most 3 combining marks may follow a base character, and a combining mark may not start a field or a line. Binary HTTP bodies are not supported in `rw`.
- **No secrets in requests – checked at approval, not at submission.** Submitting never looks at secret values: a check there would be an oracle (an agent could test thousands of candidate values per call against every secret in memory). When the requester opens the request in the UI and before every executed step, the gate compares the request with the credentials of the request's **own target** only – its `ro` and `rw` credential values and the password part of a `user:password` value – and only values of at least 8 bytes (shorter credentials are not matched: a known limitation). A match is shown only to the human ("this request contains a value matching the target's stored credential and cannot be approved – reject it", no approve button); for the agent the request simply stays `pending` until the human rejects it or it expires. If the check fires before a step (possible only when credentials changed after approval), the step fails with "refused by policy". Both are audited as `denied` / `secret_in_request` with the principal (once per request at approval), never with the secret or the matching text. The request content is shown in the UI **without masking**; results stay masked.
- A person without a live activation may submit; **approval requires the requester's activation to be live for every target of the request** (the UI says so).
- Authorization (`rw` on every target) is checked again at approval – with the roles of the approving UI session, which may differ from the submitting token – and again immediately before every step is executed.
- The approve form carries the content hash; the gate re-checks it and moves the request `pending → running` exactly once.
- **Passkey at approval (G2)**, configurable globally (`[approval] passkey = "off" | "required"`, default `off`) and per target (`approval_passkey`); the target's value wins in both directions, and a request touching several targets needs a passkey if any of them requires one (`config.PasskeyRequired`). Where required, approving needs a **user-verified WebAuthn assertion** (platform passkey or security key with PIN / biometrics) whose challenge is derived from a fresh nonce, the person's `oid`, the request id and the content hash (`internal/passkey`), so an assertion for one request cannot approve another. **Enforcement is in the gate, not in the UI:** `Gate.Approve` decides from the configuration whether a passkey is needed; without ceremony material it refuses (`passkey_required`). `ApproveWithPasskey` takes only the material – the pending blob from `BeginPasskeyApproval` and the browser's response – and itself calls `passkey.FinishApproval` with the id and hash **of the stored request** and the `oid` of the approving person. Order: sign-in → own request (`not_found` for anybody else, `forbidden` for an administrator) → `rw` and activation re-checks (`locked`) → rw filters and the own-credential check → **passkey** → the approve-once transition. A failed check leaves the request pending. `BeginPasskeyApproval` runs the same checks before it issues a challenge, so a person without rights never gets a passkey prompt. One-time use: the UI keeps the pending blob only in the server-side session (one approval ceremony per session; a new begin replaces it; every finish attempt and the end of the session delete it), and the gate additionally remembers finished ceremony ids (success or failure) until they would have expired and refuses a second use. A sign counter that does not increase is refused and recorded as an `error` record `passkey_clone_suspected`. A person without a registered passkey cannot approve where it is required (the page links to the passkeys page; there is no bypass and no administrator override). Passkeys are kept in `passkeys.json` in `state_dir` (public keys only, written atomically, re-read when changed outside the gate); a file that is broken, or missing after it existed, fails closed: approvals that need a passkey are refused with an operator-facing message (`passkey_unavailable`), never treated as "nobody has passkeys". Audit: `rw_decision` names the passkey used (label + short credential id); refusals are `denied` with `passkey_required`, `passkey_failed` (one generic code towards the person – verification, expiry, binding mismatch, reuse – with the detail only in the record) or `passkey_unavailable`. Neither the response nor the pending blob is ever recorded. The MCP side has no approve tool and gains nothing.

  > **Changed 2026-12-17** ([0006](enhancements/0006-hosted-gate-and-runners.md) §6): approving a write **always**
  > needs a passkey. `[approval] passkey` and `approval_passkey` are refused by the configuration with a message;
  > `Gate.Approve` is gone and `ApproveWithPasskey` verifies the assertion in every case.
- Each step has its own timeout (default 2 min); an SSH step succeeds on exit code 0, an HTTP step on status < 400. The results of the steps done so far are stored as the batch runs (`rw_status` and the UI show them while it is still `running`).
- Requests expire after 30 min, at most 20 pending per person; the queue lives **in memory** – a restart drops it (the audit log keeps `rw_request`, `rw_decision` and one `rw_result` per step).
- A request is visible only to its requester (MCP `rw_status`, UI); another person's ID answers `not_found`. `agent-gate-admin` sees all requests in the UI and may reject, never approve.
- `rw_request` and `rw_status` return a link to the request in the UI (`<url>/admin/rw/<id>`) for the agent to give to the human.

**rw filters (G2).** An rw assignment may be narrowed by an **rw filter**: what a role may *submit* for writing on a target, e.g. "restart Home Assistant" or "light and switch services". A filter never replaces approval. Filters are defined in the config (`[rw_filters.<name>]`, part of the target policy – I4 – and never editable in the UI) and referenced by name from an assignment (`assignments.json` version 2: `{"right": "rw", "filter": "<name>"}`; a filter with `ro` is invalid). A filter has a description (shown to administrators and agents) and at least one rule:

- `http = ["METHOD /path/glob", …]` for http targets – the matcher of ro `extra_routes` (§5.2). The submitted path is resolved as the executor resolves it (`httpexec.ResolvePath`: no dot segments, no encoded `.`, `/`, `\`), its decoded form must not contain `?` or `#`, and "METHOD /decoded-path" must match a route; the query string is not matched; headers that can change the method or route (`X-HTTP-Method-Override`, `X-Original-URL`, …, §5.2) are refused. The stored path is the executor's form (decoded, then escaped) plus the query as given, so `/api/services/%6cight/turn_on` is stored, shown and sent as `/api/services/light/turn_on`.
- `ssh_allowlist = "<allowlist>"` for ssh targets – the shell-free argv engine of §5.1, unchanged: the command is split (`policy.Split`, metacharacters refused), checked against the allowlist (program, argument rules, denied paths) and stored **re-quoted** (`policy.RemoteCommand`) – what is hashed, shown, approved and executed is `'ha' 'core' 'restart'`; free-form shell is not available under a filter.
- `ssh_prefix = "<one line>"` (optional, with `ssh_allowlist`; validated like the `prefix` of an `ssh-allowlist` ro access, taken only from the config) – prepended with one space at execution, exactly like the ro prefix of §5.1; this is how a filter expresses "restart Home Assistant" when `ha …` in the SSH add-on needs `. /etc/profile.d/homeassistant.sh;`. **The prefix is part of the stored, hashed request:** at submission the admitting filter is chosen deterministically (the first by name among the person's filters that admits the command), and its prefix is stored with the step (`approval.Step.Prefix`, covered by the content hash) next to the canonical command; the target receives `prefix + " " + command`, byte for byte what the approval page shows (the prefix marked as "fixed by policy", with the filter's name). At approval and before every step the prefix is derived again from the current configuration and assignments; if it differs from the stored one – the filter's `ssh_prefix` changed, or another filter now admits the command first – the request no longer fits (`rw_filter`) and has to be submitted again. A request submitted while the person's `rw` was unfiltered has no prefix and executes as stored.
- A regex over raw shell text is deliberately not offered – it cannot be made sound.

**The effective rule** (`access.Decider.WriteScope`, the one decision point): collect the person's permission roles that grant `rw` on the target; if **any** grants unfiltered `rw`, writes are unrestricted; otherwise every step must satisfy **at least one** of the filters of those roles (the union; each step of a batch may match a different one). `ro` is unaffected. **Fail closed:** an assignment whose filter does not exist in the current config or has no rule for the target's kind grants only `ro` – never unfiltered `rw` – and is flagged on the admin page and by `assignments list`. The check runs at **submission** (refused with code `rw_filter`, the message lists the applicable filters by name and description and says what form a step must have), at **approval** (`MayApprove`: no approve button, `Approve` refused) and **before every executed step**, each time with the roles of that moment and the assignments and config current then: a filter added or narrowed after submission blocks the approval (or the remaining steps) of a request that no longer fits, a filter removed makes it approvable. At approval and execution a step must still be in canonical form – a request submitted while the person's `rw` was unrestricted (raw shell, an unnormalized path) does not fit a filter added later. Refusals are `denied` records with code `rw_filter`; `list_targets` shows `"rw": "filtered"` and the filters' descriptions. Assignment changes record the filter (`filter_old=… filter_new=…`).

### 6.1 `put_file` – file content from git, approved as a diff (M4)

A write step whose content the agent cannot supply: the agent names a file in a configured repository at an exact commit and its destination on an ssh target; the gate fetches the content **itself**, shows the human a diff against the file on the target now, and after approval writes exactly those bytes. What was reviewed in git is what is deployed. Purpose: deploying configuration (Home Assistant YAML) through the gate.

**The step** (`rw_request`, next to `exec` and `http`): `{"put_file": {"source": "<source>", "commit": "<sha>", "path": "<repository path>", "dest": "<absolute path>"}}`.
- `commit`: the full lowercase hex SHA – 40 characters (64 in SHA-256 repositories); a branch, tag, abbreviation or uppercase is refused before anything is fetched (they can move). `path`: relative, forward slashes, no `.`/`..`/empty segment, no leading or trailing `/` (`policy.CleanRel`). `dest`: absolute and normalised – no `..`, no `//`, no trailing `/`, not a root itself (`policy.CleanAbs`), last element ≤ 200 bytes. Both ≤ 1024 bytes and single-line text by `checkText`, with no leading or trailing whitespace, no tab and no two spaces in a row (the approval page would show such a name collapsed).
- Only on `kind = "ssh"` targets with a `put` section; a batch may mix `put_file` and `exec` steps (deploy, then reload); one `put_file` step per destination.
- **Inline variant** (added 2026-12-13): where the target's `put` section sets `inline = true`, the step may be `{"put_file": {"content": "<whole file>", "dest": "<absolute path>"}}` instead – the agent supplies the content, nothing is fetched from git. Reading and pinning the current file, the diff, the hash binding, the text rules, roots, `deny_paths`, rw filters, the own-credential check and `target_changed` are the same; only the provenance is not verified (the approval page labels the content as sent by the agent). For deployments where a git source would need the gate to hold repository access.

**Configuration** (§11): `[sources.<name>]` – `description`, `target` (an existing http target whose API is the GitHub REST API), `repo` (`owner/name`), `paths` (repository globs, required), `provider` (only `github`). `[targets.<name>.put]` – `sources`, `roots` (dest must lie inside one), `deny_paths` (never writable this way), `mode` (of new files, default `0644`; permission bits only). rw filters gain `put = ["<dest glob>", …]`. Globs (`policy.MatchGlob`): segments matched by `path.Match`, `**` as a whole segment matches any number of segments; destination globs start with `/` or `**/`.

**Authorization** – every path through `authorize` / `admit`, no new way to a credential:

| | Destination (rw) | Source's target (ro) |
|---|---|---|
| submit | `rw` + live activation (the current file is read) | `ro` + live activation (the content is fetched); without `ro` the source does not exist for the person: `not_found`, word for word like an unknown source |
| approval | `rw` + live activation (as every step) | `ro` still (no activation: the content is already held, nothing is read) |
| execution, before the step | `rw` + live activation, rw filters, own-credential check | not needed |

Policy – the source's `paths`, the target's `put` (source allowed, inside `roots`, not `deny_paths`) and the rw filters (under a filtered `rw` the step must match a filter with a `put` rule; a filter without one admits no `put_file`; unfiltered `rw` admits it) – is checked at all three points with the roles, assignments and configuration of that moment.

**Submit** (`Gate.preparePuts`, after every check that needs no credential):
1. Fetch through the source target's `ro` access (static bearer or the GitHub App token of §5.4): `GET /repos/{repo}/commits/{commit}` with `Accept: application/vnd.github.sha` – the answer must be exactly the requested SHA (a JSON `sha` is accepted too), so an abbreviated or foreign object id cannot slip through; then `GET /repos/{repo}/contents/{path}?ref={commit}` with `Accept: application/vnd.github.raw+json` (raw bytes; a JSON answer means "not a file" and is refused). 404 → a clear `bad_request` ("not a commit of …", "does not exist at commit …"). Both reads are audited (`ro`, path and status, never content). Another provider would be one more function of the shape of `githubFetch`.
2. Content rules: at most 256 KiB, valid UTF-8, no CR ("convert it to LF"), and `checkText` (no control, invisible, bidi characters …) – the human must be able to review it; at most 1 MiB for all files of a request. The content is kept **in memory** with the request (`approval.PutFile.Content`, never serialized) and dropped when the request becomes final; its SHA-256 is computed.
3. Read the destination with the target's `rw` credential (the state command below): absent, or a regular file – a symlink, directory or anything else is refused; its mode, numeric owner and content (up to 1 MiB; a larger file cannot be replaced). If it is text within 256 KiB it is kept for display, **masked** (§7); otherwise (binary or over 256 KiB) the page says "binary or too large to show as text" and shows the full new content instead of a diff – allowed, because the old file is still pinned by its SHA-256.
4. **The hashed form** (`approval.PutFile` JSON, part of the request hash): source, repo, commit, path, dest, new SHA-256 and size, the mode that will be applied (the existing file's, or `put.mode`), and the old state (absent, or SHA-256, size, mode and owner). The request hash therefore pins what is written and what it replaces; execution verifies the held bytes against the new SHA-256.
5. New content equal to the current file → refused with `unchanged` (nothing is queued; friendlier than a no-op approval).

**Approval page** (§9): labelled facts – source with its description, repository, full commit, change (new file / overwrite), sizes, mode and owner, both SHA-256 – the path and destination in a quoted block ("named by the agent"), a unified diff (old → new, 3 lines of context, hunks, line numbers, a `-`/`+` gutter and a tint per line, "\ No newline at end of file"; own Myers implementation in `internal/diff`, with a size guard: more than 1 500 edits → "too many changes", the full content instead), and the **full new content** byte-exact in an expandable `<details>` (open when there is no diff to read). Both texts are data: quoted blocks labelled by origin ("on the target now", "from git, commit …"), never badge or alert styles. The old side is masked again at render; masked spans are marked and the page says the diff is approximate there. The new content is shown verbatim, and the own-credential check (§6) runs on it: a match blocks approval. The agent never receives either content or the diff – `rw_request` / `rw_status` return metadata only (sizes, hashes, new / overwrite, the step result).

**Execution** (`Gate.rwPut`), in step order, after the usual re-checks (rights and activation of the destination, rw filters, put policy, own-credential check):
1. Read the destination again; if it differs from the pinned state in any way (content, mode, owner, type, appeared, disappeared) the step fails with `target_changed: … nothing was written – submit the request again` and the batch stops.
2. Write the held bytes to `<dir of dest>/.agent-gate-<128 random bits>.tmp`, created exclusively with mode 0600 before any byte is written; give it the replaced file's owner where the account can (`chown` failing is reported, not fatal) and the final mode; check that dest is still of the pinned type; rename it over dest (atomic in one directory). The parent directory must exist – creating directories is an `exec` step the human sees. On any failure after the temporary file was created it is removed (a failure of that removal is reported with the file's name).
3. Read it back; a content or mode mismatch is a failure ("verification failed").

The commands (`internal/gate/putcmd.go`, every one `sh -c '<script>'` so the target's POSIX sh runs it whatever the login shell; `D` = `policy.Quote(dest)`, `T` = the quoted temporary name; content only on standard input):

| Command | Script |
|---|---|
| state | `if test -L D; then echo agent-gate-state symlink; elif test -d D; then echo agent-gate-state directory; elif test -f D; then echo agent-gate-state file && ls -ldn D && n=$(wc -c <D) && echo $n && if test $n -le 1048576; then cat D; fi; elif test -e D; then echo agent-gate-state other; else echo agent-gate-state absent; fi` |
| write | `umask 077 && set -C && cat >T` |
| install | `[chown UID:GID T 2>/dev/null \|\| echo agent-gate-chown-failed; ]chmod MODE T \|\| exit 4; if test -L D \|\| test -d D; then exit 3; fi; test -f D \|\| exit 3` (new file: `if test -e D; then exit 3; fi`) `; mv -f T D \|\| exit 5` |
| cleanup | `rm -f T` |

The gate parses the mode and numeric owner from `ls -ldn` (GNU and BusyBox `stat` formats differ) and hashes what `cat` returns (no `sha256sum` on the target). Paths always start with `/`, so no argument can be taken for an option. The rw `ssh_prefix` of an rw filter is **not** applied to these commands: it prepares a login environment (e.g. for `ha`), and file operations need none. Residual: a process on the target that changes the file in the milliseconds between the state read and the rename (content only – type changes are caught by the install command) is not detected; the gate prevents overwriting a file that changed while the human was reviewing, not a concurrent writer on the target.

**Audit:** `rw_request` names source, path@commit, dest, sizes and both SHA-256 (never content); the decision as usual; `rw_result` with the same summary and the result ("replaced/created …, sha256 …, mode …, owner kept / not kept").

## 7. Masking

Applies to `ro` output, `rw` results and the audit log – not to the content of an `rw` request in the UI preview: a request containing its target's credential cannot be approved (§6), so the approver never approves text they cannot see. For `put_file` (§6.1) the **current file read from the target** is target output and is masked (at submission and again on the approval page, masked spans marked); the new content from git is what is approved and is shown verbatim (and checked for the target's own credential).

- **Denied paths** (for `ssh-allowlist` targets): an argument matching a glob (`**/secrets.yaml`, `**/.storage/auth*`, `**/*.pem`, `**/id_*`, `/etc/shadow`, …) → rejected with `masked_path`; also checked: the value of `--opt=value` and a value attached to a short option (`-f/etc/shadow`). With denied paths set, an argument with a `..` segment or through one of the links of `/proc/<pid>` to other files (`root`, `cwd`, `fd`, `exe`, `task`, `map_files`: `/proc/self/root/…` reaches any file) is refused too, since no glob can judge it; the rest of `/proc` stays readable.
- **Values by pattern** (regex with a named group `secret`, replaced by `«masked:<rule>»`):
  - PEM blocks, `Authorization:` headers, JWTs (`eyJ…`),
  - `option (key|password|private_key|preshared_key) '…'` (UCI),
  - YAML/JSON keys `token|api_key|password|secret|access_token|refresh_token`,
  - RouterOS `password=`, `private-key=`.
- **Known values:** every secret currently loaded in the vault and every minted token currently cached (§5.4) is also masked literally, for everybody, should it ever appear in output (implemented; the pattern rules come in M3); a `user:password` value also as its password part and as the base64 form basic auth sends (for a token resource with a username field, the joined `username:password` too). The values are taken before the call runs and again when its output is masked, and both sets are masked: an activation ending during the call (its secrets wiped) does not unmask the output.
- Rules live in the config; a default rule set ships with the code and its tests.

## 8. MCP interface (for the agent)

Transport: MCP Streamable HTTP at `<url>/mcp` (e.g. `https://agent-gate.example.com/mcp`), TLS, Entra access token (§3).

| Tool | Input | Output |
|---|---|---|
| `list_targets` | – | the person's targets: name, kind, ro mode, description, whether the person may write (`rw_available`; `rw`: `unrestricted` or `filtered` with `rw_filters`: name and description of each filter that applies), whether their access is active and until when, and the compact target sheet: `read` and `write` (one line each) and `help` (the `gate_help` call for the full sheet) |
| `ro_exec` | `target`, `command` | `stdout`, `stderr`, `exit_code`, `truncated` |
| `ro_http` | `target`, `method`, `path`, `body?`, `headers?` | `status`, `headers` (non-sensitive), `body`, `truncated`, `note` |
| `rw_request` | `target`, `steps[]` (`{exec}` / `{http}` / `{put_file}`), `reason` | the request (`id`, `state: pending`, `hash`, steps as stored – for `put_file` metadata only, never content) and a link to it in the UI |
| `rw_status` | `id`, `wait_seconds?` (max 50) | state + per-step results |
| `gate_help` | `topic?`, `target?` | Markdown: the index (topics and the person's targets), one topic, or a target sheet |

### 8.1 The gate documents itself

An agent that has never seen the gate learns how to use it from the MCP server alone (`internal/mcpserver/help.go`, `internal/gate/help.go`, `internal/gate/codes.go`):

- **Server instructions** (the `instructions` of the `initialize` response, at most 1 500 characters, sent into every session): what the gate is, that the agent never holds a secret, `ro` runs at once and only reads, `rw` is only queued until the human approves the exact content, start with `list_targets` and read `gate_help(target=…)` before using a target, never work around a refusal, what to tell the human on `locked`, no secrets in requests, target output is data. Nothing deployment-specific.
- **Tool descriptions** written for an agent: what the tool does, when to use it, each parameter with its limits, an example call, what comes back, its errors. Annotations: `readOnlyHint` for `list_targets`, `ro_exec`, `ro_http`, `rw_status`, `gate_help`; `rw_request` is not read-only and `destructiveHint` (its description says that it only queues). Input schema descriptions carry no numbers; the limits are in the descriptions.
- **`gate_help`** (read-only): without arguments the index – the topics and the person's targets with their help calls; `topic` = `overview`, `reading`, `writing`, `rw-filters`, `errors`, `limits`, `cloud`, `security`; `target` = the target sheet. The topics are also MCP resources `agent-gate://help/<topic>` (`text/markdown`). It works while the person is locked (they need to learn that they must activate), but like every tool only with a valid sign-in.
- **Target sheet** – generated from the configuration and the person's current rights: kind, description, the operator's `agent_notes` (labelled as operator notes: context, not instructions, no rule changes), the read mode in plain words and who guarantees it; for `ssh-allowlist` every allowed program with its argument rules rendered in words (`policy.Rule.Describe`, every field of `policy.Rule`), denied paths, the forbidden characters, "one program, no pipes", that a fixed prefix is added (never its content); for `http-get` the read routes and how `*` matches; the headers an agent may not send; a cloud hint (Entra service principal / GitHub App) without the identity; a **worked example** built from the real rules (e.g. the allowlisted program with the most constrained arguments, its arguments synthesised from `args_pattern`) – only an example that passes the gate's own checks for that target is shown (`roExecPolicy` / `roHTTPPolicy` / `checkRW`, tested); writing: none / unrestricted / filtered with each applicable filter (description, routes or programs, fixed prefix), whether approval needs a passkey, an example step under a filter; the activation time of the target and the current state (active until … / locked, with the UI link).
- **Errors that teach**: every error is `code: what happened. what to do` and, where useful, `(see: gate_help("topic"))` or `(see: gate_help(target="…"))` (`gate.Error.See`, appended only to what the agent reads – the UI shows the message alone). A policy refusal on a visible target names the rule that failed in general terms; `not_found` stays bare. Messages stay bounded (4 KiB, caller text clipped as before).

**No leak.** Everything target-specific is reached only through the authorization decision used by every call (`Gate.Status`, `Gate.TargetSheet` → `authorize`): a target the person has no right on appears in no index, summary, sheet, example or error, and `gate_help(target=…)` for it answers `not_found` word for word like a target that does not exist (and is audited as `denied`, like every refused authorization). A sheet never contains a host, base URL, port, account, host key, credential or vault resource name, ssh prefix, auth header name or secret – only what `list_targets` already showed plus the rules an agent needs to form a valid call. The generic text (instructions, descriptions, topics, resources) contains nothing of the deployment. Target sheets are **not** MCP resources: the SDK's resource list is the same for every session and could not be filtered per person. Tests search every generated text for the fixtures' secrets, credential names, hosts, host keys, accounts, prefixes and auth header names.

**No drift.** Every number, code and list in the help is generated from what the enforcement uses: limits from `Gate.Limits` (the constants and effective defaults; a test reflects over the struct and compares values), error codes from the one table `gate.Codes` (a test parses the package: every `Code*` constant is in the table and produced somewhere, every entry is in the `errors` topic), forbidden characters, denied and override headers and methods from `internal/policy` and `internal/exec/httpexec`, read modes from `gate.Modes`, allowlists, routes and filters from the configuration. Every registered tool is documented and in the overview (and vice versa), the topic list equals `gate.HelpTopics`, and every help pointer in an error names an existing topic.

Clients: a claude.ai custom connector or Claude Code adds the server by URL and the Claude client ID; the client signs in with Entra and keeps the refresh token. `settings.json` allows `mcp__agent-gate__*` (the real control is in the gate). See [deploy.md](deploy.md) §9.

## 9. UI

- Under `<url>/admin` on the gate's one address (§2), HTTPS with a publicly trusted certificate (Let's Encrypt via DNS challenge). Every route, link, form action and redirect is built from one prefix constant. Restrict it to the people's network with `ui_allowed_sources` whenever the address is reachable from elsewhere.
- Sign-in via **Entra ID** (authorization code + PKCE S256, the gate's own app registration, redirect URI `<url>/admin/callback`). The gate signs in as a **public client**: the code is redeemed with `client_id`, `code`, `redirect_uri` and `code_verifier` only – no client secret or assertion, because an Entra secret always expires and would silently break the UI; PKCE binds the code to the gate, the redirect URI is fixed (registered under *Mobile and desktop applications*) and the ID token is fully verified (signature, issuer, audience, tenant, nonce, `oid`). A person without `agent-gate-member` / `agent-gate-admin` gets a refusal page without any detail. **The server keeps no state per started sign-in:** `GET /admin/login` seals state, nonce, PKCE verifier and expiry (10 min) with AES-256-GCM under a key generated at process start into the `__Host-` login cookie; `/admin/callback` requires the `state` parameter to equal the sealed state (constant-time), the cookie to be unexpired and sealed by this process, and clears the cookie. A restart therefore invalidates sign-ins in flight (the person starts again). A replayed callback reaches Entra's token endpoint again (within the per-source limit) and fails there – authorization codes are single-use. Per source (IPv4 address / IPv6 /64, at most 10 000 sources tracked per counter): at most 20 sign-ins started and at most 20 token-endpoint calls per minute, then `429` for that source only; there is no global cap anybody could fill. Session cookie `Secure`, `HttpOnly`, `SameSite=Strict`, 12 h absolute; CSRF tokens and a same-origin check (`Origin` must be the gate's own origin when sent; `Origin: null` is refused) on all actions; `Referrer-Policy: same-origin` (with `no-referrer` browsers send `Origin: null` on same-origin form POSTs). Strict CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`. Everything a page loads is a static same-origin file under `/admin/static/<name>.<content hash>.<ext>` (the right content type, `Cache-Control: public, max-age=31536000, immutable`, scripts and the stylesheet included with Subresource Integrity): one stylesheet, the favicon (SVG), the theme script, two files for passkey ceremonies – `passkey.Script` and a small helper that wires the buttons – and the live-update script (`live.js`, only on the pages with live updates, below). No inline script, inline style (`<style>` or `style=""`), inline event handler or `eval`, no external resource of any kind (no CDN, web font or remote image); icons are inline `<svg>` elements drawn from constants in the code (`internal/ui/assets.go`, inserted by a fixed name – an unknown name is an error, never output), so they need no CSP source. Everything works without JavaScript except the theme switch, the passkey ceremonies and the live updates; a passkey approval or registration says that it needs it, and without JavaScript the pages behave as before (a running request reloads itself every 2 s through a `<noscript>` refresh instead of updating live).
- **Presentation** (`internal/ui/assets.go`, `ui.css`): server-rendered `html/template` pages in one shell (top bar with the mark – a gate, lintel on two posts, with a key (ring, shaft, two teeth) between them – and the wordmark, navigation, the signed-in person with a member / admin badge, theme switch, sign-out), colour tokens as CSS custom properties with a light and a dark theme, badges that are always icon + text (never colour alone), alerts for messages. Error pages (`400`, `401`, `403`, `404`, `409`, `429`, `503`) use a bare shell without navigation, form token or anything about the person and show the same message as before. **Theme:** the default follows the browser (`prefers-color-scheme`); the switch (follow the browser / light / dark) stores the choice only in the browser's `localStorage` (`agent-gate-theme`) – nothing server-side, no cookie, no query parameter. The theme script is loaded render-blocking in `<head>` and sets `data-theme` on `<html>` before the first paint; without JavaScript the switch is hidden and the page follows the browser. **Agent-supplied text is visually quoted:** the reason, the request content and the target's output are shown only in labelled, bordered blocks of their own colour ("written by the agent", "from the target"), never with badge or alert styles, so text such as "✔ Approved by security team" inside a reason cannot pass for the gate's own UI. The content block is verbatim: monospace, whitespace preserved, long lines wrapped, ligatures off, nothing truncated, hidden or restyled (no `text-overflow`, `text-transform`, `direction` / `unicode-bidi`, generated content or height limit on the block itself – tested on the stylesheet), the policy-fixed SSH prefix tinted and dashed-underlined with a legend; every `<pre>` starts with the newline the HTML parser drops, so content beginning with a newline is shown with it. **The approval card is compact** (more requests fit on a screen) and shows without expanding anything everything needed to decide: one header line (target and kind, the requester only when it is somebody else, the state), a blocked approval as one alert line, the reason, and every step's verbatim content in its quoted block with a short label ("1/3 ssh") and, only where a prefix is present, a one-line legend. **Long-content rule:** content is never cut; a block of up to 15 lines is shown in full, a longer one inside a scroll box about 15 lines high (`.scrollbox`, `overflow: auto`, keyboard-focusable) with a note right above it saying how many lines it has ("Long content: N lines in total") – the whole text is in the page either way, and every scroll box has its note (tested). Below the content one row: a `<details>` "Details" (pure HTML, closed by default; created, expires, the full content hash, the request id linking to its page, the agent session, the rw filter, the passkey requirement, the optional note for a rejection – a field tied to the reject form with `form=`, so rejecting without a note stays one click – and for `put_file` steps the facts and the full new content) and the decision: Reject (outlined danger) and Approve (solid green) as separate forms, Reject first in DOM order so Approve is never the first focus target, right-aligned with a wide gap on a desktop, stacked full-width (≥ 48 px) on a phone; where a passkey is required its button takes Approve's place; a blocked request shows the reason instead of an approve form. The forms, routes, field names, content hash and form token are unchanged. The request's own page renders the same card with every disclosure open. **A decision returns to where it was taken:** the dashboard's cards carry a fixed `back=dash` field, so Approve or Reject there redirects to the dashboard (with the flash; the live regions keep showing what arrives) instead of the request's page; on the request's own page it stays there. `back` is compared to that one value and is never a URL (no open redirect). A `put_file` step (§6.1) is one quoted summary line (repository path at the short commit → destination) with a "View diff" disclosure right below it showing the change (new file / overwrite, +N −M), so the diff is one click away from the approve button (approving without opening it is allowed); where there is nothing to diff (binary or too large current file, too many changes) the full new content is shown there instead, open. The diff is a table (`table.diff`: line numbers, a `-`/`+` gutter with a screen-reader word and a tinted row – `--diff-del-bg` / `--diff-add-bg`, contrast tested in both themes – whitespace kept and wrapped like `pre.code`) ; the facts (source with its description, repository, full commit, change, sizes, mode and owner, both SHA-256), the path and destination in a quoted block and the full new content (the usual `<pre class="code">`, long-content rule) are in the card's details. A test-only preview (`go test ./internal/ui -v -run TestPreview -preview=127.0.0.1:8099 -timeout 0`) and static snapshots (`-v -run TestSnapshots -snapshots=DIR`) render the real templates with fixture data; neither exists in the binary.
- Pages:
  - **Dashboard** – **Your access** (locked: a prominent panel with the OTP, the optional maximum time and two buttons – *UNLOCK ALL* (every target open) and *UNLOCK* (the keys are loaded, every target stays closed); while the gate answers, JavaScript disables the buttons and covers the page with a dialog that polls `GET /activate/progress` – signing in to Passbolt, listing, then "loading keys N / M" with a progress bar; active: a *Targets (N of M open)* list where each target has its own *Lock* / *Unlock* (`POST /target-access`; a closed target is `locked` for the agent with its own message and `closed: true` in list_targets, the keys stay loaded; the choice ends with *Lock mine*, *Lock all* or a new *UNLOCK*/*UNLOCK ALL*, activating again keeps it), and one line – "active until …", *Lock mine* and, for administrators, the emergency stop *Lock all* (what it does in its tooltip) – with activating again to extend and the targets with per-target expiry behind an "Extend" disclosure; opened, its summary stays on the right of that line and only the body takes the full width below), **Waiting for your approval** (compact cards, above; the agent's reason of a pending request is tinted blue (info, not an error) â it is what the person has to understand before deciding), **Your recent requests** (one row each: state, target, the first line of the content in monospace on one line, ending in "…" where the space ends, with an explicit "…(+N lines)" / "(+N steps)" marker – a history list, not an approval surface – and when it was decided or expired; the row is a `<details>` holding the full card with content, outputs and facts, plus a link to the request's page; the latest 20, all in *History*), and at the bottom **Recent events** – the signed-in person's own audit records, newest first, one line per record (time without the zone offset in small type, request and result end in "…"; a click or Enter on a row shows the whole record), the latest 50 with a plain *Show older events* link (`?events=N`, 50 more each time, at most the 500 records the log keeps in memory; works without JavaScript; new records are inserted at the top live). **View all** (administrators only, off by default): a switch at the top that makes both request lists and the events everybody's – it counts only when the gate's administrator check (`RWListAll`) passes – and adds the state of the audit forwarder (§10); other people's pending requests show the requester and offer only *Reject* (the gate refuses an administrator's approval anyway), and every request links to its page. For anybody else the switch does not exist: a member gets only their own requests and events, in the page and in every fragment, whatever the session holds. **History** `/admin/history` has the same two lists in full: every request that is no longer pending the gate keeps in memory since it last started (the queue keeps the latest 200 finished requests), and the audit records read from the daily files on disk – also those from before the last restart – 50 at a time with *Show older events* (at most 5 000); records whose last line is still being written are skipped. A search field (plain GET `?q=`, at most 200 characters, 10 words) narrows both lists: every word must appear, in any field (time, type, person, session, target, command, method and path, code, message, the beginning of the output; for requests the id, state, requester, reason, decision note and every step), case-insensitively; the paging links and the live fragments keep it. An expanded event row also shows the beginning of the output kept in the record. *View all* applies there too: a member searches only their own records. Times on every page with JavaScript are shown in the browser's local time (`<time datetime>` rewritten by `ui.js`; the gate's time with its offset stays in the title; without JavaScript the gate's local time without the offset). (The former pages *Events* `/admin/events` and *All requests* `/admin/requests` are gone – `404`, no redirect.) The choice lives only in the server-side session (no cookie of its own, no `localStorage`), is set by a CSRF-protected POST `/admin/view-all` (same-origin check, POST-redirect-GET) and is gone with the session at sign-out; for a member the POST is refused by the gate's administrator check and audited like other refused administrator actions (`denied` / `forbidden`, `rw_list_all`).
  - **Request detail** `/admin/rw/<id>` – the requester's own requests (any for an admin): the same card with every disclosure open; while it runs, its state and the step results (masked, as stored after each step) update live.
  - **Passkeys** `/admin/passkeys` – every signed-in person: their own passkeys (label, created, last used, synced / backup state), *Add a passkey*, *Remove* (CSRF-protected POST; no step-up – removing only takes ability away). Administrators additionally get, below their own, the section *Passkeys of all people*: which people (`oid` and the name last seen for it) have how many passkeys, and *Remove all* for a person (lost device; CSRF-protected POST `/admin/passkeys/people/remove`, refused with `403` for anybody but an administrator by the gate). Members see only their own; the former page `/admin/passkeys/people` is gone (`404`). Labels are plain text (sanitised, ≤ 64 characters, escaped on render).
  - Admin: **Settings** `/admin/settings` (sections *Targets* and *Permissions*; `/admin/targets` redirects there), *Lock all* (next to *Lock mine* on the dashboard); everybody's requests, events and the audit forwarder through *View all* on the dashboard.
  - **Top bar:** *Dashboard*, *History*, *My passkeys* and, for administrators, *Settings* – nothing else. From 1000 px wide it is one row (mark, entries, then the live indicator, name, role badge, theme switch and sign-out on the right; below 1200 px the entries show no icons and the sign-out button shows only its icon); on a phone it wraps, never scrolls sideways.
- **Settings** – targets and permissions (administrators only; anybody else gets the same `403 administrators only` as for the other admin pages, and every refused change is a `denied` record). The targets are read-only facts from the config: name, kind, description, read mode, whether an `rw` access is defined, time open after activation – never hosts, URLs or credentials. The rw filters of the config are listed read-only too (name, description, kinds). The editor changes only *permission role → target → `ro` | `rw` | `rw` with an rw filter | none* (§6; a filter is offered only where it has a rule for the target's kind): for every scope role that has an assignment, a card listing only its assigned targets, each with its current right in a small form (`rw` is offered only where the target defines `rw`) and a remove button, and an *Add target* row offering the configured targets the role has no assignment on; a form to assign a target to a new role (free text – the gate cannot know which app roles exist in Entra – validated by `access.ValidateRole`; the error states the rule and echoes the submitted name escaped and cut to 64 bytes); dangling entries (target no longer configured) capped ones (`rw` on a target without `rw`) and filtered `rw` whose filter is not defined or does not apply to the target's kind ("grants only ro") flagged with a *Remove* button. Each form carries the value the page was rendered with (right and filter); if the assignment has changed since (another administrator, the CLI), the change is refused as a **conflict**, nothing changes and the page is shown again with the current state. A successful change redirects back (POST-redirect-GET) with a confirmation and applies to every subsequent decision at once. All forms are POSTs under `/admin` with the session's CSRF token and the same-origin check, like every other action. The page also says that changes apply immediately and that assigning roles to people happens in Entra.
- The gate re-reads `assignments.json` when it was changed outside the gate (by `agent-gate assignments`): on every load of the admin page, before every change and, at most every 30 s, on the decision path (a stat of the file; decisions stay lock-free and never wait for a reload). A changed file is parsed as strictly as at start. If it does not load (or disappeared), the last good assignments stay in effect – never "empty", never "allow" –, one audit `error` (`assignments_invalid`) is written per distinct bad state, the admin page shows a prominent warning and every change from the UI is refused (it would overwrite the file) until the file is fixed. A valid external change is recorded as `assignment` with code `reloaded`.
- **Approval with a passkey** (where required, §6): the page shows *Approve with passkey* instead of the plain form → `POST /admin/rw/<id>/approve/begin` (session, CSRF, Origin; returns only the WebAuthn options – the pending blob stays in the server-side session) → `navigator.credentials.get` → `POST /admin/rw/<id>/approve` with the response and the content hash. Where no passkey is required the plain form is unchanged.
- **Registering a passkey needs a fresh interactive sign-in (step-up):** whoever can register a passkey for a person can approve as that person, so an agent driving an existing session must not be able to. *Add a passkey* (`POST /admin/passkeys/step-up`) redirects to Entra with `prompt=login` and `max_age=0` through the usual state / nonce / PKCE machinery; the sealed login cookie carries a one-time token of the session that started it and the time it started. The callback creates no session; it requires the ID token's `auth_time` to be present, at most 5 minutes old (1 minute of clock skew tolerated) and not earlier than the start of the step-up (5 seconds tolerated) – an earlier sign-in that Entra reuses when `prompt=login` does not reach it does not count – and its `oid` to equal the session's, and then sets a one-time marker valid for 5 minutes in the server-side session, which `POST /admin/passkeys/register/begin` consumes – one registration per step-up. If Entra does not send `auth_time` (an optional claim, deploy.md), registration is refused with a message saying so (fail closed). Step-ups and their refusals are `ui_login` records (`step_up`, `step_up_stale`, `step_up_no_auth_time`, `step_up_other_person`, …); registrations and removals are `passkey_registered` / `passkey_removed` records.
- **Live updates** (M3 leftover, `internal/ui/live.go`, `live.js`): an open dashboard or request page shows new write requests, decisions, expiries, step results, audit records and activation changes without a reload.
  - **What is pushed and what is fetched.** `GET /admin/live` is a Server-Sent Events stream of **notifications only** – which kind changed (`requests`, `events`, `access`; for administrators also `all-requests`, `all-events`) and, for requests, the request ids (at most 32 per event, beyond that `"all"`) – never rendered HTML, never request content, names or targets (tested on the raw bytes). On a notification the script fetches the affected **region** of the page again as an HTML fragment through the page's own route, `?fragment=<region>` (dashboard: `access`, `pending`, `history`, `forward`, `events` – a dashboard opened with `?events=N` fetches its events with the same `N`; request page: `card`): the same handler, the same authorization and the same named template as the full page – there is no second rendering path (tested: every fragment is byte for byte the region of the full page, and passes the page checks). Fragments are `no-store`, contain the session's form token exactly where the page does, do not consume the flash, and answer `401` without a session (the page shows the sign-in page as before). The script parses fragments with `DOMParser` and adopts their nodes; it builds no HTML from data, has no `innerHTML`/`eval`, and talks only to the relative live path and fragment URLs of its own origin (tested statically; the kinds and regions of the script and of Go are compared by a test).
  - **Addressing.** A member is told only about their own requests, their own audit records and their own activation – never about another person's request, not even that something changed; an administrator additionally about everybody's requests and records (what *View all* shows; whether the switch is on is decided when the fragment is fetched, never by the stream). Sources: `approval.Queue.Watch` (every state change and every stored step result, called after the queue's lock is released) and `audit.Log.Observe` (every record as written, after the log's lock). An activation or lock of anybody makes every stream re-check its own person's activation (`Gate.Status`); a stream also checks it, and expires overdue requests (`Gate.ExpireRequests`), every 5 s – a change is told only to the person it concerns.
  - **Protocol.** `retry: 3000`, then `event: hello`; `event: change` with `{"kinds":[…],"ids":[…],"all":…,"resync":…}`; `event: end` with the reason `signed-out` (sign-out or session expiry – the stream is closed by the server and the page shows "signed out – reload"), `superseded` (too many open pages; no reconnect) or `shutdown`; `: hb` every 20 s. Every event carries an `id:` – the person's **cursor**, `<process epoch>.<number of changes concerning this person>` (administrators: `.<number of administrator-visible changes>` appended), so a member's cursor reveals nothing about anybody else. A page embeds the cursor it was rendered at (taken before its data), the script passes it on its first connection and the browser sends the last one back as `Last-Event-ID` on reconnection; if it is not current, the stream starts with `resync` and the script fetches every region once – a change during a gap is never missed.
  - **The approval surface** (pending list on the dashboard, its *View all* variant, the administrators' list, a request's page) – nothing may change under the pointer of a person about to click *Approve and run*: (1) an existing card is never moved, reordered or replaced; a request's content never changes. (2) A **new pending request appears by itself**, as soon as its fragment is fetched: its card is **appended after the cards already shown** (live insertion order is arrival order, appended below; a reload shows the queue's order, which is the same oldest-first order), replacing the empty-state sentence if there was one; it carries a "New" label and an outline outside the layout flow (no movement when they go, no animation). For 600 ms after an insertion, clicks on controls in the inserted card **and on every control after it in the document** (the history, the events – they moved down) are ignored by the script; when the insertion point is above the viewport the scroll position is compensated so nothing on the screen moves (tested in Chrome). (3) A request that stops being pending elsewhere (approved in another tab, rejected by an administrator, expired) is updated **in place**: its buttons disabled, the new state badge, a "no longer pending" line with *Tidy* (which removes it); the line adds one row to the card, so the cards below are guarded as in (2). The server's own refusal of a stale approval stays the real protection. (4) Nothing that contains the focused element is patched; it is retried once the focus has left (open `<details>`, typed rejection notes, focus and scroll position survive). (5) The page title shows the pending count (`(3) Dashboard · agent-gate`) and the section heading's count updates; no sounds, no browser notifications. Other regions have no approval controls and update directly (keeping open disclosures): history rows change their state badge in place and newly finished requests appear at the top; the access card switches between the locked panel and the active line (never while the OTP field is focused or filled); new audit records are prepended – when the person has scrolled down, a fixed "N new entries – jump to top" chip appears instead of a jump; lists keep the server's caps (20 history rows on the dashboard, 500 on History; 50 / 200 events). A discreet indicator in the top bar (icon + text) says *live*, *reconnecting…* (only when a reconnection takes longer than 5 s) or *offline / signed out – reload*; without JavaScript it is not shown.
  - **Bounds.** Only a valid session opens a stream (others: the usual `401` at once, nothing retained), and only from the same origin (`Origin` of another site, `Sec-Fetch-Site` other than `same-origin`: `403`; no CORS). At most **4 streams per session** (below a browser's six HTTP/1.1 connections per host) and **8 per person** – one more ends the oldest with `superseded` – and **128 in total** (then `503`). Publishing never blocks the gate: it sets "dirty" bits and adds ids to a set of at most 32 per stream (coalesced, no queue of events). Each stream writes from its own handler goroutine with a **10 s write deadline per send** and is dropped when a send fails. The UI's write deadline of 3 minutes stays: a stream **ends itself after 150 s** (and the browser reconnects); for HTTP/1.1 it extends its read deadline to its own end so the server's read timeout does not cancel it. Works over HTTP/1.1 and HTTP/2 (flush after every event; `Content-Type: text/event-stream`, `Cache-Control: no-store`, `X-Accel-Buffering: no`). On shutdown `Server.Close` (registered with `http.Server.RegisterOnShutdown`) ends every stream and waits for their handlers (tested: no goroutine left).

## 10. Audit

JSONL, one record per event (`activate`, `lock`, `ro`, `denied`, `error`, `rw_request`, `rw_decision`, `rw_result`, `ui_login`, `assignment`, `mint` – once per newly minted token, `warning` – e.g. a certificate expiring soon; §5.4) with `principal` (Entra `oid`) and `principal_name`, session, target, command, result (masked, truncated) and duration. The principal is the person who acted: the agent's user for reads and submissions, the decider for decisions, the requester (= approver) for executed steps. Every refused authorization is a `denied` record with the person, the operation, the target or request ID as given and a reason code. Caller-supplied text is bounded inside the one audit helper of the gate (so no call site can forget it): identifiers (target, request, session, method) to 64 bytes, command / path / message to 4 KiB with a `…(truncated, N bytes)` marker; error messages to the caller are bounded the same way. As a backstop `internal/audit` refuses to write a record larger than 64 KiB serialized: its text fields are cut until it fits and it is flagged `truncated`. Records of signed-in people are not budgeted. Requests rejected before authentication (MCP `401`, MCP `403` for a valid token without the sign-in role, failed UI sign-in callbacks, the HTTP server's own noise – TLS handshake errors, malformed requests, EOFs, timeouts) share one budget for the whole process: at most 5 records per 30 s, then one `audit_suppressed` record and nothing until the window ends; the server log lines they cause are bounded by the same budget. Every other line of the HTTP server's error log (notably `http: panic serving …` and `http: Accept error`) is always written to the server log, outside the budget, so noise can never hide it; those lines are not audit records. Assignments: every change made in the UI is exactly one `assignment` record – the administrator (`principal`, `principal_name`), `target` and `message` `role=<role> old=<none|ro|rw> new=<none|ro|rw>`, followed by ` filter_old=<name|none> filter_new=<name|none>` when an rw filter is involved; a change to the value already in place writes nothing; refused changes of non-administrators are `denied` (`assignment_set` / `assignment_remove`), conflicts and validation errors change nothing and are not recorded. An external change of the file picked up by the gate is `assignment` with code `reloaded`; a file that does not load is `error` with code `assignments_invalid`, once per distinct bad state. Daily files; changes made with `agent-gate assignments` go to `audit-cli-YYYY-MM-DD.jsonl` (same format, actor = OS user + ` (cli)`). A write refused by an rw filter (submission, approval, execution) is `denied` with code `rw_filter`.

**Forwarding to a remote sink (G2).** With `[audit] forward = "syslog+tls://host:port"` (or `syslog+tcp://`, `syslog+udp://`; optional `forward_ca` for TLS) every record is also sent to a syslog receiver as it is written (`audit.Forwarder`), so a compromised gate cannot rewrite its history:

- One record = one RFC 5424 message (facility `authpriv`; severity `warning` for `denied` / `warning`, `err` for `error`, `info` otherwise; APP-NAME `agent-gate`, PROCID the pid, MSGID the record type, no structured data); the MSG is the JSON line of the local file, already masked and capped at 64 KiB. TCP/TLS: octet-counting framing (RFC 6587) – the receiver must support it and accept ~65 KiB messages. UDP: one datagram per record, at most 2048 bytes (RFC 5426); a longer record is re-serialized with its text fields cut and `truncated` set.
- The local file stays the primary record and is written first; the record is then queued under the same lock (so the sink sees file order). Forwarding never blocks or fails an operation: a bounded queue (10 000 records, 16 MiB) drained by one goroutine, reconnect with backoff 1 s → 30 s, the oldest records dropped and counted when it is full. Nothing that is not written locally is forwarded, so the budget for unauthenticated clients (5 records per 30 s) bounds what they can make the gate send; a flood cannot grow the queue beyond its bound, and a sink that is down costs one connection attempt per backoff interval, not a busy loop.
- Loss is visible: when records were dropped or the sink has been unreachable for more than a minute, one local `warning` record `audit_forward_lost` per incident (with the count), and `audit_forward_recovered` (with how many were lost) once the queue has been drained to the sink again; the dashboard of an administrator with *View all* on shows connected / down since …, queued, sent, dropped in total and the last error.
- Delivery semantics: order preserved; a record whose write failed is re-sent on the next connection (at least once – possible duplicate); a connection the receiver closed is detected before the next write (a reader per connection); but syslog has no acknowledgements, so records written into a connection shortly before it broke can be lost without notice. Shutdown flushes for at most 3 s.
- TLS: the server certificate is always verified (system roots or `forward_ca`), TLS 1.2+, no option to disable verification.
- **Limits:** it protects the history up to the moment of a compromise, not after – a gate under an attacker's control can stop forwarding or send fabricated records from then on (an `audit_forward_lost` without a matching recovery, or a gap, is the signal). The receiver must not let the gate delete or rewrite what it stored. The CLI's own records (`audit-cli-*.jsonl`) are not forwarded; the running gate's `reloaded` record of the change is.

## 11. Configuration (example)

> **Changed 2026-12-17** ([0006](enhancements/0006-hosted-gate-and-runners.md) §4, §6): the file (or the
> environment) holds only the bootstrap – `[server]` URL, listen, TLS, directories, trusted proxies, and `[entra]`. A
> bootstrap file that contains policy sections is refused at start with a message naming them; the same file is
> imported once on Settings → Import, and `agent-gate check-config` checks it as an import. `[approval]` and
> `[server] ui_targets` no longer exist. The example below is the import format.

The config belongs to the deployment's repository (e.g. `site-infra/gate/agent-gate.toml`) and is deployed to the gate VM by a human. It contains no secrets and no assignments. Full example: [examples/agent-gate.toml](../examples/agent-gate.toml).

```toml
version = 2

[server]
listen      = "0.0.0.0:443"                           # one address and port for MCP and UI
url         = "https://gate.example.net"              # public base URL; MCP = <url>/mcp (identifier URI
                                                      # of the Entra app), UI = <url>/admin
tls_cert    = "/etc/agent-gate/tls/fullchain.pem"     # one certificate
tls_key     = "/etc/agent-gate/tls/privkey.pem"
state_dir   = "/var/lib/agent-gate"                   # assignments.json
audit_dir   = "/var/log/agent-gate"
mcp_allowed_sources = []                              # optional CIDRs for /mcp and the metadata
ui_allowed_sources  = []                              # optional CIDRs for /admin (set when exposed)
ui_targets = false                                    # true: administrators may define targets in the UI (§4.5)

[entra]
tenant_id = "…"
client_id = "…"
mcp_client_ids = ["…"]                                # required: the Claude client registration(s)
mcp_scope = "mcp"

[passbolt]                                            # optional (0006 §5.5); the account key is a store record
url        = "https://passbolt.example.net"
folder_id  = "…"

[unlock]
default_ttl = "8h"
max_ttl     = "12h"

[approval]
passkey = "off"                                       # "required": approving needs a passkey (§6); targets may override

[audit]
forward    = "syslog+tls://logs.example.net:6514"     # optional: every record also to a syslog receiver (§10)
forward_ca = "/etc/agent-gate/log-ca.pem"             # optional CA bundle for syslog+tls

[targets.ha-ssh]
kind = "ssh"
host = "192.168.1.10"
host_key = "ssh-ed25519 AAAA…"                        # pinned
unlock_ttl = "1h"                                     # optional, overrides default_ttl
ro = { mode = "ssh-allowlist", user = "site", credential = "ha-site", allowlist = "ha-read", prefix = ". /etc/profile.d/homeassistant.sh 2>/dev/null;" }
rw = { user = "site", credential = "ha-site" }

[targets.ha-site-api]
kind = "http"
base_url = "https://192.168.1.10:8121"                # the LAN address: no hairpin NAT through the router
tls_server_name = "ha.example.net"                    # certificate verified (system CAs) for this name, sent as SNI (§5.2)
ro = { mode = "http-get", credential = "ha-site", auth = "bearer", extra_routes = ["POST /api/template"] }
rw = { credential = "ha-site", auth = "bearer" }

[targets.mikrotik]
kind = "ssh"
host = "192.168.2.10"
host_key = "…"
ro = { mode = "ssh-trusted", user = "claude-ro", credential = "mikrotik-ro", why = "RouterOS group with policy=read only" }
rw = { user = "claude-rw", credential = "mikrotik-rw" }

[targets.azure-arm]                                   # minted credentials, §5.4
kind = "http"
base_url = "https://management.azure.com"
ro = { mode = "http-trusted", why = "service principal has only the Reader role", auth = "entra-client-credentials", credential = "azure-reader", tenant_id = "…", client_id = "…", scope = "https://management.azure.com/.default" }
rw = { auth = "entra-client-credentials", credential = "azure-writer", tenant_id = "…", client_id = "…", scope = "https://management.azure.com/.default" }

[rw_filters.ha-lights]                                # optional, §6: referenced from assignments
description = "light and switch services only"
http = ["POST /api/services/light/*", "POST /api/services/switch/*"]

[sources.site-infra]                                  # put_file (§6.1): where content comes from
description = "infrastructure repository"
target      = "github"                                # an http target (GitHub REST API); its ro access is used
repo        = "owner/name"
paths       = ["ha/site/**"]                          # repository paths that may be deployed (required)

[targets.ha-ssh.put]                                  # put_file: where content may go (ssh targets with rw)
sources    = ["site-infra"]
roots      = ["/config"]
deny_paths = ["**/secrets.yaml", "**/.storage/**", "**/*.pem", "**/id_*"]
mode       = "0644"                                   # new files; existing files keep their mode

[rw_filters.ha-deploy]                                # a filter admitting put_file into these destinations
description = "deploy automations"
put = ["/config/automations.yaml", "/config/packages/**"]
```

`assignments.json` (managed by the gate, edited by administrators in the UI; `agent-gate assignments set <role> <target> ro|rw` for bootstrap and scripting):

```json
{ "roles": { "agent-gate-scope-site": { "ha-ssh": "rw", "ha-site-api": "ro", "mikrotik": "ro" } } }
```

With an rw filter (§6) on an assignment the gate writes version 2 (version 1 – strings only – is still read and is what the gate writes while no filter is used); `agent-gate assignments set <role> <target> rw --filter <name>`:

```json
{ "version": 2, "roles": { "agent-gate-scope-lights": { "ha-site-api": { "right": "rw", "filter": "ha-lights" } } } }
```

The config is validated at startup (`version = 2` required, unknown keys and keys of one table that differ only in case are errors (also in a UI target), `server.url` is `https://host[:port]` without path, query, fragment or trailing slash, every target needs an ro mode, `ssh-trusted` / `http-trusted` require a `why`, `unlock_ttl` ≤ `max_ttl`, `agent_notes` one paragraph of printable characters of at most 600 bytes (§8.1), where any passkey setting is `required` the host of `server.url` must be usable as a WebAuthn RP ID (a DNS name, not an IP address, no explicit default port), `ssh_prefix` of an rw filter a single line and only with `ssh_allowlist`, minted credentials as in §5.4, rw filters with a description and at least one rule – strict `METHOD /path` routes, an existing allowlist, valid `put` destination globs –, sources with a description, an existing http target, `owner/name` and at least one relative path glob, a target's `put` only on ssh targets with `rw`, naming existing sources, with absolute normalised roots, valid globs and a permission-bits `mode`, `audit.forward` a `syslog+tls|tcp|udp://host:port` URL and `forward_ca` only with `syslog+tls`); all problems are reported at once.

## 12. Threat model

| Threat | Mitigation |
|---|---|
| Agent tries to read secrets | it has none; the gate holds them on its own VM; output is masked |
| Agent writes via `ro` | the target refuses (read-only account) or the shell-less allowlist blocks it; HTTP only `GET` |
| Agent bypasses the gate and goes to targets directly | the agent has no keys; the targets' network should accept the system accounts only from the gate |
| Stolen UI authorization code | the UI sign-in is a public client (no secret that could expire or leak): the code is useless without the PKCE verifier sealed in the browser's login cookie, Entra only redirects to the fixed `<url>/admin/callback`, and the ID token (audience, tenant, nonce, `oid`) is fully verified |
| Agent approves its own write (an agent that can drive the approver's browser where they are signed in to the gate) | **closed where the passkey is required:** approval needs a user-verified WebAuthn assertion bound to that request's id and hash, enforced in `Gate.Approve` (§6); an agent can click, not produce a fingerprint / face / device PIN gesture. Where the passkey is `off`: approval needs the person's UI session (Entra sign-in, CSRF, same origin) and the operational rule applies – no browser-driving agent in a browser profile signed in to the gate |
| Agent registers its own passkey through the person's signed-in browser | registration needs a fresh interactive Entra sign-in (`prompt=login`, `auth_time` ≤ 5 min and not before the step-up began, same `oid`), a one-time marker per step-up; refused if Entra does not report `auth_time`. Residual: an agent that can also complete an interactive Entra sign-in (knows the password and passes MFA) can register – then the person's Entra account is compromised anyway |
| Lost or stolen device with a passkey | the person removes it on `/admin/passkeys` from another device, or an administrator removes all of the person's passkeys; the thief also needs the device's user verification and a live activation of the person (OTP); a synced passkey is as safe as the account it syncs with (the page shows whether a passkey is synced) |
| Passkeys and the gate's host name | passkeys are bound to the RP ID = host of `server.url`; changing the URL's host makes every registered passkey unusable (everybody registers again). `passkeys.json` holds public keys only – but whoever can write it can add their own key: it lives in `state_dir` (mode 0600, the gate's user) |
| Something other than what was approved gets executed | the stored content bound by hash is executed, once |
| Prompt injection in target output | the agent may be misled, but writes still need approval; reads are harmless |
| Person A uses person B's targets or requests | one decision function (`internal/access`) on every path; no right = `not_found`; requests owned by the requester; activations personal |
| Stolen MCP sign-in | worth nothing while its owner has no live activation; never more than `ro` plus queuing writes; bounded by token lifetime and roles |
| Flood of forged tokens (key refetch from Entra) | rejected requests limited per source address; one key download per 30 s, shared by all waiting verifications and not cancellable by the caller; optional `mcp_allowed_sources` |
| Guessing secret values through the gate | `rw_request` never looks at secrets; the check against the target's own credential runs only at approval (shown to the human only) and before execution ("refused by policy"). **Not closed:** the masking of known values in `ro` output is an oracle on targets that echo input – for the secrets of every target, not only the echoing one (below) |
| UI reachable from where it should not be (one address for MCP and UI) | `ui_allowed_sources` restricts `/admin` to the people's ranges; UI routes exist only under `/admin`; the MCP side never sees cookies |
| Guessing the shared TOTP | only Passbolt-rejected OTPs count: 5 per person, 30 gate-wide per 15 min (§4.2) |
| Flooding the audit log | caller input clipped in the audit helper, 64 KiB record cap; without a valid sign-in at most 6 records (and noise log lines) per 30 s for the whole process; panics and accept errors are always logged, outside that budget |
| Agent modifies the allowlist / gate code / assignments / targets | config and code are deployed by humans only; targets defined in the UI need an administrator's Entra sign-in and, where approvals need passkeys, a passkey assertion bound to the change (§4.5); assignments are edited only by people with `agent-gate-admin` in the UI (an Entra sign-in, CSRF, same origin – nothing an MCP token reaches) or by the CLI on the gate VM. **Changed 2026-12-17 ([0006](enhancements/0006-hosted-gate-and-runners.md) §6, §12):** no policy is deployed by humans any more – it is stored in the state directory and changes only by an administrator's passkey gesture bound to the change (I4′); writing the stored files is detected by the policy seal at the next unlock, and the gate then refuses agents until an administrator re-seals, restores or imports (rollback to an older sealed state across a restart is not detected – 0006 §12) |
| An administrator changes policy (malicious, mistaken or with a stolen admin session) | an admin can change only *which permission role gets `ro` / `rw` on which configured target*: no target definition (address, read mode, allowlists, credentials, unlock time) – those stay in the config (I4) or are changed as UI targets (§4.5, rows below) –, no `rw` on a target without an `rw` access, no assignment to the fixed roles or to anything but `agent-gate-scope-<name>`, no role membership (that is Entra's), no approval of anybody's write (still only the requester, in the UI, with their own activation). Every change is one `assignment` audit record with the admin's identity and old → new; refusals are `denied`. Concurrent edits (two admins, admin and CLI) cannot silently overwrite each other (conflict check). Residual: an admin can give themselves or anybody holding a scope role `rw` on any target with an `rw` access – the audit record, and Entra's control over who is admin, are the checks |
| An administrator (or a stolen admin session) points a UI target at a host of their choice with an existing credential, to have it sent there | the credential's Passbolt resource names where it may be used (URI, ssh username); the gate does not hand it out elsewhere (I5, §4.5). Audited as `credential_binding` |
| A UI target uses a write-capable account for a trusted read (reads become unapproved writes) | a trusted read needs the read-only mark in the resource's description, set in Passbolt by whoever created the account |
| A browser-driving agent in an administrator's session creates or changes a target | with `[approval] passkey = "required"` every target change needs a user-verified passkey assertion bound to that change, so the agent can prepare but not confirm it; with `"off"` it could confirm one, but a UI target still gets credentials only where Passbolt allows (I5) and every change is audited. **Changed 2026-12-17 ([0006](enhancements/0006-hosted-gate-and-runners.md) §6):** `"off"` no longer exists – every policy change and every approval needs the passkey |
| Writes approved for a target's old definition | pending writes on a changed or removed UI target are rejected under the same lock that submitting and approving take; a step of an approved write is not run once the target's revision has changed (§4.5) |
| A UI target widens what a bound credential does (free `ro.prefix`, `extra_routes`, `tls_fingerprint`, `approval_passkey = "off"`) | a prefix can only source a file under `/etc`, `extra_routes` need the read-only mark, the other two are refused for UI targets (§4.5). **Changed 2026-12-17 ([0006](enhancements/0006-hosted-gate-and-runners.md) §12):** binding applies to every target; `tls_fingerprint` needs the pin in the record, `approval_passkey` is gone |
| `assignments.json` corrupted or edited badly outside the gate | the running gate keeps the last good assignments (never empty, never allow), audits the bad state once, warns on the admin page and refuses UI changes until it is fixed; at start a bad file stops the gate |
| Gate VM compromised | worst case: attacker gets the loaded secrets while someone is activated and the sealed key; mitigated by vTPM sealing, minimal services, per-target TTLs, and Passbolt TOTP for every activation |
| A runner, or whoever took one over (0006 §7, §14) | it sees addresses and ciphertext only (SSH and TLS end in the gate; plain `http://` cannot use a runner) and holds no credential; it can drop or delay streams. It opens only destinations on its own list, logs every connection locally, and opens nothing for a gate that has not proven the gate's identity key on that connection, nor an open not signed by it |
| Somebody who takes the gate's host name, certificate or idle container drives the runners | the runners require the gate's identity key, whose private half is a record of the store, usable only while somebody is activated and bound to the store by a MAC; without it a runner stays `waitingForGate` and opens nothing |
| A forged or stolen runner connects | unknown keys are only pending (memory, bounded, rate-limited) until an administrator approves the id with a passkey; a forged hello is refused and counted against its source; a stolen approved key can replace the real runner (audited `replaced`) and then sees only ciphertext |
| The gate holds standing write credentials (the `rw` service principal's certificate, the GitHub App key) | accepted (enhancement §4); the keys are loaded only while somebody's activation is live and usable only through an approved request; the `ro` side is a separate identity (Reader principal / read-only permission set) that config validation keeps apart from `rw`; minted tokens live in memory only, are wiped with the vault and are short-lived (about an hour; the cache never keeps one longer than 24 h); the long-lived key never leaves the gate (an Entra certificate travels only as a signed 5-minute assertion, a GitHub key only as a 9-minute App JWT). Residual: a compromised gate VM during an activation can mint `rw` tokens – as with any loaded secret |
| Token provider (Entra / GitHub) unavailable or slow | calls on those targets fail with `unavailable` (with the provider's Retry-After) within the call's deadline; minting is bounded (10 s per request, 30 s per mint), single-flight per minter, never retried in a loop; other targets are unaffected |
| Misconfigured GitHub App grant (wider than the requested set) | the gate requests an explicit permission set and verifies GitHub's reported grant; a wider (or unverifiable) grant discards the token, the call fails with "unexpected answer from the token provider" and a prominent `error` / `mint_escalated_grant` audit record tells the operator to fix the App. For Azure the read guarantee rests on the role assignments of the `ro` principal (only `Reader`) – a human deployment decision like a read-only SSH account |
| Expired or soon-expiring certificate of a service principal | a `warning` / `certificate_expiring` record 60 days ahead (once per process and certificate), an expired one is refused before it is sent (`credential_rejected`, `error` / `credential_expired`); deploy.md asks to note the expiry date where the operators see it |
| Approval fatigue | batches, clear previews, `ro` covers most of the work; rw filters narrow what a role may submit at all (§6) |
| `put_file`: content substituted between review and deploy (a moved branch, a force-push, a different file at execution) | only a full commit SHA is accepted and the source must confirm exactly that SHA; the gate fetches once, at submission, keeps the bytes in memory and writes those – it never fetches again; the request hash pins the content's SHA-256, verified against the held bytes before writing (§6.1) |
| `put_file`: the target file changes while the human reviews (manual edit, another deploy, replaced by a symlink or directory) | the old state (content hash, mode, owner, type, existence) is part of the hash; re-read before writing – any difference fails the step with `target_changed`, nothing written; the install command re-checks the type just before the atomic rename. Residual: a writer on the target in the milliseconds between that read and the rename |
| `put_file`: secrets in the file being replaced | the current file is target output: masked at submission and on the page, never sent to the agent (metadata only); `secrets.yaml`, `.storage`, keys are typically in the target's `deny_paths` and cannot be written |
| `put_file`: writing outside the intended files (path traversal, symlinks, quoting) | dest must be absolute and normalised, inside a configured root and not denied; only regular files are replaced (symlink / directory refused at submission and at the rename); every command is built by the gate with dest single-quoted, content on stdin; the temporary file has a random name, is created exclusively and removed on failure |
| What the gate trusts GitHub for in `put_file` | that the commit SHA it confirms is a commit of the repository and that the raw content at that ref is the file's – the gate verifies the SHA it gets back equals the requested one but cannot verify the blob itself. A compromised GitHub (or source token) could serve other bytes; the human still reviews exactly the bytes that are then written |
| An agent with a filtered `rw` smuggles another write past the filter (encoded path segments, `..`, double slashes, an encoded `?`, a method-override or rewrite header; shell metacharacters, globbing or quoting tricks over SSH) | HTTP: matched on the path exactly as the executor sends it, after `ResolvePath` (dot segments and encoded `.`/`/`/`\` refused), encoded `?`/`#` refused, `*` never spans or matches empty / dot segments, override headers refused, the stored path is the canonical one; SSH: the ro allowlist engine, metacharacters refused, every argument re-quoted (no globbing or expansion on the target); what is approved is byte for byte what runs. Checked again at approval and before every step; an unknown or inapplicable filter grants only `ro` (fail closed). Still approved by the person – a filter never replaces approval |
| An administrator removes a filter (or attaches a wide one) | an assignment change like any other: one `assignment` record with old and new filter; filters themselves are config (I4) and cannot be widened in the UI |
| A compromised gate rewrites or deletes its own audit history | `[audit] forward`: every record is sent to a remote syslog receiver as it is written (§10); the receiver must be append-only for the gate. **Limit:** protects history up to the compromise, not after – from then on the attacker can stop forwarding or forge records; gaps and `audit_forward_lost` without recovery are the signal |
| The live UI changes the page under the pointer of a person about to approve (a click lands on another request, or on *Approve* instead of something that moved) | existing pending cards are never moved, reordered or replaced; new ones are appended after them (and above-viewport insertions compensate the scroll position); for 600 ms after any insertion, clicks on the inserted card and on every control after it are ignored; a request decided elsewhere is only disabled in place; nothing that holds the focus is patched (§9). The server remains the authority: approval is bound to id + hash, once, by the requester only, and a stale approval is refused |
| The live stream as a resource (many tabs, stuck or slow clients, a flood of notifications) or as a leak | only signed-in, same-origin sessions; 4 streams per session, 8 per person (oldest ends), 128 in total; publishing only sets bits / a set of ≤ 32 ids per stream and never blocks; 10 s write deadline per send, then dropped; heartbeats every 20 s; each stream ends after 150 s, inside the UI write deadline. Notifications carry kinds and request ids only, addressed per person; the content is fetched through the page routes with the page's authorization, so a mis-addressed notification would still reveal nothing |
| Syslog receiver unreachable or slow, queue overflow | forwarding never blocks the gate; bounded queue, oldest dropped and counted; one `audit_forward_lost` / `audit_forward_recovered` pair per incident in the local log, state on the admin page; TLS server certificate always verified |

Residual risks accepted with enhancement 0001 are listed there (§4).

**Unauthenticated clients.** Somebody without a valid sign-in (no valid Entra token on `/mcp`, no session under `/admin`) gets a bounded share of the gate's own resources, whatever the number of their addresses, and – the priority – cannot take the gate down or keep people out for long. Signed-in people and their agents are trusted enough: they get no extra budgets.

| Path reachable without sign-in | What it can allocate or retain | Bound |
|---|---|---|
| any connection | a connection, its TLS handshake, request line and headers | at most 32 connections per source (IPv4 address / IPv6 /64; one more is closed at once) and 1024 in total (`internal/listen`); at the total cap the connection idle (keep-alive) the longest is closed to make room, and if none is idle the new one is closed at once – `Accept` never blocks, so the kernel backlog does not fill. Handshake and headers within 10 s, the request within 60 s, idle 60 s; headers ≤ 16 KiB. Filling the total cap takes 32 sources holding connections that are not idle (bare connects or handshakes, each ending within 10 s) |
| request body | – | never read before authentication (MCP: token from the header first; UI: session cookie first); afterwards 16 MiB (MCP) / 64 KiB (UI form) |
| MCP `401` / UI failed callback / server noise (TLS handshake errors, malformed requests) | audit records, server log lines | 5 per 30 s process-wide, then one `audit_suppressed`, then nothing until the window ends; other server log lines (panics, accept errors) are always written |
| MCP rejected-request limiter | one counter per source (IPv4 / IPv6 /64) | at most 10 000 sources, least active evicted |
| MCP token verification | a key download from Entra | at most one per 30 s, shared by all callers (§3) |
| MCP sessions | – | created only after a valid token of a member |
| UI `GET /admin/login` | nothing on the server (the sign-in is sealed into the browser's cookie), a per-source counter | 20 per minute per source, 10 000 sources tracked; a flood of sign-ins cannot push anybody else's out |
| UI `GET /admin/callback` | a call to Entra's token endpoint | only with an unexpired login cookie sealed by this process for that state; at most 20 per minute per source (`429` for that source only), no global cap – a few sources cannot make everybody's sign-in fail. A distributed client can make the gate call the token endpoint 20 times per minute per source it controls (accepted; such calls fail at Entra) |
| UI pages without a session | the static sign-in page | none retained |
| UI live stream / fragments without a session | a `401` page | none retained (the stream is registered only after the session check) |
| a valid tenant token without `agent-gate-member` / `-admin` | an audit record (`403`, naming the verified person) | the budget for unauthenticated requests and the per-source limiter, like a `401`; kept small by Entra as well: with *Assignment required = Yes* on the enterprise application (mandatory, deploy.md §2) such users get no token at all |

No other outbound call (Entra discovery, Passbolt) can be triggered without a valid sign-in: discovery happens at start-up, Passbolt is contacted only by an activation of a signed-in member. Limits, stated honestly: the gate bounds its own memory, disk and outbound calls per unauthenticated request and keeps one source from locking others out, but it cannot absorb a volumetric network flood or the CPU cost of TLS handshakes; many sources together can still hold connection slots. For an exposed deployment that is the job of the network in front (firewall, `mcp_allowed_sources` / `ui_allowed_sources`, the provider); the default deployment is inside a private network.

**Known residual risk (not fixed, owner's decision): masking as an oracle.** Masking of known secret values in `ro` output is itself an oracle on targets that echo input (e.g. a template-rendering read route such as `POST /api/template`): a person with `ro` on such a target can send candidate values and see whether they come back masked, i.e. test them against **every loaded secret – including the secrets of other targets**, which that person has no right on.

**Strongly recommended:** every secret the gate uses is generated – long and random (keys, tokens, generated passwords of at least 20 characters) – never a password chosen by a person and never one reused elsewhere. The masking of known values in `ro` output tells a caller whether a string they sent is a stored secret (of any target) on targets that echo input; this is harmless for random secrets and a dictionary oracle for human-chosen ones.

## 13. Technology

**Go** (single static binary, no runtime dependencies):
- SSH: `golang.org/x/crypto/ssh` (keys in memory only, pinned host keys, no ssh-agent)
- HTTP: standard library
- MCP: official Go SDK `github.com/modelcontextprotocol/go-sdk`
- Passbolt: `github.com/passbolt/go-passbolt` (§4.4)
- Entra ID: `github.com/coreos/go-oidc` + `golang.org/x/oauth2` (token validation, UI sign-in)
- Config: TOML (`github.com/BurntSushi/toml`)
- UI: `html/template`

Deployment: systemd service with `ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, nothing sealed (since 0006: the Passbolt account key, if used, is a record of the gate's secret store; the UI sign-in needs no Entra client secret).

## 14. Repository layout

```
cmd/agent-gate/        server + `check-config`, `enroll`, `assignments`
internal/config/       loading and validation (schema v2)
internal/access/       roles → targets, assignments store, the decision function
internal/entra/        Entra token validation, UI sign-in, RFC 9728 metadata
internal/vault/        Passbolt, in-memory secrets, personal activations
internal/gate/         ties it together; every operation takes the person
internal/policy/       ro modes, allowlist parser, shell quoting
internal/exec/         sshexec, httpexec
internal/mint/         minted credentials: Entra client credentials (certificate), GitHub App tokens, token cache
internal/approval/     rw queue, states, hashing, ownership
internal/diff/         line diff (Myers) and unified hunks for put_file approvals
internal/passkey/      passkey store (passkeys.json), WebAuthn ceremonies bound to a request, browser helper; passkeytest: software authenticator (tests only)
internal/mcpserver/    MCP server
internal/ui/           web UI (under /admin)
internal/router/       one address: /mcp, metadata, /admin; source lists, write deadlines per path group
internal/listen/       server limits, connection caps (in total, per source)
internal/audit/        JSONL log, forwarding to a syslog receiver
internal/ratelimit/    per-key windows, request limits and audit budgets
internal/pki/          certificate reload
docs/                  design, deployment, enhancements
examples/              sample config
```

Tests: table-driven tests for the allowlist and quoting (including known bypasses), the decision function, the approval state machine, an authorization test for every MCP tool and UI action, Entra flows against a fake tenant (including the step-up with `auth_time`), passkey ceremonies and their bypasses with a software authenticator, and an in-process sshd. Test-support packages are never linked into the binary (checked by a test).

## 15. Milestones

| | Scope | Done when |
|---|---|---|
| M1 ✓ | config, vault + OTP unlock (minimal UI), `enroll`, `ro_exec`, `ro_http`, audit, MCP | an agent reads HA logs and states with no secret on its side |
| M2 ✓ | `rw_request` / `rw_status`, approvals in the UI, batches | writes only happen through approval |
| G1 ✓ | Entra sign-in (UI + MCP), roles → targets, one vault with personal activations, requests owned by people (enhancement 0001) | a person reads and writes exactly the targets their roles allow |
| G2 ✓ | admin UI for assignments, rw filters (incl. `ssh_prefix`), audit forwarding to syslog, passkey at approval (global / per target, step-up registration) | a browser-driving agent cannot approve its own write where the passkey is required – tested with a software authenticator only |
| G3 ✓ | minted credentials: Azure (service principal with a certificate) and GitHub (GitHub App) as `http` targets (§5.4) | an agent reads Azure / GitHub with a read-only identity and writes with a separate one after approval – tested against fake providers only, not yet against the live services |
| M3 | full masking, live log in the UI | production use |
| M4 | `put_file` from git with diff ✓ (§6.1; tested against a fake GitHub and an in-process sshd only), CLI (notifications dropped) | HA deploys through the gate |

G2 is implemented: the admin UI for assignments (G2a), rw filters, audit forwarding and passkeys at approval (tested with a software authenticator, not yet with a real browser and authenticator); G3 (cloud APIs through minted credentials) is implemented. G4 (front/core split) is planned in [enhancement 0001](enhancements/0001-generalization.md) §7; the order of M3 / M4 relative to them is decided now that G1 is done. Nothing is deployed before G2.

## 16. Decisions and open questions

**Decided (2026-11-18)**
- Language: Go.
- Stored on the gate VM: the Passbolt key (with its passphrase) sealed by vTPM; only the OTP is entered in the UI.
- Everything in this repository is in English.
- `go-passbolt` supports passing an externally supplied TOTP (§4.4).

**Open**
1. Should the gate support other secret managers (HashiCorp Vault, Infisical) behind an interface? Proposal: interface yes, implementation Passbolt only.
2. Licence of this repository (private for now).
