# Deploying agent-gate

The gate is one container: plain HTTP behind a platform or reverse proxy that ends TLS, one persistent directory, four
settings in the environment. Everything else – targets, secrets, assignments, runners – is entered in the browser
(design: [enhancements/0006](enhancements/0006-hosted-gate-and-runners.md); concepts: [design.md](design.md)). This is the
one guide for a first installation and for running it afterwards. Reference pages it points to:

| Page | What it covers |
|---|---|
| [policy.md](policy.md) | what goes into the policy: targets, accounts on targets, allowlists, rw filters, assignments, Azure and GitHub, `put_file` |
| [credentials.md](credentials.md) | secret records: names, kinds, binding, generating keys |
| [runner.md](runner.md) | runners for private networks |

**Verification status – read this first.** The code is covered by tests, with a software authenticator and in-process
runners. A first real deployment (2026-12-18: Azure App Service, Linux container on a B1 plan, a custom domain with an App
Service managed certificate, a real Entra tenant, Chrome with a passkey in Google Password Manager) verified the path up to
the first unlock: the image built from the `Dockerfile` (`az acr build`) and pulled from the registry, the container on
App Service with its state under `/home`, the UI sign-in, the step-up of *Add a passkey*, registering a synced passkey with
PRF, creating the secret store with its recovery key, and **UNLOCK**. Not yet verified: runners, an MCP client, approving a
real write, Passbolt, the service install, built-in ACME issuance, the release workflow, audit forwarding – §16 lists them.
Where a step below is a guess about a platform it says *unverified*. A step-by-step walk through the first setup, with
screenshots: [first-setup.md](first-setup.md).

## 1. What you are deploying

```
 people (browser) ──https──┐                              ┌── targets in the gate's own network (via internal)
                           ▼                              │
 agents (MCP, Entra) ──► [TLS-ending platform / proxy] ──► agent-gate (one container, one instance, /data volume)
                                                          │
 runners in private networks ──outbound wss──────────────►┴── targets behind a runner (via = "<runner>")
```

- **One instance, always on.** Activations, the opened store and pending write requests live in memory. Two instances would
  each see half; scale-to-zero would drop runner connections and activations.
- **One persistent directory** (`/data` in the image). `state` holds the secret store, the policy and its seal, the assignments
  and the passkeys; `audit` holds the audit log. Files are written by atomic rename, so no database is needed.
- **No secret in the environment.** The container's settings are not secret (an Entra tenant and client ID, a URL). There is no client
  secret, no key, no password to put into app settings – do not add one.
- **Whoever controls the deployment owns the next unlock** (0006 H1): anybody who can replace the image or read the process
  memory receives what an unlocking person's passkey releases. Section 4 lists how to keep that circle small. This is the price of
  not having a machine of your own with a sealed key.

## 2. Entra ID: two app registrations

One workforce tenant. The gate serves everything on one public base URL (`AGENT_GATE_URL`, e.g. `https://gate.example.com`):
the MCP endpoint at `<url>/mcp`, the UI at `<url>/admin`. The MCP URL must be on a domain **verified in the tenant** – it
becomes an identifier URI of the gate's registration. Choose the host name now and keep it: **passkeys, and with them every
grant of the secret store, are bound to it** (a custom domain from the first day; moving from `*.azurewebsites.net` to a custom
domain later invalidates every passkey).

[`scripts/entra-setup.ps1`](../scripts/entra-setup.ps1) creates both registrations (Azure CLI, `az login --tenant <domain>`):

```powershell
./scripts/entra-setup.ps1 -Url https://gate.example.com -Scopes site,farm -GrantAdminConsent
```

It is idempotent, prints the four environment variables of §3 and what is left to do by hand (the `auth_time` claim below,
role assignments). It finds existing registrations by **display name** (`-GateAppName`, default `agent-gate`;
`-ClientAppName`, default `agent-gate-claude`): renaming a registration in the portal makes the next run create a new one.
An identifier URI can belong to only one registration in a tenant: *Another object with the same value for property
identifierUris already exists* means another registration (an earlier try under another name) already has `<url>/mcp` –
remove the URI there, or delete that registration, and run the script again. The same by hand:

The gate knows three kinds of app roles: `agent-gate-member`, `agent-gate-admin` and `agent-gate-scope-<name>`
(permission roles). Any other role on the app registration is ignored.

**gate** (resource for MCP + UI sign-in), *App registrations → New registration*, single tenant:

| Where | Setting |
|---|---|
| Expose an API | Application ID URI = `<url>/mcp`; add scope `mcp` (who can consent: admins and users) |
| Manifest | `"requestedAccessTokenVersion": 2` (v2 access tokens) |
| App roles | `agent-gate-member` (may sign in), `agent-gate-admin` (may sign in, manages the policy, sees all requests, locks everybody), and one **permission role** `agent-gate-scope-<name>` per group of targets, e.g. `agent-gate-scope-site`. Allowed member types: Users/Groups |
| Authentication | platform *Mobile and desktop applications* (public client redirect URIs – **not** *Web*), redirect URI `<url>/admin/callback` |
| Certificates & secrets | none – no client secret, no certificate: the UI sign-in is a public client (authorization code + PKCE) |
| Token configuration | optional claim **`auth_time`** on the **ID** token – **required**: registering a passkey needs it, and without it registration is refused. The script does not set it (it prints it as a step by hand); from the CLI: `az ad app update --id <appId> --optional-claims @claims.json` with `{"idToken":[{"name":"auth_time","essential":false}]}` in the file. In the first deployment the claim was set before the first try, so whether Entra sends `auth_time` without it (it should with `max_age=0`) is not known – set it |
| Expose an API → Authorized client applications | the **Claude client** below, with scope `mcp` |
| Enterprise applications → the gate → Properties | **Assignment required = Yes – mandatory.** It keeps tenant users without a role from getting a token for the gate at all. Without it any user of the tenant can obtain a token; the gate refuses such a person (`403`) and audits the refusals within the budget for unauthenticated requests, so a flood of them can crowd out other records |
| Enterprise applications → the gate → Users and groups | assign people (and guests) `agent-gate-member` / `agent-gate-admin` plus their permission roles |

Permission role values are `agent-gate-scope-` followed by a name of `[a-z0-9][a-z0-9._-]*`, lower case, at most 63
characters in all; the gate ignores any other value. `agent-gate-admin` alone grants no target. A changed
assignment takes effect at the person's next sign-in or token refresh (UI sessions last at most 12 h).

The UI sign-in uses no client secret (one would expire and silently break the UI). If the sign-in fails with
**AADSTS7000218**, the redirect URI `<url>/admin/callback` is still registered under the platform *Web* – remove it there
and add it under *Mobile and desktop applications*.

**Claude client** (public, no secret):

| Where | Setting |
|---|---|
| Authentication | platform *Mobile and desktop applications*, redirect URIs `https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback`, and for Claude Code `http://localhost:<port>/callback`; *Allow public client flows* = Yes |
| API permissions | delegated: the gate's `mcp`, `openid`, `offline_access`; grant admin consent |

This client's ID goes into `AGENT_GATE_MCP_CLIENT_IDS` – **required**: the gate accepts MCP tokens only from the client
applications listed there (the same ID is entered on the Claude side when the connector is added).

### 2.1 Without Entra: a single-user gate

For one person on an **internal network** the gate can run without any identity provider: set `auth = "single-user"` in
`[server]` (or `AGENT_GATE_AUTH=single-user`) and leave every Entra setting out – no app registrations, nothing is fetched from
Microsoft. The owner signs in to the UI with a passkey; `/mcp` takes **no token** and whoever reaches it acts as the owner while
the gate is unlocked. What changes, the risks and the way back from lost passkeys: [enhancements/0008](enhancements/0008-single-user.md).
In short:

- **Set it up at once.** Until the first passkey is registered, whoever reaches `<url>/admin` first becomes the owner (*Set up this
  gate*); the log warns while it is open.
- **Restrict `/mcp`.** Set `mcp_allowed_sources` to the agents' addresses (the log warns while it is empty). Never expose a
  single-user gate on the internet.
- **A reverse proxy must pass the public `Host` header** (nginx: `proxy_set_header Host $host;`): the gate answers only to the host
  of `AGENT_GATE_URL` (421 otherwise) and refuses `/mcp` requests from web pages of other origins.
- **UI sessions last 30 days** (12 hours with Entra), in memory – a restart ends them. A stolen browser profile or session cookie
  therefore gives UI access for up to 30 days; it still cannot unlock, approve a write that needs a passkey, add or remove a
  passkey or (once the store exists) change the policy or secrets without the passkey. Removing a passkey ends every other
  session. Keep `approval_passkey` on targets whose writes matter.
- **Lost every passkey:** on the host, `agent-gate allow-passkey` (a one-time permit, 15 minutes by default, at most 1 hour)
  prints a one-time code; whoever enters it on the sign-in page registers one new passkey (5 wrong codes void the permit). That
  passkey stays registered, and every other UI session ends. Then give it the store with `agent-gate recover <copy of
  secrets.json> 00000000-0000-0000-0000-000000000000`: it lists the passkeys waiting for the store – grant only the one you just
  enrolled – and asks for the recovery key (§15). The owner's last passkey cannot be removed.

## 3. Settings of the container

Only the **bootstrap** comes from the environment (or a small file). The **policy** is stored in the state directory and edited
in the browser (§6).

| Setting | Variable | Notes |
|---|---|---|
| public URL | `AGENT_GATE_URL` | `https://host[:port]`, no path. Passkeys bind to this host name |
| Entra tenant | `AGENT_GATE_ENTRA_TENANT_ID` | |
| the gate's client ID | `AGENT_GATE_ENTRA_CLIENT_ID` | the gate registration of §2 |
| allowed MCP clients | `AGENT_GATE_MCP_CLIENT_IDS` | comma-separated client IDs; required |
| proxies in front | `AGENT_GATE_TRUSTED_PROXY_HOPS` | 0 to 8, default 0; see §3.1 |
| listen address | `AGENT_GATE_LISTEN` | no default; the image sets `0.0.0.0:8080`. If neither this nor a file gives one, `0.0.0.0:$PORT` when `PORT` is set |
| state / audit directories | `AGENT_GATE_STATE_DIR`, `AGENT_GATE_AUDIT_DIR` | no default; the image sets `/data/state`, `/data/audit` (the gate creates them) |
| TLS | `AGENT_GATE_TLS` | `on` (own certificate files, default), `acme` (the gate obtains its own certificate, §4.5) or `off`; the image sets `off` (TLS ends in front of the gate) |
| ACME directory | `AGENT_GATE_ACME_DIRECTORY` | only with `acme`; https URL, default Let's Encrypt **production**; use the staging URL for a first try (§4.5) |
| ACME contact | `AGENT_GATE_ACME_EMAIL` | only with `acme`; optional e-mail the CA writes to about the certificate |
| bootstrap file | `AGENT_GATE_CONFIG` | optional, default `/etc/agent-gate/agent-gate.toml` |

The bootstrap file holds `[server]` (`url`, `listen`, `tls`, `tls_cert`, `tls_key`, `acme_directory`, `acme_email`, `trusted_proxy_hops`, `state_dir`,
`audit_dir`) and `[entra]` (`tenant_id`, `client_id`, `mcp_client_ids`, and `mcp_scope` – default `mcp`, no variable). It is not
secret. With everything in variables no file is needed; the default path may be missing, a path set in `AGENT_GATE_CONFIG` must
exist. Precedence: the variables, then the file. An empty variable counts as not set; overrides are validated like the file.
**A file with policy in it (targets, `[unlock]`, `[passbolt]`, `[audit]`, `[assignments]`, …) is refused at start**, with the
sections named: import it in the UI instead (§6).

`agent-gate check-config <file>` checks a file offline as an import (bootstrap sections are reported as notes).

### 3.1 The trusted proxy

`AGENT_GATE_TRUSTED_PROXY_HOPS = N`:

- **0** – forwarded headers are ignored; the client is the connection's remote address.
- **N ≥ 1** – the client is the N-th entry from the **right** of `X-Forwarded-For`, the one the N-th proxy appended for the
  connection it received. Entries further left are never read, so a client cannot choose its address by sending a header of its
  own. Entries may carry a port (`1.2.3.4:5678`; App Service appends `ip:port`).
- **Fail closed.** With fewer than N entries, or an entry that is not an IP address at that position, the gate answers `400`
  (`/healthz` is exempt). A request without the header the proxy always adds did not come through the proxy as configured.
- One place decides the address, and everything uses it: the per-source rate limits, `mcp_allowed_sources`, `ui_allowed_sources`,
  the `source` of audit records and the server log. `X-Forwarded-Host` and `-Proto` are never used: the URL is configured and
  cookies are always `Secure`.
- Behind a proxy every connection comes from the proxy, so the per-source cap on concurrent connections is raised from 32 to the
  global 1024; the global cap and the per-client request limits remain.

Count the hops of your topology: App Service alone: 1; behind Front Door or Application Gateway: 2. Verify with a test request
and the audit log's `source`. Wrong in either direction is visible at once: too high gives `400`s, too low attributes everybody
to the front proxy's address.

## 4. Running the container

`GET /healthz` returns 200 `ok` without authentication, source restrictions or `X-Forwarded-For`, says nothing else and is not
audited. The container runs as uid 65532.

### 4.1 Azure App Service (Web App for Containers) – checklist

Run once on 2026-12-18 (B1 plan, Linux, image in Azure Container Registry pulled by the app's system-assigned identity with
`AcrPull`): the settings below marked *verified* worked there; the rest is still from documentation.

- **Image.** Each release publishes `ghcr.io/jetsoft-cz/agent-gate` with build provenance ([releasing.md](releasing.md)).
  Set the container to the digest from the release's `deploy.json` (`DOCKER|ghcr.io/jetsoft-cz/agent-gate@sha256:…`); the
  package is public, so no registry and no pull identity are needed. A registry of your own (built with `az acr build`, pulled
  with `AcrPull`) also works – the first deployment ran that way.

- **One instance.** No scale-out, no deployment slots swapping under load, no zero-scale plans. **Always On** on, **Web sockets**
  on (the UI's live stream, MCP streaming responses and the runners' connections), HTTPS only on.
- **Custom domain and certificate** from the first day (§2). `AGENT_GATE_URL` is that name. *Verified* with an App Service managed
  certificate (notes below).
- **Storage.** Either `WEBSITES_ENABLE_APP_SERVICE_STORAGE=true` with `AGENT_GATE_STATE_DIR=/home/agent-gate/state` and
  `AGENT_GATE_AUDIT_DIR=/home/agent-gate/audit` (*verified*: the secret store and the passkeys are written there), or an Azure
  Files share mounted at `/data` with the image defaults (not tried). `/home` is network storage: the gate writes by atomic rename,
  which worked; its latency and file-locking behaviour under load are unverified.
- **Port.** The image listens on 8080; set `WEBSITES_PORT=8080` (*verified*).
- **Proxy.** `AGENT_GATE_TRUSTED_PROXY_HOPS=1` for App Service's front end alone (*verified*: no `400`s, sign-in works). Not looked
  at yet: the exact form of `X-Forwarded-For` there (`ip:port`; the code accepts both) – compare the audit log's `source` with your
  own address.
- **Health check.** Path `/healthz` (*verified*).
- **WebSocket lifetime.** Runners keep standing WebSockets with a ping every 30 s. Unverified: App Service's idle and maximum
  lifetime for them.
- **Reduce who controls the deployment** (the first point of §1): a resource group of its own with the fewest possible owners;
  **disable basic-auth publishing for SCM and FTP**; disable or restrict the **SCM (Kudu) site and the SSH console**; pin the
  image by digest; an activity-log alert on every change of the app's configuration; restrict the registry equally.
- **Access restrictions** of the platform can narrow `/admin` to known networks in addition to Entra and the passkey.
- **Outbound address.** App Service's outbound addresses are shared with other customers. For `internal` targets that accept the
  account only from the gate's address, use a runner next to the target, or a NAT gateway with an address of its own.
- **Memory locking.** `mlockall` fails without `CAP_IPC_LOCK`, as on App Service: the gate logs one warning and runs on. Secrets in
  memory may then be swapped or dumped by the host (0006 H10, covered by the first point of §1).

Practical notes from the first deployment (Azure CLI 2.88):

- **Resource providers.** The subscription needs `Microsoft.ContainerRegistry` and `Microsoft.Web` registered
  (`az provider register --namespace …`); later, for audit forwarding and backup, `Microsoft.Insights`,
  `Microsoft.OperationalInsights` and `Microsoft.Storage`.
- **Managed certificate.** `az webapp config ssl create` printed a deserialization traceback although the certificate was created –
  harmless; the certificate takes a few minutes to appear (`az webapp config ssl list`). `az webapp config ssl bind` then crashed
  for the managed certificate (`object of type 'NoneType' has no len()`). Bind it in the portal (*Custom domains → Add binding*,
  SNI SSL), or by a `PUT` of the app's `hostNameBindings/<host name>` resource with `sslState` `SniEnabled` and the certificate's
  thumbprint (`az rest`).
- **DNS.** A local resolver may have cached "no such name" for the new host name for the zone's negative TTL; test with another
  resolver (`nslookup <name> 1.1.1.1`) before suspecting the record.
- **A restart signs everybody out.** UI sessions are kept in memory, so every restart of the app (a changed setting, a new image,
  the platform's maintenance) ends them, as well as every activation (§11). An enrolment waiting for a grant must be repeated after
  a restart before it can be granted (§5).

### 4.2 Plain Docker behind a reverse proxy

```bash
docker build -t agent-gate .
docker run -d --name agent-gate --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v agent-gate-data:/data \
  -e AGENT_GATE_URL=https://gate.example.com \
  -e AGENT_GATE_ENTRA_TENANT_ID=... -e AGENT_GATE_ENTRA_CLIENT_ID=... \
  -e AGENT_GATE_MCP_CLIENT_IDS=... \
  -e AGENT_GATE_TRUSTED_PROXY_HOPS=1 \
  agent-gate
```

The reverse proxy (Caddy, nginx, Traefik) terminates TLS for the host name, forwards to `127.0.0.1:8080` and **must set or
append** `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`; Caddy and Traefik do it by
default). Nothing but the proxy may reach port 8080: anybody who can connect to it directly and supplies an `X-Forwarded-For` of
their own is believed. Bind to loopback or a private network, as above.

Three things the proxy must do beyond forwarding:

- **Do not buffer `/admin/live`** (a Server-Sent Events stream; the gate sends `X-Accel-Buffering: no`, other proxies need
  buffering off for that path) and let its read timeout exceed the 20 s heartbeat.
- **Pass WebSocket upgrades** on `/runner/control` and `/runner/stream` and keep them open (nginx: `proxy_http_version 1.1;
  proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";` and a `proxy_read_timeout` above 60 s for
  `/runner/`; Caddy and Traefik pass upgrades by default).
- **Keep the connection's source meaningful** – see §3.1.

### 4.3 Plain Docker with the gate's own TLS (no proxy)

Do not set `AGENT_GATE_TLS` to `off`: leave it at `on` (override the image's default with `-e AGENT_GATE_TLS=on`), mount a
publicly trusted certificate and key, name them in a bootstrap file (`[server] tls_cert`, `tls_key`; mounted at
`AGENT_GATE_CONFIG`), publish the container port as 443 (`-p 443:8080`) and leave `AGENT_GATE_TRUSTED_PROXY_HOPS` at 0. The certificate files are re-read when they
change (checked every minute), so renew them in place with certbot or lego; no restart. The name must be reachable by every
client; the certificate may come from a DNS-01 challenge if the gate is not exposed to the internet.

### 4.4 On your own server (Linux or Windows) as a service

The same binary runs the full gate as a service: `agent-gate service install --mode gate`. (`--mode runner` is the runner,
[runner.md §7](runner.md).) Releases carry ready binaries and `SHA256SUMS` (download and verify as in runner.md §7, or `gh attestation verify`, [releasing.md](releasing.md)); put the
binary where only administrators can write (`/usr/local/bin`, `C:\Program Files\agent-gate`). Where to host, who can reach it
and where the certificate comes from is §4.5 – decide that first: the host name is fixed by the first passkey.

**Settings.** The same bootstrap as the container (§3): `AGENT_GATE_URL`, `AGENT_GATE_ENTRA_TENANT_ID`, `AGENT_GATE_ENTRA_CLIENT_ID`,
`AGENT_GATE_MCP_CLIENT_IDS`, `AGENT_GATE_LISTEN` (e.g. `0.0.0.0:443`), and the TLS files – or `AGENT_GATE_TLS=acme` (§4.5, no files). They reach the service in one of two ways:

- **`--env KEY=VALUE` (repeatable) and `--env-file <file>`** at install – kept by the service: on Windows in the service's `Environment` registry
  value (read by the SCM and put into the process's environment; the service key is readable by any signed-in user, so only bootstrap
  values, **no secrets**, belong there – the gate has none in its bootstrap), on Linux in `/etc/agent-gate/<name>.env` (root, 0600;
  the unit reads it with `EnvironmentFile=-`). Only `AGENT_GATE_*`, `PORT`, `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE` and
  `SSL_CERT_DIR` are accepted. Change them later by editing that file / value and restarting the service.
- **`--config <bootstrap file>`** (`agent-gate.toml`, only the `[server]`/`[entra]` bootstrap, as in §3). **`tls_cert` and `tls_key` can be
  given in a file only**, so a gate with its own certificate *files* needs a file; with `tls = acme` there is no file to give
  (`--env AGENT_GATE_TLS=acme`, optionally `AGENT_GATE_ACME_DIRECTORY` and `AGENT_GATE_ACME_EMAIL`, are accepted like every `AGENT_GATE_*`).
  The environment (higher precedence than the file) can still override single values.

Without `--config`, `service install` also sets `AGENT_GATE_STATE_DIR` and `AGENT_GATE_AUDIT_DIR` to `state` and `audit` under the data
directory; with a file it does not (the environment would override the file's directories), so name them in the file.
`install` warns when the bootstrap as the service will see it does not load.

```powershell
# Windows, elevated
agent-gate service install --mode gate --config C:\ProgramData\agent-gate\agent-gate.toml `
    --env AGENT_GATE_URL=https://gate.example.com
agent-gate service status --mode gate
```
```sh
# Linux, root
sudo agent-gate service install --mode gate --config /etc/agent-gate/agent-gate.toml
```

**What install creates.**

| | Windows | Linux |
|---|---|---|
| service | `agent-gate` (`--name`), automatic delayed start, restart after failure after 5 s / 30 s / 2 min | `/etc/systemd/system/agent-gate.service`, `Restart=on-failure`, `RestartSec=5`, enabled and started (`--no-start` to skip) |
| account | `NT SERVICE\agent-gate`, a virtual account of this service alone (no password, not LocalSystem; `--account` for another) | system user `agent-gate`, created if missing, no login shell (`--account`) |
| data directory | `%ProgramData%\agent-gate` (`--data`): `state`, `audit`, `logs`; only Administrators, SYSTEM and the account, not inherited | `/var/lib/agent-gate` (`--data`), 0700, owned by the user; the only writable path of the unit |
| log | `<data>\logs\agent-gate.log` (8 MB, 3 old files), start errors also in the Event Log (source `agent-gate`) | the journal: `journalctl -u agent-gate` |
| hardening | – (the account has no rights beyond its directory) | no new privileges, `ProtectSystem=strict`, `ProtectHome`, private `/tmp` and devices, kernel and clock protections, address families IP and Unix, no namespaces, `MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`, empty capability set (`CAP_NET_BIND_SERVICE` only if the gate listens below 1024), `LimitMEMLOCK=infinity` |

By hand on Linux: copy [`packaging/systemd/agent-gate.service`](../packaging/systemd/agent-gate.service) (a test keeps it equal to what `install`
writes with the defaults), create the user and the 0700 directory, write `/etc/agent-gate/agent-gate.env`. `uninstall` stops and removes
the service and leaves the data directory (it is the gate's state; see §15 for backup), the user and the environment file.

**The data directory is the gate's state** – the encrypted store, the passkey registry, the policy, the audit and, with `tls = acme`, the certificate cache (`state/acme`, §4.5). Only Administrators, SYSTEM and
the service account may read it (Windows: checked by reading the permissions back after they are set); keep backups equally closed. Files
in the certificate path must be readable by the service account too (Linux: not under `/home`, which the unit hides; give the `agent-gate` group
read access to the key, e.g. in a certbot deploy hook).

**Firewall.** Open the listen port (443 or the port in `AGENT_GATE_URL`) inbound – Windows: `New-NetFirewallRule -DisplayName agent-gate
-Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow` (the installer does not touch the firewall); Linux: `ufw allow 443/tcp` or the
equivalent. The DNS name must be **stable**: passkeys are bound to it (§15); a changed name locks everybody out until `recover`.

**Updating:** replace the binary and restart (`service stop`, copy, `service start`; Linux `systemctl restart agent-gate`). Every restart ends
all activations (§11). **Memory:** on Linux the gate locks its memory (`mlockall`, `LimitMEMLOCK=infinity`); **on Windows there is no
`mlock`**: the gate logs the warning of §11/H10 and its memory may be paged out – put the page file on an encrypted volume (BitLocker) or
disable paging on a machine used only for this. **The security model is the container's** (0006 H1, H2): whoever administers the machine
(a local administrator, whoever can replace the binary or read the process memory, a hypervisor or backup operator) owns the next unlock,
and a copy of the data directory plus one person's passkey opens every secret. The service account and the directory permissions keep
*other* local users and services out; they do not stop an administrator.

**Not verified:** the Windows service (install, start, stop, recovery, the permissions on a real machine, `service run` under the SCM) and
the systemd unit were not run for this section – the argument handling, the unit text, the service state machine (with a fake request
channel) and the permissions check are unit-tested; see §16.

### 4.5 Where to host and how the certificate is obtained – options, not decided

The first deployment runs option 1 (App Service, §4.1); the other options stay open. What is built besides the image is §4.3, §4.4
and the built-in issuance below. What every option shares: **one certificate for
the one host name that serves `/admin`, `/mcp` and `/runner`**, and it must be **publicly trusted** (or trusted by every browser, MCP
client and runner that connects). **A self-signed certificate does not work**: WebAuthn refuses a page with a certificate error, so no
passkey can be registered, and runners and clients would reject it as well. Runners always need the gate's URL **outbound on 443**
(or its port), with a trusted certificate.

| | 1. App Service / container behind the platform's TLS | 2. Own server on the internet, 443 open | 3. Own server, not reachable from the internet |
|---|---|---|---|
| certificate | the platform's (managed certificate / custom domain) | Let's Encrypt: built-in issuance (`tls = "acme"`) **or** an external ACME client | Let's Encrypt **DNS-01** via an external client, or a company CA |
| who renews | the platform | the gate itself, or the ACME client (renewal written in place) | the ACME client, or the company's PKI |
| restart on renewal | none (the platform) | none (built-in: in memory; client: see below) | none (see below) |
| claude.ai / cloud MCP connector | yes | yes | **no** – the connector calls from the internet |
| Claude Code, other clients on the network | yes | yes | yes |
| runners | outbound 443 | outbound 443 | outbound 443 to the internal name |
| built | the image (§4.1 run on App Service; §4.2 not tried) | the service (§4.4, unverified), built-in issuance (unverified against a real CA) or + a client | the service (§4.4, unverified) + a client |

**1. App Service or a container behind the platform's TLS.** §4.1/§4.2: plain HTTP behind the platform, `AGENT_GATE_TLS=off`,
`trusted_proxy_hops` set; certificates are the platform's business. Reachable from the internet, so every client (cloud connectors
included) can use it.

**2. Own server, reachable from the internet on 443.** Certificate, either way:
- *An external ACME client* (certbot or lego on Linux, win-acme on Windows) writing `tls_cert` and `tls_key`. With the HTTP-01 challenge the
  client needs port 80 of this host for itself (the gate does not use it); TLS-ALPN-01 would need 443, which the gate holds, so it is not an option
  for an external client; DNS-01 (option 3) needs no open port at all.
- *Built-in issuance in the gate* – `tls = "acme"` (below). Fits when this is **your own server, reachable from the internet on 443** under
  its public name. It does **not** fit behind a reverse proxy or App Service (they end TLS; the CA could not validate the gate), and it
  **cannot do DNS-01**, so an internal-only server (option 3) keeps using an external client.

**Built-in issuance (`tls = "acme"`).** The gate obtains and renews a Let's Encrypt certificate for the host of `server.url` and nothing else
(`golang.org/x/crypto/acme/autocert`, challenge **TLS-ALPN-01** only – no port 80, no HTTP-01).

| Setting | Variable | |
|---|---|---|
| `[server] tls = "acme"` | `AGENT_GATE_TLS=acme` | switches it on; **this is your acceptance of the CA's subscriber agreement** (for Let's Encrypt: <https://letsencrypt.org/repository/>). The gate says so at every start and logs the agreement's URL when the CA presents it |
| `acme_directory` | `AGENT_GATE_ACME_DIRECTORY` | https URL of the ACME directory; default `https://acme-v02.api.letsencrypt.org/directory` (**production**) |
| `acme_email` | `AGENT_GATE_ACME_EMAIL` | optional contact the CA mails about expiry or problems |

*Rules (refused at start otherwise):* `server.url` has a DNS name (not an IP address, not a single label) and **no port** – the CA validates on port
443, and the passkey rule already forbids writing `:443` into the URL; `tls_cert` and `tls_key` absent; `trusted_proxy_hops` = 0 (a proxy
in front would end TLS itself); `acme_directory` and `acme_email` only with `tls = "acme"`. The **listen address may be any port**: a
port forward or NAT from 443 to it is fine (`AGENT_GATE_LISTEN=0.0.0.0:8443`); on Linux a listen port below 1024 gets `CAP_NET_BIND_SERVICE` in the
unit as before. As a service: `agent-gate service install --mode gate --env AGENT_GATE_TLS=acme --env AGENT_GATE_URL=https://gate.example.com --env AGENT_GATE_LISTEN=0.0.0.0:443 …`
needs no bootstrap file. The server also needs **outbound HTTPS** to the CA.

**Try the staging directory first.** Let's Encrypt production has hard rate limits (among them five failed validations per hostname and hour, and a
limited number of certificates per name and week); a wrong DNS record or a closed port tried repeatedly can lock the name out for days. Set
`AGENT_GATE_ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory` for the first start, reach the gate by its name and check the log for
*certificate for <name> in use*. **A staging certificate is not trusted by browsers, MCP clients or runners (they verify against the system
roots): staging only shows that issuance works; it is not a way to run the gate.** To go to production remove the variable and delete
the `acme` directory under `state_dir` (it holds the staging certificate and the staging account key), then restart.

*What happens.* At start the gate logs what must be true: the name resolves to this machine, 443 is reachable from the internet, and **nothing
is issued until the first TLS handshake for that name arrives** (open `https://<name>/admin` in a browser). That first handshake **blocks while the
certificate is issued** (seconds) and may time out on the client side; the issuance goes on and the next connection gets the certificate. The
gate asks the CA for a certificate **only for the exact host of `server.url`**; any other name in the TLS hello (or none, i.e. a connection by IP address)
is refused at once, without contacting the CA and without a log line of its own (the TLS handshake error goes to the server log's
unauthenticated-noise budget). A failed issuance is logged with the CA's reason (`no certificate for <name>: …`) and **not retried for 15 minutes**,
however many clients ask, so that a scanner that knows the name cannot burn the CA's failure limit; the CA's own validation connection is
never held back.

*Renewal (read from autocert v0.59.0, `acme/autocert/renewal.go`, `autocert.go`).* A background timer renews the certificate – by default
30 days before expiry (the lesser of 30 days and a third of the lifetime, with up to 10% jitter, `renewal.go:143-158`) – and
replaces it in memory and in the cache; **no restart and no handshake is needed at that moment, and no file is re-read**. After a failed
attempt it tries again after 30 to 60 minutes (`renewal.go:76-83`). The timer is started when the certificate is first obtained
(`autocert.go:607`, `createCert`) or first loaded from the cache in this process (`cert`, `autocert.go:438-466`); autocert itself would
start it only at the first handshake after a restart, so the gate loads a cached certificate at start (`pki.ACME.Watch`) and the timer runs without
waiting for a client. autocert **reports no renewal failure**, so the gate checks the cached certificate every six hours and warns
(`the certificate for <name> expires … and has not been renewed`) when less than 14 days are left – that is the line to alert on.

*Where the certificate lives.* `<state_dir>/acme/`: the certificate, **its private key** and the ACME **account key**, as files
(`autocert.DirCache`: directory 0700, files 0600 on Linux; on Windows the service's data directory ACL – Administrators, SYSTEM and the
service account – protects it). They are secrets of the same class as `tls_key`: never logged, never leave the host; §15 for backup.

*Not verified:* issuance and renewal against a real CA (Let's Encrypt production or staging) were **never run from here** – tested are the
configuration rules, the host policy, the TLS settings and the cache directory, a handshake on the gate's listener with a certificate taken from the cache,
and that other names and a failing CA cause no repeated requests (against a fake directory that only counts and refuses); the whole ACME dialogue and a renewal
were not. See §16.

**3. Own server not reachable from the internet** (internal name such as `gate.corp.example.com`). Either **Let's Encrypt with DNS-01**
through an external client that can edit the zone (win-acme with a DNS plugin on Windows; certbot with a DNS plugin or lego on Linux) –
the public CA signs a name in a public zone without reaching the host – or a **company CA** for domain-joined machines (the CA must be
trusted by every client, browser and runner; **not usable with cloud MCP connectors**, which trust public CAs only, and in any case cannot
reach an internal address). Clients: Claude Code and other MCP clients on a machine inside the network; a cloud connector needs option 1
or 2 (a public address *and* a publicly trusted certificate). Runners and people must resolve the internal name.

**With certificate files (`tls = on`): are they re-read without a restart? Yes.** `pki.FileCert` (`GetCertificate`, `internal/pki/reload.go:66-83`, set up by `pki.LoadFileCert` in `cmd/agent-gate/serve.go`)
checks the modification time of both files (the later of the two, `reload.go:37-50`) at most once a minute, on a TLS handshake, and loads the new
pair when it changed (`reload.go:75-76`, `reload()` at `:52`). A pair that does not load (certificate and key replaced one after the other,
a broken file) keeps the previous certificate, is logged (`reload.go:77`) and is retried at the next check; so replace both files in one
step in the renewal hook (write, then rename). No service restart is needed. At the *start* a missing or unreadable file is fatal. Not tried
here against a real ACME client (win-acme, certbot, lego), nor has a renewal been waited for.

## 5. First run: the first administrator, the passkey, the secret store

The same steps with screenshots, from the first sign-in to the first unlock: [first-setup.md](first-setup.md).

A new gate has an empty policy: no targets, nothing assigned, and **no secret store**. In the log: "the secret store … does not
exist yet". Sign in at `<url>/admin` as a person with `agent-gate-admin`. People need a passkey that supports the WebAuthn **PRF**
extension (current Windows Hello, Google Password Manager, iCloud Keychain, most security keys); a passkey without PRF cannot be
used with the gate at all (0006 H12 – *My passkeys* detects and says so).

1. **My passkeys → Add a passkey.** Microsoft asks for a new sign-in (`prompt=login`); then, within 5 minutes, *Register passkey*
   with a label. One registration per fresh sign-in, at most 10 passkeys per person; register two (laptop + phone, or a passkey +
   a security key) so that one lost device does not lock you out.
2. **Enrol a passkey and create the secret store.** The store is created in that one step and given to that passkey. The gate
   shows the store's **recovery key once**, on a page of its own: write it down or print it and **keep it offline** (a safe), then tick
   *I have stored the recovery key offline*. The gate does not keep the key and cannot show it again, not after a reload. It is the
   only way back when every passkey is lost (§15). Whoever holds it **and** a copy of `secrets.json` can read every secret.
   Audited as `vault` / `created` (and `recovery_stored`), never with the key. The confirmation is a step in
   the UI and an audit record; the gate does not wait for it (a closed tab would otherwise lock a gate whose key cannot be shown again).
3. **Dashboard → UNLOCK – READ ONLY or READ + WRITE** with the passkey (an administrator without targets can unlock on a gate like this one – changing the
   policy needs a live unlock).
4. **Further people** register a passkey and enrol it on *My passkeys*; an administrator who can unlock grants them the store
   (*Secret store – who can unlock → Grant*, it asks for the administrator's own passkey). Check with the person, outside the gate,
   that a waiting enrolment is theirs before granting it. A person grants their own second passkey themselves. A grant needs an
   enrolment made since the gate last started: after a restart the person enrols the waiting passkey again, then it can be granted.
   *Remove* takes the store away from a person and locks them at once. For the **last** holder, *Remove* (and *Remove all* under
   *Passkeys of all people*) first asks whether you have the recovery key at hand; without that answer the gate refuses.

Every unlock needs the passkey. There is no password, no typed passphrase and no TOTP fallback (a TOTP yields no key material; a
passphrase can be guessed offline against a copy of the directory – 0006 §5.1).

## 6. The policy: import or write

*Settings* (administrators). Every change – one item, an assignment, an import – is **prepared** on a page, reviewed with a diff and
**confirmed with the administrator's passkey**; it needs your own live activation, takes effect at once, and is one `policy`
audit record. Nothing else can change it: not a UI session alone, not an MCP token, not write access to the stored files (§11).

**Import** (*Settings → Policy → Import an agent-gate.toml*): paste or upload a complete `agent-gate.toml` – an existing one from
an earlier version works, or the output of *Export as TOML*. `[server]` and `[entra]` in it are ignored with a note. The next page
shows what changes; *Confirm with passkey* puts it all into effect as one change. With an `[assignments]` section the assignments
are replaced too; without it they are kept. Validate beforehand with `agent-gate check-config <file>`. Comments are not kept across an
export / import.

**Or write it item by item** on the cards of *Settings → Policy*: General settings (source restrictions, unlock times, audit
forwarding), Passbolt connection, Allowlists, rw filters, Runners, Targets, Sources – each is the keys of a TOML table, with an example
in the editor. What to write, and how to prepare the accounts on the targets: [policy.md](policy.md). A change is refused if the
policy as a whole would no longer be valid, or if it would remove something still referenced.

**Before the first unlock after a start** the policy is not verified yet. Agents get nothing then anyway (nobody is unlocked), but
`ui_allowed_sources`, `mcp_allowed_sources` and audit forwarding act at once from the stored files.

*Export as TOML* gives the whole policy back as one file (no secrets in it). Keep one in your infrastructure repository as a backup
and for review; the gate's copy is the one in effect.

## 7. Secrets

*Settings → Secrets* (administrators). Every record the targets name is entered or generated here, confirmed with a passkey that
**holds the store**, and audited by name, binding and public fingerprints – never the secret.

- **Generate** where the system allows: *Generate an SSH key* (the private key is created inside the gate and never seen by a
  person or a browser; you copy the shown public line into the server's `authorized_keys`) and *Generate a certificate* (for an Entra
  service principal; you upload the certificate to the app registration; valid 1 to 10 years, as chosen).
- **Paste** what a system issues: tokens and passwords, a GitHub App's key. The secret goes through the administrator's browser once
  and is never shown again (0006 H9: the moment of typing is the residual risk).

Each record names where it may be used – the target's address as its URI and the ssh user – and
the gate hands it out nowhere else. Names, kinds and the binding rules: [credentials.md](credentials.md). Adding a record needs no
unlock; a record is used from the next unlock, open activations keep what they loaded. An unlock opens only the records its
person needs (0007): the Secrets page shows for each record when it was last opened – and so its binding verified – in this process.

## 8. People, roles and assignments

Two decisions in two places:

- **Who is who** – Entra: `agent-gate-member` / `agent-gate-admin` and the permission roles `agent-gate-scope-<name>` per person
  (enterprise application → *Users and groups*).
- **What a permission role may do on which target** – the gate, *Settings → Permissions*: `ro`, `rw` or `rw` narrowed by a filter.
  [policy.md §5](policy.md#5-assignments-permission-role--target-and-rw-filters).

*Joining:* the Entra roles; the person registers a passkey, an administrator grants them the store (§5); they connect their agent (§13).
*Leaving:* remove their Entra role assignments (effective at their next token refresh; UI sessions last at most 12 h; *Lock all* ends
their activation now), remove their passkeys (*Passkeys of all people → Remove all*) and *Remove* them from *Secret store – who can unlock*.

## 9. Runners (targets in private networks)

A target in a network the gate cannot reach is given `via = "<runner>"`. A runner is the same binary on a machine in that network
that connects **out** to the gate; it opens only the `host:port` destinations on its own list, and SSH and TLS still end in the
gate. Install, approval, states and the proofs between runner and gate: [runner.md](runner.md). The gate side only needs WebSockets
passed through (§4). Runners are usable only while somebody is unlocked on the gate; otherwise they show `waitingForGate`.

## 10. Passbolt (optional)

Passbolt can be an additional **source of credentials behind the passkey**; without it the secret store alone holds everything.
With it an unlock takes the passkey and then a one-time code of the gate's Passbolt account.

- Create a Passbolt user for the gate with its own key and **TOTP** (required: a login without an MFA challenge is refused). Put
  the resources the gate may use into one folder shared (read) with this user, named like the store's records
  (`ssh:<name>`, `token:<name>`, `key:<name>`; other names are ignored – [credentials.md](credentials.md)).
- **Settings → Passbolt connection**: `url` and `folder_id` (a policy change, so it needs your unlock). From then on one can
  unlock only without Passbolt until the account key is in the store, so enter it at once: **Settings → Secrets → Passbolt → Enter the account key** –
  the armored private key of the gate's account and its passphrase; the gate checks that the passphrase opens the key and seals
  both as the record `passbolt:account`. Adding a record needs no unlock, only a passkey that holds the store.
- Store the gate account's **TOTP secret as a Passbolt TOTP resource** and share it with the personal accounts of the people who may
  unlock – **not** with the gate account and not in the gate's folder. Rotate it when somebody leaves (un-sharing does not
  un-know it). OTPs Passbolt rejects are limited: 5 per person in 15 minutes block that person for 15 minutes, 30 of all persons
  in 15 minutes block every unlock for 15 minutes (audited as `otp_lockout` / `otp_lockout_global`; repeated global lockouts
  mean somebody is guessing – rotate the TOTP).
- A name present in both sources refuses the unlock for everybody and names the record.
- **Passbolt unreachable:** *unlock without Passbolt* on the dashboard loads the gate's own records with the passkey alone (audited
  as `WITHOUT Passbolt`). Keep what repairs the Passbolt server – its SSH key – in the gate's store. This also means that the
  one-time code protects only what is in Passbolt; the store is protected by the passkey, as on a gate without Passbolt.
- Generate every secret in the folder with Passbolt's generator (at least 20 random characters); rotate anything chosen by a
  person before giving it to the gate (masking is an oracle for human-chosen secrets – design §12).

## 11. Restarts, the policy seal and a broken state

**What a restart does.** Every restart (the platform's own maintenance included) ends every activation – secrets live only in
memory – drops pending write requests (they are not persisted, 0006 §11), signs everybody out of the UI (sessions are kept in
memory), invalidates sign-ins in progress ("sign-in state mismatch": start again) and forgets which waiting enrolments it saw (the
person enrols again before a grant, §5). People sign in and unlock again with their passkey. Runners reconnect and show `waitingForGate` until the first
unlock. If Entra's discovery document cannot be fetched at start, the gate exits and the platform restarts it. If Entra's signing
keys cannot be downloaded for 48 h, every MCP sign-in fails (`401`) until a download succeeds – watch the log for "fetching keys".

**Files in the state directory:** `secrets.json` (the store), `policy.json` (the items), `assignments.json`, `policy.seal` (an HMAC over
both and the revision, keyed from the store), `passkeys.json` (public keys only) and briefly `policy.journal` during a change. Do not
edit them. At the next unlock the gate verifies the seal; **on a mismatch it refuses every agent call**, keeps the UI reachable and
shows administrators a banner with a review of what changed and three ways out – *re-seal* what is on disk, *restore* the last
verified policy, or *import* – each confirmed with the passkey (the unlock itself succeeds: it opens only the store). A record of
`secrets.json` whose binding was changed outside the gate does not open: it is left out, named in the audit log
(`vault_record_broken`) and on the Secrets page, and the other records work. A stored policy that no longer validates (after an upgrade
with a stricter rule) is not put into effect: the gate runs with an empty policy and Settings names the problem.

**What the seal does not detect:** an *older* state put back with its own seal is accepted after a restart (0006 §12.8), and
`passkeys.json` is outside the seal. Protect the volume and its backups accordingly, and forward the audit log (§12): every change
is an audit record with its revision.

## 12. Audit forwarding

The audit log in `AGENT_GATE_AUDIT_DIR` is beside the data: whoever can write the volume can rewrite it (0006 H11). Set up forwarding
to a receiver the gate cannot rewrite **before more than one person uses the gate**: *Settings → General settings* (`[audit]`):

```toml
[audit]
forward    = "syslog+tls://logs.example.com:6514"   # or syslog+tcp://host:port, syslog+udp://host:port; absent = off
forward_ca = "/etc/agent-gate/log-ca.pem"            # optional CA bundle (syslog+tls only); default: system roots
# forward_content = true                             # default false: the content stays in the local files (below)
```

The CA file must exist in the container (mount it) – a bad path is reported as a forwarding error. Forwarding acts from the start, even
before the seal is verified. The audit log goes to files in `AGENT_GATE_AUDIT_DIR`; the server's own log (start, warnings, panics) goes
to stderr, which the platform's log stream collects. The audit log is not written to stdout.

- **Format:** one record = one RFC 5424 message, facility `authpriv`; severity `warning` for `denied` and `warning`
  records, `err` for `error`, `info` otherwise; APP-NAME `agent-gate`, MSGID the record type, no structured data; the MSG is the
  JSON record (masked).
- **Content stays local by default.** The local log holds every write whole: the reason, all steps with headers, bodies and files, the
  decision, and every output. The forwarded copy leaves out the steps and the outputs of all records (also of reads); it keeps who, when,
  target, reason, the summary of the steps (ssh commands, method and path), how it was approved and the result codes, and says
  `"content_omitted": true` with `record_sha256`, the SHA-256 of the line in the local file (without its newline) – so a local record can
  be checked against the receiver. `forward_content = true` sends the content too; a record over 64 KiB is then cut, flagged
  `"truncated": true` and also has `record_sha256`.
- **What the local log may hold:** only values the gate has loaded are masked. A new password in a request body is in the local log as
  sent. Protect the volume and its backups accordingly.
- **Framing over TCP and TLS is octet counting** (RFC 6587 §3.4.1) – the receiver must support it and accept messages up to about
  65 KiB (rsyslog's default limit is 8 KiB – raise `maxMessageSize`). Over UDP each record is one datagram of at most 2048 bytes; a
  longer record is re-serialized with its text fields cut and `"truncated": true`. Prefer TLS.
- **TLS:** the receiver's certificate is always verified (system roots or `forward_ca`), TLS 1.2 or newer; there is no option to
  disable verification.
- **Never blocking:** the local file is written first. Records are queued in memory (at most 10 000 records / 16 MiB) and sent by one
  background sender that reconnects with a backoff of 1 s to 30 s; when the queue is full the **oldest** are dropped and counted. A gate
  operation never waits for the sink.
- **Loss is visible:** a local `warning` record `audit_forward_lost` per incident and one `audit_forward_recovered`; the dashboard of an
  administrator with *View all* shows the forwarder's state. Order is preserved; delivery is at least once.
- **What it protects:** history up to a compromise. From then on an attacker in control of the gate can stop forwarding or send false
  records – the receiver must be append-only for the gate (ideally another administrative domain) and should alert on gaps and on
  `audit_forward_lost`.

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

`StreamDriver.AuthMode="anon"` means the receiver does not check a client certificate (the gate presents none); restrict who may
connect with the firewall. For syslog-ng use a `syslog()` source with `transport("tls")`, `flags(syslog-protocol)` and
`log-msg-size(131072)`.

## 13. Connecting agents and using the gate

Every agent signs in **as the person it works for**; it sees exactly that person's targets.

- **claude.ai / Claude apps:** *Settings → Connectors → Add custom connector*, URL = `<url>/mcp`, under advanced settings the
  **OAuth Client ID** of the Claude client registration (no secret). Connecting opens the Microsoft sign-in.
- **Claude Code:** add an HTTP MCP server with the URL `<url>/mcp` and the Claude client ID as a pre-registered OAuth client with
  a fixed callback port that matches a `http://localhost:<port>/callback` redirect URI of the Claude client; sign in when prompted (`/mcp`).
- Allow the tools in the project's `.claude/settings.json` – the gate is the real control:
  `{ "permissions": { "allow": ["mcp__agent-gate__*"] } }`.

Check: `list_targets` shows your targets; `gate_help` lists the help topics and your targets – agents need no separate skill file. An
unauthenticated request gets `401` with a `WWW-Authenticate` header pointing to `/.well-known/oauth-protected-resource/mcp`; a signed-in
person without `agent-gate-member` gets `403`.

**A person** signs in to `<url>/admin` and **unlocks** with the passkey – **read-only** or **read + write** (0007); each target
stays open for its `unlock_ttl` (or the policy's `default_ttl`), at most for the time chosen. *Lock mine* ends it, *Back to
read-only* drops the write keys; an administrator can *Lock all*. A write: the agent calls `rw_request` and gives you the link
(`<url>/admin/rw/<id>`); only you can approve your agent's request, while your unlock for the target is live and read + write,
with a passkey gesture bound to that request – which, on a target that requires it, also loads the target's write key for that
request only (with Passbolt as its source, plus the one-time code). An administrator sees all requests and can reject them. A request
containing the target's own credential cannot be approved. The agent picks up the result with `rw_status`. Everything is in the audit log
under your Entra object ID and name.

**Passkeys.** A platform passkey (Windows Hello, Touch ID / iCloud Keychain, Google Password Manager) or a security key **with user
verification** (PIN or biometrics) – a key without a PIN does not work. The pages use two small same-origin scripts; everything else
works without JavaScript. **Lost or replaced device:** remove that passkey on *My passkeys* from another device, or ask an administrator
(*Passkeys of all people → Remove all*), then register a new one; if no passkey that unlocks is left, §15. The audit log records
`passkey_registered` / `passkey_removed`, approvals name the passkey used, and `passkey_clone_suspected` (an `error` record) means an
authenticator reported a signature counter that did not increase – remove that passkey and look into it.

## 14. Network and exposure

- **Outbound:** `login.microsoftonline.com` (sign-in, token keys; also token minting for Azure targets), Passbolt if used, the targets
  directly (SSH / HTTPS; `management.azure.com`, `graph.microsoft.com`, `api.github.com` for cloud targets), and the syslog receiver if
  forwarding is on. Runners connect *in* to the gate, not the other way.
- **One address carries everything:** `/mcp` (agents' clients – claude.ai connects from Anthropic's published ranges), `/admin`
  (people) and `/runner/*` (runners). `mcp_allowed_sources` optionally restricts `/mcp` and its metadata, `ui_allowed_sources`
  restricts `/admin` (both in *General settings*; CIDRs; matched against the client address of §3.1). The UI is on the internet: Entra
  sign-in and the passkey carry it, and **if the people have fixed networks, set `ui_allowed_sources` to them as well**. A change of
  `ui_allowed_sources` must still admit your own address, or it is refused. The runner endpoints are under neither list.
- **Agent machines** should hold no credentials for targets and reach the gate on its public address only. Ideally they have no
  direct path to the targets: devices *without* a login (ESPHome, Tasmota, MQTT without a password) can be changed without approval if
  the agent can reach them. Filter by the machine's interface, not its IP.
- **Limits per source** (an IPv4 address or an IPv6 /64): at most 32 concurrent connections (1024 behind a trusted proxy), 1024 in
  total; rejected MCP requests 30 per minute, then `429`; starting a UI sign-in and completing one 20 per minute each, then `429`;
  failed runner handshakes 30 per 5 minutes, then `429`. Behind a proxy that hides addresses (hops wrongly set) these budgets are shared.
- Every open dashboard keeps one long-lived response (`GET /admin/live`, a Server-Sent Events stream that ends itself after about
  150 s; at most 4 per sign-in session, 8 per person).

## 15. Backup, recovery, upgrading, operating

**Backup.** Back up the whole volume: `state` (everything the gate is) and `audit` (or rely on the forwarded copy). **A copy of
`secrets.json` plus one granted person's passkey opens every secret (0006 H2)** – the storage account key, snapshots and backups are
secrets of the same value as a person's passkey provider account (a synced passkey is as safe as the Google / Apple / Microsoft account
behind it). Encrypt backups, restrict who can read them, and keep the recovery key somewhere else entirely. An *older* state restored
with its own seal is accepted after a restart (§11), so restore deliberately and read the audit log afterwards. A restored volume
works only under the **same host name** (passkeys are bound to it). With `tls = acme`, `state/acme` (certificate, its key, the CA account key) **can be left out of a backup**:
the gate issues a new certificate at the first handshake (mind the CA's rate limits when restoring often). Restoring it on another machine is harmless – the
name must then resolve to the machine that runs the gate – except that it is a **private key**: keep it as closed as `secrets.json`.

**Recovery when every passkey that unlocks is lost** (or the host name changed): `agent-gate recover`, **offline**, on an
administrator's machine. Pasting the recovery key into the hosted UI would send the one key that opens everything through the
service it protects; so it is deliberately not offered there.

1. The person registers and enrols a new passkey in the UI (*My passkeys*; it needs no unlock, it waits for a grant).
2. Download a fresh copy of `state/secrets.json`.
3. `agent-gate recover <copy of secrets.json> <the person's Entra object id>` – lists the person's passkeys waiting for the store
   (credential id, label – from `passkeys.json` next to the copy or `--passkeys <dir>` – and time of enrolment) and grants it
   only to those you choose: by number at a terminal, otherwise with `--credential <first characters of the id>` (repeatable)
   or `--all`; nothing is granted without a choice. It asks for the recovery key on the terminal or reads it from the first
   line of stdin, never as an argument.
4. Put the file back as `state/secrets.json`. Do not change the store on the gate in between (that change would be lost).

If the recovery key is lost while somebody can still unlock: nothing is lost yet, but there is no way back; move `secrets.json` away
(the next administrator's enrolment creates a new store) and enter the secrets again.

**Upgrading.** Take the new release's image by digest ([releasing.md](releasing.md)), update the app, restart. The restart ends every activation (§11):
tell the people who are unlocked first. The stored files are read by the new version; a policy that no longer validates under a
stricter rule is not put into effect and Settings says so. **Going back to a version before 1.4** with a target in mode `http-rules`
makes the whole stored policy invalid for it (the gate then runs with an empty one): change those targets to `http-get` first. The same holds for `forward_content` in `[audit]` (since 1.4.1): remove it before going back. Runners are upgraded separately, by the site's people.

**Coming from the VM variant** (before 0006): nothing migrates by itself. The old `agent-gate.toml` imports as policy (§6; the removed
keys `[approval]`, `ui_targets`, `[vault]` are dropped with notes or refused with a message saying what replaced them; a target's `approval_passkey` takes only `"required"`);
an `assignments.json` in the state directory is read as the stored assignments; a `targets.json` is ignored with a warning
(copy the definitions into an import). The secret store is new: file versions 1 and 2 are refused, so secrets are entered again
(Settings → Secrets) and people enrol passkeys again.

**Watching it.** The server log: start errors, "fetching keys" errors, seal mismatches. Audit records worth alerting on:
`policy_seal` (a seal mismatch), `vault_record_broken`, `runner_open`, `otp_lockout_global`, `audit_forward_lost` without a later
`audit_forward_recovered`, `certificate_expiring`, `mint_escalated_grant`, `credential_binding`, `target_not_opened`,
`passkey_clone_suspected`. Service principal certificates expire after the validity chosen when they were generated; note the dates where operators see them.

**Emergency.** *Lock all* in the UI (administrator): every activation ends and the secrets are wiped from memory. If the gate itself is
suspect: stop the app, rotate the affected target credentials, and read the forwarded audit copy, not only the local one. With
Passbolt, also remove the gate account's access to its folder.

## 16. What has not been verified

**Verified by the first deployment (2026-12-18, Azure App Service B1, Linux container, Entra, Chrome with a passkey in Google
Password Manager):** the image built from the `Dockerfile` (`az acr build`) and pulled from the registry by the app's
system-assigned identity; the container on App Service with `/home` storage, `WEBSITES_PORT=8080`,
`AGENT_GATE_TRUSTED_PROXY_HOPS=1` and the `/healthz` health check; a custom domain with a managed certificate; the UI sign-in
against real Entra; the step-up of *Add a passkey* (`prompt=login`, `max_age=0`, `auth_time`); registering a synced passkey with
PRF; creating the secret store by the first administrator, with the recovery key shown; **UNLOCK** with that passkey. Two problems
only a real browser and tenant showed were fixed on the way: the UI's CSP now allows form submissions to redirect to the Entra
authority (Chromium applies `form-action` to the redirect that answers a form POST; *Add a passkey* did nothing before), and
the ID token of the code exchange is accepted up to 30 s past its `exp` (with `max_age=0` Entra issues one whose `exp` equals its `iat`;
design §9).

Still open – check these before relying on them:

- App Service beyond the first start: WebSockets (the runners' connections and their lifetime, MCP streaming), the exact
  `X-Forwarded-For` form, file locking and latency on `/home` under load, persistence across restarts under load, how often the
  platform restarts a single instance.
- Passkeys: not yet tried – approving a real write, a step-up refusal after more than 5 minutes, whether Entra sends `auth_time`
  without the optional claim (§2), the PRF of the synced passkey on a second device, Windows Hello, Firefox, Safari, hardware
  keys. Everything beyond the first unlock (policy and secret changes, grants, removals) is tested with a software authenticator
  only.
- An MCP client (claude.ai, Claude Code) connected to a deployed gate.
- Passbolt as a source behind the passkey.
- Audit forwarding to a real syslog receiver, and backups of the volume.
- Runners were tested in-process, not across a real network, a proxy or the platform.
- `agent-gate service` (§4.4, runner.md §7): the Windows service (install, start, stop, recovery actions, the permissions on a real directory, running under
  the SCM, Event Log) and the systemd unit (`useradd`, `systemctl`, whether the hardening list lets the gate start, `EnvironmentFile` after `Environment`
  precedence, `mlockall` under `MemoryDenyWriteExecute`) were **never run** – only the argument handling, the unit text, the service state machine with a
  fake request channel, the log rotation and the permission check on a temporary directory are unit-tested. The release workflow was not run on GitHub.
  A real ACME client renewing the certificate files (§4.5) was not tried.
- Built-in issuance (`tls = "acme"`, §4.5): never run against Let's Encrypt (production or staging) – the ACME dialogue, the TLS-ALPN-01 validation through a
  real network path, the first handshake that waits for issuance, the renewal timer (a renewal was not waited for), the 15-minute back-off after a failure against a real
  rate limit, and the file permissions of `state/acme` on Linux and the ACL on Windows. Tested without a network: configuration rules, host policy, TLS settings, a
  cached certificate served through the gate's listener, no CA request for other names, the cache directory modes (Unix).
- Azure and GitHub minted credentials were tested against fakes, not live services; `put_file` against a fake GitHub and an in-process
  sshd, not BusyBox, OpenWrt or a real Home Assistant.
- The race detector could not be run on the development machine (no C toolchain for cgo); the tests were run repeatedly instead.
